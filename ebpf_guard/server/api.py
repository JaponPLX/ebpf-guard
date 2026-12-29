"""Servidor HTTP REST + Server-Sent Events (SSE) para la Consola SOC."""
import ipaddress
import json
import mimetypes
import os
import queue
import socket
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from ..ai_triage import analyze_alert
from .. import compliance as compliance_mod
from .. import report as report_mod
from ..auth import ROLE_RANK, AuthManager, required_role
from ..doctor import run_diagnostics
from ..explain import explain_alert
from ..forensics import render_incident_markdown
from ..rules import compute_mitre_matrix
from ..sensors.simulator import SCENARIOS
from ..storage import NO_TENANT
from ..threat_intel import DEFAULT_BAD_IPS, DEFAULT_CMD_PATTERNS

STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_BODY_BYTES = 2_000_000

# Escrituras permitidas a un cliente que NO administra este servidor: solo sobre sus propios datos.
_TENANT_WRITE_PREFIXES = ("/api/alerts/", "/api/incidents/")
_TENANT_WRITE_PATHS = ("/api/ingest", "/api/stream-ticket")


def _is_trusted_host(host_header: str, bound_host: str) -> bool:
    """Acepta localhost, IPs literales y el nombre propio; rechaza dominios ajenos.

    Frena el DNS rebinding: una web que apunta su dominio a 127.0.0.1 llega con Host: su-dominio.
    """
    try:
        name = urllib.parse.urlsplit(f"//{host_header}").hostname or ""
    except ValueError:
        return False
    if name in ("localhost", bound_host.lower(), socket.gethostname().lower()):
        return bool(name)
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False


class GuardHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, handler_cls, engine, auth_token: str = "", auth: AuthManager | None = None):
        self.engine = engine
        self.auth = auth or AuthManager(legacy_token=auth_token)
        self.bound_host = str(server_address[0])
        super().__init__(server_address, handler_cls)


class GuardRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        return

    @property
    def engine(self):
        return self.server.engine

    @property
    def actor(self) -> str:
        return (getattr(self, "_user", None) or {}).get("name", "operator")

    def _local_tenant(self) -> str:
        """Tenant de este servidor (settings.tenant, normalmente '')."""
        return self.engine.policy.get_policy().get("settings", {}).get("tenant", "")

    def _tenant_scope(self) -> str | None:
        """Ambito de datos del usuario autenticado para esta peticion.

        - Sin autenticacion (solo loopback): None = sin filtro.
        - Token legacy --token (operador local): el tenant local de este
          servidor; ve sus alertas locales, no las de otros clientes.
        - Usuario marcado `local` (el que crea el servicio): igual que el anterior.
        - Usuario nominal con tenant: solo ese tenant.
        - Usuario nominal sin tenant: NO_TENANT = no ve nada.
        El ambito nunca sale del parametro `?tenant=` de la URL: ese filtro
        se ignora y manda siempre el tenant del token.
        """
        if not self.server.auth.enabled:
            return None
        user = self._user or {}
        if user.get("local"):
            return self._local_tenant()
        tenant = user.get("tenant", "")
        return tenant if tenant else NO_TENANT

    @staticmethod
    def _int_param(qs: dict, name: str, default: int, lo: int, hi: int) -> int:
        try:
            return max(lo, min(hi, int(qs.get(name, [default])[0])))
        except (TypeError, ValueError):
            return default

    def _is_local_operator(self) -> bool:
        """El usuario administra este servidor (y no es solo un cliente de la consola central)."""
        if not self.server.auth.enabled:
            return True
        user = self._user or {}
        return bool(user.get("local")) or user.get("tenant", "") == self._local_tenant()

    def _check_browser_origin(self, method: str) -> bool:
        """Impide que una web ajena abierta en el navegador use la API (CSRF y DNS rebinding)."""
        if not self.server.auth.enabled:
            # Sin token no hay nada mas que distinga a la consola de una pagina cualquiera.
            host = self.headers.get("Host", "")
            if not _is_trusted_host(host, self.server.bound_host):
                self._send_json(403, {"error": "Cabecera Host no permitida"})
                return False
            origin = self.headers.get("Origin", "")
            if origin and urllib.parse.urlsplit(origin).netloc.lower() != host.lower():
                self._send_json(403, {"error": "Origen no permitido"})
                return False
            if self.headers.get("Sec-Fetch-Site", "") in ("cross-site", "same-site"):
                self._send_json(403, {"error": "Origen no permitido"})
                return False
        if method != "GET" and self.headers.get("Content-Length", "0") not in ("", "0"):
            ctype = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            if ctype != "application/json":
                self._send_json(415, {"error": "Se requiere Content-Type: application/json"})
                return False
        return True

    def _authorize(self, method: str, path: str, qs: dict) -> bool:
        """Autentica y comprueba el rol. Si falla, ya envio la respuesta y devuelve False."""
        self._user = None
        if not path.startswith("/api/"):
            return True
        if not self._check_browser_origin(method):
            return False
        auth = self.server.auth
        if not auth.enabled:
            self._user = {"name": "operator", "role": "admin"}  # modo abierto (solo loopback)
            return True

        ip = self.client_address[0]
        if auth.is_blocked(ip):
            self._send_json(429, {"error": "Demasiados intentos fallidos. Espera un minuto."})
            return False

        user = None
        if path == "/api/stream" and qs.get("ticket", [""])[0]:
            user = auth.redeem_ticket(qs["ticket"][0])
        if user is None:
            hdr = self.headers.get("Authorization", "")
            if hdr.startswith("Bearer "):
                user = auth.authenticate(hdr[7:].strip())
        if user is None:
            auth.record_failure(ip)
            self._send_json(401, {"error": "Token Bearer requerido o invalido"})
            return False

        need = required_role(method, path)
        if need == "agent" and user["role"] not in ("agent", "admin"):
            self.engine.storage.add_audit(user["name"], "access_denied", path, f"{method} requiere rol agent")
            self._send_json(403, {"error": "Permiso insuficiente: se requiere un token de agente"})
            return False
        if ROLE_RANK[user["role"]] < ROLE_RANK[need]:
            self.engine.storage.add_audit(user["name"], "access_denied", path, f"{method} requiere rol {need}")
            self._send_json(403, {"error": f"Permiso insuficiente: se requiere rol {need}"})
            return False
        self._user = user
        if not self._is_local_operator():
            own_data = path in _TENANT_WRITE_PATHS or (
                path.startswith(_TENANT_WRITE_PREFIXES) and not path.endswith("/allowlist")
            )
            if (method != "GET" and not own_data) or path in ("/api/audit", "/api/policy"):
                self.engine.storage.add_audit(user["name"], "access_denied", path, f"{method} requiere administrar este servidor")
                self._send_json(403, {"error": (
                    "Tu usuario pertenece a otro cliente y no administra este servidor "
                    "(settings.tenant debe coincidir con el tenant del usuario)")})
                return False
        return True

    def _send_bytes(self, status: int, content_type: str, data: bytes, extra_headers: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if status >= 400 and self.command != "GET":
            # Puede quedar cuerpo sin leer; reutilizar la conexion lo tomaria por otra peticion.
            self.send_header("Connection", "close")
            self.close_connection = True
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, status: int, payload: object) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, "application/json; charset=utf-8", raw)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0:
            return {}
        if length > MAX_BODY_BYTES:
            raise ValueError("Cuerpo demasiado grande.")
        raw = self.rfile.read(length)
        if not raw:
            return {}
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("El cuerpo JSON debe ser un objeto.")
        return data

    def _serve_static(self, rel_path: str) -> None:
        target = (STATIC_DIR / rel_path.lstrip("/")).resolve()
        if not target.is_relative_to(STATIC_DIR.resolve()) or not target.is_file():
            self._send_json(404, {"error": "Archivo no encontrado"})
            return
        mime, _ = mimetypes.guess_type(str(target))
        ctype = mime or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
            ctype = f"{ctype}; charset=utf-8"
        self._send_bytes(200, ctype, target.read_bytes())

    def _handle_sse(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.end_headers()

        sub = self.engine.subscribe(tenant=self._tenant_scope())
        try:
            init_payload = json.dumps(self.engine.get_status(tenant=self._tenant_scope()), ensure_ascii=False)
            self.wfile.write(f"event: status\ndata: {init_payload}\n\n".encode("utf-8"))
            self.wfile.flush()

            while True:
                try:
                    msg = sub.get(timeout=10.0)
                    ev_type = msg.get("type", "message")
                    data_str = json.dumps(msg.get("data", {}), ensure_ascii=False)
                    frame = f"event: {ev_type}\ndata: {data_str}\n\n".encode("utf-8")
                    self.wfile.write(frame)
                    self.wfile.flush()
                except queue.Empty:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.engine.unsubscribe(sub)

    def _handle_login(self) -> None:
        auth = self.server.auth
        ip = self.client_address[0]
        if auth.is_blocked(ip):
            self._send_json(429, {"error": "Demasiados intentos fallidos. Espera un minuto."})
            return
        try:
            body = self._read_json()
        except Exception:
            self._send_json(400, {"error": "JSON invalido"})
            return
        user = auth.authenticate(str(body.get("token", "")).strip())
        if not user:
            auth.record_failure(ip)
            self._send_json(401, {"error": "Token invalido"})
            return
        self.engine.storage.add_audit(user["name"], "login", "console", ip)
        self._send_json(200, {"name": user["name"], "role": user["role"], "tenant": user.get("tenant", "")})

    def _handle_ingest(self) -> None:
        try:
            body = self._read_json()
        except Exception:
            self._send_json(400, {"error": "JSON invalido"})
            return
        alert = body.get("alert")
        if not isinstance(alert, dict) or not alert.get("rule") or len(json.dumps(alert)) > 256_000:
            self._send_json(400, {"error": "Alerta invalida"})
            return
        if alert.get("severity") not in ("low", "medium", "high", "critical"):
            self._send_json(400, {"error": "Severidad invalida"})
            return
        agent = self.actor
        scope = self._tenant_scope()
        if scope == NO_TENANT:
            # Un token de agente sin tenant asignado no tiene cliente propio:
            # no puede enviar alertas de nadie.
            self._send_json(403, {"error": "El token de agente no tiene tenant asignado"})
            return
        tenant = self._local_tenant() if scope is None else scope
        stored = self.engine.ingest_remote_alert(alert, agent=agent, tenant=tenant)
        self._send_json(201, {"alert_id": stored["alert_id"]})

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/":
            self._serve_static("index.html")
            return
        if path.startswith("/static/"):
            self._serve_static(path[len("/static/"):])
            return
        if not self._authorize("GET", path, qs):
            return

        if path == "/api/dryrun":
            self._send_json(200, {"items": self.engine.storage.get_dryrun_summary(tenant=self._tenant_scope())})
            return
        if path == "/api/me":
            u = self._user or {"name": "operator", "role": "admin"}
            scope = self._tenant_scope()
            self._send_json(200, {
                "name": u["name"], "role": u["role"],
                "tenant": "" if scope in (None, NO_TENANT) else scope,
                "auth_enabled": self.server.auth.enabled,
            })
            return
        if path == "/api/stream":
            self._handle_sse()
            return
        if path == "/api/status":
            self._send_json(200, self.engine.get_status(tenant=self._tenant_scope()))
            return
        if path == "/api/doctor":
            self._send_json(200, run_diagnostics())
            return
        if path == "/api/topology":
            self._send_json(200, self.engine.get_topology(tenant=self._tenant_scope()))
            return
        if path == "/api/mitre":
            pol = self.engine.policy.get_policy()
            alerts = self.engine.storage.list_alerts(limit=500, tenant=self._tenant_scope())
            self._send_json(200, {"tactics": compute_mitre_matrix(pol, alerts)})
            return
        if path == "/api/fim":
            fim = self.engine.fim.get_status()
            if not self._is_local_operator():
                fim = {k: ([] if isinstance(v, list) else {} if isinstance(v, dict) else v) for k, v in fim.items()}
            self._send_json(200, fim)
            return
        if path == "/api/intel":
            cfg = self.engine.policy.get_policy().get("settings", {}).get("threat_intel", {})
            self._send_json(200, {
                "config": cfg if self._is_local_operator() else {},
                "default_ips": DEFAULT_BAD_IPS,
                "default_patterns": [
                    {"id": p["id"], "reason": p["reason"], "severity": p["severity"], "mitre": p["mitre"]}
                    for p in DEFAULT_CMD_PATTERNS
                ],
            })
            return
        if path == "/api/incidents":
            limit = self._int_param(qs, "limit", 50, 1, 2000)
            self._send_json(200, {"items": self.engine.storage.list_incidents(limit=limit, tenant=self._tenant_scope())})
            return
        if path.startswith("/api/incidents/"):
            parts = [p for p in path.split("/") if p]
            inc_id = parts[2]
            scope = self._tenant_scope()
            inc = self.engine.storage.get_incident(inc_id, tenant=scope)
            if not inc:
                self._send_json(404, {"error": "Incidente no encontrado"})
                return
            alerts = self.engine.storage.get_alerts_by_ids(inc.get("alert_ids", []), tenant=scope)
            if len(parts) == 4 and parts[3] == "report":
                md = render_incident_markdown(inc, alerts).encode("utf-8")
                self._send_bytes(
                    200,
                    "text/markdown; charset=utf-8",
                    md,
                    extra_headers={"Content-Disposition": f'attachment; filename="{inc_id}.md"'},
                )
                return
            self._send_json(200, {"incident": inc, "alerts": alerts})
            return
        if path == "/api/events":
            limit = self._int_param(qs, "limit", 120, 1, 2000)
            sensor_f = qs.get("sensor", [""])[0]
            cont_only = qs.get("container_only", ["0"])[0] in ("1", "true")
            search = qs.get("search", [""])[0]
            self._send_json(200, {
                "items": self.engine.storage.list_events(
                    limit=limit, sensor=sensor_f, container_only=cont_only, search=search,
                    tenant=self._tenant_scope(),
                )
            })
            return
        if path == "/api/alert-groups":
            items = self.engine.storage.list_alert_groups(
                limit=self._int_param(qs, "limit", 100, 1, 500), severity=qs.get("severity", [""])[0],
                status=qs.get("status", [""])[0], search=qs.get("search", [""])[0], tenant=self._tenant_scope(),
            )
            self._send_json(200, {"items": [{**a, "explain": explain_alert(a)} for a in items]})
            return
        if path == "/api/readiness":
            if not self._is_local_operator():
                self._send_json(403, {"error": "Solo quien administra este servidor puede verlo"})
                return
            self._send_json(200, self.engine.readiness(tenant=self._tenant_scope()))
            return
        if path == "/api/alerts":
            limit = self._int_param(qs, "limit", 120, 1, 2000)
            severity = qs.get("severity", [""])[0]
            status = qs.get("status", [""])[0]
            rule = qs.get("rule", [""])[0]
            search = qs.get("search", [""])[0]
            agent = qs.get("agent", [""])[0]
            # El parametro ?tenant= se ignora a proposito: el ambito lo fija
            # el tenant del usuario autenticado, nunca lo que pida la URL.
            self._send_json(200, {
                "items": self.engine.storage.list_alerts(
                    limit=limit, severity=severity, status=status, rule=rule, search=search,
                    agent=agent, tenant=self._tenant_scope(),
                )
            })
            return
        if path in ("/api/report", "/api/compliance"):
            fmt = qs.get("format", ["html"])[0]
            days = self._int_param(qs, "days", 7 if path == "/api/report" else 30, 1, 365)
            if fmt == "pdf" and path == "/api/report":
                from ..weekly_pdf import build_weekly_pdf
                import tempfile

                try:
                    with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tf:
                        tmp_path = tf.name
                    build_weekly_pdf(self.engine, days, tmp_path, tenant=self._tenant_scope())
                    with open(tmp_path, "rb") as f:
                        body = f.read()
                except RuntimeError as exc:
                    self._send_json(400, {"error": str(exc)})
                    return
                finally:
                    try:
                        os.unlink(tmp_path)
                    except (NameError, OSError):
                        pass
                self._send_bytes(200, "application/pdf", body, extra_headers={
                    "Content-Disposition": 'attachment; filename="ebpf-guard-informe-semanal.pdf"',
                })
                return
            if fmt not in ("html", "md", "json"):
                self._send_json(400, {"error": "Formato invalido (html, md, json, pdf)"})
                return
            if path == "/api/report":
                data = report_mod.build_report(self.engine, days, include_simulated=qs.get("simulated", ["0"])[0] == "1", tenant=self._tenant_scope())
                mod = report_mod
            else:
                data = compliance_mod.build_compliance(self.engine, auth=self.server.auth, days=days, tenant=self._tenant_scope())
                mod = compliance_mod
            if fmt == "json":
                self._send_json(200, data)
                return
            body = (mod.render_html(data) if fmt == "html" else mod.render_markdown(data)).encode("utf-8")
            ctype = "text/html; charset=utf-8" if fmt == "html" else "text/markdown; charset=utf-8"
            name = "informe" if path == "/api/report" else "cumplimiento"
            self._send_bytes(200, ctype, body, extra_headers={
                "Content-Disposition": f'attachment; filename="ebpf-guard-{name}.{fmt}"',
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
            })
            return
        if path == "/api/agents":
            self._send_json(200, {"items": self.engine.storage.list_agents(tenant=self._tenant_scope())})
            return

        if path == "/api/ai-agents":
            self._send_json(200, {"items": self.engine.list_ai_agents() if self._is_local_operator() else []})
            return

        if path.startswith("/api/ai-agents/"):
            agent_id = path.split("/")[3] if len(path.split("/")) > 3 else ""
            profile = self.engine.agent_profile(agent_id) if self._is_local_operator() else None
            if profile is None:
                self._send_json(404, {"error": f"Sin perfil aprendido para '{agent_id}'"})
                return
            suggested = self.engine.agent_learner.suggested_policy(agent_id)
            self._send_json(200, {"profile": profile, "suggested_policy": suggested})
            return
        if path == "/api/feeds":
            self._send_json(200, self.engine.feeds.get_status())
            return
        if path.startswith("/api/alerts/"):
            alert_id = path.split("/")[3]
            item = self.engine.storage.get_alert(alert_id, tenant=self._tenant_scope())
            if not item:
                self._send_json(404, {"error": "Alerta no encontrada"})
            else:
                self._send_json(200, {**item, "explain": explain_alert(item)})
            return
        if path == "/api/policy":
            self._send_json(200, {
                "policy": self.engine.policy.get_policy(),
                "yaml": self.engine.policy.get_yaml(),
            })
            return
        if path == "/api/baselines":
            self._send_json(200, {"items": self.engine.storage.list_baselines() if self._is_local_operator() else []})
            return
        if path == "/api/audit":
            limit = self._int_param(qs, "limit", 100, 1, 2000)
            self._send_json(200, {"items": self.engine.storage.list_audit(limit=limit)})
            return
        if path == "/api/scenarios":
            items = self.engine.simulator.list_scenarios()
            items.append({
                "id": "full_killchain",
                "name": "Cadena Completa APT (Multi-etapa)",
                "description": "Ejecuta Web RCE, Reverse Shell, Credenciales, Escalacion, ptrace e IOC (dispara correlacion).",
                "severity": "critical",
                "steps_count": 12,
            })
            self._send_json(200, {"items": items})
            return
        if path == "/api/export":
            fmt = qs.get("format", ["jsonl"])[0]
            if fmt not in ("jsonl", "csv"):
                self._send_json(400, {"error": "Formato invalido"})
                return
            data = self.engine.storage.export_alerts(fmt=fmt, limit=2000, tenant=self._tenant_scope()).encode("utf-8")
            ctype = "text/csv; charset=utf-8" if fmt == "csv" else "application/x-ndjson; charset=utf-8"
            self._send_bytes(
                200,
                ctype,
                data,
                extra_headers={"Content-Disposition": f'attachment; filename="ebpf-guard-alerts.{fmt}"'},
            )
            return

        self._send_json(404, {"error": "Ruta no encontrada"})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)
        if path == "/api/login":
            if self._check_browser_origin("POST"):
                self._handle_login()
            return
        if not self._authorize("POST", path, qs):
            return
        if path == "/api/stream-ticket":
            self._send_json(200, {"ticket": self.server.auth.issue_ticket(self._user)})
            return
        if path == "/api/ingest":
            self._handle_ingest()
            return
        if path == "/api/feeds/update":
            threading.Thread(target=self.engine.feeds.update_once, daemon=True).start()
            self._send_json(202, {"status": "actualizando"})
            return

        try:
            body = self._read_json()
        except Exception as exc:
            self._send_json(400, {"error": f"JSON invalido: {exc}"})
            return

        if path == "/api/backend":
            mode = body.get("mode", "auto")
            if mode not in ("auto", "ebpf", "procmon", "simulator", "idle"):
                self._send_json(400, {"error": "Backend invalido"})
                return
            status = self.engine.start_backend(mode=mode)
            self._send_json(200, status)
            return

        if path == "/api/simulate":
            scenario = body.get("scenario", "web_rce")
            learn = bool(body.get("learn_baseline", False))
            if scenario != "full_killchain" and scenario not in SCENARIOS:
                self._send_json(404, {"error": "Escenario no encontrado"})
                return
            res = self.engine.run_simulation(scenario, learn_baseline=learn, delay_s=0.04, actor=self.actor)
            self._send_json(200, res)
            return

        if path == "/api/simulator/toggle":
            running = bool(body.get("running", False))
            if running:
                self.engine.simulator.start(interval_s=float(body.get("interval_s", 2.5)))
            else:
                self.engine.simulator.stop()
            status = self.engine.get_status()
            self.engine._publish("status", status)
            self._send_json(200, status)
            return

        if path == "/api/fim/toggle":
            running = bool(body.get("running", False))
            paths = body.get("paths")
            if isinstance(paths, list) and paths:
                self.engine.fim.set_paths(paths)
                self.engine.policy.update_settings({"fim": {"paths": paths, "enabled": running}})
            else:
                self.engine.policy.update_settings({"fim": {"enabled": running}})
            if running:
                self.engine.fim.start()
            else:
                self.engine.fim.stop()
            self.engine._publish("status", self.engine.get_status())
            self._send_json(200, self.engine.fim.get_status())
            return

        if path == "/api/fim/scan":
            events = self.engine.fim.scan_once()
            self._send_json(200, {"changes": len(events), "status": self.engine.fim.get_status()})
            return

        if path == "/api/fim/demo":
            res = self.engine.run_fim_lab_demo(actor=self.actor)
            self._send_json(200, res)
            return

        if path == "/api/intel/ip":
            ip = str(body.get("ip", "")).strip()
            note = str(body.get("note", "IOC agregado desde consola")).strip()
            if not ip:
                self._send_json(400, {"error": "IP requerida"})
                return
            pol = self.engine.policy.get_policy()
            ti = pol.get("settings", {}).get("threat_intel", {})
            bad_ips = list(ti.get("bad_ips", []))
            bad_ips.append({"ip": ip, "note": note})
            self.engine.policy.update_settings({"threat_intel": {"bad_ips": bad_ips}})
            self.engine.storage.add_audit(self.actor, "intel_add_ip", ip, note)
            self._send_json(201, {"ip": ip, "note": note})
            return

        if path == "/api/webhooks/test":
            sample = {
                "alert_id": "test-webhook",
                "ts": "now",
                "rule": "webhook_connectivity_test",
                "title": "Prueba de conectividad ebpf-guard",
                "description": "Evento de prueba enviado desde la Consola SOC.",
                "severity": "high",
                "parent": "ebpf-guard",
                "exec": "/usr/bin/ebpf-guard",
                "pid": 0,
                "uid": 0,
                "container_runtime": "host",
                "action": "observed",
            }
            res = self.engine.webhooks.dispatch_now(sample)
            self.engine.storage.add_audit(self.actor, "webhook_test", "webhooks", json.dumps(res))
            self._send_json(200, {"results": res})
            return

        if path == "/api/enforce/activate":
            try:
                res = self.engine.activate_enforce(
                    actor=self.actor, tenant=self._tenant_scope(), accept_short=body.get("accept_short") is True)
            except ValueError as exc:
                self._send_json(409, {"error": str(exc)})
                return
            self._send_json(200, res)
            return

        if path == "/api/allowlist":
            try:
                entry = self.engine.policy.add_allowlist(body)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            self.engine.storage.add_audit(self.actor, "allowlist_add", entry["id"], entry.get("exec", ""))
            self.engine._publish("policy_updated", self.engine.policy.get_policy())
            self._send_json(201, entry)
            return

        if path == "/api/rules":
            try:
                created = self.engine.policy.create_rule(body)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            self.engine.storage.add_audit(self.actor, "rule_create", created["id"], created["title"])
            self.engine._publish("policy_updated", self.engine.policy.get_policy())
            self._send_json(201, created)
            return

        parts = [p for p in path.split("/") if p]
        # /api/ai-agents/<agent_id>/<pause|isolate|resume>
        if len(parts) == 4 and parts[0] == "api" and parts[1] == "ai-agents":
            agent_id, verb = parts[2], parts[3]
            if verb not in ("pause", "isolate", "resume"):
                self._send_json(400, {"error": "Accion de agente invalida (pause, isolate o resume)"})
                return
            try:
                res = self.engine.agent_action(agent_id, verb, actor=self.actor)
            except ValueError as exc:
                self._send_json(404, {"error": str(exc)})
                return
            self._send_json(200, res)
            return

        # /api/rules/<rule_id>
        if len(parts) == 3 and parts[0] == "api" and parts[1] == "rules":
            updated = self.engine.policy.update_rule(parts[2], body)
            if not updated:
                self._send_json(404, {"error": "Regla no encontrada"})
                return
            self.engine.storage.add_audit(self.actor, "rule_update", parts[2], json.dumps(body))
            self.engine._publish("policy_updated", self.engine.policy.get_policy())
            self._send_json(200, updated)
            return

        # /api/incidents/<id>/status
        if len(parts) == 4 and parts[0] == "api" and parts[1] == "incidents" and parts[3] == "status":
            st = body.get("status", "")
            if st not in ("open", "investigating", "resolved"):
                self._send_json(400, {"error": "Estado de incidente invalido"})
                return
            if self.engine.storage.get_incident(parts[2], tenant=self._tenant_scope()) is None:
                self._send_json(404, {"error": "Incidente no encontrado"})
                return
            inc = self.engine.storage.update_incident_status(parts[2], st)
            if not inc:
                self._send_json(404, {"error": "Incidente no encontrado"})
                return
            self.engine.storage.add_audit(self.actor, "incident_status", parts[2], st)
            self.engine._publish("incident_updated", inc)
            self._send_json(200, inc)
            return

        # /api/alerts/<id>/<verb>
        if len(parts) == 4 and parts[0] == "api" and parts[1] == "alerts":
            alert_id, verb = parts[2], parts[3]
            scope = self._tenant_scope()
            if scope is not None and self.engine.storage.get_alert(alert_id, tenant=scope) is None:
                self._send_json(404, {"error": "Alerta no encontrada"})
                return
            if verb == "action":
                act = body.get("action", "")
                if act not in ("kill", "kill_tree", "pause", "resume", "isolate", "unisolate"):
                    self._send_json(400, {"error": "Accion invalida"})
                    return
                try:
                    updated = self.engine.contain_alert(alert_id, act, actor=self.actor)
                except ValueError as exc:
                    self._send_json(409, {"error": (
                        "No se puede comprobar que el PID siga siendo el mismo proceso (alerta antigua o proceso terminado)"
                        if str(exc) == "identity_unknown"
                        else "Alerta remota: ejecuta la accion en el servidor de origen")})
                    return
                if not updated:
                    self._send_json(404, {"error": "Alerta no encontrada"})
                    return
                self._send_json(200, updated)
                return

            if verb == "forensics":
                try:
                    updated = self.engine.capture_forensics_for_alert(alert_id, actor=self.actor)
                except ValueError:
                    self._send_json(409, {"error": "Alerta remota: captura la evidencia en el servidor de origen"})
                    return
                if not updated:
                    self._send_json(404, {"error": "Alerta no encontrada"})
                    return
                self._send_json(200, updated)
                return

            if verb == "status":
                st = body.get("status", "")
                if st not in ("open", "acknowledged", "contained", "resolved", "false_positive"):
                    self._send_json(400, {"error": "Estado invalido"})
                    return
                if body.get("similar") is True:
                    self.engine.storage.set_similar_status(self.engine.storage.get_alert(alert_id) or {}, st)
                updated = self.engine.set_alert_status(alert_id, st, actor=self.actor)
                if not updated:
                    self._send_json(404, {"error": "Alerta no encontrada"})
                    return
                self._send_json(200, updated)
                return

            if verb == "allowlist":
                try:
                    res = self.engine.allowlist_from_alert(
                        alert_id, actor=self.actor, scope=str(body.get("scope") or "exact"), hours=body.get("hours") or 0)
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                    return
                if not res:
                    self._send_json(404, {"error": "Alerta no encontrada"})
                    return
                self._send_json(200, res)
                return

            if verb == "triage":
                alert = self.engine.storage.get_alert(alert_id, tenant=self._tenant_scope())
                if not alert:
                    self._send_json(404, {"error": "Alerta no encontrada"})
                    return
                triage_res = analyze_alert(alert, self.engine.policy.get_policy().get("settings", {}).get("ai", {}))
                updated = self.engine.storage.update_alert_triage(alert_id, triage_res)
                if updated:
                    self.engine._publish("triage", {"alert_id": alert_id, "triage": triage_res, "alert": updated})
                self._send_json(200, updated)
                return

        self._send_json(404, {"error": "Ruta no encontrada"})

    def do_PATCH(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        if not self._authorize("PATCH", parsed.path, qs):
            return
        if parsed.path != "/api/settings":
            self._send_json(404, {"error": "Ruta no encontrada"})
            return
        try:
            body = self._read_json()
        except Exception as exc:
            self._send_json(400, {"error": f"JSON invalido: {exc}"})
            return

        try:
            settings = self.engine.policy.update_settings(body)
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
            return
        self.engine.storage.add_audit(self.actor, "settings_update", "settings", json.dumps(body))
        status = self.engine.get_status()
        self.engine._publish("status", status)
        self.engine._publish("policy_updated", self.engine.policy.get_policy())
        self._send_json(200, {"settings": settings, "status": status})

    def do_PUT(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        if not self._authorize("PUT", parsed.path, qs):
            return
        if parsed.path != "/api/policy":
            self._send_json(404, {"error": "Ruta no encontrada"})
            return
        try:
            body = self._read_json()
            raw_yaml = body.get("yaml", "")
            pol = self.engine.policy.replace_from_yaml(raw_yaml)
        except Exception as exc:
            self._send_json(400, {"error": str(exc)})
            return
        self.engine.storage.add_audit(self.actor, "policy_yaml_update", "policy.yaml", "actualizada")
        self.engine._publish("policy_updated", pol)
        self.engine._publish("status", self.engine.get_status())
        self._send_json(200, {"policy": pol, "yaml": self.engine.policy.get_yaml()})

    def do_DELETE(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        if not self._authorize("DELETE", parsed.path, qs):
            return
        parts = [p for p in parsed.path.split("/") if p]
        if parsed.path == "/api/baselines":
            self.engine.baseline.reset()
            self.engine.storage.add_audit(self.actor, "baselines_reset", "baselines", "eliminados")
            self.engine._publish("status", self.engine.get_status())
            self._send_json(200, {"ok": True})
            return
        if len(parts) == 3 and parts[0] == "api" and parts[1] == "rules":
            removed = self.engine.policy.delete_rule(parts[2])
            if not removed:
                self._send_json(400, {"error": "Solo se pueden eliminar reglas personalizadas existentes"})
                return
            self.engine.storage.add_audit(self.actor, "rule_delete", parts[2], "")
            self.engine._publish("policy_updated", self.engine.policy.get_policy())
            self._send_json(200, {"ok": True})
            return
        if len(parts) == 3 and parts[0] == "api" and parts[1] == "allowlist":
            removed = self.engine.policy.remove_allowlist(parts[2])
            if not removed:
                self._send_json(404, {"error": "Entrada no encontrada"})
                return
            self.engine.storage.add_audit(self.actor, "allowlist_remove", parts[2], "")
            self.engine._publish("policy_updated", self.engine.policy.get_policy())
            self._send_json(200, {"ok": True})
            return
        self._send_json(404, {"error": "Ruta no encontrada"})


def start_server_background(
    engine,
    host: str = "127.0.0.1",
    port: int = 8765,
    auth_token: str = "",
    auth: AuthManager | None = None,
) -> tuple[GuardHTTPServer, threading.Thread]:
    srv = GuardHTTPServer((host, port), GuardRequestHandler, engine, auth_token=auth_token, auth=auth)
    t = threading.Thread(target=srv.serve_forever, daemon=True, name="ebpf-guard-http")
    t.start()
    return srv, t


def run_server(engine, host: str = "127.0.0.1", port: int = 8765, auth_token: str = "", auth: AuthManager | None = None) -> None:
    srv = GuardHTTPServer((host, port), GuardRequestHandler, engine, auth_token=auth_token, auth=auth)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.shutdown()
        srv.server_close()
