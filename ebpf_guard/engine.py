"""Motor central de ebpf-guard: sensores, reglas, correlacion, playbooks, FIM, IA, webhooks y SSE."""
import datetime
import os
import queue
import tempfile
import threading
import uuid
from pathlib import Path

from .ai_triage import AITriageWorker
from . import agents as ai_agents
from .agents import AgentLearner
from .authlog import AuthLogWatcher
from .ipblock import IpBlocker, default_state_path
from .baseline import BaselineProfiler
from .central import CentralForwarder, default_agent_name
from .correlation import CorrelationEngine
from .doctor import run_diagnostics
from .explain import explain_alert
from .enrichment import enrich_event, proc_identity
from .fim import FileIntegrityMonitor
from .forensics import capture_process_forensics
from .integrations import WebhookNotifier
from .logger import log_line, now
from .playbooks import PlaybookEngine
from .policy import GENERIC_PROGRAMS, PolicyManager, event_program
from .response import ResponseController
from .rules import RuleEngine, _build_alert, canonical_name
from .sensors.dns import DnsWatcher
from .sensors.ebpf_bcc import EbpfSensor
from .sensors.procmon import ProcMonSensor
from .sensors.simulator import AttackSimulator
from .storage import Storage
from .threat_feed import ThreatFeedUpdater
from .topology import build_topology


class GuardEngine:
    """Pipeline principal de telemetria, correlacion y respuesta SOAR."""

    def __init__(
        self,
        policy_path: str | None = None,
        db_path: str = "ebpf_guard.db",
        log_path: str = "alerts.jsonl",
        console_alerts: bool = False,
    ):
        self.policy = PolicyManager(policy_path=policy_path)
        self.storage = Storage(db_path=db_path)
        self.log_path = log_path
        self.console_alerts = console_alerts

        self.rule_engine = RuleEngine(self.policy)
        self.baseline = BaselineProfiler(self.storage)
        self.correlator = CorrelationEngine()
        self.playbooks = PlaybookEngine()
        self.agent_learner = AgentLearner(self.storage)
        self._paused_agents: set[str] = set()

        pol = self.policy.get_policy()
        retention = pol.get("settings", {}).get("retention", {}) or {}
        self.storage.max_events = max(100, int(retention.get("max_events", self.storage.max_events)))
        self.storage.max_alerts = max(100, int(retention.get("max_alerts", self.storage.max_alerts)))
        cooldown = int(pol.get("settings", {}).get("cooldown_seconds", 5))
        self.responder = ResponseController(cooldown_seconds=cooldown)

        self.ai_worker = AITriageWorker(
            get_ai_cfg=lambda: self.policy.get_policy().get("settings", {}).get("ai", {}),
            on_result=self._on_ai_triage,
            log_path=self.log_path,
        )
        self.webhooks = WebhookNotifier(
            get_cfg=lambda: self.policy.get_policy().get("settings", {}).get("webhooks", {}),
        )
        fim_paths = pol.get("settings", {}).get("fim", {}).get("paths")
        self.feeds = ThreatFeedUpdater(
            get_cfg=lambda: self.policy.get_policy().get("settings", {}).get("threat_feeds", {}),
        )
        self.rule_engine.intel.feed_ips = self.feeds.get_ips
        self.central = CentralForwarder(
            get_cfg=lambda: self.policy.get_policy().get("settings", {}).get("central", {}),
        )
        self.fim = FileIntegrityMonitor(
            on_event=self.process_event,
            paths=fim_paths,
            canary_paths=pol.get("settings", {}).get("canary", {}).get("paths", []),
        )
        self.ip_blocker = IpBlocker(
            allowlist_ips=lambda: {
                str(e.get("dst_ip")).strip()
                for e in self.policy.get_policy().get("allowlist", [])
                if e.get("dst_ip")
            },
            cooldown_seconds=int(
                pol.get("settings", {}).get("auth_watch", {}).get("block_cooldown_seconds", 3600)
            ),
            # Las IPs bloqueadas sobreviven al reinicio del proceso: se guardan
            # en blocked_ips.txt junto a la base SQLite y se restauran al arrancar.
            state_path=default_state_path(db_path),
        )
        self.authwatch = AuthLogWatcher(
            on_event=self.process_event,
            get_cfg=lambda: self.policy.get_policy().get("settings", {}).get("auth_watch", {}),
            blocker=self.ip_blocker,
            is_dry_run=lambda: self.policy.get_policy().get("settings", {}).get("mode") == "dryrun",
            on_block=self._on_ip_block,
        )

        self._sub_lock = threading.Lock()
        self._subscribers: set[tuple["queue.Queue[dict]", str | None]] = set()
        self._sensor_lock = threading.Lock()
        self._active_sensor = None
        self._backend_name = "idle"
        self._backend_error = ""
        self._kernel_enforce_active = False
        self.dns = DnsWatcher()
        self.simulator = AttackSimulator(on_event=self.process_event)

    # --- Pub/Sub SSE ---
    def subscribe(self, tenant: str | None = None) -> "queue.Queue[dict]":
        """Suscribe una cola al stream. Con `tenant`, solo recibe eventos,
        alertas e incidentes de ese cliente (None = sin filtro, solo sin auth)."""
        q: "queue.Queue[dict]" = queue.Queue(maxsize=250)
        with self._sub_lock:
            self._subscribers.add((q, tenant))
        return q

    def unsubscribe(self, q: "queue.Queue[dict]") -> None:
        with self._sub_lock:
            self._subscribers = {(qq, t) for (qq, t) in self._subscribers if qq is not q}

    def _publish(self, event_type: str, data: dict) -> None:
        if event_type == "policy_updated":
            # La politica contiene URLs de webhooks y claves; el stream llega tambien a usuarios de solo lectura.
            data = {"updated": True}
        msg = {"type": event_type, "data": data}
        with self._sub_lock:
            subs = list(self._subscribers)
        if event_type == "alert_updated":
            msg = {"type": event_type, "data": {**data, "explain": explain_alert(data)}}
        for q, tenant in subs:
            if tenant is not None:
                # Aislamiento tambien en el stream en vivo: cada suscriptor solo
                # recibe lo de su tenant. Los mensajes sin tenant (estado global)
                # llegan con las estadisticas recalculadas para su tenant.
                if event_type in ("alert", "alert_updated", "event", "incident", "incident_updated"):
                    if data.get("tenant", "") != tenant:
                        continue
                elif event_type == "triage":
                    alert = data.get("alert") or {}
                    if alert.get("tenant", "") != tenant:
                        continue
                elif event_type == "status":
                    out = {"type": event_type, "data": {**data, "stats": self.storage.get_stats(tenant=tenant)}}
                    if not self.is_local_tenant(tenant):
                        out["data"].update(blocked_ips=[], ai_agents=[])
                elif event_type in ("policy_updated",):
                    continue
                else:
                    out = msg
            else:
                out = msg
            try:
                q.put_nowait(out)
            except queue.Full:
                try:
                    q.get_nowait()
                    q.put_nowait(out)
                except queue.Empty:
                    pass

    # --- Eventos, Alertas e Incidentes ---
    def _on_ip_block(self, ip: str, result: str) -> None:
        """Deja constancia en la auditoria de cada IP bloqueada (o que se habria bloqueado)."""
        if result == "blocked":
            self.storage.add_audit("system", "ip_blocked", ip, "Fuerza bruta SSH: IP bloqueada con iptables")
        elif result == "would_block_ip":
            self.storage.add_audit("system", "ip_block_would", ip, "Simulacro: la IP se habria bloqueado")

    def _on_ai_triage(self, alert: dict, result: dict) -> None:
        updated = self.storage.update_alert_triage(alert["alert_id"], result)
        if updated:
            self._publish("triage", {"alert_id": alert["alert_id"], "triage": result, "alert": updated})

    @staticmethod
    def _host_protected(alert: dict, settings: dict) -> bool:
        """True si la respuesta automatica no debe tocar este proceso por correr en el host."""
        if alert.get("container") or alert.get("simulated") or settings.get("enforce_scope", "containers") == "all":
            return False
        rule = str(alert.get("rule", ""))
        # Los limites de un agente de IA los declara el usuario para ese agente concreto.
        return not rule.startswith("agent_guardrail_") and rule not in (settings.get("host_enforce_rules") or [])

    def process_event(self, raw_event: dict) -> dict:
        """Normaliza, enriquece, evalua reglas/IOC/baseline, correlaciona incidentes y ejecuta playbooks."""
        ev = dict(raw_event)
        ev.setdefault("event_id", uuid.uuid4().hex[:12])
        ev.setdefault("ts", now())
        ev = enrich_event(ev, use_proc=not ev.get("simulated"))

        if ev.get("dst_ip") and not ev.get("dst_host") and not ev.get("simulated"):
            names = self.dns.lookup(ev["dst_ip"])
            if names:
                ev["dst_host"], ev["dst_hosts"] = names[0], names

        policy_data = self.policy.snapshot()  # solo lectura
        ev["tenant"] = policy_data.get("settings", {}).get("tenant", "")
        # --- Identidad del agente de IA responsable de este evento ---
        ev["agent_id"] = ai_agents.resolve_agent_id(ev, policy_data)
        ev["task_id"] = ai_agents.resolve_task_id(ev)
        agent_cfg = ai_agents.get_agent_cfg(policy_data, ev["agent_id"])
        learning = ai_agents.is_learning(agent_cfg, policy_data)
        if ev["agent_id"] and learning:
            # Modo aprendizaje: solo se observa y se registra, nunca se bloquea.
            self.agent_learner.observe(ev, ev["agent_id"])

        self.storage.insert_event(ev)
        self._publish("event", ev)

        mode = policy_data.get("settings", {}).get("mode", "observe")

        alerts = self.rule_engine.evaluate_event(ev)
        # --- Guardrails del agente: solo fuera del modo aprendizaje ---
        if agent_cfg and not learning:
            violation = ai_agents.check_guardrails(ev, agent_cfg)
            if violation is not None:
                kind = violation["kind"]
                guard_cfg = {
                    "id": f"agent_guardrail_{kind}",
                    "title": f"Agente IA fuera de sus limites ({kind})",
                    "description": (
                        f"El agente '{ev['agent_id']}' {violation['detail']}. "
                        f"Accion configurada: {agent_cfg.get('action', 'pause')}."
                    ),
                    "severity": "high",
                    "score": 90,
                    "action": agent_cfg.get("action", "pause"),
                    "mitre": ["T1059", "T1071"],
                }
                guard_alert = _build_alert(guard_cfg, ev)
                guard_alert["agent_id"] = ev["agent_id"]
                guard_alert["task_id"] = ev["task_id"]
                guard_alert["guardrail_kind"] = kind
                alerts.append(guard_alert)
        drift_allowlisted = self.policy.is_allowlisted("baseline_drift", ev)
        drift_alert = self.baseline.observe_or_detect(ev, policy_data, is_allowlisted=drift_allowlisted)
        if drift_alert is not None:
            alerts.append(drift_alert)

        agent_name = default_agent_name(policy_data.get("settings", {}).get("agent_name", ""))
        tenant = policy_data.get("settings", {}).get("tenant", "")
        incidents_emitted = []
        for alert in alerts:
            alert["agent"] = agent_name
            alert["tenant"] = tenant
            alert.setdefault("agent_id", ev.get("agent_id", ""))
            alert.setdefault("task_id", ev.get("task_id", ""))
            if mode == "dryrun" and alert.get("action") == "observed":
                # Simulacro: no se toca ningun proceso; se anota lo que SE HABRIA hecho.
                rec = alert.get("recommended_action", "observe")
                if rec not in ("observe", "", None) and self._host_protected(alert, policy_data.get("settings", {})):
                    alert["action"] = "host_protected"
                elif rec not in ("observe", "", None):
                    alert["action"] = f"would_{rec}"
            elif mode == "enforce" and alert.get("action") == "observed":
                rec = alert.get("recommended_action", "observe")
                if rec in ("observe", "", None):
                    action_res = "observed"
                elif self._host_protected(alert, policy_data.get("settings", {})):
                    action_res = "host_protected"
                elif not alert["simulated"] and not alert.get("proc_start"):
                    # Ya habia terminado al analizar el evento: su PID puede ser de otro proceso.
                    action_res = "process_not_found"
                else:
                    # Matar solo la shell dejaria vivo lo que ya hubiera lanzado (descargas, mineros...).
                    action_res = self.responder.execute(
                        "kill_tree" if rec == "kill" and not alert["simulated"] else rec,
                        pid=alert["pid"],
                        simulated=alert["simulated"],
                        rule=alert["rule"],
                        enforce_cooldown=True,
                        expected_start=alert.get("proc_start", ""),
                    )
                alert["action"] = action_res
                if action_res in ("killed", "tree_killed", "paused", "isolated", "simulated_killed", "simulated_paused", "simulated_isolated"):
                    alert["status"] = "contained"

            self.playbooks.run_for_alert(alert, policy_data, self.responder, self.storage)
            self.storage.insert_alert(alert)
            if self.log_path:
                log_line(self.log_path, alert)

            if self.console_alerts:
                print(
                    f"[ALERTA {alert['severity'].upper()}] {alert['rule']} | "
                    f"{alert['parent']}({alert['ppid']}) -> {alert['exec']}({alert['pid']}) "
                    f"ambito={alert['container_runtime']} accion={alert['action']}"
                )

            self._publish("alert", {**alert, "explain": explain_alert(alert)})
            if alert.get("severity") != "low":
                self.ai_worker.enqueue(alert)  # el uso rutinario no gasta llamadas a la IA
            self.webhooks.enqueue(alert)
            self.central.enqueue(alert)

            incident, is_new = self.correlator.correlate(alert)
            if incident is not None:
                incident["tenant"] = alert.get("tenant", "")
                self.storage.upsert_incident(incident)
                incidents_emitted.append(incident)
                self._publish("incident" if is_new else "incident_updated", incident)
                if is_new:
                    self.storage.add_audit("correlator", "incident_created", incident["incident_id"], incident["title"])

        return {"event": ev, "alerts": alerts, "incidents": incidents_emitted}

    def ingest_remote_alert(self, alert: dict, agent: str, tenant: str) -> dict:
        """Guarda una alerta enviada por otro agente. La identidad la fija el servidor, no el agente."""
        alert = dict(alert)
        alert["alert_id"] = f"{agent}-{str(alert.get('alert_id', uuid.uuid4().hex[:12]))[:32]}"
        alert["agent"] = agent
        alert["tenant"] = tenant
        alert["remote"] = True
        alert.setdefault("status", "open")
        self.storage.insert_alert(alert)
        self._publish("alert", alert)
        self.ai_worker.enqueue(alert)
        self.webhooks.enqueue(alert)
        return alert

    # --- Acciones de Operador ---
    def contain_alert(self, alert_id: str, action_name: str, actor: str = "operator") -> dict | None:
        alert = self.storage.get_alert(alert_id)
        if not alert:
            return None
        if alert.get("remote"):
            # El pid pertenece a OTRO servidor: actuar aqui mataria un proceso ajeno e inocente.
            raise ValueError("remote_alert")
        if not alert.get("simulated") and not alert.get("proc_start") and action_name != "unisolate":
            # Alerta sin hora de inicio (version anterior o proceso ya terminado): no se puede
            # demostrar que el PID siga siendo el mismo proceso, asi que no se toca.
            self.storage.add_audit(actor, f"response:{action_name}", alert_id, f"pid={alert.get('pid')} -> identity_unknown")
            raise ValueError("identity_unknown")
        res = self.responder.execute(
            action_name,
            pid=int(alert.get("pid", 0)),
            simulated=bool(alert.get("simulated")),
            rule=alert.get("rule", ""),
            enforce_cooldown=False,
            expected_start=alert.get("proc_start", ""),
        )
        new_status = alert.get("status", "open")
        if res in ("killed", "tree_killed", "paused", "isolated", "simulated_killed", "simulated_tree_killed", "simulated_paused", "simulated_isolated"):
            new_status = "contained"
        elif res in ("resumed", "unisolated", "simulated_resumed", "simulated_unisolated"):
            new_status = "acknowledged"
        updated = self.storage.update_alert_action(alert_id, res, status=new_status)
        self.storage.add_audit(actor, f"response:{action_name}", alert_id, f"pid={alert.get('pid')} -> {res}")
        if updated:
            self._publish("alert_updated", updated)
        return updated

    def capture_forensics_for_alert(self, alert_id: str, actor: str = "operator") -> dict | None:
        alert = self.storage.get_alert(alert_id)
        if not alert:
            return None
        if alert.get("remote"):
            raise ValueError("remote_alert")
        bundle = capture_process_forensics(alert)
        updated = self.storage.update_alert_forensics(alert_id, bundle)
        self.storage.add_audit(actor, "forensics_capture", alert_id, f"pid={alert.get('pid')}")
        if updated:
            self._publish("alert_updated", updated)
        return updated

    def set_alert_status(self, alert_id: str, status: str, actor: str = "operator") -> dict | None:
        updated = self.storage.update_alert_status(alert_id, status)
        if updated:
            self.storage.add_audit(actor, "alert_status", alert_id, f"status={status}")
            self._publish("alert_updated", updated)
        return updated

    def allowlist_from_alert(self, alert_id: str, actor: str = "operator", scope: str = "exact", hours: float = 0) -> dict | None:
        """Marca una alerta como normal.

        scope: exact (este caso concreto) | program (este programa en esta regla) |
        always (este programa en todas las reglas). `hours` > 0 la hace temporal.
        """
        alert = self.storage.get_alert(alert_id)
        if not alert:
            return None
        if scope not in ("exact", "program", "always"):
            raise ValueError("Alcance invalido: usa exact, program o always.")
        program = event_program({**alert, "fname": alert.get("exec", "")})
        if scope != "exact":
            if not program:
                raise ValueError("No se sabe que programa fue: usa solo este caso.")
            if scope == "always" and not program.startswith("/"):
                raise ValueError("No se conoce la ruta de ese programa y el nombre se puede falsificar: usa solo este caso.")
            if scope == "always" and canonical_name(os.path.basename(program)) in GENERIC_PROGRAMS:
                raise ValueError(
                    f"'{os.path.basename(program)}' lo usan tambien los atacantes: ignorarlo siempre te dejaria sin proteccion. "
                    "Elige solo este caso.")
        entry = self.policy.add_allowlist({
            "rule": "*" if scope == "always" else alert.get("rule", "*"),
            "parent": "" if scope == "always" else alert.get("parent", ""),
            "program": program,
            "hours": hours,
            "note": f"Creada desde alerta {alert_id}",
        } if scope != "exact" else {
            "hours": hours,
            "rule": alert.get("rule", "*"),
            "parent": alert.get("parent", ""),
            "exec": alert.get("exec", ""),
            "container_id": alert.get("container_id", ""),
            "dst_ip": alert.get("dst_ip", ""),
            "note": f"Creada desde alerta {alert_id}",
        })
        similar = 0
        for other in self.storage.list_alert_groups(limit=500, status="open", tenant=alert.get("tenant", "")):
            if self.policy.is_allowlisted(other["rule"], {**other, "fname": other.get("exec", ""), "pcomm": other.get("parent", "")}):
                similar += self.storage.set_similar_status(other, "false_positive")
        updated = self.storage.update_alert_status(alert_id, "false_positive")
        self.storage.add_audit(actor, "allowlist_add", entry["id"], f"rule={entry['rule']} exec={entry['exec']}")
        if updated:
            self._publish("alert_updated", updated)
        self._publish("policy_updated", self.policy.get_policy())
        return {"entry": entry, "alert": updated, "similar": similar}

    # --- Asistente para pasar del simulacro al bloqueo real ---
    MIN_DRYRUN_DAYS = 3

    def readiness(self, tenant: str | None = None) -> dict:
        """Que falta para activar el bloqueo: lo que se habria cerrado sin revisar y los dias de simulacro."""
        settings = self.policy.get_policy().get("settings", {})
        pending = self.storage.pending_would_actions(tenant=tenant)
        days = 0.0
        since = str(settings.get("dryrun_since") or "")
        if since:
            try:
                days = max(0.0, (datetime.datetime.now() - datetime.datetime.fromisoformat(since)).total_seconds() / 86400)
            except ValueError:
                since = ""
        mode = settings.get("mode", "observe")
        return {
            "mode": mode,
            "since": since,
            "days": round(days, 1),
            "min_days": self.MIN_DRYRUN_DAYS,
            "pending": [{**p, "explain": explain_alert(p)} for p in pending],
            "ready": mode == "dryrun" and not pending and days >= self.MIN_DRYRUN_DAYS,
            "enforce_scope": settings.get("enforce_scope", "containers"),
        }

    def activate_enforce(self, actor: str = "operator", tenant: str | None = None, accept_short: bool = False) -> dict:
        state = self.readiness(tenant=tenant)
        if state["mode"] != "dryrun":
            raise ValueError("Primero usa el modo simulacro unos dias.")
        if state["pending"]:
            raise ValueError(f"Quedan {len(state['pending'])} programa(s) por revisar.")
        if state["days"] < state["min_days"] and not accept_short:
            raise ValueError(f"Solo llevas {state['days']} dias de simulacro; se recomiendan {state['min_days']}.")
        self.policy.update_settings({"mode": "enforce"})
        self.storage.add_audit(actor, "enforce_activated", "settings", f"dias de simulacro={state['days']}")
        self._publish("status", self.get_status())
        return self.readiness(tenant=tenant)

    def run_simulation(self, scenario_id: str, learn_baseline: bool = False, delay_s: float = 0.08, actor: str = "operator") -> dict:
        prev_mode = self.policy.get_policy().get("settings", {}).get("mode", "observe")
        switched = False
        if learn_baseline and prev_mode != "learning":
            self.policy.update_settings({"mode": "learning"})
            switched = True
        try:
            events = self.simulator.run_scenario(scenario_id, delay_s=delay_s)
        finally:
            if switched:
                self.policy.update_settings({"mode": prev_mode})
        self.storage.add_audit(actor, "simulate", scenario_id, f"events={len(events)} learn={learn_baseline}")
        self._publish("status", self.get_status())
        return {"scenario": scenario_id, "events_emitted": len(events)}

    def run_fim_lab_demo(self, actor: str = "operator") -> dict:
        """Ejecuta una prueba segura de FIM SHA-256 sobre un archivo temporal de laboratorio."""
        with tempfile.TemporaryDirectory(prefix="ebpf_guard_fim_") as td:
            target = Path(td) / "sshd_lab_config"
            target.write_text("PermitRootLogin no\nPasswordAuthentication no\n", encoding="utf-8")
            prev_paths = list(self.fim.get_status()["watched_paths"])
            self.fim.set_paths([str(target)])
            target.write_text("PermitRootLogin yes\nPasswordAuthentication yes\n", encoding="utf-8")
            events = self.fim.scan_once()
            self.fim.set_paths(prev_paths)
        self.storage.add_audit(actor, "fim_lab_demo", str(target), f"changes={len(events)}")
        return {"events_emitted": len(events), "events": events}

    # --- Seguridad para agentes de IA ---
    def list_ai_agents(self) -> list[dict]:
        """Agentes declarados con su perfil aprendido y si estan pausados/aislados."""
        policy_data = self.policy.get_policy()
        out = []
        for cfg in ai_agents.list_agent_cfgs(policy_data):
            prof = self.agent_learner.profile(str(cfg.get("id", "")))
            out.append({
                "id": cfg.get("id", ""),
                "trust_level": cfg.get("trust_level", ""),
                "learning_mode": bool(cfg.get("learning_mode", False)),
                "learning_days": int(cfg.get("learning_days", 7)),
                "action": cfg.get("action", "pause"),
                "allowed_paths": cfg.get("allowed_paths", []),
                "denied_paths": cfg.get("denied_paths", []),
                "allowed_hosts": cfg.get("allowed_hosts", []),
                "paused": str(cfg.get("id", "")) in self._paused_agents,
                "samples": (prof or {}).get("sample_count", 0),
                "profile": prof,
            })
        return out

    def agent_action(self, agent_id: str, action: str, actor: str = "operator") -> dict:
        """Boton de panico: pausa, aisla o reanuda TODOS los procesos de un agente.

        `action`: pause | isolate | resume. Nunca toca el propio ebpf-guard ni PID 1
        (find_agent_pids ya los excluye). Cada proceso queda en la auditoria.
        """
        if action not in ("pause", "isolate", "resume"):
            raise ValueError(f"Accion de agente invalida: {action}")
        policy_data = self.policy.get_policy()
        cfg = ai_agents.get_agent_cfg(policy_data, agent_id)
        if cfg is None:
            raise ValueError(f"Agente no declarado en la politica: {agent_id}")
        pids = ai_agents.find_agent_pids(cfg)
        results: dict[int, str] = {}
        for pid in pids:
            start = proc_identity(pid)
            res = self.responder.execute(action, pid=pid, simulated=False, rule=f"agent_{action}", enforce_cooldown=False, expected_start=start)
            results[pid] = res
            self.storage.add_audit(actor, f"agent_{action}", agent_id, f"pid={pid} -> {res}")
        if action in ("pause", "isolate"):
            self._paused_agents.add(agent_id)
        elif action == "resume":
            self._paused_agents.discard(agent_id)
        self._publish("status", self.get_status())
        return {"agent_id": agent_id, "action": action, "pids": pids, "results": {str(k): v for k, v in results.items()}}

    def agent_profile(self, agent_id: str) -> dict | None:
        """Perfil aprendido de un agente (comandos, rutas, hosts observados)."""
        return self.agent_learner.profile(agent_id)

    def apply_agent_policy(self, agent_id: str, actor: str = "operator") -> dict | None:
        """Aplica la politica sugerida por el modo aprendizaje a un agente.

        Solo se tocan allowed_paths / allowed_commands / allowed_hosts y se
        apaga learning_mode. Los limites denegados nunca se tocan.
        """
        suggested = self.agent_learner.suggested_policy(agent_id)
        if suggested is None:
            return None
        updated = self.policy.update_agent(agent_id, {
            "allowed_paths": suggested["allowed_paths"],
            "allowed_commands": suggested["allowed_commands"],
            "allowed_hosts": suggested["allowed_hosts"],
            "learning_mode": False,
        })
        if updated is None:
            return None
        self.storage.add_audit(
            actor, "agent_apply_policy", agent_id,
            f"aprendizaje aplicado: {suggested['observed_samples']} muestras, "
            f"{len(suggested['allowed_paths'])} rutas, {len(suggested['allowed_commands'])} comandos, "
            f"{len(suggested['allowed_hosts'])} hosts",
        )
        self._publish("policy_updated", self.policy.get_policy())
        return {"suggested": suggested, "agent": updated}

    def get_topology(self, tenant: str | None = None) -> dict:
        return build_topology(self.storage, tenant=tenant)

    # --- Ciclo de Vida de Sensores ---
    def start_backend(self, mode: str = "auto") -> dict:
        with self._sensor_lock:
            self._stop_sensor_unlocked()
            diag = run_diagnostics()
            target = diag["recommended_mode"] if mode == "auto" else mode
            self._backend_error = ""

            pol = self.policy.get_policy()
            settings = pol.get("settings", {})
            if settings.get("mode") == "dryrun" and not settings.get("dryrun_since"):
                settings = self.policy.update_settings({"mode": "dryrun"})
            lists = pol.get("lists", {})

            if target == "ebpf":
                try:
                    kernel_enforce = bool(settings.get("kernel_enforce")) and settings.get("mode") != "dryrun"
                    self._kernel_enforce_active = kernel_enforce
                    sensor = EbpfSensor(
                        on_event=self.process_event,
                        kernel_enforce=kernel_enforce,
                        enforce_host=settings.get("enforce_scope") == "all",
                        shells=lists.get("shells", ()),
                        service_parents=lists.get("service_parents", ()),
                    )
                    sensor.start()
                    self._active_sensor = sensor
                    self._backend_name = "ebpf"
                except Exception as exc:
                    self._kernel_enforce_active = False
                    self._backend_error = f"eBPF no disponible ({type(exc).__name__}: {exc}); usando ProcMon."
                    target = "procmon"

            if target in ("ebpf", "procmon"):
                self.dns.start()

            if target == "procmon":
                sensor = ProcMonSensor(on_event=self.process_event)
                sensor.start()
                self._active_sensor = sensor
                self._backend_name = "procmon"

            if target == "simulator":
                self.simulator.start(interval_s=2.8)
                self._active_sensor = self.simulator
                self._backend_name = "simulator"

            if target == "idle":
                self._backend_name = "idle"

            if settings.get("fim", {}).get("enabled"):
                self.fim.set_canaries(settings.get("canary", {}).get("paths", []))
                self.fim.start()
            if settings.get("auth_watch", {}).get("enabled"):
                self.authwatch.start()
            if settings.get("threat_feeds", {}).get("enabled"):
                self.feeds.start()

            self.ai_worker.start()
            self.storage.add_audit("system", "backend_start", self._backend_name, self._backend_error)
            status = self.get_status()
            self._publish("status", status)
            return status

    def _stop_sensor_unlocked(self) -> None:
        if self._active_sensor is not None:
            try:
                self._active_sensor.stop()
            except Exception:
                pass
            self._active_sensor = None
        if self.simulator.auto_running:
            self.simulator.stop()

    def stop(self) -> None:
        with self._sensor_lock:
            self._stop_sensor_unlocked()
            self._backend_name = "idle"
        self.fim.stop()
        self.dns.stop()
        self.authwatch.stop()
        self.feeds.stop()
        self.storage.close()

    def is_local_tenant(self, tenant: str | None) -> bool:
        """True si ese ambito administra ESTE servidor (None = sin filtro)."""
        return tenant is None or tenant == self.policy.get_policy().get("settings", {}).get("tenant", "")

    def get_status(self, tenant: str | None = None) -> dict:
        pol = self.policy.get_policy()
        settings = pol.get("settings", {})
        local = self.is_local_tenant(tenant)
        kernel_stats = (
            self._active_sensor.get_kernel_stats()
            if self._backend_name == "ebpf" and hasattr(self._active_sensor, "get_kernel_stats")
            else {"events_emitted": 0, "kernel_kills": 0}
        )
        backend_error = self._backend_error
        if settings.get("mode") == "dryrun" and self._kernel_enforce_active:
            backend_error = (backend_error + " " if backend_error else "") + (
                "Simulacro activo, pero el bloqueo en kernel ya estaba cargado y SIGUE actuando: reinicia el sensor."
            )
        return {
            "backend": self._backend_name,
            "backend_error": backend_error,
            "simulator_auto": self.simulator.auto_running,
            "fim_running": self.fim.running,
            "dns_running": self.dns.active,
            "auth_watch_running": self.authwatch.running,
            "blocked_ips": self.ip_blocker.blocked_ips() if local else [],
            "mode": settings.get("mode", "observe"),
            "enforce_scope": settings.get("enforce_scope", "containers"),
            "include_host": bool(settings.get("include_host", False)),
            "any_shell": bool(settings.get("any_shell", False)),
            "kernel_enforce": bool(settings.get("kernel_enforce", False)),
            "auto_contain_critical": bool(settings.get("playbooks", {}).get("auto_contain_critical", False)),
            "ai_enabled": bool(settings.get("ai", {}).get("enabled", True)),
            "ai_agents": [
                {"id": a["id"], "learning_mode": a["learning_mode"], "paused": a["paused"], "samples": a["samples"]}
                for a in (self.list_ai_agents() if local else [])
            ],
            "kernel_stats": kernel_stats,
            "stats": self.storage.get_stats(tenant=tenant),
        }
