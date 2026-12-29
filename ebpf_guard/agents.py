"""Seguridad para agentes de IA: identidad, guardrails, modo aprendizaje y panico.

Un agente de IA (claude-code, codex, copilot, agente-propio...) es un proceso
mas en el servidor, pero con mucho mas poder que un servicio: ejecuta comandos,
lee archivos y abre conexiones por decision propia. Este modulo responde a
tres preguntas sobre cada evento:

1. QUIEN lo hizo -> `agent_id` (y `task_id` opcional).
2. ESTABA PERMITIDO -> guardrails por agente (rutas, comandos, hosts).
3. QUE HACE NORMALMENTE -> perfil aprendido en modo aprendizaje.

Reglas de seguridad:
- Nunca se bloquea al propio proceso de ebpf-guard ni a PID 1 / procesos del
  sistema sin una regla explicita.
- En modo aprendizaje nunca se bloquea nada: solo se observa y se registra.
- La identidad por variable de entorno solo vale para el proceso que lanza el
  agente; un evento nunca puede inventarse otro `agent_id` distinto al que
  trae el proceso (los marcadores de proceso mandan sobre el entorno).
"""
import fnmatch
import ipaddress
import os
import re
import threading
import time

import psutil

from .logger import now

# Procesos que nunca se tocan con guardrails (el propio agente de defensa y PID 1).
_PROTECTED_COMMS = {"ebpf-guard", "ebpf_guard"}
_UNKNOWN = ""


def _norm_text(value) -> str:
    return str(value or "")


def _identity_candidates(comm: str, pcomm: str, fname: str, args: str) -> list[str]:
    """Nombres que identifican a un proceso: comm, padre, binario y primer argumento.

    Solo el ejecutable (o el script que lanza) cuenta como identidad. Un
    marcador dentro de un argumento cualquiera NO identifica al proceso: si no
    fuera asi, un `curl .../claude-code/pause` o un shell que ejecuta
    `agent-pause claude-code` se atribuirian al agente y el boton de panico
    los pausaria a ellos mismos.
    """
    first_arg = ""
    tokens = str(args or "").split()
    if tokens:
        # Ruta absoluta del script (p. ej. node /usr/lib/claude-code/cli.js):
        # cuenta entera. Una URL o un argumento cualquiera, no.
        first_arg = tokens[0] if tokens[0].startswith("/") else os.path.basename(tokens[0])
    return [
        _norm_text(comm).lower(),
        _norm_text(pcomm).lower(),
        os.path.basename(_norm_text(fname)).lower(),
        first_arg.lower(),
    ]


def _cmdline_of(ev: dict) -> str:
    """Linea de comandos completa de un evento (binario + argumentos)."""
    fname = _norm_text(ev.get("fname", ""))
    args = _norm_text(ev.get("args", ""))
    return f"{fname} {args}".strip()


def _path_matches(path: str, patterns) -> bool:
    """True si `path` esta bajo (o es) alguno de los patrones (glob o prefijo de carpeta)."""
    path = os.path.expanduser(str(path or ""))
    if not path:
        return False
    for raw in patterns or []:
        pat = os.path.expanduser(str(raw or ""))
        if not pat:
            continue
        if path == pat or fnmatch.fnmatch(path, pat):
            return True
        # Prefijo de carpeta: /srv/app cubre /srv/app/x.py pero no /srv/app2
        if path.startswith(pat.rstrip("/") + "/"):
            return True
    return False


def _host_matches(dst_ip: str, dst_host: str, allowed) -> bool:
    """True si la IP o el host de destino esta en la lista permitida (IP, CIDR o glob)."""
    dst_ip = str(dst_ip or "").strip()
    dst_host = str(dst_host or "").strip()
    for raw in allowed or []:
        entry = str(raw or "").strip()
        if not entry:
            continue
        if dst_ip and dst_ip == entry:
            return True
        if dst_host and (fnmatch.fnmatch(dst_host, entry) or dst_host.endswith(entry.lstrip("*."))):
            return True
        if "/" in entry:
            try:
                if dst_ip and ipaddress.ip_address(dst_ip) in ipaddress.ip_network(entry, strict=False):
                    return True
            except ValueError:
                continue
        if dst_ip and fnmatch.fnmatch(dst_ip, entry):
            return True
    return False


def _has_ip_or_cidr(allowed) -> bool:
    """True si la lista tiene al menos una entrada IP o CIDR (las que se pueden comprobar sin DNS)."""
    for raw in allowed or []:
        entry = str(raw or "").strip()
        if not entry:
            continue
        try:
            ipaddress.ip_address(entry)
            return True
        except ValueError:
            pass
        if "/" in entry:
            try:
                ipaddress.ip_network(entry, strict=False)
                return True
            except ValueError:
                continue
    return False


def get_agent_cfg(policy: dict, agent_id: str) -> dict | None:
    """Configuracion de un agente en `policy['agents']`, o None si no esta declarado."""
    if not agent_id:
        return None
    for entry in policy.get("agents", []) or []:
        if str(entry.get("id", "")) == agent_id:
            return entry
    return None


def list_agent_cfgs(policy: dict) -> list[dict]:
    return [dict(a) for a in (policy.get("agents", []) or [])]


def resolve_agent_id(ev: dict, policy: dict) -> str:
    """Identifica al agente responsable de un evento.

    Prioridad: (1) `agent_id` que ya trae el evento, (2) marcadores de proceso
    de los agentes declarados (comm/pcomm/fname/args), (3) variable de entorno
    EBPF_GUARD_AGENT_ID del proceso que corre ebpf-guard (solo si el agente
    esta declarado en la politica). Un agente no declarado nunca se inventa.
    """
    declared = {str(a.get("id", "")) for a in (policy.get("agents", []) or [])}
    claimed = _norm_text(ev.get("agent_id", "")).strip()
    if claimed and claimed in declared:
        return claimed
    candidates = _identity_candidates(
        ev.get("comm", ""), ev.get("pcomm", ""), ev.get("fname", ""), ev.get("args", ""))
    for entry in policy.get("agents", []) or []:
        for marker in entry.get("process_markers", []) or []:
            if marker and any(str(marker).lower() in c for c in candidates):
                return str(entry.get("id", ""))
    env_agent = os.environ.get("EBPF_GUARD_AGENT_ID", "").strip()
    if env_agent in declared:
        return env_agent
    return _UNKNOWN


def resolve_task_id(ev: dict) -> str:
    """task_id del evento, o EBPF_GUARD_TASK_ID si el agente lo exporto."""
    task = _norm_text(ev.get("task_id", "")).strip()
    if task:
        return task
    return os.environ.get("EBPF_GUARD_TASK_ID", "").strip()


def is_protected_process(ev: dict) -> bool:
    """True para el propio ebpf-guard, PID 1 y procesos sin PID valido."""
    pid = int(ev.get("pid") or 0)
    if pid <= 1 or pid == os.getpid():
        return True
    comm = _norm_text(ev.get("comm", "")).lower()
    fname = _norm_text(ev.get("fname", "")).lower()
    args = _norm_text(ev.get("args", "")).lower()
    if any(name in comm or name in fname for name in _PROTECTED_COMMS):
        return True
    # La propia linea de comandos del guard (p. ej. `python -m ebpf_guard agent-pause claude-code`)
    # nunca es un objetivo: contiene el nombre del agente como argumento, no como proceso.
    return "ebpf-guard" in args or "ebpf_guard" in args


def _own_ancestors() -> set[int]:
    """PIDs de este proceso y de todos sus padres (la cadena que invoco al guard)."""
    chain: set[int] = set()
    cur = os.getpid()
    for _ in range(32):
        if not cur or cur <= 0 or cur in chain:
            break
        chain.add(cur)
        try:
            cur = psutil.Process(cur).ppid()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            break
    return chain


def is_learning(agent_cfg: dict | None, policy: dict) -> bool:
    """True si el agente (o el guard global) esta en modo aprendizaje."""
    guard = policy.get("settings", {}).get("agent_guard", {}) or {}
    if agent_cfg and bool(agent_cfg.get("learning_mode", False)):
        return True
    return bool(guard.get("learning_mode", False))


def check_guardrails(ev: dict, agent_cfg: dict) -> dict | None:
    """Comprueba un evento contra los limites de su agente.

    Devuelve None si esta permitido, o un dict con kind/detail/target si viola
    un limite. Nunca bloquea procesos protegidos (ver is_protected_process).
    Orden: rutas denegadas, comandos denegados, rutas no permitidas, hosts no permitidos.
    """
    if not agent_cfg or is_protected_process(ev):
        return None
    sensor = ev.get("sensor", "execve")
    cmdline = _cmdline_of(ev)
    denied_paths = agent_cfg.get("denied_paths", []) or []
    allowed_paths = agent_cfg.get("allowed_paths", []) or []

    # Rutas en los argumentos de un comando (p. ej. `cat /etc/shadow`).
    arg_paths = [t for t in cmdline.split() if t.startswith("/")]

    if sensor == "openat":
        target = _norm_text(ev.get("fname", ""))
        if _path_matches(target, denied_paths):
            return {"kind": "path_denied", "target": target,
                    "detail": f"El agente intento abrir una ruta prohibida: {target}"}
        if allowed_paths and not _path_matches(target, allowed_paths):
            return {"kind": "path_not_allowed", "target": target,
                    "detail": f"El agente intento abrir una ruta fuera de sus carpetas permitidas: {target}"}
        return None

    if sensor == "execve":
        for token in arg_paths:
            if _path_matches(token, denied_paths):
                return {"kind": "path_denied", "target": token,
                        "detail": f"El agente intento usar una ruta prohibida como argumento: {token}"}
        for pattern in agent_cfg.get("denied_commands", []) or []:
            try:
                if re.search(str(pattern), cmdline, re.IGNORECASE):
                    return {"kind": "command_denied", "target": cmdline,
                            "detail": f"El agente intento ejecutar un comando prohibido: {cmdline}"}
            except re.error:
                if str(pattern).lower() in cmdline.lower():
                    return {"kind": "command_denied", "target": cmdline,
                            "detail": f"El agente intento ejecutar un comando prohibido: {cmdline}"}
        return None

    if sensor == "connect":
        allowed_hosts = agent_cfg.get("allowed_hosts", []) or []
        if allowed_hosts and _has_ip_or_cidr(allowed_hosts):
            dst_ip = _norm_text(ev.get("dst_ip", ""))
            dst_host = _norm_text(ev.get("dst_host", ""))
            if dst_ip and not _host_matches(dst_ip, dst_host, allowed_hosts):
                return {"kind": "host_denied", "target": dst_ip,
                        "detail": f"El agente intento conectarse a un destino no permitido: {dst_ip}"}
        return None

    return None


class AgentLearner:
    """Observa lo que hace cada agente en modo aprendizaje y guarda su perfil.

    El perfil vive en SQLite (tabla agent_profiles) y en memoria. Solo registra
    comandos (binario), rutas (directorios padre de archivos abiertos y
    binarios ejecutados) y hosts (IP:puerto). Nunca bloquea nada.
    """

    def __init__(self, storage, max_items: int = 200):
        self.storage = storage
        self.max_items = int(max_items)
        self._lock = threading.RLock()
        self._profiles: dict[str, dict] = {}
        self._load_from_storage()

    def _load_from_storage(self) -> None:
        with self._lock:
            for item in self.storage.list_agent_profiles():
                self._profiles[item["agent_id"]] = {
                    "agent_id": item["agent_id"],
                    "commands": set(item.get("commands", [])),
                    "paths": set(item.get("paths", [])),
                    "hosts": set(item.get("hosts", [])),
                    "sample_count": int(item.get("sample_count", 0)),
                    "first_seen": item.get("first_seen") or now(),
                    "last_seen": item.get("last_seen") or now(),
                }

    def reload(self) -> None:
        with self._lock:
            self._profiles.clear()
            self._load_from_storage()

    def observe(self, ev: dict, agent_id: str) -> None:
        """Registra un evento en el perfil del agente (sin bloquear)."""
        if not agent_id:
            return
        sensor = ev.get("sensor", "execve")
        command = host = path = ""
        if sensor == "execve":
            fname = _norm_text(ev.get("fname", ""))
            command = os.path.basename(fname) or fname
            path = os.path.dirname(fname) or ""
        elif sensor == "openat":
            fname = _norm_text(ev.get("fname", ""))
            path = os.path.dirname(fname) or fname
        elif sensor == "connect":
            dst_ip = _norm_text(ev.get("dst_ip", ""))
            dst_port = int(ev.get("dst_port") or 0)
            host = f"{dst_ip}:{dst_port}" if dst_ip else ""
        if not (command or path or host):
            return
        ts = ev.get("ts") or now()
        with self._lock:
            prof = self._profiles.get(agent_id)
            if prof is None:
                prof = {"agent_id": agent_id, "commands": set(), "paths": set(),
                        "hosts": set(), "sample_count": 0, "first_seen": ts, "last_seen": ts}
                self._profiles[agent_id] = prof
            if command:
                prof["commands"].add(command)
            if path:
                prof["paths"].add(path)
            if host:
                prof["hosts"].add(host)
            prof["sample_count"] += 1
            prof["last_seen"] = ts
            for key in ("commands", "paths", "hosts"):
                if len(prof[key]) > self.max_items:
                    prof[key] = set(sorted(prof[key])[: self.max_items])
            self.storage.upsert_agent_profile(prof)

    def profile(self, agent_id: str) -> dict | None:
        with self._lock:
            prof = self._profiles.get(agent_id)
            if not prof:
                return None
            return {
                "agent_id": prof["agent_id"],
                "commands": sorted(prof["commands"]),
                "paths": sorted(prof["paths"]),
                "hosts": sorted(prof["hosts"]),
                "sample_count": prof["sample_count"],
                "first_seen": prof["first_seen"],
                "last_seen": prof["last_seen"],
            }

    def list_profiles(self) -> list[dict]:
        with self._lock:
            return [self.profile(aid) for aid in sorted(self._profiles)]

    def suggested_policy(self, agent_id: str) -> dict | None:
        """Politica sugerida a partir de lo observado: lo normal del agente, nada mas."""
        prof = self.profile(agent_id)
        if not prof:
            return None
        return {
            "id": agent_id,
            "allowed_paths": prof["paths"][:10],
            "allowed_commands": prof["commands"][:20],
            "allowed_hosts": [h.split(":")[0] for h in prof["hosts"][:10]],
            "observed_samples": prof["sample_count"],
            "note": (
                "Politica sugerida por el modo aprendizaje: solo incluye lo que el agente "
                "hizo de verdad durante el periodo observado. Revisala antes de aplicarla; "
                "los limites denegados (denied_paths / denied_commands) no se tocan."
            ),
        }


def find_agent_pids(agent_cfg: dict) -> list[int]:
    """PIDs vivos que pertenecen al agente (por marcador de proceso o variable de entorno).

    Nunca devuelve el propio proceso de ebpf-guard ni PID 1.
    """
    if not agent_cfg:
        return []
    agent_id = str(agent_cfg.get("id", ""))
    markers = [str(m).lower() for m in (agent_cfg.get("process_markers", []) or []) if m]
    my_pid = os.getpid()
    ancestors = _own_ancestors()
    found: list[int] = []
    try:
        procs = list(psutil.process_iter(["pid", "name", "cmdline"]))
    except Exception:
        return []
    for proc in procs:
        try:
            pid = int(proc.pid)
            if pid <= 1 or pid == my_pid or pid in ancestors:
                continue
            cmdline = [str(c) for c in (proc.info.get("cmdline") or [])]
            # Identidad = nombre del proceso, basename de argv[0] y ruta absoluta
            # de argv[1] (p. ej. `node /usr/lib/claude-code/cli.js`). Un marcador
            # en un argumento cualquiera (una URL, un shell que ejecuta
            # `agent-pause claude-code`) NO identifica al proceso.
            argv1 = cmdline[1] if len(cmdline) > 1 else ""
            candidates = [
                str(proc.info.get("name") or "").lower(),
                os.path.basename(cmdline[0]).lower() if cmdline else "",
                argv1.lower() if argv1.startswith("/") else "",
            ]
            if "ebpf-guard" in " ".join(cmdline).lower() or "ebpf_guard" in " ".join(cmdline).lower():
                continue
            if markers and any(m in c for m in markers for c in candidates):
                found.append(pid)
                continue
            try:
                env = proc.environ()
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                env = {}
            if agent_id and env.get("EBPF_GUARD_AGENT_ID") == agent_id:
                found.append(pid)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return sorted(set(found))
