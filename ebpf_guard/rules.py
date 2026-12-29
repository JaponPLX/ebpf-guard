"""Motor de reglas multi-sensor, reglas declarativas personalizadas, Threat Intel y matriz MITRE."""
import ipaddress
import os
import re
import uuid
from typing import Optional

from .enrichment import normalize_ip, read_cgroup_context
from .logger import now
from .policy import PolicyManager, event_program
from .threat_intel import ThreatIntelMatcher

SHELLS = {"sh", "bash", "dash", "ash", "zsh", "ksh", "csh", "tcsh", "fish", "busybox"}
SERVICE_PARENTS = {
    "nginx", "apache2", "httpd", "php-fpm", "php-fpm8", "php", "php-cgi",
    "node", "nodejs", "java", "python", "python3", "gunicorn", "uwsgi",
    "ruby", "puma", "tomcat", "catalina", "dotnet", "mysqld", "postgres",
    "caddy", "envoy", "redis-server",
}
DEBUGGERS = {"gdb", "strace", "ltrace", "lldb", "lldb-server", "perf", "rr"}
_SYSTEM_BIN_DIRS = ("/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", "/usr/lib/", "/usr/libexec/")
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_RFC1918 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
_ULA = ipaddress.ip_network("fc00::/7")
CONTAINER_MARKERS = ("docker", "kubepods", "containerd", "crio", "libpod", "lxc")

MITRE_TACTICS = [
    ("Initial Access", ["T1190"]),
    ("Execution", ["T1059", "T1059.004", "T1059.006", "T1204"]),
    ("Privilege Escalation", ["T1548", "T1548.001", "T1068"]),
    ("Defense Evasion", ["T1027", "T1055", "T1574.006", "T1620"]),
    ("Credential Access", ["T1003", "T1552"]),
    ("Command & Control", ["T1071", "T1071.001", "T1105"]),
    ("Impact", ["T1565.001"]),
]

MITRE_LABELS = {
    "T1190": "Exploit Public-Facing App",
    "T1059": "Command & Scripting Interpreter",
    "T1059.004": "Unix Shell",
    "T1059.006": "Python",
    "T1204": "User Execution / Drift",
    "T1548": "Abuse Elevation Control",
    "T1548.001": "Setuid and Setgid",
    "T1068": "Exploitation for PrivEsc",
    "T1027": "Obfuscated Files/Info",
    "T1055": "Process Injection (ptrace)",
    "T1574.006": "Dynamic Linker Hijacking",
    "T1620": "Reflective / Fileless Loading",
    "T1003": "OS Credential Dumping",
    "T1552": "Unsecured Credentials",
    "T1071": "Application Layer Protocol",
    "T1071.001": "Web / C2 Channel",
    "T1105": "Ingress Tool Transfer",
    "T1565.001": "Stored Data Manipulation (FIM)",
}


_RUNTIME_NAME_RE = re.compile(r"^(python|php-fpm|php|ruby|node|nodejs|perl)(-?\d[\d.]*)?(-MainThread)?$")


def canonical_name(name: str) -> str:
    """Nombre comun de un interprete: node-MainThread -> node, python3.14 -> python, php-fpm8.3 -> php-fpm.

    Sin esto, un servicio en Node 20+ o en un Python con version no coincidia con `service_parents`.
    """
    m = _RUNTIME_NAME_RE.match(name or "")
    return m.group(1) if m else (name or "")


def in_container(pid: int) -> Optional[bool]:
    """Heuristica via /proc/<pid>/cgroup. None si el proceso ya no existe."""
    ctx = read_cgroup_context(pid)
    if ctx is None:
        return None
    return ctx["container"]


def evaluate(ev: dict, container: Optional[bool], include_host=False, any_shell=False) -> Optional[dict]:
    """Funcion pura heredada (v0.3): evalua execve para shell lanzada por servicio."""
    if os.path.basename(ev["fname"]) not in SHELLS:
        return None
    if not container and not include_host:
        return None
    if not (ev["pcomm"] in SERVICE_PARENTS or (any_shell and container)):
        return None
    return {
        "type": "alert",
        "rule": "service_spawned_shell",
        "pid": ev["pid"], "ppid": ev["ppid"], "uid": ev["uid"],
        "parent": ev["pcomm"], "exec": ev["fname"],
        "container": bool(container),
        "action": "observed",
    }


def _build_alert(rule_cfg: dict, ev: dict) -> dict:
    return {
        "alert_id": uuid.uuid4().hex[:12],
        "event_id": ev.get("event_id", ""),
        "ts": ev.get("ts") or now(),
        "type": "alert",
        "rule": rule_cfg["id"],
        "title": rule_cfg.get("title", rule_cfg["id"]),
        "description": rule_cfg.get("description", ""),
        "severity": rule_cfg.get("severity", "medium"),
        "score": int(rule_cfg.get("score", 50)),
        "mitre": list(rule_cfg.get("mitre", [])),
        "recommended_action": rule_cfg.get("action", "observe"),
        "sensor": ev.get("sensor", "execve"),
        "source": ev.get("source", "ebpf"),
        "proc_start": ev.get("proc_start", ""),
        "user_session": bool(ev.get("user_session")),
        "pid": int(ev.get("pid", 0)),
        "ppid": int(ev.get("ppid", 0)),
        "uid": int(ev.get("uid", 0)),
        "euid": int(ev.get("euid", ev.get("uid", 0))),
        "parent": ev.get("pcomm", ""),
        "comm": ev.get("comm", ""),
        "program": event_program(ev),
        "dst_host": ev.get("dst_host", ""),
        "exec": ev.get("fname", ""),
        "args": ev.get("args", ""),
        "dst_ip": ev.get("dst_ip", ""),
        "dst_port": int(ev.get("dst_port", 0) or 0),
        "target_pid": int(ev.get("target_pid", 0) or 0),
        "container": bool(ev.get("container")),
        "container_runtime": ev.get("container_runtime", "host"),
        "container_id": ev.get("container_id", ""),
        "k8s_pod": ev.get("k8s_pod", ""),
        "k8s_namespace": ev.get("k8s_namespace", ""),
        "ancestry": ev.get("ancestry", []),
        "action": "kernel_killed" if ev.get("kernel_killed") else "observed",
        "status": "contained" if ev.get("kernel_killed") else "open",
        "simulated": bool(ev.get("simulated", False)),
        "agent_id": ev.get("agent_id", ""),
        "task_id": ev.get("task_id", ""),
        "triage": None,
        "forensics": None,
    }


def compute_mitre_matrix(policy: dict, alerts: list[dict]) -> list[dict]:
    """Calcula cobertura de reglas activas e impactos reales sobre la matriz MITRE ATT&CK."""
    covered: set[str] = set()
    for r in policy.get("rules", []):
        if r.get("enabled", True):
            for tid in r.get("mitre", []):
                covered.add(tid)

    hits: dict[str, int] = {}
    for a in alerts:
        for tid in a.get("mitre", []):
            hits[tid] = hits.get(tid, 0) + 1

    matrix = []
    for tactic, tids in MITRE_TACTICS:
        matrix.append({
            "tactic": tactic,
            "techniques": [
                {
                    "id": tid,
                    "name": MITRE_LABELS.get(tid, tid),
                    "covered": tid in covered,
                    "hits": hits.get(tid, 0),
                }
                for tid in tids
            ],
        })
    return matrix


class RuleEngine:
    """Evalua eventos multi-sensor contra reglas integradas, personalizadas e IOCs."""

    def __init__(self, policy_manager: PolicyManager):
        self.policy_manager = policy_manager
        self.intel = ThreatIntelMatcher()

    def _is_public_ip(self, ip: str, private_prefixes: list[str]) -> bool:
        try:
            addr = ipaddress.ip_address(normalize_ip(ip))
        except ValueError:
            return False
        if addr.is_unspecified or addr.is_loopback or addr.is_link_local or addr.is_multicast:
            return False
        nets = [*_RFC1918, _CGNAT] if addr.version == 4 else [_ULA]
        if any(addr in net for net in nets):
            return False
        return not any(str(addr).startswith(prefix) for prefix in private_prefixes)

    @staticmethod
    def _relax_for_user_session(rule_id: str, ev: dict, policy: dict) -> str:
        """Uso normal de una persona en su sesion: "" (nada), "skip" o "low" (solo registrar).

        node -> bash es un ataque en un servicio web y rutina en un editor de codigo. Lo que
        distingue ambos casos es el cgroup (user.slice frente a system.slice), que un servicio
        comprometido no puede cambiar sin ser root.
        """
        if ev.get("container") or not policy.get("settings", {}).get("relax_user_session", True):
            return ""
        lists = policy.get("lists", {})
        pcomm = canonical_name(ev.get("pcomm", ""))
        exe = str(ev.get("exe") or ev.get("fname") or "")
        from_service = pcomm in set(lists.get("service_parents", SERVICE_PARENTS))
        if rule_id == "privilege_escalation":
            # su, sudo, passwd...: su trabajo es pasar a root. Se exige la ruta real, no el nombre.
            trusted = exe in set(lists.get("trusted_setuid", []))
            return "skip" if trusted and ev.get("user_session") and not from_service else ""
        if not ev.get("user_session"):
            return ""
        if rule_id == "service_downloader_exec":
            return "low" if from_service else "skip"
        if rule_id == "service_spawned_shell":
            return "low"
        if rule_id == "ptrace_injection":
            known = os.path.basename(exe) in DEBUGGERS and exe.startswith(_SYSTEM_BIN_DIRS)
            return "low" if known else ""
        return ""

    def _match_declarative(self, match_cfg: dict, ev: dict, private_prefixes: list[str]) -> bool:
        if match_cfg.get("container_only") and not ev.get("container"):
            return False
        if "parent_in" in match_cfg and not {ev.get("pcomm"), canonical_name(ev.get("pcomm", ""))} & set(match_cfg["parent_in"]):
            return False
        if match_cfg.get("parent_regex") and not re.search(match_cfg["parent_regex"], ev.get("pcomm", "")):
            return False
        if "comm_in" in match_cfg and ev.get("comm") not in set(match_cfg["comm_in"]):
            return False
        if match_cfg.get("comm_regex") and not re.search(match_cfg["comm_regex"], ev.get("comm", "")):
            return False
        if match_cfg.get("exec_regex") and not re.search(match_cfg["exec_regex"], ev.get("fname", "")):
            return False
        if match_cfg.get("args_regex") and not re.search(match_cfg["args_regex"], ev.get("args", "")):
            return False
        if "path_contains" in match_cfg:
            needles = match_cfg["path_contains"]
            if isinstance(needles, str):
                needles = [needles]
            fname = ev.get("fname", "")
            if not any(n in fname for n in needles):
                return False
        if "dst_port_in" in match_cfg:
            ports = {int(p) for p in match_cfg["dst_port_in"]}
            if int(ev.get("dst_port") or 0) not in ports:
                return False
        if match_cfg.get("public_ip_only") and not self._is_public_ip(ev.get("dst_ip", ""), private_prefixes):
            return False
        if "euid_equals" in match_cfg and int(ev.get("euid", -1)) != int(match_cfg["euid_equals"]):
            return False
        for key, expected in (match_cfg.get("field_equals") or {}).items():
            if str(ev.get(key, "")) != str(expected):
                return False
        return True

    def _match_builtin(self, rule_id: str, ev: dict, policy: dict) -> bool:
        lists = policy.get("lists", {})
        settings = policy.get("settings", {})
        include_host = bool(settings.get("include_host", False))
        any_shell = bool(settings.get("any_shell", False))

        in_cont = bool(ev.get("container"))
        sensor = ev.get("sensor", "execve")
        fname = ev.get("fname", "")
        base = canonical_name(os.path.basename(fname))
        pcomm = canonical_name(ev.get("pcomm", ""))
        comm = canonical_name(ev.get("comm", ""))

        shells = set(lists.get("shells", SHELLS))
        services = set(lists.get("service_parents", SERVICE_PARENTS))
        downloaders = set(lists.get("downloaders", []))
        sensitive_paths = list(lists.get("sensitive_paths", []))
        temp_prefixes = list(lists.get("temp_exec_prefixes", []))
        suspicious_ports = {int(p) for p in lists.get("suspicious_ports", [])}
        private_prefixes = list(lists.get("private_cidrs", []))

        if rule_id == "service_spawned_shell":
            return sensor == "execve" and base in shells and (in_cont or include_host) and pcomm in services

        if rule_id == "container_any_shell":
            return sensor == "execve" and any_shell and in_cont and base in shells and pcomm not in services

        if rule_id == "service_downloader_exec":
            return sensor == "execve" and (in_cont or include_host) and base in downloaders and (pcomm in services or pcomm in shells)

        if rule_id == "temp_or_memfd_exec":
            if sensor not in ("execve", "mmap_exec") or not (in_cont or include_host):
                return False
            if any(fname.startswith(p) for p in temp_prefixes):
                return True
            # Scripts: procmon ve el interprete como fname (/usr/bin/bash) y el
            # script va en args (p. ej. "bash /tmp/evil.sh"). Antes la regla
            # solo miraba fname y un script en /tmp nunca disparaba nada.
            # Solo cuenta si la ruta temporal es el PROGRAMA (primer argumento
            # no-opcion del interprete): un "cat /tmp/x" o un "bash -c '... /tmp/x'"
            # solo leen /tmp como dato y no deben alertar.
            interpreters = set(lists.get("shells", SHELLS)) | {
                "python", "python3", "node", "nodejs", "perl", "ruby", "php",
            }
            # En eBPF el evento sale ANTES del exec: comm es quien lanza (bash), no lo lanzado (rm /tmp/x).
            if base in interpreters or (comm in interpreters and ev.get("source") != "ebpf"):
                toks = str(ev.get("args", "")).split()
                for tok in toks[1:]:
                    if tok.startswith("-"):
                        continue
                    return any(tok.startswith(p) for p in temp_prefixes)
            return False

        if rule_id == "service_outbound_reverse_shell":
            if sensor != "connect" or not (in_cont or include_host):
                return False
            dst_ip = ev.get("dst_ip", "")
            dst_port = int(ev.get("dst_port") or 0)
            actor_suspicious = comm in shells or comm in downloaders or pcomm in services
            if not actor_suspicious:
                return False
            if dst_port in suspicious_ports:
                return True
            return (comm in shells) and self._is_public_ip(dst_ip, private_prefixes)

        if rule_id == "sensitive_file_access":
            return sensor == "openat" and (in_cont or include_host) and any(p in fname for p in sensitive_paths)

        if rule_id == "privilege_escalation":
            if sensor != "priv_esc" or not (in_cont or include_host):
                return False
            return int(ev.get("old_uid", ev.get("uid", 0))) != 0 and int(ev.get("new_uid", ev.get("euid", 0))) == 0

        if rule_id == "ptrace_injection":
            return sensor == "ptrace" and (in_cont or include_host)

        if rule_id == "memfd_fileless_exec":
            if not (in_cont or include_host):
                return False
            if not in_cont and comm.startswith(("runc", "crun")):
                return False  # se re-ejecutan desde memoria al crear cada contenedor
            if sensor == "memfd" and ev.get("memfd_created"):
                # Crear un memfd es rutina (navegadores, systemd, runc); solo es sospechoso en
                # interpretes, shells y herramientas de descarga. Ejecutarlo si alerta siempre.
                return comm in shells or comm in downloaders or comm in services or comm == "perl"
            return sensor == "memfd" or bool(ev.get("fileless"))

        if rule_id == "deleted_binary_exec":
            return sensor == "execve" and bool(ev.get("deleted")) and (in_cont or include_host)

        if rule_id in ("ransomware_behavior", "mass_file_changes"):
            if sensor != "files" or not (in_cont or include_host):
                return False
            # Se exige la ruta exacta: llamar "gzip" a un programa malicioso no lo libra. En un
            # contenedor la ruta la elige el atacante, asi que alli no se confia en ninguna.
            trusted = not in_cont and str(ev.get("exe") or "") in set(lists.get("trusted_file_tools", []))
            wanted = "replaced" if rule_id == "ransomware_behavior" else "mass"
            return ev.get("pattern") == wanted and not trusted

        if rule_id == "fim_tampering":
            # Persistencia y canarios tienen reglas propias, mas especificas
            return sensor == "fim" and ev.get("category", "integrity") == "integrity"

        return False

    def evaluate_event(self, ev: dict) -> list[dict]:
        """Retorna una lista de alertas disparadas por reglas e IOCs."""
        policy = self.policy_manager.snapshot()
        lists = policy.get("lists", {})
        settings = policy.get("settings", {})
        private_prefixes = list(lists.get("private_cidrs", []))
        alerts: list[dict] = []
        sensor = ev.get("sensor", "execve")

        for rule_cfg in policy.get("rules", []):
            rule_id = rule_cfg.get("id", "")
            if not rule_cfg.get("enabled", True) or rule_id == "baseline_drift":
                continue
            rule_sensor = rule_cfg.get("sensor", "execve")
            sensor_ok = (
                rule_sensor in ("any", sensor)
                or (rule_sensor == "execve" and sensor == "mmap_exec")
                or (rule_sensor == "memfd" and bool(ev.get("fileless")))
            )
            if not sensor_ok:
                continue

            if rule_id == "ioc_match":
                ioc_hits = self.intel.inspect(ev, settings.get("threat_intel", {}))
                if not ioc_hits or self.policy_manager.is_allowlisted(rule_id, ev):
                    continue
                alert = _build_alert(rule_cfg, ev)
                top = max(ioc_hits, key=lambda x: x["score"])
                alert["severity"] = top["severity"]
                alert["score"] = max(int(rule_cfg.get("score", 90)), int(top["score"]))
                alert["mitre"] = sorted({*alert["mitre"], *(m for h in ioc_hits for m in h["mitre"])})
                alert["description"] = "; ".join(h["reason"] for h in ioc_hits)
                alert["ioc_matches"] = ioc_hits
                if all(h.get("unsure") for h in ioc_hits):
                    alert["recommended_action"] = "observe"
                alerts.append(alert)
                continue

            matched = (
                self._match_declarative(rule_cfg["match"], ev, private_prefixes)
                if "match" in rule_cfg
                else self._match_builtin(rule_id, ev, policy)
            )
            if not matched or self.policy_manager.is_allowlisted(rule_id, ev):
                continue
            relax = self._relax_for_user_session(rule_id, ev, policy)
            if relax == "skip":
                continue
            alert = _build_alert(rule_cfg, ev)
            if relax == "low":
                alert["severity"] = "low"
                alert["score"] = min(alert["score"], 25)
                alert["recommended_action"] = "observe"
                alert["description"] += " Ocurrio en una sesion de usuario: probable uso normal."
            alerts.append(alert)

        return alerts
