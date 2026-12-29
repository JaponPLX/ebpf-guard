"""Recoleccion forense de procesos vivos (/proc) y generacion de reportes de incidentes."""
import hashlib
import os

import psutil

from .enrichment import proc_identity
from .logger import now


def _safe_sha256(path: str) -> str:
    if not path or not os.path.isfile(path):
        return ""
    try:
        if os.path.getsize(path) > 15 * 1024 * 1024:
            return ""
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while chunk := f.read(65536):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def capture_process_forensics(alert: dict) -> dict:
    """Captura artefactos forenses de /proc/<pid> (redacting valores de variables env)."""
    pid = int(alert.get("pid") or 0)
    bundle: dict = {
        "captured_at": now(),
        "alert_id": alert.get("alert_id", ""),
        "pid": pid,
        "process_alive": False,
        "exe": alert.get("exec", ""),
        "exe_sha256": "",
        "cwd": "",
        "cmdline": alert.get("args", ""),
        "open_files": [],
        "connections": [],
        "env_keys": [],
        "ancestry": alert.get("ancestry", []),
        "container": {
            "in_container": bool(alert.get("container")),
            "runtime": alert.get("container_runtime", "host"),
            "container_id": alert.get("container_id", ""),
            "k8s_namespace": alert.get("k8s_namespace", ""),
            "k8s_pod": alert.get("k8s_pod", ""),
        },
    }

    if alert.get("simulated") or pid <= 1:
        bundle["note"] = "Evidencia reconstruida desde telemetria de laboratorio."
        return bundle

    expected = alert.get("proc_start", "")
    if expected and proc_identity(pid) not in ("", expected):
        bundle["note"] = "El PID pertenece ahora a otro proceso: no se captura evidencia ajena."
        return bundle

    try:
        proc = psutil.Process(pid)
        bundle["process_alive"] = proc.is_running()
        try:
            exe = proc.exe()
            bundle["exe"] = exe or bundle["exe"]
            bundle["exe_sha256"] = _safe_sha256(exe)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        try:
            bundle["cwd"] = proc.cwd()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        try:
            bundle["cmdline"] = " ".join(proc.cmdline())[:400]
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        try:
            bundle["open_files"] = [f.path for f in proc.open_files()[:25]]
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        try:
            bundle["connections"] = [
                {
                    "laddr": f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "",
                    "raddr": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "",
                    "status": c.status,
                }
                for c in proc.net_connections(kind="tcp")[:25]
            ]
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        try:
            # Solo nombres de variables para no filtrar secretos reales en logs
            bundle["env_keys"] = sorted(list(proc.environ().keys()))[:100]
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        bundle["note"] = "El proceso finalizo antes de la captura en /proc; metadatos preservados."

    return bundle


def render_incident_markdown(incident: dict, alerts: list[dict]) -> str:
    """Genera un reporte forense en Markdown listo para auditoria o ticket SOC."""
    lines = [
        f"# Reporte de Incidente SOC: {incident.get('title', incident.get('incident_id'))}",
        "",
        f"- **ID Incidente**: `{incident.get('incident_id')}`",
        f"- **Severidad**: `{str(incident.get('severity', 'high')).upper()}` (Score `{incident.get('score', 0)}/100`)",
        f"- **Estado**: `{incident.get('status', 'open')}`",
        f"- **Ámbito**: `{incident.get('scope_key', 'host')}`",
        f"- **Ventana**: `{incident.get('first_seen')}` -> `{incident.get('last_seen')}`",
        f"- **Técnicas MITRE ATT&CK**: {', '.join(f'`{m}`' for m in incident.get('mitre', [])) or 'N/A'}",
        f"- **Etapas correlacionadas**: {', '.join(f'`{s}`' for s in incident.get('stages', []))}",
        "",
        "## Línea de Tiempo de Alertas",
        "",
    ]
    for idx, a in enumerate(alerts, 1):
        lines.append(
            f"{idx}. **[{a.get('ts')}]** `{a.get('severity', '').upper()}` `{a.get('rule')}` — "
            f"`{a.get('parent')}`({a.get('ppid')}) -> `{a.get('exec')}`({a.get('pid')}) | acción=`{a.get('action')}`"
        )
        triage = a.get("triage")
        if isinstance(triage, dict) and triage.get("explanation"):
            lines.append(f"   - *Triaje*: {triage['explanation']} **Recomendación**: {triage.get('recommendation', '')}")
    lines.append("")
    return "\n".join(lines)
