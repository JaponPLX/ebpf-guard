"""Motor de correlacion temporal multi-etapa para agrupar alertas en Incidentes Kill-Chain."""
import threading
import time
import uuid

from .logger import now

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


class CorrelationEngine:
    """Correlaciona alertas en una ventana deslizante por contenedor o proceso raiz."""

    def __init__(self, window_seconds: float = 180.0):
        self.window_seconds = window_seconds
        self._lock = threading.RLock()
        self._buckets: dict[str, dict] = {}

    @staticmethod
    def _scope_for_alert(alert: dict) -> str:
        if alert.get("container") and alert.get("container_id"):
            return f"{alert.get('container_runtime', 'container')}:{alert['container_id']}"
        if alert.get("container"):
            return f"{alert.get('container_runtime', 'container')}:shared"
        ppid = alert.get("ppid") or alert.get("pid") or 0
        parent = alert.get("parent") or alert.get("comm") or "host"
        return f"host:{parent}:{ppid}"

    def correlate(self, alert: dict) -> tuple[dict | None, bool]:
        """Registra una alerta y devuelve (incidente, es_nuevo_o_actualizado) cuando hay cadena multi-etapa."""
        scope = self._scope_for_alert(alert)
        ts_mono = time.monotonic()
        ts_iso = alert.get("ts") or now()

        with self._lock:
            bucket = self._buckets.get(scope)
            if bucket and (ts_mono - bucket["last_mono"]) > self.window_seconds:
                bucket = None

            if bucket is None:
                bucket = {
                    "incident_id": f"inc-{uuid.uuid4().hex[:10]}",
                    "scope_key": scope,
                    "first_seen": ts_iso,
                    "last_seen": ts_iso,
                    "last_mono": ts_mono,
                    "alerts": [],
                    "stages": [],
                    "mitre": set(),
                    "max_sev": "low",
                    "max_score": 0,
                    "emitted": False,
                    "status": "open",
                }
                self._buckets[scope] = bucket

            bucket["last_seen"] = ts_iso
            bucket["last_mono"] = ts_mono
            bucket["alerts"].append(alert["alert_id"])
            rule = alert.get("rule", "")
            if rule and rule not in bucket["stages"]:
                bucket["stages"].append(rule)
            for m in alert.get("mitre", []):
                bucket["mitre"].add(m)

            sev = alert.get("severity", "medium")
            if SEVERITY_ORDER.get(sev, 1) > SEVERITY_ORDER.get(bucket["max_sev"], 1):
                bucket["max_sev"] = sev
            bucket["max_score"] = max(bucket["max_score"], int(alert.get("score", 50)))

            # Se promueve a incidente cuando hay >= 2 reglas distintas o >= 4 alertas rapidas en la ventana
            qualifies = len(bucket["stages"]) >= 2 or len(bucket["alerts"]) >= 4
            if not qualifies:
                return None, False

            was_emitted = bucket["emitted"]
            bucket["emitted"] = True
            composite_score = min(100, bucket["max_score"] + min(15, (len(bucket["stages"]) - 1) * 5))
            final_sev = "critical" if composite_score >= 90 or len(bucket["stages"]) >= 3 else bucket["max_sev"]

            incident = {
                "incident_id": bucket["incident_id"],
                "scope_key": scope,
                "title": f"Cadena multi-etapa en {scope} ({len(bucket['stages'])} etapas)",
                "severity": final_sev,
                "score": composite_score,
                "status": bucket["status"],
                "stages": list(bucket["stages"]),
                "mitre": sorted(bucket["mitre"]),
                "alert_ids": list(bucket["alerts"]),
                "alert_count": len(bucket["alerts"]),
                "first_seen": bucket["first_seen"],
                "last_seen": bucket["last_seen"],
                "simulated": bool(alert.get("simulated", False)),
            }
            return incident, not was_emitted
