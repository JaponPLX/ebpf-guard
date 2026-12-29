"""Aprendizaje de linea base conductual por servicio/contenedor y deteccion de drift."""
import os
import threading

from .logger import now
from .rules import _build_alert
from .storage import Storage

MIN_SAMPLES_FOR_DRIFT = 5


class BaselineProfiler:
    """Aprende que binarios, destinos de red y archivos usa normalmente cada servicio."""

    def __init__(self, storage: Storage, min_samples: int = MIN_SAMPLES_FOR_DRIFT):
        self.storage = storage
        self.min_samples = min_samples
        self._lock = threading.RLock()
        self._profiles: dict[str, dict] = {}
        self._load_from_storage()

    def _load_from_storage(self) -> None:
        with self._lock:
            for item in self.storage.list_baselines():
                self._profiles[item["scope_key"]] = {
                    "scope_key": item["scope_key"],
                    "container_runtime": item["container_runtime"],
                    "service": item["service"],
                    "executables": set(item.get("executables", [])),
                    "outbound": set(item.get("outbound", [])),
                    "paths": set(item.get("paths", [])),
                    "sample_count": int(item.get("sample_count", 0)),
                    "first_seen": item.get("first_seen") or now(),
                    "last_seen": item.get("last_seen") or now(),
                }

    def reload(self) -> None:
        with self._lock:
            self._profiles.clear()
            self._load_from_storage()

    def reset(self) -> None:
        with self._lock:
            self._profiles.clear()
            self.storage.reset_baselines()

    @staticmethod
    def scope_for_event(ev: dict) -> tuple[str, str, str]:
        runtime = ev.get("container_runtime") or ("container" if ev.get("container") else "host")
        service = ev.get("pcomm") or ev.get("comm") or "unknown"
        if ev.get("k8s_pod"):
            scope = f"k8s:{ev.get('k8s_namespace', 'default')}/{ev['k8s_pod']}:{service}"
        elif ev.get("container"):
            cid = ev.get("container_id") or "default"
            scope = f"{runtime}:{cid}:{service}"
        else:
            scope = f"host:{service}"
        return scope, runtime, service

    def _extract_feature(self, ev: dict) -> tuple[str, str]:
        sensor = ev.get("sensor", "execve")
        if sensor == "connect":
            ip = ev.get("dst_ip", "")
            port = ev.get("dst_port", 0)
            return "outbound", f"{ip}:{port}" if ip else ""
        if sensor == "openat":
            return "paths", ev.get("fname", "")
        fname = ev.get("fname", "")
        return "executables", os.path.basename(fname) or fname

    def observe_or_detect(self, ev: dict, policy: dict, is_allowlisted: bool = False) -> dict | None:
        """En modo learning aprende el perfil; fuera de learning alerta si detecta drift."""
        mode = policy.get("settings", {}).get("mode", "observe")
        scope, runtime, service = self.scope_for_event(ev)
        bucket, feature = self._extract_feature(ev)
        if not feature:
            return None

        drift_rule = next((r for r in policy.get("rules", []) if r.get("id") == "baseline_drift"), None)

        with self._lock:
            prof = self._profiles.get(scope)
            ts = ev.get("ts") or now()

            if mode == "learning":
                if prof is None:
                    prof = {
                        "scope_key": scope,
                        "container_runtime": runtime,
                        "service": service,
                        "executables": set(),
                        "outbound": set(),
                        "paths": set(),
                        "sample_count": 0,
                        "first_seen": ts,
                        "last_seen": ts,
                    }
                    self._profiles[scope] = prof
                prof[bucket].add(feature)
                prof["sample_count"] += 1
                prof["last_seen"] = ts
                self.storage.upsert_baseline(prof)
                return None

            if prof is None or prof["sample_count"] < self.min_samples:
                return None
            if not drift_rule or not drift_rule.get("enabled", True) or is_allowlisted:
                return None

            if feature not in prof[bucket]:
                alert = _build_alert(drift_rule, ev)
                alert["description"] = (
                    f"Comportamiento anomalo en perfil '{scope}': {bucket} nuevo '{feature}' "
                    f"(aprendidos {len(prof[bucket])} valores normales)."
                )
                return alert

            return None
