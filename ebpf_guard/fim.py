"""File Integrity Monitoring (FIM) con baseline SHA-256 y deteccion de cambios/SUID."""
import hashlib
import os
import stat
import threading
import uuid
from typing import Callable

from .logger import now

DEFAULT_FIM_PATHS = [
    "/etc/passwd",
    "/etc/sudoers",
    "/etc/ssh/sshd_config",
    "/etc/ld.so.preload",
]


_PERSISTENCE_FRAGMENTS = (
    "/etc/cron", "/var/spool/cron", "/etc/systemd/system", "/lib/systemd/system",
    "/etc/rc.local", "/etc/profile.d", "authorized_keys", "/etc/init.d",
)


def _stat_and_hash(path: str) -> dict | None:
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode):
            return {"mode": st.st_mode, "size": st.st_size, "sha256": ""}
        h = hashlib.sha256()
        if st.st_size <= 8 * 1024 * 1024:
            with open(path, "rb") as f:
                while chunk := f.read(65536):
                    h.update(chunk)
        return {"mode": st.st_mode, "size": st.st_size, "sha256": h.hexdigest()}
    except OSError:
        return None


class FileIntegrityMonitor:
    """Vigila integridad criptografica (SHA-256) y permisos criticos (bit SUID)."""

    def __init__(self, on_event: Callable[[dict], None], paths: list[str] | None = None, interval_s: float = 4.0,
                 canary_paths: list[str] | None = None):
        self.on_event = on_event
        self._canaries: set[str] = set(canary_paths or [])
        self.interval_s = interval_s
        self._lock = threading.RLock()
        self._paths: list[str] = list(paths or DEFAULT_FIM_PATHS)
        self._snapshots: dict[str, dict] = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.running = False

    def set_paths(self, paths: list[str]) -> None:
        with self._lock:
            self._paths = [p for p in dict.fromkeys(paths) if p]
            self.capture_baseline()

    def set_canaries(self, paths: list[str]) -> None:
        """Define archivos senuelo; crea los que falten con contenido aleatorio (parecen datos reales)."""
        with self._lock:
            self._canaries = {p for p in (paths or []) if p}
            for p in self._canaries:
                if not os.path.exists(p):
                    try:
                        os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
                        with open(p, "wb") as f:
                            f.write(os.urandom(4096))
                        os.chmod(p, 0o644)
                    except OSError:
                        pass

    def _category(self, path: str) -> str:
        if path in self._canaries:
            return "canary"
        if any(frag in path for frag in _PERSISTENCE_FRAGMENTS):
            return "persistence"
        return "integrity"

    def get_status(self) -> dict:
        with self._lock:
            return {
                "running": self.running,
                "watched_paths": list(self._paths),
                "canary_paths": sorted(self._canaries),
                "baselined_files": {
                    k: {"sha256": v["sha256"][:16], "mode": oct(v["mode"]), "size": v["size"]}
                    for k, v in self._snapshots.items()
                },
            }

    def _expand_targets(self) -> list[str]:
        targets: list[str] = sorted(self._canaries)
        for p in self._paths:
            if os.path.isdir(p):
                try:
                    for entry in sorted(os.scandir(p), key=lambda e: e.name)[:200]:
                        if entry.is_file(follow_symlinks=False):
                            targets.append(entry.path)
                except OSError:
                    pass
            else:
                targets.append(p)
        return targets

    def capture_baseline(self) -> dict:
        with self._lock:
            self._snapshots.clear()
            for target in self._expand_targets():
                meta = _stat_and_hash(target)
                if meta is not None:
                    self._snapshots[target] = meta
            return self.get_status()

    def scan_once(self) -> list[dict]:
        """Compara estado actual contra el baseline y emite eventos FIM si hay cambios."""
        emitted: list[dict] = []
        with self._lock:
            targets = set(self._expand_targets())
            known = set(self._snapshots.keys())

            # Archivos nuevos o modificados
            for path in sorted(targets):
                cur = _stat_and_hash(path)
                prev = self._snapshots.get(path)
                if cur is None and prev is not None:
                    ev = self._make_event(path, "deleted", prev, None)
                    self._snapshots.pop(path, None)
                    emitted.append(ev)
                elif cur is not None and prev is None:
                    ev = self._make_event(path, "created", None, cur)
                    self._snapshots[path] = cur
                    emitted.append(ev)
                elif cur is not None and prev is not None:
                    suid_added = not (prev["mode"] & stat.S_ISUID) and bool(cur["mode"] & stat.S_ISUID)
                    if suid_added:
                        ev = self._make_event(path, "suid_added", prev, cur)
                        self._snapshots[path] = cur
                        emitted.append(ev)
                    elif cur["sha256"] != prev["sha256"] or cur["mode"] != prev["mode"]:
                        ev = self._make_event(path, "modified", prev, cur)
                        self._snapshots[path] = cur
                        emitted.append(ev)

            # Archivos eliminados previamente registrados
            for missing in sorted(known - targets):
                if not os.path.exists(missing):
                    prev = self._snapshots.pop(missing)
                    emitted.append(self._make_event(missing, "deleted", prev, None))

        for ev in emitted:
            self.on_event(ev)
        return emitted

    def _make_event(self, path: str, change_type: str, prev: dict | None, cur: dict | None) -> dict:
        old_hash = prev["sha256"][:16] if prev and prev["sha256"] else "-"
        new_hash = cur["sha256"][:16] if cur and cur["sha256"] else "-"
        return {
            "event_id": uuid.uuid4().hex[:12],
            "ts": now(),
            "source": "fim",
            "sensor": "fim",
            "pid": os.getpid(),
            "ppid": os.getppid(),
            "uid": os.geteuid(),
            "euid": os.geteuid(),
            "comm": "fim-watcher",
            "pcomm": "ebpf-guard",
            "fname": path,
            "change_type": change_type,
            "category": self._category(path),
            "old_sha256": old_hash,
            "new_sha256": new_hash,
            "args": f"FIM {change_type}: {path} ({old_hash} -> {new_hash})",
            "container": False,
            "container_runtime": "host",
            "simulated": False,
        }

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self.capture_baseline()
        self._stop.clear()
        self.running = True

        def loop() -> None:
            while not self._stop.is_set():
                self._stop.wait(self.interval_s)
                if self._stop.is_set():
                    break
                try:
                    self.scan_once()
                except Exception:
                    pass
            self.running = False

        self._thread = threading.Thread(target=loop, daemon=True, name="ebpf-guard-fim")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self.running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)
