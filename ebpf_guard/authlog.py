"""Deteccion de fuerza bruta SSH leyendo auth.log, /var/log/secure o el journal de systemd."""
import os
import re
import shutil
import subprocess
import threading
import time
import uuid
from collections import defaultdict, deque
from typing import Callable

from .logger import now

from .ipblock import IpBlocker

_FAIL_RE = re.compile(
    r"(?:Failed password|Invalid user|authentication failure).*?(?:from|rhost=)\s*(\d{1,3}(?:\.\d{1,3}){3})"
)
_CANDIDATE_FILES = ("/var/log/auth.log", "/var/log/secure")


class AuthLogWatcher:
    """Cuenta fallos de login por IP y emite UN evento al cruzar el umbral dentro de la ventana.

    Si se le pasa un `blocker` (IpBlocker), ademas intenta bloquear la IP cuando supera
    `block_threshold` fallos en `block_window_seconds` (por defecto, 5 en 10 minutos).
    En modo simulacro solo anota que la habria bloqueado (would_block_ip).
    """

    def __init__(self, on_event: Callable[[dict], None], get_cfg: Callable[[], dict],
                 blocker: IpBlocker | None = None,
                 is_dry_run: Callable[[], bool] | None = None,
                 on_block: Callable[[str, str], None] | None = None):
        self.on_event = on_event
        self.get_cfg = get_cfg
        self.blocker = blocker
        self._is_dry_run = is_dry_run or (lambda: False)
        self._on_block = on_block
        self._fails: dict[str, deque] = defaultdict(deque)
        self._block_fails: dict[str, deque] = defaultdict(deque)
        self._last_block_result: dict[str, str] = {}
        self._last_emit: dict[str, float] = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._proc: subprocess.Popen | None = None
        self.running = False
        self.source = ""

    def _maybe_block(self, ip: str, t: float) -> str | None:
        """Intenta bloquear `ip` segun el umbral de bloqueo. Devuelve el resultado o None."""
        if self.blocker is None:
            return None
        cfg = self.get_cfg() or {}
        if not cfg.get("block_enabled", True):
            return None
        threshold = int(cfg.get("block_threshold", 5))
        window = int(cfg.get("block_window_seconds", 600))
        dq = self._block_fails[ip]
        dq.append(t)
        while dq and t - dq[0] > window:
            dq.popleft()
        if len(dq) < threshold:
            return self._last_block_result.get(ip)
        result = self.blocker.block(ip, dry_run=self._is_dry_run())
        if result != self._last_block_result.get(ip):
            self._last_block_result[ip] = result
            if self._on_block is not None:
                try:
                    self._on_block(ip, result)
                except Exception:
                    pass
        return result

    def feed_line(self, line: str, now_ts: float | None = None) -> dict | None:
        m = _FAIL_RE.search(line)
        if not m:
            return None
        ip = m.group(1)
        cfg = self.get_cfg() or {}
        threshold = int(cfg.get("threshold", 8))
        window = int(cfg.get("window_seconds", 60))
        t = time.monotonic() if now_ts is None else now_ts
        block_result = self._maybe_block(ip, t)
        dq = self._fails[ip]
        dq.append(t)
        while dq and t - dq[0] > window:
            dq.popleft()
        if len(self._fails) > 4096:  # evita crecimiento sin limite ante ataques con muchas IPs
            self._fails.clear()
            self._last_emit.clear()
            return None
        if len(dq) >= threshold and t - self._last_emit.get(ip, -1e9) > window:
            self._last_emit[ip] = t
            n = len(dq)
            dq.clear()
            ev = {
                "event_id": uuid.uuid4().hex[:12],
                "ts": now(),
                "source": "authlog",
                "sensor": "auth",
                "pid": 0,
                "ppid": 0,
                "uid": 0,
                "euid": 0,
                "comm": "sshd",
                "pcomm": "sshd",
                "fname": "/usr/sbin/sshd",
                "dst_ip": ip,
                "dst_port": 22,
                "args": f"{n} intentos fallidos de SSH desde {ip} en {window}s",
                "container": False,
                "container_runtime": "host",
                "simulated": False,
                "ip_block": block_result or self._last_block_result.get(ip, ""),
            }
            self.on_event(ev)
            return ev
        return None

    def _open_file(self, path: str):
        f = open(path, "r", errors="replace")
        f.seek(0, os.SEEK_END)
        return f

    def _loop(self) -> None:
        cfg = self.get_cfg() or {}
        path = cfg.get("path") or next((p for p in _CANDIDATE_FILES if os.path.exists(p)), "")
        if path:
            self.source = path
            try:
                f = self._open_file(path)
            except OSError:
                self.running = False
                return
            inode = os.fstat(f.fileno()).st_ino
            while not self._stop.is_set():
                line = f.readline()
                if line:
                    self.feed_line(line)
                    continue
                self._stop.wait(0.5)
                try:  # rotacion de logs: reabrir si cambia el inode o el archivo se trunca
                    st = os.stat(path)
                    if st.st_ino != inode or st.st_size < f.tell():
                        f.close()
                        f = self._open_file(path)
                        f.seek(0)
                        inode = os.fstat(f.fileno()).st_ino
                except OSError:
                    pass
            f.close()
        elif shutil.which("journalctl"):
            self.source = "journalctl"
            self._proc = subprocess.Popen(
                ["journalctl", "-f", "-n", "0", "-o", "cat", "-u", "sshd", "-u", "ssh"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            )
            for line in self._proc.stdout:  # termina al hacer terminate() en stop()
                if self._stop.is_set():
                    break
                self.feed_line(line)
        self.running = False

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self.running = True
        self._thread = threading.Thread(target=self._loop, name="authlog-watcher", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._proc:
            try:
                self._proc.terminate()
            except OSError:
                pass
        self.running = False
