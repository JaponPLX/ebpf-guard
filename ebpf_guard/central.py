"""Envio de alertas de un agente a una consola central (varios servidores, un solo panel)."""
import os
import queue
import socket
import threading
import time
import urllib.error
import urllib.request
import json
from typing import Callable


class CentralForwarder:
    def __init__(self, get_cfg: Callable[[], dict]):
        self.get_cfg = get_cfg
        self._queue: "queue.Queue[dict]" = queue.Queue(maxsize=1000)
        self._started = False
        self.sent = 0
        self.failed = 0
        self.last_error = ""

    def enqueue(self, alert: dict) -> None:
        cfg = self.get_cfg() or {}
        if not cfg.get("enabled") or not cfg.get("url") or alert.get("remote"):
            return
        if not self._started:
            self._started = True
            threading.Thread(target=self._loop, daemon=True, name="ebpf-guard-central").start()
        try:
            self._queue.put_nowait(alert)
        except queue.Full:
            self.failed += 1

    def send(self, alert: dict, cfg: dict | None = None) -> tuple[bool, str]:
        cfg = cfg or self.get_cfg() or {}
        key = os.environ.get("EBPF_GUARD_CENTRAL_KEY") or cfg.get("api_key", "")
        url = str(cfg.get("url", "")).rstrip("/") + "/api/ingest"
        req = urllib.request.Request(
            url,
            data=json.dumps({"alert": alert}, ensure_ascii=False).encode("utf-8"),
            method="POST",
            headers={"content-type": "application/json", "Authorization": f"Bearer {key}", "user-agent": "ebpf-guard-agent/1.0"},
        )
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                return True, f"HTTP {resp.status}"
        except urllib.error.HTTPError as exc:
            return False, f"HTTP {exc.code}"
        except Exception as exc:
            return False, type(exc).__name__

    def _loop(self) -> None:
        while True:
            alert = self._queue.get()
            for attempt in range(3):
                ok, msg = self.send(alert)
                if ok:
                    self.sent += 1
                    break
                self.last_error = msg
                if msg in ("HTTP 401", "HTTP 403"):  # credencial mala: reintentar no sirve
                    self.failed += 1
                    break
                time.sleep(2 ** attempt)
            else:
                self.failed += 1


def default_agent_name(configured: str = "") -> str:
    return configured or socket.gethostname()
