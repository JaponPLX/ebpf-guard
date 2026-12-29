"""Salida estructurada: consola, JSON lines y helpers de tiempo."""
import datetime
import json
import os
import threading

_LOCK = threading.Lock()
LOG_MAX_BYTES = 20 * 1024 * 1024
LOG_BACKUPS = 5


def now() -> str:
    return datetime.datetime.now().isoformat(timespec="seconds")


def _rotate(path: str) -> None:
    """alerts.jsonl -> alerts.jsonl.1 -> ... -> alerts.jsonl.N (el mas antiguo se descarta)."""
    try:
        if os.path.getsize(path) < LOG_MAX_BYTES:
            return
        for i in range(LOG_BACKUPS - 1, 0, -1):
            if os.path.exists(f"{path}.{i}"):
                os.replace(f"{path}.{i}", f"{path}.{i + 1}")
        os.replace(path, f"{path}.1")
    except OSError:
        pass


def log_line(path: str, obj: dict) -> None:
    if not path:
        return
    with _LOCK:
        _rotate(path)
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(obj, ensure_ascii=False) + "\n")
