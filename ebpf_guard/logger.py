"""Salida estructurada: consola, JSON lines y helpers de tiempo."""
import datetime
import json
import threading

_LOCK = threading.Lock()


def now() -> str:
    return datetime.datetime.now().isoformat(timespec="seconds")


def log_line(path: str, obj: dict) -> None:
    if not path:
        return
    with _LOCK:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(obj, ensure_ascii=False) + "\n")
