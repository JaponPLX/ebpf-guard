"""Descarga periodica de listas publicas de IPs maliciosas (opcional; requiere salida a Internet)."""
import ipaddress
import threading
import time
import urllib.request
from typing import Callable

MAX_FEED_BYTES = 5 * 1024 * 1024
MAX_IPS_PER_FEED = 100_000


def parse_feed(text: str) -> set[str]:
    """Extrae IPv4 publicas de un texto con una IP por linea (admite comentarios # y ;)."""
    ips: set[str] = set()
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        token = line.split()[0]
        try:
            ip = ipaddress.ip_address(token)
        except ValueError:
            continue
        if ip.version == 4 and ip.is_global:
            ips.add(str(ip))
            if len(ips) >= MAX_IPS_PER_FEED:
                break
    return ips


def _fetch(url: str, timeout: int = 15) -> str:
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError("solo http/https")
    req = urllib.request.Request(url, headers={"user-agent": "ebpf-guard/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(MAX_FEED_BYTES + 1)
    if len(data) > MAX_FEED_BYTES:
        raise ValueError("feed demasiado grande")
    return data.decode("utf-8", errors="replace")


class ThreatFeedUpdater:
    def __init__(self, get_cfg: Callable[[], dict], fetcher: Callable[[str], str] = _fetch):
        self.get_cfg = get_cfg
        self._fetcher = fetcher
        self._ips: dict[str, str] = {}   # se reemplaza completo (lectura sin bloqueo en cada evento)
        self._status: dict = {"last_run": "", "feeds": [], "total": 0}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def get_ips(self) -> dict[str, str]:
        return self._ips

    def get_status(self) -> dict:
        cfg = self.get_cfg() or {}
        with self._lock:
            return {"enabled": bool(cfg.get("enabled")), **self._status}

    def update_once(self) -> dict:
        cfg = self.get_cfg() or {}
        old = self._ips
        new: dict[str, str] = {}
        report = []
        failed: set[str] = set()
        for feed in cfg.get("feeds", []):
            name, url = str(feed.get("name", "feed")), str(feed.get("url", ""))
            try:
                ips = parse_feed(self._fetcher(url))
                for ip in ips:
                    new.setdefault(ip, name)
                report.append({"name": name, "count": len(ips), "error": ""})
            except Exception as exc:
                failed.add(name)
                report.append({"name": name, "count": 0, "error": type(exc).__name__})
        # Si un feed falla se conserva lo que ya se sabia de el
        for ip, src in old.items():
            if src in failed:
                new.setdefault(ip, src)
        self._ips = new
        with self._lock:
            self._status = {
                "last_run": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "feeds": report,
                "total": len(new),
            }
        return self.get_status()

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()

        def loop() -> None:
            self._stop.wait(5)
            while not self._stop.is_set():
                cfg = self.get_cfg() or {}
                if cfg.get("enabled"):
                    self.update_once()
                hours = max(1, int(cfg.get("interval_hours", 12)))
                self._stop.wait(hours * 3600)

        self._thread = threading.Thread(target=loop, name="threat-feeds", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
