"""Motor local de Threat Intelligence e indicadores de compromiso (IOC)."""
import hashlib
import os
import re
import threading
import time

DEFAULT_CMD_PATTERNS = [
    {
        "id": "ioc_base64_pipe_sh",
        "pattern": r"base64\s+(-d|--decode).*\|\s*(ba)?sh",
        "reason": "Decodificacion base64 encadenada a shell",
        "severity": "critical",
        "score": 90,
        "mitre": ["T1027", "T1059.004"],
    },
    {
        "id": "ioc_dev_tcp_revshell",
        "pattern": r"/dev/tcp/\d{1,3}(?:\.\d{1,3}){3}/\d+",
        "reason": "Redireccion bash /dev/tcp tipica de reverse shell",
        "severity": "critical",
        "score": 95,
        "mitre": ["T1059.004", "T1071"],
    },
    {
        "id": "ioc_curl_pipe_sh",
        "pattern": r"(curl|wget)\s+.*\|\s*(ba)?sh",
        "reason": "Descarga y ejecucion directa en memoria (curl|sh)",
        "severity": "high",
        "score": 88,
        "mitre": ["T1105", "T1059"],
    },
    {
        "id": "ioc_ld_preload",
        "pattern": r"LD_PRELOAD=",
        "reason": "Inyeccion de biblioteca compartida mediante LD_PRELOAD",
        "severity": "high",
        "score": 85,
        "mitre": ["T1574.006"],
    },
    {
        "id": "ioc_chmod_suid",
        "pattern": r"chmod\s+(\+s|4[0-7]{3}|u\+s)",
        "reason": "Asignacion de bit SUID para persistencia/escalacion",
        "severity": "high",
        "score": 84,
        "mitre": ["T1548.001"],
    },
    {
        "id": "ioc_python_socket_shell",
        "pattern": r"python[23]?\s+-c\s+.*import\s+socket.*(subprocess|pty|dup2)",
        "reason": "One-liner Python de reverse shell",
        "severity": "critical",
        "score": 93,
        "mitre": ["T1059.006"],
    },
]

DEFAULT_BAD_IPS = {
    "185.220.101.45": "Nodo Tor / C2 laboratorio",
    "198.51.100.99": "Servidor staging IOC laboratorio",
    "203.0.113.66": "Dropper C2 conocido (TEST-NET)",
}

MAX_HASH_SIZE_BYTES = 20 * 1024 * 1024


class ThreatIntelMatcher:
    """Compara eventos contra feeds locales de IPs, hashes SHA-256 y patrones de linea de comandos."""

    def __init__(self):
        self.feed_ips = lambda: {}   # lo reemplaza el motor por ThreatFeedUpdater.get_ips
        self._lock = threading.Lock()
        self._hash_cache: dict[str, tuple[float, str]] = {}
        self._compiled_defaults = [
            {**item, "_re": re.compile(item["pattern"], re.IGNORECASE)}
            for item in DEFAULT_CMD_PATTERNS
        ]

    def sha256_file(self, path: str) -> str:
        if not path or not path.startswith("/") or not os.path.isfile(path):
            return ""
        now_ts = time.monotonic()
        with self._lock:
            cached = self._hash_cache.get(path)
            if cached and (now_ts - cached[0]) < 60.0:
                return cached[1]
        try:
            if os.path.getsize(path) > MAX_HASH_SIZE_BYTES:
                return ""
            h = hashlib.sha256()
            with open(path, "rb") as f:
                while chunk := f.read(65536):
                    h.update(chunk)
            digest = h.hexdigest()
            with self._lock:
                if len(self._hash_cache) > 512:
                    self._hash_cache.clear()
                self._hash_cache[path] = (now_ts, digest)
            return digest
        except OSError:
            return ""

    def inspect(self, ev: dict, intel_cfg: dict | None = None) -> list[dict]:
        cfg = intel_cfg or {}
        if cfg.get("enabled") is False:
            return []

        matches: list[dict] = []
        args = ev.get("args", "") or ev.get("fname", "")
        dst_ip = ev.get("dst_ip", "")

        # 1) Patrones de linea de comandos sospechosos
        if args and ev.get("sensor") in ("execve", "memfd"):
            for pat in self._compiled_defaults:
                if pat["_re"].search(args):
                    matches.append({
                        "indicator_type": "cmdline_pattern",
                        "indicator": pat["id"],
                        "reason": pat["reason"],
                        "severity": pat["severity"],
                        "score": pat["score"],
                        "mitre": pat["mitre"],
                    })

        # 2) IPs maliciosas (default + configuradas)
        bad_ips = dict(DEFAULT_BAD_IPS)
        for item in cfg.get("bad_ips", []):
            if isinstance(item, dict) and item.get("ip"):
                bad_ips[item["ip"]] = item.get("note", "IOC personalizado")
            elif isinstance(item, str) and item:
                bad_ips[item] = "IOC personalizado"

        if dst_ip and dst_ip in bad_ips:
            matches.append({
                "indicator_type": "ip",
                "indicator": dst_ip,
                "reason": f"Conexion a IP en feed Threat Intel ({bad_ips[dst_ip]})",
                "severity": "critical",
                "score": 94,
                "mitre": ["T1071.001", "T1105"],
            })

        hosts = [str(h).lower().rstrip(".") for h in ev.get("dst_hosts") or [ev.get("dst_host") or ""]]
        unsure = len(hosts) > 1  # varias webs comparten IP: no se puede asegurar a cual se conecto
        for item in cfg.get("bad_domains", []) or []:
            domain = str(item.get("domain", "") if isinstance(item, dict) else item).lower().strip(".")
            host = next((h for h in hosts if domain and (h == domain or h.endswith("." + domain))), "")
            if host:
                matches.append({
                    "indicator_type": "domain",
                    "indicator": domain,
                    "reason": f"Conexion a un dominio de la lista de amenazas ({host})" + (", en una IP compartida" if unsure else ""),
                    "severity": "high" if unsure else "critical",
                    "unsure": unsure,
                    "score": 94,
                    "mitre": ["T1071.001", "T1105"],
                })
                break

        feed = self.feed_ips()
        if dst_ip and dst_ip not in bad_ips and dst_ip in feed:
            matches.append({
                "indicator_type": "ip",
                "indicator": dst_ip,
                "reason": f"Conexion a IP en lista publica de amenazas ({feed[dst_ip]})",
                "severity": "critical",
                "score": 92,
                "mitre": ["T1071.001", "T1105"],
            })

        # 3) SHA-256 de binario real ejecutado (si existe en disco y hay hashes configurados)
        bad_hashes = {
            (h["sha256"].lower() if isinstance(h, dict) else str(h).lower()): (
                h.get("note", "Hash malicioso") if isinstance(h, dict) else "Hash malicioso"
            )
            for h in cfg.get("bad_sha256", [])
            if h
        }
        if bad_hashes and ev.get("sensor") == "execve" and not ev.get("simulated"):
            digest = self.sha256_file(ev.get("fname", ""))
            if digest and digest.lower() in bad_hashes:
                matches.append({
                    "indicator_type": "sha256",
                    "indicator": digest,
                    "reason": f"Hash SHA-256 coincide con IOC ({bad_hashes[digest.lower()]})",
                    "severity": "critical",
                    "score": 98,
                    "mitre": ["T1204"],
                })

        return matches
