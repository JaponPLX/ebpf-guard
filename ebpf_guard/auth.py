"""Autenticacion con roles (viewer / analyst / admin) para la Consola SOC.

- Los tokens NUNCA se guardan en claro: users.yaml solo contiene su hash SHA-256.
- La comparacion usa hmac.compare_digest (tiempo constante).
- Compatible hacia atras: --token sigue funcionando y equivale a un usuario admin.
"""
import hashlib
import hmac
import os
import re
import secrets
import threading
import time
from pathlib import Path

import yaml

ROLE_RANK = {"agent": 0, "viewer": 1, "analyst": 2, "admin": 3}  # agent: solo puede enviar alertas (/api/ingest)
_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.@-]{1,40}$")

# Rutas de escritura que puede usar un analista; cualquier otra escritura exige admin.
_ANALYST_WRITE_PREFIXES = (
    "/api/simulate",
    "/api/fim/scan",
    "/api/fim/demo",
    "/api/incidents/",
    "/api/ai-agents/",
)
_ANALYST_ALERT_VERBS = {"action", "forensics", "status", "triage"}


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def required_role(method: str, path: str) -> str:
    """Rol minimo necesario para (metodo, ruta). Lo desconocido exige admin."""
    if path in ("/api/me", "/api/stream-ticket"):
        return "viewer"
    if method == "POST" and path == "/api/ingest":
        return "agent"
    if method == "GET":
        if path in ("/api/audit", "/api/policy"):
            return "admin"  # la politica incluye URLs de webhooks; la auditoria, detalles internos
        if path in ("/api/export", "/api/report", "/api/compliance"):
            return "analyst"
        return "viewer"
    if method == "POST":
        parts = [p for p in path.split("/") if p]
        if len(parts) == 4 and parts[1] == "alerts" and parts[3] in _ANALYST_ALERT_VERBS:
            return "analyst"
        if path.startswith(_ANALYST_WRITE_PREFIXES):
            return "analyst"
    return "admin"


class AuthManager:
    def __init__(self, users_path: str | None = None, legacy_token: str = ""):
        self.users_path = Path(users_path) if users_path else None
        self._legacy_hash = hash_token(legacy_token) if legacy_token else ""
        self._lock = threading.Lock()
        self._users: list[dict] = []
        self._mtime = 0.0
        self._tickets: dict[str, tuple[dict, float]] = {}
        self._failures: dict[str, list[float]] = {}
        self._reload()

    # ---- usuarios ----
    def _reload(self) -> None:
        if not self.users_path or not self.users_path.exists():
            return
        mtime = self.users_path.stat().st_mtime
        if mtime == self._mtime:
            return
        with open(self.users_path, encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        users = []
        for u in data.get("users", []):
            if u.get("name") and u.get("token_sha256") and u.get("role") in ROLE_RANK:
                users.append({
                    "name": str(u["name"]), "role": u["role"],
                    "token_sha256": str(u["token_sha256"]), "tenant": str(u.get("tenant", "")),
                    **({"local": True} if u.get("local") is True else {}),
                })
        self._users = users
        self._mtime = mtime

    @property
    def enabled(self) -> bool:
        with self._lock:
            self._reload()
            return bool(self._legacy_hash or self._users)

    @property
    def has_shared_token(self) -> bool:
        return bool(self._legacy_hash)

    def list_users(self) -> list[dict]:
        with self._lock:
            self._reload()
            return [{"name": u["name"], "role": u["role"], "tenant": u.get("tenant", "")} for u in self._users]

    def add_user(self, name: str, role: str, tenant: str = "", local: bool = False) -> str:
        """Crea el usuario y devuelve su token (solo se muestra esta vez).

        local: operador de este equipo; ve lo mismo que --token (las alertas locales, no las de otros clientes).
        """
        if not self.users_path:
            raise ValueError("Se requiere una ruta de archivo de usuarios.")
        if not _NAME_RE.match(name):
            raise ValueError("Nombre invalido (2-41 caracteres: letras, digitos, '.', '_', '-', '@').")
        if role not in ROLE_RANK:
            raise ValueError("Rol invalido: usa viewer, analyst o admin.")
        with self._lock:
            self._reload()
            if any(u["name"] == name for u in self._users):
                raise ValueError(f"El usuario '{name}' ya existe.")
            token = secrets.token_urlsafe(32)
            self._users.append({"name": name, "role": role, "token_sha256": hash_token(token), "tenant": tenant,
                                **({"local": True} if local else {})})
            self._save()
            return token

    def _save(self) -> None:
        self.users_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.users_path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            yaml.safe_dump({"users": self._users}, f, sort_keys=False)
        os.replace(tmp, self.users_path)
        self._mtime = self.users_path.stat().st_mtime

    # ---- autenticacion ----
    def authenticate(self, token: str) -> dict | None:
        if not token:
            return None
        digest = hash_token(token)
        found = None
        with self._lock:
            self._reload()
            if self._legacy_hash and hmac.compare_digest(digest, self._legacy_hash):
                found = {"name": "admin-token", "role": "admin", "tenant": "", "local": True}
            for u in self._users:
                if hmac.compare_digest(digest, u["token_sha256"]):
                    found = {"name": u["name"], "role": u["role"], "tenant": u.get("tenant", ""),
                             **({"local": True} if u.get("local") else {})}
        return found

    # ---- limite de intentos fallidos (anti fuerza bruta) ----
    def is_blocked(self, ip: str, max_failures: int = 10, window: int = 60) -> bool:
        now = time.monotonic()
        with self._lock:
            recent = [t for t in self._failures.get(ip, []) if now - t < window]
            self._failures[ip] = recent
            return len(recent) >= max_failures

    def record_failure(self, ip: str) -> None:
        with self._lock:
            self._failures.setdefault(ip, []).append(time.monotonic())
            if len(self._failures) > 2048:
                self._failures.clear()

    # ---- tickets de un solo uso para el stream SSE (EventSource no envia cabeceras) ----
    def issue_ticket(self, user: dict, ttl: int = 30) -> str:
        ticket = secrets.token_urlsafe(24)
        with self._lock:
            now = time.monotonic()
            self._tickets = {t: v for t, v in self._tickets.items() if v[1] > now}
            self._tickets[ticket] = (user, now + ttl)
        return ticket

    def redeem_ticket(self, ticket: str) -> dict | None:
        with self._lock:
            item = self._tickets.pop(ticket, None)
        if item and item[1] > time.monotonic():
            return item[0]
        return None
