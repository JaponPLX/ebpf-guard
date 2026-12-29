"""Bloqueo de IPs por fuerza bruta SSH con iptables.

Seguridad ante todo:
- NUNCA bloquea 127.0.0.1, ::1 ni IPs de la allowlist de la politica.
- Solo actua si el proceso corre como root y existe iptables/ip6tables.
- En modo simulacro (--dry-run) no toca iptables: devuelve "would_block_ip".
- Cooldown por IP para no re-bloquear la misma IP una y otra vez.
- Cada regla lleva el comentario "ebpf-guard-block" para identificarla y poder quitarla.

Persistencia (supervivencia a reinicios del proceso):
- Con `state_path`, cada IP bloqueada se guarda en ese archivo (una por linea,
  escritura atomica, modo 0600) y se restaura al arrancar: se relee el archivo
  y, si se corre como root y existe iptables, se reinsertan las reglas que
  falten en el kernel. `unblock` quita la IP tambien del archivo.
- Las reglas iptables en si NO sobreviven a un reinicio del SISTEMA: para eso
  hace falta ademas iptables-persistent o el servicio systemd (ver README).
"""
import ipaddress
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Callable, Iterable

BLOCK_COMMENT = "ebpf-guard-block"
NEVER_BLOCK = {"127.0.0.1", "::1", "0.0.0.0", "::"}


def is_valid_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(str(ip).strip())
        return True
    except ValueError:
        return False


def _tool_for(ip: str) -> str:
    return "ip6tables" if ":" in str(ip) else "iptables"


def default_state_path(db_path: str | None) -> str | None:
    """Archivo persistente de IPs bloqueadas, junto a la base SQLite.

    Devuelve None para bases en memoria (":memory:") o sin ruta: ahi no hay
    donde persistir. Por defecto se llama `blocked_ips.txt` y vive en el
    mismo directorio que la base de datos.
    """
    if not db_path or db_path == ":memory:":
        return None
    return str(Path(db_path).parent / "blocked_ips.txt")


class IpBlocker:
    """Bloquea y desbloquea IPs con iptables. El `runner` es inyectable para las pruebas."""

    def __init__(
        self,
        allowlist_ips: Callable[[], Iterable[str]] | None = None,
        runner: Callable[[list[str]], object] | None = None,
        is_root: bool | None = None,
        cooldown_seconds: int = 3600,
        dry_run: bool = False,
        state_path: str | os.PathLike | None = None,
        restore: bool = True,
    ):
        self._allowlist_ips = allowlist_ips or (lambda: set())
        self._runner = runner or (lambda cmd: subprocess.run(cmd, capture_output=True, text=True, timeout=10))
        self._is_root = os.geteuid() == 0 if is_root is None else bool(is_root)
        self.cooldown_seconds = int(cooldown_seconds)
        self.dry_run = bool(dry_run)
        self.state_path = Path(state_path) if state_path else None
        self._lock = threading.Lock()
        self._blocked: dict[str, float] = {}
        self._last_block_attempt: dict[str, float] = {}
        self._load_state()
        if restore:
            self.restore()

    def _is_protected(self, ip: str) -> bool:
        ip = str(ip).strip()
        if ip in NEVER_BLOCK:
            return True
        try:
            addr = ipaddress.ip_address(ip)
            if addr.is_loopback or addr.is_unspecified:
                return True
        except ValueError:
            return True
        return False

    def _is_allowlisted(self, ip: str) -> bool:
        return str(ip).strip() in {str(x).strip() for x in self._allowlist_ips()}

    # ---- persistencia en archivo ----
    def _load_state(self) -> None:
        """Lee el archivo persistente (si existe) y marca esas IPs como bloqueadas."""
        if not self.state_path or not self.state_path.exists():
            return
        try:
            lines = self.state_path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return
        now_ts = time.monotonic()
        with self._lock:
            for line in lines:
                ip = line.strip()
                if is_valid_ip(ip) and not self._is_protected(ip) and ip not in self._blocked:
                    self._blocked[ip] = now_ts

    def _save_state(self) -> None:
        """Escribe el archivo persistente de forma atomica (tmp + replace, 0600)."""
        if not self.state_path:
            return
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.state_path.with_suffix(".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                with self._lock:
                    ips = sorted(self._blocked)
                for ip in ips:
                    f.write(ip + "\n")
            os.replace(tmp, self.state_path)
        except OSError:
            pass  # el bloqueo en memoria sigue valiendo; el archivo se reintentara

    def restore(self) -> dict[str, str]:
        """Reinsertar en iptables las reglas de las IPs del archivo persistente.

        Solo si se corre como root y existe iptables/ip6tables. Las IPs que no
        se pueden reinsertar (sin root, sin iptables o error) se conservan en
        memoria y en el archivo: el bloqueo sigue registrado y se reintentara
        en el proximo arranque. Devuelve {ip: resultado} por IP restaurada.
        """
        with self._lock:
            ips = sorted(self._blocked)
        results: dict[str, str] = {}
        for ip in ips:
            if not self._is_root or shutil.which(_tool_for(ip)) is None:
                results[ip] = "restore_unavailable"
                continue
            try:
                check = self._runner([_tool_for(ip), "-C", "INPUT", "-s", ip, "-j", "DROP",
                                      "-m", "comment", "--comment", BLOCK_COMMENT])
                if getattr(check, "returncode", 1) == 0:
                    results[ip] = "already_blocked"
                    continue
                res = self._runner([_tool_for(ip), "-I", "INPUT", "-s", ip, "-j", "DROP",
                                    "-m", "comment", "--comment", BLOCK_COMMENT])
                results[ip] = "blocked" if getattr(res, "returncode", 1) == 0 else "restore_failed"
            except Exception:
                results[ip] = "restore_failed"
        return results

    def is_blocked(self, ip: str) -> bool:
        with self._lock:
            return str(ip).strip() in self._blocked

    def blocked_ips(self) -> list[str]:
        with self._lock:
            return sorted(self._blocked)

    def block(self, ip: str, dry_run: bool | None = None) -> str:
        """Intenta bloquear `ip`. Devuelve un codigo de resultado, nunca lanza excepciones."""
        ip = str(ip).strip()
        if not is_valid_ip(ip):
            return "invalid_ip"
        if self._is_protected(ip):
            return "protected_ip"
        if self._is_allowlisted(ip):
            return "allowlisted"
        dry = self.dry_run if dry_run is None else bool(dry_run)
        if dry:
            return "would_block_ip"
        now_ts = time.monotonic()
        with self._lock:
            if ip in self._blocked:
                return "already_blocked"
            last = self._last_block_attempt.get(ip)
            if last is not None and (now_ts - last) < self.cooldown_seconds:
                return "cooldown_skipped"
            self._last_block_attempt[ip] = now_ts
        tool = _tool_for(ip)
        if not self._is_root or shutil.which(tool) is None:
            return "block_unavailable"
        try:
            check = self._runner([tool, "-C", "INPUT", "-s", ip, "-j", "DROP",
                                  "-m", "comment", "--comment", BLOCK_COMMENT])
            if getattr(check, "returncode", 1) == 0:
                with self._lock:
                    self._blocked[ip] = now_ts
                self._save_state()
                return "already_blocked"
            res = self._runner([tool, "-I", "INPUT", "-s", ip, "-j", "DROP",
                                "-m", "comment", "--comment", BLOCK_COMMENT])
            if getattr(res, "returncode", 1) != 0:
                return "block_failed"
        except Exception:
            return "block_failed"
        with self._lock:
            self._blocked[ip] = now_ts
        self._save_state()
        return "blocked"

    def unblock(self, ip: str) -> str:
        """Quita la regla DROP de `ip` y la borra tambien del archivo persistente.

        Devuelve un codigo de resultado, nunca lanza excepciones. Si la IP
        estaba registrada (en memoria o en el archivo) se quita del archivo
        aunque la regla ya no este en el kernel (p. ej. tras un reinicio, donde
        iptables ya perdio las reglas) o aunque no haya root para tocar
        iptables: el desbloqueo pedido por el operador no debe quedar
        pendiente de restaurarse en el proximo arranque.
        """
        ip = str(ip).strip()
        if not is_valid_ip(ip):
            return "invalid_ip"
        if ip in NEVER_BLOCK:
            return "protected_ip"
        with self._lock:
            was_blocked = ip in self._blocked
        tool = _tool_for(ip)
        if not self._is_root or shutil.which(tool) is None:
            if was_blocked:
                with self._lock:
                    self._blocked.pop(ip, None)
                    self._last_block_attempt.pop(ip, None)
                self._save_state()
                return "unblocked"
            return "block_unavailable"
        try:
            res = self._runner([tool, "-D", "INPUT", "-s", ip, "-j", "DROP",
                                "-m", "comment", "--comment", BLOCK_COMMENT])
            if getattr(res, "returncode", 1) != 0 and not was_blocked:
                return "not_blocked"
        except Exception:
            if not was_blocked:
                return "unblock_failed"
        with self._lock:
            self._blocked.pop(ip, None)
            self._last_block_attempt.pop(ip, None)
        self._save_state()
        return "unblocked"
