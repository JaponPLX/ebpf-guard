"""Motor de respuesta automatica y contencion manual. Decidido por reglas/operador, nunca por IA."""
import os
import shutil
import signal
import subprocess
import threading
import time

import psutil

from .enrichment import proc_identity


def _is_safe_target(pid: int) -> bool:
    return pid > 1 and pid != os.getpid()


class PidReused(Exception):
    """El PID pertenece ahora a otro proceso distinto del que genero la alerta."""


def _send_signal(pid: int, sig: int, expected_start: str = "") -> None:
    """Envia una senal solo si el PID sigue siendo el mismo proceso.

    pidfd fija el proceso antes de comprobar su identidad, asi que no puede cambiar entre medias.
    """
    try:
        fd = os.pidfd_open(pid)
    except (AttributeError, OSError) as exc:
        if isinstance(exc, (ProcessLookupError, PermissionError)):
            raise
        fd = -1  # kernel < 5.3: sin pidfd
    try:
        if expected_start:
            current = proc_identity(pid)
            if not current:
                raise ProcessLookupError(pid)
            if current != expected_start:
                raise PidReused(pid)
        if fd >= 0:
            signal.pidfd_send_signal(fd, sig)
        else:
            os.kill(pid, sig)
    finally:
        if fd >= 0:
            os.close(fd)


def kill_process(pid: int, expected_start: str = "") -> str:
    """Termina un proceso con SIGKILL."""
    if not _is_safe_target(pid):
        return "protected_pid"
    try:
        _send_signal(pid, signal.SIGKILL, expected_start)
        return "killed"
    except ProcessLookupError:
        return "exited_before_kill"
    except PermissionError:
        return "kill_denied"


def pause_process(pid: int, expected_start: str = "") -> str:
    """Congela un proceso con SIGSTOP (cuarentena sin perder evidencia en memoria)."""
    if not _is_safe_target(pid):
        return "protected_pid"
    try:
        _send_signal(pid, signal.SIGSTOP, expected_start)
        return "paused"
    except ProcessLookupError:
        return "process_not_found"
    except PermissionError:
        return "pause_denied"


def resume_process(pid: int, expected_start: str = "") -> str:
    """Reanuda un proceso congelado con SIGCONT."""
    if not _is_safe_target(pid):
        return "protected_pid"
    try:
        _send_signal(pid, signal.SIGCONT, expected_start)
        return "resumed"
    except ProcessLookupError:
        return "process_not_found"
    except PermissionError:
        return "resume_denied"


def kill_process_tree(pid: int, expected_start: str = "") -> str:
    """Termina el arbol completo de procesos hijos y luego el proceso objetivo."""
    if not _is_safe_target(pid):
        return "protected_pid"
    try:
        parent = psutil.Process(pid)
        # psutil recuerda la hora de inicio y se niega a matar un PID reutilizado despues de este punto.
        if expected_start and proc_identity(pid) != expected_start:
            return "pid_reused"
        try:
            _send_signal(pid, signal.SIGSTOP, expected_start)  # congelado no puede lanzar mas hijos
        except PermissionError:
            return "kill_denied"
        except ProcessLookupError:
            return "exited_before_kill"
        children = parent.children(recursive=True)
        for child in children:
            if _is_safe_target(child.pid):
                try:
                    child.kill()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
        parent.kill()
        return "tree_killed"
    except psutil.NoSuchProcess:
        return "exited_before_kill"
    except psutil.AccessDenied:
        return "kill_denied"


_ISO_TAG = "ebpf-guard-isolate"
_isolated_ns: dict[int, str] = {}   # pid aislado -> enlace de su namespace de red (para poder deshacerlo)
_iso_lock = threading.Lock()


def _netns_id(pid: int) -> str:
    return os.readlink(f"/proc/{pid}/ns/net")


def _run_in_netns(pid: int, tool: str, args: list[str]) -> subprocess.CompletedProcess:
    cmd = ["nsenter", "-t", str(pid), "-n", tool, "-w", "5", *args]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=10)


def _find_pid_in_netns(ns_link: str) -> int:
    """Otro proceso vivo en el mismo namespace de red (por si el original ya murio)."""
    for name in os.listdir("/proc"):
        if name.isdigit() and int(name) > 1:
            try:
                if _netns_id(int(name)) == ns_link:
                    return int(name)
            except OSError:
                continue
    return 0


def _iso_rules() -> list[list[str]]:
    base = ["-m", "comment", "--comment", _ISO_TAG]
    return [
        ["INPUT", "-i", "lo", *base, "-j", "ACCEPT"],
        ["OUTPUT", "-o", "lo", *base, "-j", "ACCEPT"],
        ["INPUT", *base, "-j", "DROP"],
        ["OUTPUT", *base, "-j", "DROP"],
    ]


def isolate_network(pid: int) -> str:
    """Corta la red de un contenedor/proceso SIN matarlo (conserva la evidencia en memoria).

    Inserta reglas iptables dentro del namespace de red del proceso. Se niega a actuar si ese
    namespace es el del host o el del propio agente, para no dejar el servidor ni la consola incomunicados.
    """
    if not _is_safe_target(pid):
        return "protected_pid"
    if shutil.which("nsenter") is None or shutil.which("iptables") is None:
        return "isolate_unavailable"
    try:
        target = _netns_id(pid)
        if target in (_netns_id(1), _netns_id(os.getpid())):
            return "host_network_protected"
    except FileNotFoundError:
        return "process_not_found"
    except OSError:
        return "isolate_denied"
    applied: list[list[str]] = []
    try:
        # Se inserta en posicion 1; el orden de la lista deja las excepciones de loopback por encima del DROP
        for rule in reversed(_iso_rules()):
            res = _run_in_netns(pid, "iptables", ["-I", rule[0], "1", *rule[1:]])
            if res.returncode != 0:
                raise RuntimeError(res.stderr.strip()[:120])
            applied.append(rule)
    except Exception:
        for rule in applied:
            try:
                _run_in_netns(pid, "iptables", ["-D", *rule])
            except Exception:
                pass
        return "isolate_failed"
    if shutil.which("ip6tables"):
        for rule in reversed(_iso_rules()):
            try:
                _run_in_netns(pid, "ip6tables", ["-I", rule[0], "1", *rule[1:]])
            except Exception:
                pass
    with _iso_lock:
        _isolated_ns[pid] = target
    return "isolated"


def unisolate_network(pid: int) -> str:
    """Deshace el aislamiento de red aplicado por isolate_network."""
    if not _is_safe_target(pid):
        return "protected_pid"
    if shutil.which("nsenter") is None or shutil.which("iptables") is None:
        return "isolate_unavailable"
    with _iso_lock:
        ns_link = _isolated_ns.get(pid, "")
    try:
        target = _netns_id(pid)
    except OSError:
        target = ""
    if ns_link and target != ns_link:
        target = ""  # el PID original murio y ahora es otro proceso: se busca por su red
    if not target:
        pid = _find_pid_in_netns(ns_link) if ns_link else 0
        if not pid:
            return "process_not_found"
        target = ns_link
    try:
        if target in (_netns_id(1), _netns_id(os.getpid())):
            return "host_network_protected"
    except OSError:
        return "isolate_denied"
    for tool in ("iptables", "ip6tables"):
        if tool == "ip6tables" and not shutil.which("ip6tables"):
            continue
        for rule in _iso_rules():
            try:
                _run_in_netns(pid, tool, ["-D", *rule])
            except Exception:
                pass
    with _iso_lock:
        for k in [k for k, v in _isolated_ns.items() if v == target]:
            _isolated_ns.pop(k, None)
    return "unisolated"


class ResponseController:
    """Coordina acciones automaticas (con cooldown) y manuales del operador."""

    def __init__(self, cooldown_seconds: int = 5):
        self.cooldown_seconds = cooldown_seconds
        self._lock = threading.Lock()
        self._last_actions: dict[tuple[str, int], float] = {}

    def _in_cooldown(self, rule: str, pid: int) -> bool:
        now_ts = time.monotonic()
        key = (rule, pid)
        with self._lock:
            last = self._last_actions.get(key)
            if last is not None and (now_ts - last) < self.cooldown_seconds:
                return True
            self._last_actions[key] = now_ts
            if len(self._last_actions) > 1024:
                self._last_actions.clear()
            return False

    def execute(self, action_name: str, pid: int, simulated: bool = False, rule: str = "", enforce_cooldown: bool = False, expected_start: str = "") -> str:
        """Ejecuta kill, kill_tree, pause, resume u observe con validaciones de seguridad."""
        if action_name in ("observe", "", None):
            return "observed"
        if enforce_cooldown and self._in_cooldown(rule, pid):
            return "cooldown_skipped"

        if simulated:
            mapping = {
                "kill": "simulated_killed",
                "kill_tree": "simulated_tree_killed",
                "pause": "simulated_paused",
                "resume": "simulated_resumed",
                "isolate": "simulated_isolated",
                "unisolate": "simulated_unisolated",
            }
            return mapping.get(action_name, "observed")

        signal_actions = {
            "kill": kill_process,
            "kill_tree": kill_process_tree,
            "pause": pause_process,
            "resume": resume_process,
        }
        if action_name in signal_actions:
            try:
                return signal_actions[action_name](pid, expected_start)
            except PidReused:
                return "pid_reused"
        if action_name == "isolate":
            if expected_start:
                current = proc_identity(pid)
                if current != expected_start:
                    return "pid_reused" if current else "process_not_found"
            return isolate_network(pid)
        if action_name == "unisolate":
            return unisolate_network(pid)
        return "observed"
