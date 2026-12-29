"""Compatibilidad v0.3 + acceso al motor de sensores."""
import signal
import time

from .engine import GuardEngine


def mode_patch(args) -> dict:
    """Parche de settings segun los flags de ejecucion. Antes `--dry-run`
    se ignoraba silenciosamente en el comando `run` (siempre caia en
    "observe"); ahora `dry-run` -> modo "dryrun" como en `_configure_engine`."""
    if getattr(args, "dry_run", False):
        mode = "dryrun"
    elif getattr(args, "enforce", False):
        mode = "enforce"
    elif getattr(args, "learning", False):
        mode = "learning"
    else:
        mode = "observe"
    return {
        "mode": mode,
        "include_host": bool(getattr(args, "include_host", False)),
        "any_shell": bool(getattr(args, "any_shell", False)),
        "kernel_enforce": bool(getattr(args, "kernel_enforce", False)),
    }


def run(args, ai_queue=None):
    """Ejecuta el bucle principal del sensor en terminal (compatible con v0.3)."""
    mode = getattr(args, "mode", "auto")
    engine = GuardEngine(
        policy_path=getattr(args, "policy", None),
        db_path=getattr(args, "db", "ebpf_guard.db"),
        log_path=getattr(args, "log", "alerts.jsonl"),
        console_alerts=True,
    )
    engine.policy.update_settings(mode_patch(args))
    status = engine.start_backend(mode=mode)

    print(
        f"[+] ebpf-guard activo | sensor={status['backend']} | modo={status['mode'].upper()} "
        f"| include_host={status['include_host']} | Ctrl+C para salir"
    )
    if status["backend_error"]:
        print(f"[!] {status['backend_error']}")

    stop_flag = False

    def _sig(_signum, _frame):
        nonlocal stop_flag
        stop_flag = True

    signal.signal(signal.SIGINT, _sig)
    signal.signal(signal.SIGTERM, _sig)

    try:
        while not stop_flag:
            time.sleep(0.4)
    except KeyboardInterrupt:
        pass
    finally:
        engine.stop()
        print("\n[+] Saliendo.")
