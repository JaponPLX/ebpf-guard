#!/usr/bin/env python3
"""Prueba de resistencia de ebpf-guard: genera actividad continua y mide memoria, eventos perdidos y retraso.

    sudo python3 scripts/stress.py --minutes 60          # eBPF real
    python3 scripts/stress.py --minutes 1 --mode procmon # sin root

Usa una politica y una base de datos temporales en modo observar: no cierra ningun programa.
Termina con codigo 1 si algo sale mal.
"""
import argparse
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import psutil  # noqa: E402

from ebpf_guard.engine import GuardEngine  # noqa: E402


def load(stop: threading.Event, tmp: str, n: int) -> None:
    """Trabajo variado de un servidor muy ocupado (unos cientos de eventos distintos por segundo)."""
    path, port = f"{tmp}/w{n}", 0
    while not stop.is_set():
        subprocess.run(["/bin/true", "a", "b"])
        for _ in range(20):
            port = port % 60000 + 1
            with socket.socket(socket.AF_INET) as s:
                s.settimeout(0.05)
                s.connect_ex(("127.0.0.1", port))
            with open(path + ".tmp", "w") as f:
                f.write("x")
            os.rename(path + ".tmp", path)
        time.sleep(0.02)


def flood(stop: threading.Event) -> None:
    """Un proceso que repite lo mismo sin parar, como haria quien quiere tapar otro ataque."""
    while not stop.is_set():
        try:
            open("/etc/shadow").close()
        except OSError:
            pass


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--minutes", type=float, default=1)
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--mode", choices=["ebpf", "procmon"], default="ebpf")
    args = ap.parse_args()
    me = psutil.Process()
    with tempfile.TemporaryDirectory(prefix="ebpf_guard_stress_") as tmp:
        eng = GuardEngine(policy_path=f"{tmp}/p.yaml", db_path=f"{tmp}/g.db", log_path=f"{tmp}/a.jsonl")
        eng.policy.update_settings({"mode": "observe", "include_host": True, "relax_user_session": False,
                                    "ai": {"enabled": False}, "fim": {"enabled": False}})
        st = eng.start_backend(args.mode)
        if st["backend"] != args.mode:
            print(f"[-] No se pudo usar {args.mode}: {st['backend_error']}")
            return 1
        # La carga va en procesos aparte: el sensor ignora lo que hace el propio ebpf-guard.
        code = f"import sys,threading;sys.path.insert(0,{str(Path(__file__).parent)!r});import stress;n=int(sys.argv[1]);stress.load(threading.Event(),{tmp!r},n) if n else stress.flood(threading.Event())"
        workers = [subprocess.Popen([sys.executable, "-c", code, str(i)]) for i in range(args.workers + 1)]
        end = time.monotonic() + args.minutes * 60
        step = max(5.0, args.minutes * 60 / 20)
        delays, memory = [], []
        try:
            while time.monotonic() < end:
                time.sleep(min(step, max(0.1, end - time.monotonic())))
                t0 = time.monotonic()
                probe = subprocess.Popen(["/bin/sleep", "1.5"])
                while time.monotonic() - t0 < 20:
                    if any(e["pid"] == probe.pid for e in eng.storage.list_events(limit=2000, sensor="execve")):
                        break
                    time.sleep(0.02)
                delays.append(time.monotonic() - t0)
                probe.wait()
                memory.append(me.memory_info().rss / 1e6)
                ks = eng.get_status()["kernel_stats"]
                print(f"mem={memory[-1]:.0f} MB  retraso={delays[-1]:.2f} s  eventos={ks['events_emitted']}  "
                      f"perdidos={ks.get('events_lost', 0)}  cpu={me.cpu_percent():.0f}%", flush=True)
        finally:
            for w in workers:
                w.kill()
                w.wait()
        ks = eng.get_status()["kernel_stats"]
        error = getattr(eng._active_sensor, "error", "")
        eng.stop()
    half = len(memory) // 2
    growth = memory[-1] - memory[half] if memory else 0
    lost = ks.get("events_lost", 0)
    problems = []
    if error:
        problems.append(f"el sensor fallo: {error}")
    if delays and max(delays) > 10:
        problems.append(f"retraso maximo de {max(delays):.1f} s")
    if growth > 50:
        problems.append(f"la memoria crecio {growth:.0f} MB en la segunda mitad")
    if lost > ks["events_emitted"] * 0.01:
        problems.append(f"se perdieron {lost} eventos")
    print("[-] " + "; ".join(problems) if problems else "[+] Prueba superada")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
