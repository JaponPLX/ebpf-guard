"""Monitor real de procesos, archivos abiertos y conexiones en espacio de usuario (psutil + /proc)."""
import os
import threading
import time
import uuid
from typing import Callable

import psutil

from ..enrichment import proc_identity
from ..logger import now

_SENSITIVE_FRAGMENTS = (
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/ld.so.preload",
    "/root/.ssh",
    "/.ssh/id_",
    "/var/run/docker.sock",
    "containerd.sock",
    "kubernetes.io/serviceaccount",
)


# Extensiones y notas de rescate conocidas (deben coincidir con la regla ransomware_artifacts)
RANSOM_FRAGMENTS = (
    ".lockbit", ".wncry", ".WNCRY", ".wnry", ".ryk", ".akira", ".locky",
    "README_TO_DECRYPT", "HOW_TO_DECRYPT", "DECRYPT_INSTRUCTIONS", "HOW_TO_RECOVER_FILES",
)


class ProcMonSensor:
    """Observa procesos nuevos, binarios fileless/(deleted), sockets TCP y archivos sensibles."""

    def __init__(self, on_event: Callable[[dict], None], interval: float = 0.75):
        self.on_event = on_event
        self.interval = interval
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._seen_procs: set[tuple[int, float]] = set()
        self._seen_conns: set[tuple[int, str, int]] = set()
        self._seen_privesc: set[tuple[int, float]] = set()
        self._seen_files: set[tuple[int, str]] = set()
        self._my_pid = os.getpid()

    def _snapshot_proc(self, proc: psutil.Process, emit: bool) -> None:
        try:
            pid = proc.pid
            if pid == self._my_pid or pid <= 1:
                return
            ctime = proc.create_time()
            start = proc_identity(pid)
            key = (pid, ctime)
            name = proc.name()
            ppid = proc.ppid()
            uids = proc.uids()
            ruid, euid = int(uids.real), int(uids.effective)

            try:
                pcomm = psutil.Process(ppid).name() if ppid > 0 else ""
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pcomm = ""

            try:
                cmdline = proc.cmdline()
                args = " ".join(cmdline)[:240]
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                cmdline = []
                args = ""

            try:
                exe = proc.exe() or (cmdline[0] if cmdline else name)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                exe = cmdline[0] if cmdline else name

            if key not in self._seen_procs:
                self._seen_procs.add(key)
                if emit:
                    is_memfd = "memfd:" in exe
                    sensor_name = "memfd" if is_memfd else "execve"
                    self.on_event({
                        "event_id": uuid.uuid4().hex[:12],
                        "ts": now(),
                        "source": "procmon",
                        "sensor": sensor_name,
                        "pid": pid,
                        "proc_start": start,
                        "ppid": ppid,
                        "uid": ruid,
                        "euid": euid,
                        "comm": name,
                        "pcomm": pcomm,
                        "fname": exe,
                        "args": args,
                        "fileless": is_memfd,
                        "deleted": exe.endswith(" (deleted)") and not is_memfd,
                        "simulated": False,
                    })

            if ruid != 0 and euid == 0 and key not in self._seen_privesc:
                self._seen_privesc.add(key)
                if emit:
                    self.on_event({
                        "event_id": uuid.uuid4().hex[:12],
                        "ts": now(),
                        "source": "procmon",
                        "sensor": "priv_esc",
                        "exe": exe,
                        "pid": pid,
                        "proc_start": start,
                        "ppid": ppid,
                        "uid": ruid,
                        "euid": euid,
                        "old_uid": ruid,
                        "new_uid": euid,
                        "comm": name,
                        "pcomm": pcomm,
                        "fname": exe,
                        "args": args,
                        "simulated": False,
                    })

            if emit:
                try:
                    for f in proc.open_files():
                        fpath = f.path
                        if any(frag in fpath for frag in _SENSITIVE_FRAGMENTS + RANSOM_FRAGMENTS):
                            fkey = (pid, fpath)
                            if fkey not in self._seen_files:
                                self._seen_files.add(fkey)
                                self.on_event({
                                    "event_id": uuid.uuid4().hex[:12],
                                    "ts": now(),
                                    "source": "procmon",
                                    "sensor": "openat",
                                    "pid": pid,
                                    "proc_start": start,
                                    "ppid": ppid,
                                    "uid": ruid,
                                    "euid": euid,
                                    "comm": name,
                                    "pcomm": pcomm,
                                    "fname": fpath,
                                    "args": args,
                                    "simulated": False,
                                })
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass

            try:
                conns = proc.net_connections(kind="tcp")
            except (psutil.NoSuchProcess, psutil.AccessDenied, AttributeError):
                conns = []

            for c in conns:
                if not c.raddr:
                    continue
                rip = c.raddr.ip
                rport = int(c.raddr.port)
                ckey = (pid, rip, rport)
                if ckey not in self._seen_conns:
                    self._seen_conns.add(ckey)
                    if emit:
                        self.on_event({
                            "event_id": uuid.uuid4().hex[:12],
                            "ts": now(),
                            "source": "procmon",
                            "sensor": "connect",
                            "pid": pid,
                            "proc_start": start,
                            "ppid": ppid,
                            "uid": ruid,
                            "euid": euid,
                            "comm": name,
                            "pcomm": pcomm,
                            "fname": f"{rip}:{rport}",
                            "dst_ip": rip,
                            "dst_port": rport,
                            "args": args,
                            "simulated": False,
                        })
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return

    def _scan_once(self, emit: bool) -> None:
        for proc in psutil.process_iter():
            if self._stop.is_set():
                break
            self._snapshot_proc(proc, emit=emit)
        if len(self._seen_procs) > 6000:
            live_pids = set(psutil.pids())
            self._seen_procs = {k for k in self._seen_procs if k[0] in live_pids}
            self._seen_conns = {k for k in self._seen_conns if k[0] in live_pids}
            self._seen_files = {k for k in self._seen_files if k[0] in live_pids}
            self._seen_privesc = {k for k in self._seen_privesc if k[0] in live_pids}

    def start(self) -> None:
        self._stop.clear()
        self._scan_once(emit=False)

        def loop() -> None:
            while not self._stop.is_set():
                time.sleep(self.interval)
                if self._stop.is_set():
                    break
                self._scan_once(emit=True)

        self._thread = threading.Thread(target=loop, daemon=True, name="ebpf-guard-procmon")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)
