"""Sensores eBPF reales via BCC: execve, openat, connect, setuid, ptrace, memfd_create y kill en kernel."""
import ctypes as ct
import ipaddress
import os
import socket
import struct
import threading
import uuid
from typing import Callable, Iterable

from ..logger import now

BPF_PROGRAM_TEMPLATE = r"""
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/in.h>

#define EV_EXECVE   1
#define EV_OPENAT   2
#define EV_CONNECT  3
#define EV_PRIVESC  4
#define EV_PTRACE   5
#define EV_MEMFD    6

__KERNEL_ENFORCE_DEFINE__

struct comm_key_t {
    char name[16];
};

struct event_t {
    u32 kind;
    u32 pid;
    u32 ppid;
    u32 uid;
    u32 euid;
    u32 dst_ip;
    u16 dst_port;
    u16 family;
    s32 flags;
    u32 old_uid;
    u32 new_uid;
    u32 target_pid;
    u32 kernel_action;
    char comm[16];
    char pcomm[16];
    char fname[160];
};

BPF_PERF_OUTPUT(events);
BPF_HASH(watched_parents, struct comm_key_t, u8, 64);
BPF_HASH(blocked_shells, struct comm_key_t, u8, 32);
BPF_ARRAY(enforce_cfg, u64, 4);  // 0: kernel_enforce, 1: events_emitted, 2: kernel_kills

static __always_inline void fill_common(struct event_t *ev, u32 kind) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    u64 uid_gid = bpf_get_current_uid_gid();
    ev->kind = kind;
    ev->pid = bpf_get_current_pid_tgid() >> 32;
    ev->uid = (u32)(uid_gid & 0xFFFFFFFF);
    ev->euid = ev->uid;
    ev->ppid = 0;
    bpf_probe_read_kernel(&ev->ppid, sizeof(ev->ppid), &task->real_parent->tgid);
    bpf_get_current_comm(&ev->comm, sizeof(ev->comm));
    bpf_probe_read_kernel(&ev->pcomm, sizeof(ev->pcomm), task->real_parent->comm);
}

static __always_inline void bump_stat(u32 idx) {
    u64 *val = enforce_cfg.lookup(&idx);
    if (val) {
        __sync_fetch_and_add(val, 1);
    }
}

static __always_inline int is_sensitive_prefix(const char *p) {
    if (p[0] != '/') return 0;
    if (p[1] == 'e' && p[2] == 't' && p[3] == 'c' && p[4] == '/') {
        if (p[5] == 's' && p[6] == 'h') return 1;
        if (p[5] == 'g' && p[6] == 's') return 1;
        if (p[5] == 's' && p[6] == 'u') return 1;
        if (p[5] == 'l' && p[6] == 'd') return 1;
    }
    if (p[1] == 'r' && p[2] == 'o' && p[3] == 'o' && p[4] == 't') return 1;
    if (p[1] == 'v' && p[2] == 'a' && p[3] == 'r' && p[4] == '/' && p[5] == 'r') return 1;
    if (p[1] == 'r' && p[2] == 'u' && p[3] == 'n' && p[4] == '/' && p[5] == 'c') return 1;
    if (p[1] == 'p' && p[2] == 'r' && p[3] == 'o' && p[4] == 'c' && p[5] == '/' && p[6] == 'k') return 1;
    return 0;
}

static __always_inline void extract_basename(const char *path, char out[16]) {
    int last_slash = -1;
    #pragma unroll
    for (int i = 0; i < 64; i++) {
        char c = path[i];
        if (c == '\0') break;
        if (c == '/') last_slash = i;
    }
    int start = last_slash + 1;
    #pragma unroll
    for (int j = 0; j < 15; j++) {
        int idx = start + j;
        if (idx >= 0 && idx < 159) {
            char c = path[idx];
            out[j] = c;
            if (c == '\0') break;
        }
    }
}

TRACEPOINT_PROBE(syscalls, sys_enter_execve) {
    struct event_t ev = {};
    fill_common(&ev, EV_EXECVE);
    bpf_probe_read_user_str(&ev.fname, sizeof(ev.fname), args->filename);

#ifdef EBPF_GUARD_KERNEL_ENFORCE
    u32 kidx = 0;
    u64 *enabled = enforce_cfg.lookup(&kidx);
    if (enabled && *enabled == 1) {
        struct comm_key_t pkey = {};
        __builtin_memcpy(pkey.name, ev.pcomm, sizeof(pkey.name));
        if (watched_parents.lookup(&pkey)) {
            struct comm_key_t bkey = {};
            extract_basename(ev.fname, bkey.name);
            if (blocked_shells.lookup(&bkey)) {
                bpf_send_signal(9);
                ev.kernel_action = 1;
                bump_stat(2);
            }
        }
    }
#endif

    bump_stat(1);
    events.perf_submit(args, &ev, sizeof(ev));
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_openat) {
    char path[160] = {};
    bpf_probe_read_user_str(&path, sizeof(path), args->filename);
    if (!is_sensitive_prefix(path)) {
        return 0;
    }
    struct event_t ev = {};
    fill_common(&ev, EV_OPENAT);
    ev.flags = (s32)args->flags;
    __builtin_memcpy(ev.fname, path, sizeof(ev.fname));
    bump_stat(1);
    events.perf_submit(args, &ev, sizeof(ev));
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_connect) {
    struct sockaddr sa = {};
    if (bpf_probe_read_user(&sa, sizeof(sa), args->uservaddr) != 0) {
        return 0;
    }
    if (sa.sa_family != AF_INET) {
        return 0;
    }
    struct sockaddr_in sin = {};
    if (bpf_probe_read_user(&sin, sizeof(sin), args->uservaddr) != 0) {
        return 0;
    }
    struct event_t ev = {};
    fill_common(&ev, EV_CONNECT);
    ev.family = AF_INET;
    ev.dst_ip = sin.sin_addr.s_addr;
    ev.dst_port = ntohs(sin.sin_port);
    bump_stat(1);
    events.perf_submit(args, &ev, sizeof(ev));
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_setuid) {
    u32 cur_uid = (u32)(bpf_get_current_uid_gid() & 0xFFFFFFFF);
    u32 target_uid = (u32)args->uid;
    if (cur_uid == 0 || target_uid != 0) {
        return 0;
    }
    struct event_t ev = {};
    fill_common(&ev, EV_PRIVESC);
    ev.old_uid = cur_uid;
    ev.new_uid = target_uid;
    bump_stat(1);
    events.perf_submit(args, &ev, sizeof(ev));
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_ptrace) {
    // 4 = PTRACE_POKETEXT, 5 = PTRACE_POKEDATA, 16 = PTRACE_ATTACH, 0x4206 = PTRACE_SEIZE
    long req = args->request;
    if (req != 4 && req != 5 && req != 16 && req != 0x4206) {
        return 0;
    }
    struct event_t ev = {};
    fill_common(&ev, EV_PTRACE);
    ev.flags = (s32)req;
    ev.target_pid = (u32)args->pid;
    bump_stat(1);
    events.perf_submit(args, &ev, sizeof(ev));
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_memfd_create) {
    struct event_t ev = {};
    fill_common(&ev, EV_MEMFD);
    bpf_probe_read_user_str(&ev.fname, sizeof(ev.fname), args->uname);
    ev.flags = (s32)args->flags;
    bump_stat(1);
    events.perf_submit(args, &ev, sizeof(ev));
    return 0;
}
"""


def get_bpf_source(kernel_enforce: bool = False) -> str:
    define = "#define EBPF_GUARD_KERNEL_ENFORCE 1" if kernel_enforce else ""
    return BPF_PROGRAM_TEMPLATE.replace("__KERNEL_ENFORCE_DEFINE__", define)


def _decode_cstr(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode(errors="replace")


def _ipv4_from_be(val: int) -> str:
    try:
        return str(ipaddress.IPv4Address(socket.ntohl(val)))
    except Exception:
        try:
            return socket.inet_ntoa(struct.pack("<I", val))
        except Exception:
            return ""


class _CommKey(ct.Structure):
    _fields_ = [("name", ct.c_char * 16)]


class EbpfSensor:
    """Sensor en kernel basado en BCC perf ring buffer con mapas de bloqueo."""

    def __init__(
        self,
        on_event: Callable[[dict], None],
        kernel_enforce: bool = False,
        shells: Iterable[str] = (),
        service_parents: Iterable[str] = (),
    ):
        self.on_event = on_event
        self.kernel_enforce = kernel_enforce
        self.shells = list(shells)
        self.service_parents = list(service_parents)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._bpf = None
        self.error: str = ""

    def _populate_maps(self) -> None:
        if not self._bpf:
            return
        cfg = self._bpf["enforce_cfg"]
        cfg[ct.c_uint32(0)] = ct.c_uint64(1 if self.kernel_enforce else 0)

        w_map = self._bpf["watched_parents"]
        for name in self.service_parents:
            k = _CommKey(name.encode("utf-8")[:15])
            w_map[k] = ct.c_uint8(1)

        s_map = self._bpf["blocked_shells"]
        for name in self.shells:
            k = _CommKey(name.encode("utf-8")[:15])
            s_map[k] = ct.c_uint8(1)

    def get_kernel_stats(self) -> dict:
        if not self._bpf:
            return {"events_emitted": 0, "kernel_kills": 0}
        try:
            cfg = self._bpf["enforce_cfg"]
            return {
                "events_emitted": int(cfg[ct.c_uint32(1)].value),
                "kernel_kills": int(cfg[ct.c_uint32(2)].value),
            }
        except Exception:
            return {"events_emitted": 0, "kernel_kills": 0}

    def start(self) -> None:
        from bcc import BPF

        self._stop.clear()
        src = get_bpf_source(self.kernel_enforce)
        self._bpf = BPF(text=src)
        self._populate_maps()
        my_pid = os.getpid()

        def handle(cpu, data, size) -> None:
            e = self._bpf["events"].event(data)
            if e.pid == my_pid:
                return
            kind_map = {1: "execve", 2: "openat", 3: "connect", 4: "priv_esc", 5: "ptrace", 6: "memfd"}
            sensor = kind_map.get(int(e.kind), "execve")
            dst_ip = _ipv4_from_be(int(e.dst_ip)) if sensor == "connect" else ""
            dst_port = int(e.dst_port) if sensor == "connect" else 0
            fname = _decode_cstr(e.fname)
            if sensor == "connect" and dst_ip:
                fname = f"{dst_ip}:{dst_port}"
            elif sensor == "priv_esc" and not fname:
                fname = f"setuid({e.old_uid}->{e.new_uid})"
            elif sensor == "ptrace":
                fname = f"ptrace(req={e.flags}, target_pid={e.target_pid})"
            elif sensor == "memfd":
                fname = f"memfd:{fname or 'anon'}"

            ev = {
                "event_id": uuid.uuid4().hex[:12],
                "ts": now(),
                "source": "ebpf",
                "sensor": sensor,
                "pid": int(e.pid),
                "ppid": int(e.ppid),
                "uid": int(e.uid),
                "euid": int(e.euid),
                "comm": _decode_cstr(e.comm),
                "pcomm": _decode_cstr(e.pcomm),
                "fname": fname,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "flags": int(e.flags),
                "old_uid": int(e.old_uid),
                "new_uid": int(e.new_uid),
                "target_pid": int(e.target_pid),
                "kernel_killed": bool(e.kernel_action == 1),
                "simulated": False,
            }
            self.on_event(ev)

        self._bpf["events"].open_perf_buffer(handle, page_cnt=64)

        def poll_loop() -> None:
            while not self._stop.is_set():
                try:
                    self._bpf.perf_buffer_poll(timeout=250)
                except Exception as exc:
                    self.error = str(exc)
                    break

        self._thread = threading.Thread(target=poll_loop, daemon=True, name="ebpf-guard-bcc")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        self._bpf = None
