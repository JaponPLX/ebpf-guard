"""Sensores eBPF reales via BCC: execve, openat, connect, setuid, ptrace, memfd_create y kill en kernel."""
import ctypes as ct
import ipaddress
import os
import re
import socket
import struct
import threading
import uuid
from collections import OrderedDict
from typing import Callable, Iterable

from ..enrichment import normalize_ip, proc_identity
from ..logger import now

BPF_PROGRAM_TEMPLATE = r"""
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/fcntl.h>
#include <linux/nsproxy.h>
#include <linux/pid_namespace.h>
#include <linux/mm_types.h>
#include <linux/fs.h>
#include <linux/dcache.h>

#define EV_EXECVE   1
#define EV_OPENAT   2
#define EV_CONNECT  3
#define EV_PRIVESC  4
#define EV_PTRACE   5
#define EV_MEMFD    6
#define EV_MEMEXEC  7
#define EV_FILES    8

__KERNEL_ENFORCE_DEFINE__

#define ARG_SLOTS 8
#define ARG_LEN   128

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
    u32 via_fd;
    char comm[16];
    char pcomm[16];
    char fname[160];
    u8 dst_ip6[16];
    u8 argv[1024];   // ARG_SLOTS x ARG_LEN, cada argumento termina en NUL
};

BPF_PERF_OUTPUT(events);
// El evento no cabe en la pila de eBPF (512 bytes): se arma en memoria por CPU.
BPF_PERCPU_ARRAY(event_heap, struct event_t, 1);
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

static __always_inline struct event_t *new_event(u32 kind) {
    u32 zero = 0;
    struct event_t *ev = event_heap.lookup(&zero);
    if (!ev) return 0;
    __builtin_memset(ev, 0, offsetof(struct event_t, argv));
    #pragma unroll
    for (int i = 0; i < ARG_SLOTS; i++) {
        ev->argv[i * ARG_LEN] = 0;
    }
    fill_common(ev, kind);
    return ev;
}

static __always_inline void read_argv(struct event_t *ev, const char *const *argv) {
    #pragma unroll
    for (int i = 0; i < ARG_SLOTS; i++) {
        const char *ptr = 0;
        if (bpf_probe_read_user(&ptr, sizeof(ptr), &argv[i]) != 0 || !ptr) return;
        bpf_probe_read_user_str(&ev->argv[i * ARG_LEN], ARG_LEN, ptr);
    }
}

// Nivel 0 = espacio de PID inicial (host). Si la lectura falla se asume host, que es lo que no se mata.
static __always_inline int in_nested_pidns(void) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct nsproxy *nsp = 0;
    struct pid_namespace *pidns = 0;
    unsigned int level = 0;
    bpf_probe_read_kernel(&nsp, sizeof(nsp), &task->nsproxy);
    if (!nsp) return 0;
    bpf_probe_read_kernel(&pidns, sizeof(pidns), &nsp->pid_ns_for_children);
    if (!pidns) return 0;
    bpf_probe_read_kernel(&level, sizeof(level), &pidns->level);
    return level > 0;
}

static __always_inline void bump_stat(u32 idx) {
    u64 *val = enforce_cfg.lookup(&idx);
    if (val) {
        __sync_fetch_and_add(val, 1);
    }
}

// Repetir lo mismo miles de veces (abrir un archivo, conectar a un sitio) saturaria el sensor y taparia
// otro ataque: lo identico, del mismo proceso y en el mismo segundo, se envia una sola vez.
#define REPEAT_NS 1000000000ULL
struct repeat_key_t { u32 kind; u32 tgid; u32 dst_ip; u32 port; char comm[16]; u8 dst_ip6[16]; char fname[160]; };
BPF_TABLE("lru_hash", struct repeat_key_t, u64, recent_events, 8192);
BPF_PERCPU_ARRAY(repeat_heap, struct repeat_key_t, 1);

static __always_inline int is_repeat(struct event_t *ev) {
    u32 zero = 0;
    struct repeat_key_t *key = repeat_heap.lookup(&zero);
    if (!key) return 0;
    key->kind = ev->kind;
    key->tgid = ev->pid;
    key->dst_ip = ev->dst_ip;
    key->port = ev->dst_port;
    __builtin_memcpy(key->comm, ev->comm, sizeof(key->comm));
    __builtin_memcpy(key->dst_ip6, ev->dst_ip6, sizeof(key->dst_ip6));
    bpf_probe_read_kernel(key->fname, sizeof(key->fname), ev->fname);
    u64 t = bpf_ktime_get_ns();
    u64 *last = recent_events.lookup(key);
    if (last && t - *last < REPEAT_NS) return 1;
    recent_events.update(key, &t);
    return 0;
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

static __always_inline int has_ssh_dir(const char *p) {
    #pragma unroll
    for (int i = 0; i < 64; i++) {
        if (p[i] == '\0') return 0;
        if (p[i] == '/' && p[i + 1] == '.' && p[i + 2] == 's' && p[i + 3] == 's' && p[i + 4] == 'h' && p[i + 5] == '/') return 1;
    }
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

static __always_inline void enforce_exec(struct event_t *ev) {
#ifdef EBPF_GUARD_KERNEL_ENFORCE
    u32 kidx = 0;
    u64 *enabled = enforce_cfg.lookup(&kidx);
    if (!enabled || *enabled != 1) return;
#ifndef EBPF_GUARD_ENFORCE_HOST
    if (!in_nested_pidns()) return;
#endif
    struct comm_key_t pkey = {};
    __builtin_memcpy(pkey.name, ev->pcomm, sizeof(pkey.name));
    if (!watched_parents.lookup(&pkey)) return;
    struct comm_key_t bkey = {};
    extract_basename(ev->fname, bkey.name);
    if (blocked_shells.lookup(&bkey)) {
        bpf_send_signal(9);
        ev->kernel_action = 1;
        bump_stat(2);
    }
#endif
}

TRACEPOINT_PROBE(syscalls, sys_enter_execve) {
    struct event_t *ev = new_event(EV_EXECVE);
    if (!ev) return 0;
    bpf_probe_read_user_str(&ev->fname, sizeof(ev->fname), args->filename);
    read_argv(ev, (const char *const *)args->argv);
    enforce_exec(ev);
    bump_stat(1);
    events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_execveat) {
    struct event_t *ev = new_event(EV_EXECVE);
    if (!ev) return 0;
    bpf_probe_read_user_str(&ev->fname, sizeof(ev->fname), args->filename);
    read_argv(ev, (const char *const *)args->argv);
    ev->via_fd = ev->fname[0] == '\0';   // execveat(fd, "", ..., AT_EMPTY_PATH) = fexecve
    enforce_exec(ev);
    bump_stat(1);
    events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}

// Se dispara cuando el exec ya tuvo exito: el nombre del ejecutable real delata a los que viven en
// memoria, sea cual sea la via (execve de /proc/self/fd/N, execveat, fexecve) y aunque duren un instante.
TRACEPOINT_PROBE(sched, sched_process_exec) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct mm_struct *mm = 0;
    struct file *exe = 0;
    struct dentry *dentry = 0;
    const unsigned char *name = 0;
    char buf[8] = {};
    bpf_probe_read_kernel(&mm, sizeof(mm), &task->mm);
    if (!mm) return 0;
    bpf_probe_read_kernel(&exe, sizeof(exe), (void *)&mm->exe_file);
    if (!exe) return 0;
    bpf_probe_read_kernel(&dentry, sizeof(dentry), (void *)&exe->f_path.dentry);
    if (!dentry) return 0;
    bpf_probe_read_kernel(&name, sizeof(name), (void *)&dentry->d_name.name);
    if (!name) return 0;
    bpf_probe_read_kernel_str(&buf, sizeof(buf), name);
    if (buf[0] != 'm' || buf[1] != 'e' || buf[2] != 'm' || buf[3] != 'f' || buf[4] != 'd' || buf[5] != ':') return 0;
    struct event_t *ev = new_event(EV_MEMEXEC);
    if (!ev) return 0;
    bpf_probe_read_kernel_str(&ev->fname, sizeof(ev->fname), name);
    bump_stat(1);
    events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}

// runc abre /proc/kcore y similares con O_PATH (no permite leer) para taparlos en CADA contenedor que
// arranca. Solo se perdona en /proc: en otras rutas ese descriptor se podria reabrir para leer.
static __always_inline int is_masking_open(const char *p, u64 flags) {
    return (flags & O_PATH) && p[1] == 'p' && p[2] == 'r' && p[3] == 'o' && p[4] == 'c' && p[5] == '/';
}

static __always_inline struct event_t *open_event(const char *user_path, u64 flags) {
    struct event_t *ev = new_event(EV_OPENAT);
    if (!ev) return 0;
    bpf_probe_read_user_str(&ev->fname, sizeof(ev->fname), user_path);
    if (!is_sensitive_prefix(ev->fname) && !has_ssh_dir(ev->fname)) return 0;
    if (is_masking_open(ev->fname, flags)) return 0;
    if (is_repeat(ev)) return 0;
    ev->flags = (s32)flags;
    bump_stat(1);
    return ev;
}

// --- Cambios masivos de archivos (ransomware) ---
// Se cuenta por proceso cuantos archivos sustituye por "nombre.otra_extension" en 10 s, ya sea
// renombrando o creando la copia y borrando el original. Se comparan nombres sin carpeta.
#define PATH_MAX_SCAN 384
#define FILES_WINDOW_NS 10000000000ULL
#define FILES_REPLACED_LIMIT 20
#define FILES_MASS_LIMIT 500

struct file_ops_t { u64 start; u32 replaced; u32 mass; };
struct created_key_t { u64 hash; u32 tgid; u32 pad; };
struct path_buf_t { u64 full; u64 stem; char path[PATH_MAX_SCAN]; };
struct path_hash_t { u64 full; u64 stem; };
BPF_TABLE("lru_hash", u32, struct file_ops_t, file_ops, 4096);
BPF_TABLE("lru_hash", struct created_key_t, u8, created_files, 32768);
BPF_PERCPU_ARRAY(path_heap, struct path_buf_t, 1);

// full: huella del nombre; stem: huella sin la ultima extension (0 si no tiene).
static __always_inline int hash_name(const char *user_path, struct path_hash_t *out) {
    u32 zero = 0;
    struct path_buf_t *buf = path_heap.lookup(&zero);
    if (!buf) return 0;
    if (bpf_probe_read_user_str(&buf->path, sizeof(buf->path), user_path) <= 0) return 0;
    // El calculo vive en el mapa, no en registros: asi cada vuelta deja el mismo estado y el
    // verificador del kernel no tiene que explorar todas las combinaciones.
    buf->full = 5381;
    buf->stem = 0;
    for (int i = 0; i < PATH_MAX_SCAN; i++) {
        char c = buf->path[i];
        if (c == '\0') break;
        if (c == '/') {
            buf->full = 5381;
            buf->stem = 0;
            continue;
        }
        if (c == '.' && buf->full != 5381) buf->stem = buf->full;
        buf->full = buf->full * 33 + (u8)c;
    }
    out->full = buf->full;
    out->stem = buf->stem;
    return out->full != 5381;
}

static __always_inline void count_files(void *ctx, const char *user_path, int replaced, int mass) {
    u32 tgid = bpf_get_current_pid_tgid() >> 32;
    u64 t = bpf_ktime_get_ns();
    struct file_ops_t fresh = {.start = t};
    struct file_ops_t *ops = file_ops.lookup_or_try_init(&tgid, &fresh);
    if (!ops) return;
    if (t - ops->start > FILES_WINDOW_NS) {
        ops->start = t;
        ops->replaced = 0;
        ops->mass = 0;
    }
    ops->mass += mass;
    if (replaced > 0) ops->replaced++;
    if (replaced < 0 && ops->replaced > 0) ops->replaced--;
    int hit_replaced = replaced > 0 && ops->replaced == FILES_REPLACED_LIMIT;
    int hit_mass = mass && ops->mass == FILES_MASS_LIMIT;
    if (!hit_replaced && !hit_mass) return;
    struct event_t *ev = new_event(EV_FILES);
    if (!ev) return;
    bpf_probe_read_user_str(&ev->fname, sizeof(ev->fname), user_path);
    ev->old_uid = hit_replaced;
    ev->flags = hit_replaced ? ops->replaced : ops->mass;
    bump_stat(1);
    events.perf_submit(ctx, ev, sizeof(*ev));
}

static __always_inline void on_rename(void *ctx, const char *oldp, const char *newp) {
    struct path_hash_t a = {}, b = {};
    int replaced = 0;
    if (hash_name(oldp, &a) && hash_name(newp, &b)) {
        if (b.stem && b.stem == a.full) replaced = 1;         // doc.pdf -> doc.pdf.xyz
        else if (a.stem && a.stem == b.full) replaced = -1;   // doc.pdf.tmp -> doc.pdf: guardado normal
    }
    count_files(ctx, newp, replaced, 1);
}

static __always_inline void on_unlink(void *ctx, const char *path) {
    struct path_hash_t a = {};
    int replaced = 0;
    if (hash_name(path, &a)) {
        struct created_key_t key = {.hash = a.full, .tgid = bpf_get_current_pid_tgid() >> 32};
        if (created_files.lookup(&key)) {
            created_files.delete(&key);
            replaced = 1;
        }
    }
    count_files(ctx, path, replaced, 1);
}

static __always_inline void on_create(const char *path, int flags) {
    if (!(flags & O_CREAT)) return;
    struct path_hash_t a = {};
    if (!hash_name(path, &a) || !a.stem) return;
    struct created_key_t key = {.hash = a.stem, .tgid = bpf_get_current_pid_tgid() >> 32};
    u8 one = 1;
    created_files.update(&key, &one);
}

#ifdef EBPF_GUARD_HAS_RENAME
TRACEPOINT_PROBE(syscalls, sys_enter_rename) { on_rename(args, args->oldname, args->newname); return 0; }
#endif
#ifdef EBPF_GUARD_HAS_RENAMEAT
TRACEPOINT_PROBE(syscalls, sys_enter_renameat) { on_rename(args, args->oldname, args->newname); return 0; }
#endif
TRACEPOINT_PROBE(syscalls, sys_enter_renameat2) { on_rename(args, args->oldname, args->newname); return 0; }
#ifdef EBPF_GUARD_HAS_UNLINK
TRACEPOINT_PROBE(syscalls, sys_enter_unlink) { on_unlink(args, args->pathname); return 0; }
#endif
TRACEPOINT_PROBE(syscalls, sys_enter_unlinkat) { on_unlink(args, args->pathname); return 0; }

TRACEPOINT_PROBE(syscalls, sys_enter_openat) {
    on_create(args->filename, args->flags);
    struct event_t *ev = open_event(args->filename, args->flags);
    if (!ev) return 0;
    events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}

#ifdef EBPF_GUARD_HAS_OPENAT2
TRACEPOINT_PROBE(syscalls, sys_enter_openat2) {
    u64 flags = 0;
    bpf_probe_read_user(&flags, sizeof(flags), args->how);   // open_how.flags es el primer campo
    on_create(args->filename, flags);
    struct event_t *ev = open_event(args->filename, flags);
    if (!ev) return 0;
    events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}
#endif

#ifdef EBPF_GUARD_HAS_OPEN
TRACEPOINT_PROBE(syscalls, sys_enter_open) {
    on_create(args->filename, args->flags);
    struct event_t *ev = open_event(args->filename, args->flags);
    if (!ev) return 0;
    events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}
#endif

TRACEPOINT_PROBE(syscalls, sys_enter_connect) {
    u16 family = 0;
    if (bpf_probe_read_user(&family, sizeof(family), args->uservaddr) != 0) return 0;
    if (family != AF_INET && family != AF_INET6) return 0;
    struct event_t *ev = new_event(EV_CONNECT);
    if (!ev) return 0;
    ev->family = family;
    if (family == AF_INET) {
        struct sockaddr_in sin = {};
        if (bpf_probe_read_user(&sin, sizeof(sin), args->uservaddr) != 0) return 0;
        ev->dst_ip = sin.sin_addr.s_addr;
        ev->dst_port = ntohs(sin.sin_port);
    } else {
        struct sockaddr_in6 sin6 = {};
        if (bpf_probe_read_user(&sin6, sizeof(sin6), args->uservaddr) != 0) return 0;
        __builtin_memcpy(ev->dst_ip6, &sin6.sin6_addr, sizeof(ev->dst_ip6));
        ev->dst_port = ntohs(sin6.sin6_port);
    }
    if (is_repeat(ev)) return 0;
    bump_stat(1);
    events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}

static __always_inline struct event_t *privesc_event(u32 wanted_uid) {
    u32 cur_uid = (u32)(bpf_get_current_uid_gid() & 0xFFFFFFFF);
    if (cur_uid == 0 || wanted_uid != 0) return 0;
    struct event_t *ev = new_event(EV_PRIVESC);
    if (!ev) return 0;
    ev->old_uid = cur_uid;
    ev->new_uid = 0;
    bump_stat(1);
    return ev;
}

TRACEPOINT_PROBE(syscalls, sys_enter_setuid) {
    struct event_t *ev = privesc_event((u32)args->uid);
    if (!ev) return 0;
    events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_setreuid) {
    struct event_t *ev = privesc_event((u32)args->euid);
    if (!ev) return 0;
    events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_setresuid) {
    struct event_t *ev = privesc_event((u32)args->euid);
    if (!ev) return 0;
    events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_ptrace) {
    // 4 = PTRACE_POKETEXT, 5 = PTRACE_POKEDATA, 16 = PTRACE_ATTACH, 0x4206 = PTRACE_SEIZE
    long req = args->request;
    if (req != 4 && req != 5 && req != 16 && req != 0x4206) {
        return 0;
    }
    struct event_t *ev = new_event(EV_PTRACE);
    if (!ev) return 0;
    ev->flags = (s32)req;
    ev->target_pid = (u32)args->pid;
    bump_stat(1);
    events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_memfd_create) {
    struct event_t *ev = new_event(EV_MEMFD);
    if (!ev) return 0;
    bpf_probe_read_user_str(&ev->fname, sizeof(ev->fname), args->uname);
    ev->flags = (s32)args->flags;
    bump_stat(1);
    events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}
"""


# Las cabeceras de los kernels recientes incrustan estructuras con nombre y se compilan con esta opcion;
# las versiones de BCC anteriores (Ubuntu, Debian) no la activan y el sensor no compilaba.
BPF_CFLAGS = ["-fms-extensions", "-Wno-microsoft-anon-tag"]


def get_bpf_source(kernel_enforce: bool = False, enforce_host: bool = False, optional: Iterable[str] = ()) -> str:
    """Codigo C del sensor. `optional`: syscalls que no existen en todos los kernels (openat2, open)."""
    defines = [f"#define EBPF_GUARD_HAS_{name.upper()} 1" for name in optional]
    if kernel_enforce:
        defines.append("#define EBPF_GUARD_KERNEL_ENFORCE 1")
        if enforce_host:
            defines.append("#define EBPF_GUARD_ENFORCE_HOST 1")
    return BPF_PROGRAM_TEMPLATE.replace("__KERNEL_ENFORCE_DEFINE__", "\n".join(defines))


def decode_argv(raw: bytes, slot: int = 128, limit: int = 1000) -> str:
    """Une los argumentos guardados en huecos fijos; el primer hueco vacio marca el final."""
    out = []
    for i in range(0, len(raw), slot):
        arg = _decode_cstr(raw[i:i + slot])
        if not arg:
            break
        out.append(arg)
    return " ".join(out)[:limit]


def _ipv6_text(raw: bytes) -> str:
    return normalize_ip(str(ipaddress.IPv6Address(raw)))


def _proc_exe(pid: int) -> str:
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return ""


_FD_PATH_RE = re.compile(r"^(/proc/(self|\d+)/fd|/dev/fd)/\d+$")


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
        enforce_host: bool = False,
        shells: Iterable[str] = (),
        service_parents: Iterable[str] = (),
    ):
        self.on_event = on_event
        self.kernel_enforce = kernel_enforce
        self.enforce_host = enforce_host
        self.lost_events = 0
        self.shells = list(shells)
        self.service_parents = list(service_parents)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._bpf = None
        self.error: str = ""

    def _populate_maps(self) -> None:
        if self._bpf is None:  # no usar "not": BPF tiene __len__ y vale 0 hasta abrir la primera tabla
            return
        cfg = self._bpf["enforce_cfg"]
        cfg[ct.c_uint32(0)] = ct.c_uint64(1 if self.kernel_enforce else 0)

        w_map = self._bpf["watched_parents"]
        # El kernel compara nombres exactos; Node moderno llama "node-MainThread" a su hilo principal.
        extra = ["node-MainThread"] if "node" in self.service_parents else []
        for name in [*self.service_parents, *extra][:64]:
            k = _CommKey(name.encode("utf-8")[:15])
            w_map[k] = ct.c_uint8(1)

        s_map = self._bpf["blocked_shells"]
        for name in self.shells:
            k = _CommKey(name.encode("utf-8")[:15])
            s_map[k] = ct.c_uint8(1)

    def get_kernel_stats(self) -> dict:
        if self._bpf is None:
            return {"events_emitted": 0, "kernel_kills": 0, "events_lost": 0}
        try:
            cfg = self._bpf["enforce_cfg"]
            return {
                "events_emitted": int(cfg[ct.c_uint32(1)].value),
                "kernel_kills": int(cfg[ct.c_uint32(2)].value),
                "events_lost": self.lost_events,
            }
        except Exception:
            return {"events_emitted": 0, "kernel_kills": 0}

    def _on_lost(self, count: int) -> None:
        self.lost_events += int(count)

    def start(self) -> None:
        from bcc import BPF

        self._stop.clear()
        optional = [n for n in ("openat2", "open", "rename", "renameat", "unlink") if BPF.tracepoint_exists("syscalls", f"sys_enter_{n}")]
        src = get_bpf_source(self.kernel_enforce, self.enforce_host, optional)
        self._bpf = BPF(text=src, cflags=BPF_CFLAGS)
        self._populate_maps()
        my_pid = os.getpid()
        # Ultimo programa que ejecuto cada proceso, por si termina antes de poder mirar /proc.
        last_exec: OrderedDict[int, str] = OrderedDict()

        def handle(cpu, data, size) -> None:
            e = self._bpf["events"].event(data)
            if e.pid == my_pid:
                return
            kind_map = {1: "execve", 2: "openat", 3: "connect", 4: "priv_esc", 5: "ptrace", 6: "memfd", 7: "memfd", 8: "files"}
            sensor = kind_map.get(int(e.kind), "execve")
            dst_ip = ""
            if sensor == "connect":
                dst_ip = _ipv6_text(bytes(e.dst_ip6)) if int(e.family) == socket.AF_INET6 else _ipv4_from_be(int(e.dst_ip))
            start = proc_identity(int(e.pid))
            exe = _proc_exe(int(e.pid))
            dst_port = int(e.dst_port) if sensor == "connect" else 0
            fname = _decode_cstr(e.fname)
            if sensor == "execve":
                last_exec[int(e.pid)] = fname
                last_exec.move_to_end(int(e.pid))
                if len(last_exec) > 4096:
                    last_exec.popitem(last=False)
            elif sensor == "files" and not exe:
                guess = last_exec.get(int(e.pid), "")
                exe = guess if os.path.basename(guess)[:15] == _decode_cstr(e.comm) else ""
            fileless = int(e.kind) == 7
            if sensor == "execve" and (e.via_fd or _FD_PATH_RE.match(fname)):
                # Ejecucion por descriptor. Si es memoria, el evento sched_process_exec ya lo avisa.
                fname = exe or fname or "fd:desconocido"
            if sensor == "connect" and dst_ip:
                fname = f"{dst_ip}:{dst_port}"
            elif sensor == "priv_esc" and not fname:
                fname = f"setuid({e.old_uid}->{e.new_uid})"
            elif sensor == "ptrace":
                fname = f"ptrace(req={e.flags}, target_pid={e.target_pid})"
            elif sensor == "files":
                sample, fname = fname, exe or _decode_cstr(e.comm)
            elif sensor == "memfd":
                executed = int(e.kind) == 7
                fname = fname if executed else f"memfd:{fname or 'anon'}"

            args = decode_argv(bytes(e.argv)) if sensor == "execve" else ""
            if sensor == "files":
                args = f"{int(e.flags)} archivos en 10 s, el ultimo: {sample}"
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
                "exe": exe,
                "proc_start": start,
                "args": args,
                "pattern": ("replaced" if e.old_uid else "mass") if sensor == "files" else "",
                "fileless": fileless,
                "memfd_created": int(e.kind) == 6,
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

        self._bpf["events"].open_perf_buffer(handle, page_cnt=256, lost_cb=self._on_lost)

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
