"""Enriquecimiento de eventos: contenedores, Kubernetes, linea de comandos y arbol de procesos."""
import re
import threading
import time

import psutil

CONTAINER_MARKERS = ("docker", "kubepods", "containerd", "crio", "libpod", "lxc")

_DOCKER_RE = re.compile(r"(?:docker[-/]|docker:)([0-9a-f]{12,64})")
_CONTAINERD_RE = re.compile(r"(?:containerd[-/]|cri-containerd-)([0-9a-f]{12,64})")
_CRIO_RE = re.compile(r"crio-([0-9a-f]{12,64})")
_PODMAN_RE = re.compile(r"libpod-([0-9a-f]{12,64})")
_HEX_SEG_RE = re.compile(r"/([0-9a-f]{24,64})(?:\.scope)?$")
_K8S_POD_RE = re.compile(r"pod([0-9a-f_-]{8,})")

_CACHE_LOCK = threading.Lock()
_PID_CACHE: dict[int, tuple[float, dict]] = {}
_CACHE_TTL_S = 5.0


def parse_cgroup_text(data: str) -> dict:
    """Extrae metadatos de contenedor y Kubernetes desde el contenido de /proc/<pid>/cgroup."""
    if not data:
        return {
            "container": False,
            "container_runtime": "host",
            "container_id": "",
            "k8s_pod": "",
            "k8s_namespace": "",
        }

    runtime = "host"
    cid = ""
    k8s_pod = ""
    is_container = any(marker in data for marker in CONTAINER_MARKERS)

    if "kubepods" in data:
        m_pod = _K8S_POD_RE.search(data)
        if m_pod:
            k8s_pod = m_pod.group(1)[:24]

    for rt_name, pattern in (
        ("docker", _DOCKER_RE),
        ("containerd", _CONTAINERD_RE),
        ("crio", _CRIO_RE),
        ("podman", _PODMAN_RE),
    ):
        m = pattern.search(data)
        if m:
            runtime = rt_name
            cid = m.group(1)[:12]
            is_container = True
            break

    if is_container and runtime == "host":
        if "lxc" in data:
            runtime = "lxc"
        elif "kubepods" in data:
            runtime = "containerd"
        else:
            for marker in CONTAINER_MARKERS:
                if marker in data:
                    runtime = "podman" if marker == "libpod" else marker
                    break

    if is_container and not cid:
        for line in data.splitlines():
            m = _HEX_SEG_RE.search(line.strip())
            if m:
                cid = m.group(1)[:12]
                break

    return {
        "container": is_container,
        "container_runtime": runtime if is_container else "host",
        "container_id": cid,
        "k8s_pod": k8s_pod,
        "k8s_namespace": "default" if k8s_pod else "",
    }


def read_cgroup_context(pid: int) -> dict | None:
    """Lee /proc/<pid>/cgroup. Retorna None si el proceso ya no existe."""
    try:
        with open(f"/proc/{pid}/cgroup", encoding="utf-8", errors="replace") as f:
            return parse_cgroup_text(f.read())
    except OSError:
        return None


def read_proc_cmdline(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            raw = f.read(512)
        parts = [p.decode(errors="replace") for p in raw.split(b"\x00") if p]
        return " ".join(parts)[:240]
    except OSError:
        return ""


def get_process_ancestry(pid: int, max_depth: int = 6) -> list[dict]:
    """Construye la cadena de procesos padres hasta max_depth."""
    chain: list[dict] = []
    seen: set[int] = set()
    cur_pid = pid
    for _ in range(max_depth):
        if not cur_pid or cur_pid <= 0 or cur_pid in seen:
            break
        seen.add(cur_pid)
        try:
            proc = psutil.Process(cur_pid)
            chain.append({"pid": cur_pid, "comm": proc.name()})
            ppid = proc.ppid()
            if ppid == cur_pid:
                break
            cur_pid = ppid
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            break
    chain.reverse()
    return chain


def enrich_event(ev: dict, use_proc: bool = True) -> dict:
    """Completa contexto de contenedor, cmdline y linaje sobre un evento normalizado."""
    out = dict(ev)
    if out.get("simulated") or not use_proc:
        out.setdefault("container", False)
        out.setdefault("container_runtime", "host")
        out.setdefault("container_id", "")
        out.setdefault("k8s_pod", "")
        out.setdefault("k8s_namespace", "")
        out.setdefault("ancestry", [{"pid": out.get("ppid", 0), "comm": out.get("pcomm", "")},
                                    {"pid": out.get("pid", 0), "comm": out.get("comm", "")}])
        out.setdefault("args", "")
        return out

    pid = int(out.get("pid") or 0)
    ppid = int(out.get("ppid") or 0)
    now_ts = time.monotonic()

    cached = None
    if pid > 0:
        with _CACHE_LOCK:
            item = _PID_CACHE.get(pid)
            if item and (now_ts - item[0]) < _CACHE_TTL_S:
                cached = item[1]

    if cached is None and pid > 0:
        ctx = read_cgroup_context(pid)
        if ctx is None and ppid > 0:
            ctx = read_cgroup_context(ppid)
        if ctx is None:
            ctx = {
                "container": False,
                "container_runtime": "host",
                "container_id": "",
                "k8s_pod": "",
                "k8s_namespace": "",
            }
        args = out.get("args") or read_proc_cmdline(pid)
        ancestry = out.get("ancestry") or get_process_ancestry(pid)
        cached = {**ctx, "args": args, "ancestry": ancestry}
        with _CACHE_LOCK:
            if len(_PID_CACHE) > 2048:
                _PID_CACHE.clear()
            _PID_CACHE[pid] = (now_ts, cached)

    if cached:
        for k, v in cached.items():
            if k not in out or out[k] in ("", None, []):
                out[k] = v
    return out
