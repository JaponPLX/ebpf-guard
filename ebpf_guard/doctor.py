"""Diagnostico de entorno, kernel, eBPF/BCC, dependencias y credenciales."""
import importlib
import os
import platform
import shutil
import socket
from pathlib import Path


def _read_cap_eff() -> str:
    try:
        with open("/proc/self/status", encoding="utf-8") as f:
            for line in f:
                if line.startswith("CapEff:"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return ""


def _has_cap_bpf_or_sys_admin(cap_hex: str) -> bool:
    if not cap_hex:
        return False
    try:
        val = int(cap_hex, 16)
    except ValueError:
        return False
    # CAP_SYS_ADMIN = bit 21, CAP_BPF = bit 39
    return bool((val & (1 << 21)) or (val & (1 << 39)))


def _check_module(name: str) -> tuple[bool, str]:
    try:
        mod = importlib.import_module(name)
        ver = getattr(mod, "__version__", "ok")
        return True, str(ver)
    except Exception as exc:
        return False, type(exc).__name__


def _socket_writable(path: str) -> bool:
    if not os.path.exists(path):
        return False
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(0.5)
        sock.connect(path)
        sock.close()
        return True
    except OSError:
        return False


def run_diagnostics() -> dict:
    """Evalua la capacidad real de ejecucion en este host y recomienda el mejor modo."""
    release = platform.release()
    is_root = os.geteuid() == 0
    cap_eff = _read_cap_eff()
    privileged = is_root or _has_cap_bpf_or_sys_admin(cap_eff)

    btf_exists = os.path.exists("/sys/kernel/btf/vmlinux")
    expected_build = f"/lib/modules/{release}/build"
    headers_ok = os.path.isdir(expected_build)
    usr_src_linux = os.path.realpath("/usr/src/linux") if os.path.exists("/usr/src/linux") else ""

    bcc_ok, bcc_info = _check_module("bcc")
    yaml_ok, yaml_info = _check_module("yaml")
    psutil_ok, psutil_info = _check_module("psutil")
    rich_ok, rich_info = _check_module("rich")
    qt_ok, qt_info = _check_module("PySide6.QtWebEngineWidgets")

    docker_bin = shutil.which("docker") or ""
    docker_sock = _socket_writable("/var/run/docker.sock")

    anthropic_set = bool(os.environ.get("ANTHROPIC_API_KEY"))
    openai_set = bool(os.environ.get("OPENAI_API_KEY") or os.environ.get("EBPF_GUARD_AI_ENDPOINT"))

    remediations: list[str] = []
    if not privileged:
        remediations.append("Para sensores eBPF reales en kernel ejecuta: sudo -E ebpf-guard ui --mode ebpf")
    if not headers_ok:
        msg = f"Faltan headers para el kernel activo ({release}) en {expected_build}."
        if usr_src_linux:
            msg += f" /usr/src/linux apunta actualmente a {usr_src_linux}; reinicia o instala linux-headers."
        remediations.append(msg)
    if not bcc_ok:
        remediations.append("Instala BCC para Python (ej. python-bcc en Arch o python3-bpfcc en Ubuntu/Debian).")

    ebpf_ready = privileged and bcc_ok and headers_ok
    procmon_ready = psutil_ok
    recommended_mode = "ebpf" if ebpf_ready else ("procmon" if procmon_ready else "simulator")

    checks = [
        {
            "id": "privilege",
            "label": "Privilegios (root / CAP_BPF)",
            "ok": privileged,
            "detail": f"euid={os.geteuid()} CapEff={cap_eff or 'n/a'}",
            "required_for": "ebpf",
        },
        {
            "id": "kernel",
            "label": "Kernel Linux & BTF",
            "ok": btf_exists,
            "detail": f"kernel={release} btf={'presente' if btf_exists else 'ausente'}",
            "required_for": "ebpf",
        },
        {
            "id": "headers",
            "label": "Kernel Headers del kernel activo",
            "ok": headers_ok,
            "detail": expected_build if headers_ok else f"no existe ({usr_src_linux or 'sin /usr/src/linux'})",
            "required_for": "ebpf",
        },
        {
            "id": "bcc",
            "label": "Libreria BCC (eBPF)",
            "ok": bcc_ok,
            "detail": bcc_info,
            "required_for": "ebpf",
        },
        {
            "id": "procmon_deps",
            "label": "Monitor Userspace (psutil + PyYAML + Rich)",
            "ok": psutil_ok and yaml_ok and rich_ok,
            "detail": f"psutil={psutil_info}, yaml={yaml_info}, rich={rich_info}",
            "required_for": "procmon",
        },
        {
            "id": "desktop_ui",
            "label": "Interfaz de Escritorio (PySide6 WebEngine)",
            "ok": qt_ok,
            "detail": qt_info if qt_ok else "no disponible (la Consola Web funciona igualmente)",
            "required_for": "desktop",
        },
        {
            "id": "container_runtime",
            "label": "Runtime de Contenedores (Docker)",
            "ok": bool(docker_bin),
            "detail": f"bin={docker_bin or 'no'}, socket={'accesible' if docker_sock else 'sin acceso'}",
            "required_for": "enrichment",
        },
        {
            "id": "ai",
            "label": "Triaje IA (API externa u offline)",
            "ok": True,
            "detail": (
                "Anthropic configurado"
                if anthropic_set
                else ("OpenAI/Endpoint configurado" if openai_set else "Analizador heuristico offline activo")
            ),
            "required_for": "ai",
        },
    ]

    return {
        "kernel": release,
        "ebpf_ready": ebpf_ready,
        "procmon_ready": procmon_ready,
        "desktop_ready": qt_ok,
        "recommended_mode": recommended_mode,
        "checks": checks,
        "remediations": remediations,
        "cwd": str(Path.cwd()),
    }


def print_diagnostics(report: dict | None = None) -> dict:
    """Imprime el diagnostico en consola usando Rich si esta disponible."""
    data = report or run_diagnostics()
    try:
        from rich.console import Console
        from rich.table import Table

        console = Console()
        table = Table(title=f"ebpf-guard Doctor — modo recomendado: {data['recommended_mode'].upper()}")
        table.add_column("Componente", style="bold")
        table.add_column("Estado")
        table.add_column("Detalle")
        for c in data["checks"]:
            badge = "[green]OK[/green]" if c["ok"] else "[yellow]LIMITADO[/yellow]"
            table.add_row(c["label"], badge, c["detail"])
        console.print(table)
        for tip in data["remediations"]:
            console.print(f"[cyan]Sugerencia:[/cyan] {tip}")
    except Exception:
        print(f"Modo recomendado: {data['recommended_mode']}")
        for c in data["checks"]:
            print(f"[{'OK' if c['ok'] else 'WARN'}] {c['label']}: {c['detail']}")
        for tip in data["remediations"]:
            print(f"Sugerencia: {tip}")
    return data
