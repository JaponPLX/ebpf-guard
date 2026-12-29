"""Instalacion de ebpf-guard como servicio de systemd (arranque automatico)."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

from .auth import AuthManager

LIB_DIR = "/usr/lib/ebpf-guard"
ETC_DIR = "/etc/ebpf-guard"
STATE_DIR = "/var/lib/ebpf-guard"
BIN = "/usr/bin/ebpf-guard"
PYTHON = "/usr/bin/python3"
TOKEN_FILE = f"{ETC_DIR}/admin-token"

# La carpeta desde la que se ejecuta no entra en la busqueda de modulos: root no debe cargar codigo de cualquier sitio.
LAUNCHER = f"""#!{PYTHON}
import sys

sys.path[0] = "{LIB_DIR}"
from ebpf_guard.__main__ import main

main()
"""


def unit_text(port: int = 8765) -> str:
    # La consola corre como root: nunca arranca sin usuarios (ExecStartPre crea uno si no hay).
    return f"""[Unit]
Description=ebpf-guard: vigilancia de seguridad y consola web
After=network-online.target docker.service containerd.service
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory={STATE_DIR}
ConfigurationDirectory=ebpf-guard
ConfigurationDirectoryMode=0700
StateDirectory=ebpf-guard
StateDirectoryMode=0700
UMask=0077
Environment=PYTHONUNBUFFERED=1
EnvironmentFile=-{ETC_DIR}/env
ExecStartPre={BIN} ensure-admin --users {ETC_DIR}/users.yaml --token-file {TOKEN_FILE}
ExecStart={BIN} ui --mode auto --host 127.0.0.1 --port {port} --policy {ETC_DIR}/policy.yaml --users {ETC_DIR}/users.yaml --db {STATE_DIR}/ebpf_guard.db --log {STATE_DIR}/alerts.jsonl
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=full
ReadWritePaths={ETC_DIR}

[Install]
WantedBy=multi-user.target
"""


def ensure_admin(users_path: str, token_file: str) -> bool:
    """Crea el primer administrador si no hay ninguno. Devuelve True si lo creo."""
    auth = AuthManager(users_path)
    if any(u["role"] == "admin" for u in auth.list_users()):
        return False
    names = {u["name"] for u in auth.list_users()}
    name = next(n for n in ("admin", *(f"admin{i}" for i in range(2, 100))) if n not in names)
    path = Path(token_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(auth.add_user(name, "admin", local=True) + "\n")
    return True


def install_files(root: str = "/", port: int = 8765, unit_dir: str = "/etc/systemd/system") -> Path:
    """Copia el programa, el lanzador y la unidad bajo `root`. Devuelve la ruta de la unidad.

    El servicio usa una copia propiedad de root: si ejecutara la carpeta del usuario, cualquier
    programa de ese usuario podria cambiar el codigo y convertirse en administrador.
    """
    base = Path(root)
    lib = base / LIB_DIR.lstrip("/") / "ebpf_guard"
    if lib.exists():
        shutil.rmtree(lib)
    shutil.copytree(Path(__file__).resolve().parent, lib, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    for path in [lib, *lib.rglob("*")]:
        path.chmod(0o755 if path.is_dir() else 0o644)
    launcher = base / BIN.lstrip("/")
    launcher.parent.mkdir(parents=True, exist_ok=True)
    launcher.write_text(LAUNCHER, encoding="utf-8")
    launcher.chmod(0o755)
    unit = base / unit_dir.lstrip("/") / "ebpf-guard.service"
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text(unit_text(port), encoding="utf-8")
    unit.chmod(0o644)
    return unit


def install(port: int = 8765) -> None:
    if os.geteuid() != 0:
        sys.exit("[-] Hace falta ser administrador: repite el comando con sudo.")
    if not shutil.which("systemctl"):
        sys.exit("[-] Este sistema no usa systemd.")
    if Path("/usr/lib/systemd/system/ebpf-guard.service").exists() or Path("/lib/systemd/system/ebpf-guard.service").exists():
        sys.exit("[-] Ya esta instalado con un paquete. Usa: systemctl enable --now ebpf-guard")
    check = subprocess.run([PYTHON, "-I", "-c", "import yaml, psutil, rich"], capture_output=True, text=True)
    if check.returncode != 0:
        sys.exit("[-] Al Python del sistema le faltan librerias. Instalalas primero:\n"
                 "    Arch:          sudo pacman -S python-yaml python-psutil python-rich python-bcc\n"
                 "    Debian/Ubuntu: sudo apt install python3-yaml python3-psutil python3-rich python3-bpfcc")
    install_files(port=port)
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", "ebpf-guard"], check=True)
    subprocess.run(["systemctl", "restart", "ebpf-guard"], check=True)
    print(f"[+] Instalado. Arrancara solo al encender el equipo.\n"
          f"[+] Consola: http://127.0.0.1:{port}\n"
          f"[+] Tu clave de entrada: sudo cat {TOKEN_FILE}\n"
          f"[+] Quitar: sudo ebpf-guard uninstall-service")


def uninstall() -> None:
    if os.geteuid() != 0:
        sys.exit("[-] Hace falta ser administrador: repite el comando con sudo.")
    unit = Path("/etc/systemd/system/ebpf-guard.service")
    if not unit.exists():
        sys.exit("[-] No hay un servicio instalado con install-service (si usaste un paquete, quita el paquete).")
    subprocess.run(["systemctl", "disable", "--now", "ebpf-guard"], check=False)
    unit.unlink()
    shutil.rmtree(LIB_DIR, ignore_errors=True)
    Path(BIN).unlink(missing_ok=True)
    subprocess.run(["systemctl", "daemon-reload"], check=False)
    print(f"[+] Servicio quitado. Se conservan la configuracion ({ETC_DIR}) y el historial ({STATE_DIR}).")
