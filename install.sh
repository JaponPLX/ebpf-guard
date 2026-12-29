#!/usr/bin/env bash
# ebpf-guard: instalacion en un comando.
#
# Uso:
#   ./install.sh            # instala en .venv y verifica el entorno
#   ./install.sh --with-pdf # ademas instala reportlab (informe semanal en PDF)
#
# Es idempotente: correrlo dos veces no rompe nada. No pide root ni toca
# el Python del sistema: todo va dentro de .venv en este directorio.
set -euo pipefail

WITH_PDF=0
for arg in "$@"; do
    case "$arg" in
        --with-pdf) WITH_PDF=1 ;;
        -h|--help)
            echo "Uso: ./install.sh [--with-pdf]"
            echo "  --with-pdf   instala tambien reportlab (informe semanal en PDF)"
            exit 0
            ;;
        *) echo "[-] Opcion desconocida: $arg (usa --help)" >&2; exit 1 ;;
    esac
done

cd "$(dirname "$0")"

if ! command -v python3 >/dev/null 2>&1; then
    echo "[-] No se encontro python3. Instalalo primero (por ejemplo: sudo apt install python3 python3-venv) y vuelve a correr ./install.sh" >&2
    exit 1
fi

PYVER="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
echo "[+] Python $PYVER detectado."

# --system-site-packages: BCC (sensor eBPF) solo se instala con el gestor de paquetes del sistema.
if [ ! -d .venv ]; then
    echo "[+] Creando entorno virtual en .venv ..."
    python3 -m venv --system-site-packages .venv || { echo "[-] No se pudo crear el venv. En Debian/Ubuntu instala python3-venv: sudo apt install python3-venv" >&2; exit 1; }
else
    echo "[+] Reutilizando el entorno virtual existente (.venv)."
    sed -i 's/^include-system-site-packages = false/include-system-site-packages = true/' .venv/pyvenv.cfg
fi

VENV_PY=".venv/bin/python"
"$VENV_PY" -m pip install -q --upgrade pip
echo "[+] Instalando dependencias de pyproject.toml ..."
"$VENV_PY" -m pip install -q -e .
if [ "$WITH_PDF" -eq 1 ]; then
    echo "[+] Instalando reportlab (extra pdf) ..."
    "$VENV_PY" -m pip install -q -e ".[pdf]"
fi

if [ ! -f .env ] && [ -f .env.example ]; then
    cp .env.example .env
    echo "[+] Copiado .env.example a .env (revisa tus claves ahi; no lo subas a Git)."
else
    echo "[+] Archivo .env ya existe (no se toca)."
fi

echo "[+] Verificando el entorno con 'ebpf_guard doctor' ..."
"$VENV_PY" -m ebpf_guard doctor || true

echo ""
echo "[+] Instalacion lista."
echo ""
echo "    Arrancar la consola web:"
echo "      .venv/bin/python -m ebpf_guard ui --open-browser"
echo "      (disponible en http://127.0.0.1:8765)"
echo ""
echo "    Generar el servicio systemd (luego instalarlo con sudo):"
echo "      .venv/bin/python -m ebpf_guard install-service --output ebpf-guard.service"
echo ""
echo "    Informe semanal en PDF (requiere --with-pdf):"
echo "      .venv/bin/python -m ebpf_guard report --weekly-pdf --output informe-semanal.pdf"
