#!/usr/bin/env bash
# Crea los instaladores en dist/.  Uso: packaging/build.sh deb | arch
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONDONTWRITEBYTECODE=1
version=$(sed -n 's/^version = "\(.*\)"/\1/p' pyproject.toml)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p dist

case "${1:-}" in
deb)
    root="$work/root"; ctl="$work/control"
    mkdir -p "$root" "$ctl"
    /usr/bin/python3 -c 'import sys; from ebpf_guard.service import install_files; install_files(sys.argv[1], unit_dir="/usr/lib/systemd/system")' "$root"
    find "$root" -type d -exec chmod 755 {} +
    cat > "$ctl/control" <<CONTROL
Package: ebpf-guard
Version: $version
Architecture: all
Maintainer: ebpf-guard <root@localhost>
Installed-Size: $(du -sk "$root" | cut -f1)
Depends: python3 (>= 3.10), python3-yaml, python3-psutil, python3-rich
Recommends: python3-bpfcc
Section: admin
Priority: optional
Description: Vigilancia de seguridad en tiempo real para Linux
 Detecta intrusiones con eBPF en el equipo y sus contenedores, y ofrece una consola web local.
CONTROL
    install -m 755 packaging/deb/{postinst,prerm,postrm} "$ctl/"
    (cd "$root" && find . -type f -printf '%P\0' | sort -z | xargs -0 md5sum) > "$ctl/md5sums"
    tar -C "$ctl" --owner=0 --group=0 -czf "$work/control.tar.gz" .
    tar -C "$root" --owner=0 --group=0 -czf "$work/data.tar.gz" .
    echo 2.0 > "$work/debian-binary"
    out="$PWD/dist/ebpf-guard_${version}_all.deb"
    rm -f "$out"
    (cd "$work" && ar rc "$out" debian-binary control.tar.gz data.tar.gz)
    echo "[+] $out"
    ;;
arch)
    cp packaging/arch/ebpf-guard.install "$work/"
    sed "s/@VERSION@/$version/" packaging/arch/PKGBUILD > "$work/PKGBUILD"
    tar --exclude=__pycache__ -cf "$work/ebpf_guard.tar" ebpf_guard
    (cd "$work" && PKGDEST="$OLDPWD/dist" makepkg -f --nodeps)
    ;;
*)
    echo "Uso: packaging/build.sh deb | arch" >&2
    exit 1
    ;;
esac
