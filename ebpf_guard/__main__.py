"""Punto de entrada CLI unificado de ebpf-guard."""
import argparse
import json
import os
import sys
import webbrowser
from pathlib import Path

from . import __version__, doctor, sensor
from .auth import ROLE_RANK, AuthManager
from .engine import GuardEngine
from .sensors.simulator import SCENARIOS


def _add_common_flags(parser: argparse.ArgumentParser, suppress_defaults: bool = False) -> None:
    """Flags comunes. En los subparsers se usa suppress_defaults=True: si no,
    los defaults del subparser SOBRESCRIBEN silenciosamente los flags que el
    usuario ya dio antes del subcomando (bug real: `--include-host run` llegaba
    como False al sensor, igual que --mode/--db/--log/--dry-run). Con SUPPRESS
    el subparser solo aporta lo que se dio despues del subcomando."""
    def _default(value):
        return argparse.SUPPRESS if suppress_defaults else value

    parser.add_argument("--policy", default=_default("policy.yaml"), help="Ruta del archivo de politica YAML")
    parser.add_argument("--db", default=_default("ebpf_guard.db"), help="Ruta de la base de datos SQLite")
    parser.add_argument("--log", default=_default("alerts.jsonl"), help="Archivo JSON lines de alertas")
    parser.add_argument(
        "--mode",
        default=_default("auto"),
        choices=["auto", "ebpf", "procmon", "simulator", "idle"],
        help="Backend de telemetria",
    )
    parser.add_argument("--enforce", action="store_true", default=_default(False), help="Activa respuesta automatica segun politica")
    parser.add_argument("--learning", action="store_true", default=_default(False), help="Activa modo aprendizaje de linea base")
    parser.add_argument("--dry-run", action="store_true", default=_default(False), help="Simulacro: registra que habria hecho sin tocar ningun proceso")
    parser.add_argument("--include-host", action="store_true", default=_default(False), help="Vigilar tambien procesos fuera de contenedores")
    parser.add_argument("--any-shell", action="store_true", default=_default(False), help="Alertar cualquier shell dentro de contenedor")
    parser.add_argument("--kernel-enforce", action="store_true", default=_default(False), help="Habilita kill en kernel via bpf_send_signal")
    parser.add_argument("--ai", action="store_true", default=_default(False), help="Habilita triaje IA (usa clave de entorno u offline)")


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="ebpf-guard",
        description="Plataforma de seguridad runtime con eBPF, reglas declarativas, FIM, correlacion y consola SOC",
    )
    ap.add_argument("--version", action="version", version=f"ebpf-guard {__version__}")
    _add_common_flags(ap)

    sub = ap.add_subparsers(dest="command")

    ui_p = sub.add_parser("ui", help="Inicia la Consola Web SOC y API en tiempo real")
    _add_common_flags(ui_p, suppress_defaults=True)
    ui_p.add_argument("--host", default="127.0.0.1", help="Host de escucha HTTP")
    ui_p.add_argument("--port", type=int, default=8765, help="Puerto HTTP")
    ui_p.add_argument(
        "--token",
        default=os.environ.get("EBPF_GUARD_TOKEN", ""),
        help="Token Bearer unico con rol admin (tambien via EBPF_GUARD_TOKEN). Para varios usuarios usa --users",
    )
    ui_p.add_argument(
        "--users",
        default=os.environ.get("EBPF_GUARD_USERS", "users.yaml"),
        help="Archivo de usuarios con roles (viewer/analyst/admin). Se activa si el archivo existe",
    )
    ui_p.add_argument(
        "--insecure",
        action="store_true",
        help="Permite escuchar fuera de localhost SIN autenticacion (no recomendado)",
    )
    ui_p.add_argument("--open-browser", action="store_true", help="Abrir navegador automaticamente")

    user_p = sub.add_parser("add-user", help="Crea un usuario con rol y muestra su token (una sola vez)")
    user_p.add_argument("name", help="Nombre de usuario (aparece en la auditoria)")
    user_p.add_argument("--role", default="analyst", choices=sorted(ROLE_RANK, key=ROLE_RANK.get), help="Rol del usuario")
    user_p.add_argument("--tenant", default="", help="Etiqueta de cliente (util con --role agent: sucursal o empresa)")
    user_p.add_argument("--users", default=os.environ.get("EBPF_GUARD_USERS", "users.yaml"), help="Archivo de usuarios")

    rep_p = sub.add_parser("report", help="Genera el informe semanal (HTML/Markdown) o el de cumplimiento")
    rep_p.add_argument("--days", type=int, default=7, help="Dias a cubrir")
    rep_p.add_argument("--format", choices=["html", "md"], default="html")
    rep_p.add_argument("--weekly-pdf", action="store_true", help="Genera el informe semanal en PDF en espanol (requiere reportlab: pip install 'ebpf-guard[pdf]')")
    rep_p.add_argument("--compliance", action="store_true", help="Informe de evidencia de cumplimiento (ISO 27001, PCI DSS, Ley 1581)")
    rep_p.add_argument("--output", default="", help="Archivo de salida (por defecto, la salida estandar)")
    rep_p.add_argument("--send", action="store_true", help="Enviarlo por correo con la configuracion de webhooks (email_to, smtp_host...)")
    rep_p.add_argument("--db", default=argparse.SUPPRESS)
    rep_p.add_argument("--log", default=argparse.SUPPRESS)
    rep_p.add_argument("--policy", default=argparse.SUPPRESS)
    rep_p.add_argument("--users", default=os.environ.get("EBPF_GUARD_USERS", "users.yaml"))

    lu_p = sub.add_parser("list-users", help="Lista usuarios y roles (sin tokens)")
    lu_p.add_argument("--users", default=os.environ.get("EBPF_GUARD_USERS", "users.yaml"), help="Archivo de usuarios")

    desk_p = sub.add_parser("desktop", help="Inicia la app de escritorio PySide6 con bandeja del sistema")
    _add_common_flags(desk_p, suppress_defaults=True)
    desk_p.add_argument("--host", default="127.0.0.1", help="Host local del servidor")
    desk_p.add_argument("--port", type=int, default=8765, help="Puerto local del servidor")

    run_p = sub.add_parser("run", help="Ejecuta el agente en consola sin servidor web")
    _add_common_flags(run_p, suppress_defaults=True)

    doc_p = sub.add_parser("doctor", help="Diagnostica kernel, headers, BCC, root y dependencias")
    doc_p.add_argument("--json", action="store_true", help="Salida JSON")

    sim_p = sub.add_parser("simulate", help="Ejecuta escenarios de ataque simulados en local")
    _add_common_flags(sim_p, suppress_defaults=True)
    sim_p.add_argument("scenario", nargs="?", default="web_rce", help="ID del escenario a simular")
    sim_p.add_argument("--list", action="store_true", help="Lista escenarios disponibles")

    exp_p = sub.add_parser("export", help="Exporta alertas almacenadas en SQLite")
    exp_p.add_argument("--db", default=argparse.SUPPRESS, help="Base de datos SQLite")
    exp_p.add_argument("--format", default="jsonl", choices=["jsonl", "csv"], help="Formato de exportacion")
    exp_p.add_argument("--limit", type=int, default=1000, help="Maximo de alertas")
    exp_p.add_argument("--output", default="", help="Archivo destino (stdout si se omite)")

    svc_p = sub.add_parser("install-service", help="Arranque automatico: instala ebpf-guard como servicio de systemd")
    svc_p.add_argument("--install", action="store_true", help="Instalar y arrancar ahora (con sudo). Sin esto solo muestra el archivo")
    svc_p.add_argument("--port", type=int, default=8765, help="Puerto de la Consola Web")
    svc_p.add_argument("--output", default="", help="Guardar el archivo del servicio en esta ruta")
    svc_p.add_argument("--root", default="", help="Preparar los archivos en esta carpeta (para crear paquetes)")
    svc_p.add_argument("--unit-dir", default="/etc/systemd/system", help="Carpeta de la unidad, junto con --root")

    sub.add_parser("uninstall-service", help="Quita el servicio (conserva configuracion e historial)")

    ea_p = sub.add_parser("ensure-admin", help="Crea el primer administrador si no existe (lo usa el servicio)")
    ea_p.add_argument("--users", required=True)
    ea_p.add_argument("--token-file", required=True)

    ub_p = sub.add_parser("unblock-ip", help="Quita el bloqueo iptables de una IP bloqueada por fuerza bruta SSH")
    ub_p.add_argument("ip", help="Direccion IP a desbloquear")
    ub_p.add_argument("--policy", default=argparse.SUPPRESS, help="Ruta del archivo de politica YAML")
    ub_p.add_argument("--db", default=argparse.SUPPRESS, help="Base SQLite (el archivo de IPs bloqueadas vive junto a ella)")
    ub_p.add_argument("--state-file", default="", help="Archivo persistente de IPs bloqueadas (por defecto, blocked_ips.txt junto a la base)")

    for name, help_text in (
        ("agent-pause", "Pausa todos los procesos de un agente de IA (boton de panico)"),
        ("agent-isolate", "Aisla la red de todos los procesos de un agente de IA"),
        ("agent-resume", "Reanuda todos los procesos pausados de un agente de IA"),
    ):
        ap_p = sub.add_parser(name, help=help_text)
        ap_p.add_argument("agent_id", help="ID del agente declarado en la politica (p. ej. claude-code)")
        ap_p.add_argument("--policy", default=argparse.SUPPRESS)
        ap_p.add_argument("--db", default=argparse.SUPPRESS)
        ap_p.add_argument("--log", default=argparse.SUPPRESS)

    al_p = sub.add_parser("agent-list", help="Lista los agentes de IA declarados, su modo y su perfil aprendido")
    al_p.add_argument("--policy", default=argparse.SUPPRESS)
    al_p.add_argument("--db", default=argparse.SUPPRESS)
    al_p.add_argument("--log", default=argparse.SUPPRESS)

    apr_p = sub.add_parser("agent-profile", help="Muestra el perfil aprendido de un agente en modo aprendizaje")
    apr_p.add_argument("agent_id", help="ID del agente (p. ej. claude-code)")
    apr_p.add_argument("--policy", default=argparse.SUPPRESS)
    apr_p.add_argument("--db", default=argparse.SUPPRESS)
    apr_p.add_argument("--log", default=argparse.SUPPRESS)

    aa_p = sub.add_parser("agent-apply-policy", help="Aplica la politica sugerida por el modo aprendizaje (pide confirmacion)")
    aa_p.add_argument("agent_id", help="ID del agente (p. ej. claude-code)")
    aa_p.add_argument("--yes", action="store_true", help="Aplicar sin pedir confirmacion interactiva")
    aa_p.add_argument("--policy", default=argparse.SUPPRESS)
    aa_p.add_argument("--db", default=argparse.SUPPRESS)
    aa_p.add_argument("--log", default=argparse.SUPPRESS)

    return ap


def _configure_engine(args) -> GuardEngine:
    engine = GuardEngine(
        policy_path=getattr(args, "policy", None),
        db_path=getattr(args, "db", "ebpf_guard.db"),
        log_path=getattr(args, "log", "alerts.jsonl"),
        console_alerts=(getattr(args, "command", None) in (None, "run", "simulate")),
    )
    patch = {}
    if getattr(args, "dry_run", False):
        patch["mode"] = "dryrun"
    elif getattr(args, "enforce", False):
        patch["mode"] = "enforce"
    elif getattr(args, "learning", False):
        patch["mode"] = "learning"
    if getattr(args, "include_host", False):
        patch["include_host"] = True
    if getattr(args, "any_shell", False):
        patch["any_shell"] = True
    if getattr(args, "kernel_enforce", False):
        patch["kernel_enforce"] = True
    if patch:
        engine.policy.update_settings(patch)
    return engine


def _cmd_add_user(args) -> None:
    auth = AuthManager(args.users)
    try:
        token = auth.add_user(args.name, args.role, tenant=args.tenant)
    except ValueError as exc:
        sys.exit(f"[-] {exc}")
    print(f"[+] Usuario '{args.name}' creado con rol {args.role} en {args.users}")
    print("[+] Token (guardalo ahora, no se vuelve a mostrar):")
    print(token)


def _cmd_list_users(args) -> None:
    users = AuthManager(args.users).list_users()
    if not users:
        print("(sin usuarios)")
    for u in users:
        print(f"{u['name']}\t{u['role']}\t{u.get('tenant', '')}")


def _cmd_report(args) -> None:
    from . import compliance, report
    from .engine import GuardEngine
    from .integrations import send_email

    engine = GuardEngine(policy_path=args.policy, db_path=args.db, log_path=args.log, console_alerts=False)
    try:
        if getattr(args, "weekly_pdf", False):
            from .weekly_pdf import build_weekly_pdf

            try:
                out_path = build_weekly_pdf(engine, args.days, args.output or "informe-semanal.pdf")
            except RuntimeError as exc:
                sys.exit(f"[-] {exc}")
            print(f"[+] Informe semanal en PDF guardado en {out_path}")
            return
        if args.compliance:
            data = compliance.build_compliance(engine, auth=AuthManager(args.users), days=max(args.days, 30) if args.days == 7 else args.days)
            mod = compliance
        else:
            data = report.build_report(engine, args.days)
            mod = report
        out = mod.render_html(data) if args.format == "html" else mod.render_markdown(data)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(out)
            print(f"[+] Informe guardado en {args.output}")
        elif not args.send:
            print(out)
        if args.send:
            cfg = engine.policy.get_policy().get("settings", {}).get("webhooks", {})
            subject = "ebpf-guard: " + ("evidencia de cumplimiento" if args.compliance else f"informe de los ultimos {args.days} dias")
            ok, msg = send_email(cfg, subject, mod.render_markdown(data), html=mod.render_html(data))
            print(f"[{'+' if ok else '-'}] Correo: {msg}")
    finally:
        engine.stop()


def _is_loopback(host: str) -> bool:
    return host in ("127.0.0.1", "localhost", "::1")


def _cmd_ui(args) -> None:
    from .server.api import run_server

    auth = AuthManager(args.users, args.token)
    if not auth.enabled and not _is_loopback(args.host) and not args.insecure:
        sys.exit(
            "[-] Escuchar en una interfaz de red sin autenticacion no esta permitido.\n"
            "    Crea un usuario:  python3 -m ebpf_guard add-user ana --role analyst\n"
            "    o usa --token / EBPF_GUARD_TOKEN. (--insecure lo omite bajo tu responsabilidad.)"
        )
    engine = _configure_engine(args)
    engine.start_backend(mode=args.mode)
    url = f"http://{args.host}:{args.port}"
    print(f"[+] ebpf-guard Consola SOC disponible en: {url}")
    print(f"[+] Sensor activo: {engine.get_status()['backend']} | Ctrl+C para detener")
    if auth.enabled:
        print(f"[+] Autenticacion activa para /api/* ({len(auth.list_users())} usuario(s) con rol)")
    else:
        print("[!] Sin autenticacion: solo accesible desde esta maquina")
    if getattr(args, "open_browser", False):
        webbrowser.open(url)
    try:
        run_server(engine, host=args.host, port=args.port, auth=auth)
    finally:
        engine.stop()


def _cmd_desktop(args) -> None:
    from .desktop.app import launch_desktop

    engine = _configure_engine(args)
    engine.start_backend(mode=args.mode)
    try:
        launch_desktop(engine, host=args.host, port=args.port)
    finally:
        engine.stop()


def _cmd_simulate(args) -> None:
    if args.list:
        for sid, s in SCENARIOS.items():
            print(f"- {sid}: {s['name']} [{s['severity']}]")
        print("- full_killchain: Cadena completa (web_rce + reverse_shell + credential_theft + memfd_privesc + ptrace + ioc)")
        return
    engine = _configure_engine(args)
    res = engine.run_simulation(args.scenario, delay_s=0.1)
    print(f"[+] Escenario '{res['scenario']}' completado ({res['events_emitted']} eventos procesados).")
    engine.stop()


def _cmd_export(args) -> None:
    from .storage import Storage

    st = Storage(args.db)
    content = st.export_alerts(fmt=args.format, limit=args.limit)
    st.close()
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(content)
        print(f"[+] Exportado a {args.output}")
    else:
        sys.stdout.write(content)


def _cmd_agent_action(args, action: str) -> None:
    from .engine import GuardEngine

    engine = GuardEngine(policy_path=args.policy, db_path=args.db, log_path=args.log, console_alerts=False)
    try:
        res = engine.agent_action(args.agent_id, action, actor="cli")
    except ValueError as exc:
        sys.exit(f"[-] {exc}")
    finally:
        engine.stop()
    if not res["pids"]:
        print(f"[!] Agente '{args.agent_id}': no hay procesos vivos de ese agente en este momento.")
        print("    (Si el agente corre en otro servidor, ejecuta el comando alli.)")
        return
    print(f"[+] Agente '{args.agent_id}' -> {action}: {len(res['pids'])} proceso(s)")
    for pid, result in res["results"].items():
        print(f"    pid {pid}: {result}")


def _cmd_agent_list(args) -> None:
    from .engine import GuardEngine

    engine = GuardEngine(policy_path=args.policy, db_path=args.db, log_path=args.log, console_alerts=False)
    try:
        agents = engine.list_ai_agents()
    finally:
        engine.stop()
    if not agents:
        print("(sin agentes declarados en la politica: anade una seccion `agents:` en policy.yaml)")
        return
    for a in agents:
        mode = "aprendizaje" if a["learning_mode"] else "con limites activos"
        paused = " PAUSADO/AISLADO" if a["paused"] else ""
        print(f"- {a['id']} [{a['trust_level']}] {mode}{paused} | accion={a['action']} | muestras aprendidas={a['samples']}")


def _cmd_agent_profile(args) -> None:
    from .engine import GuardEngine

    engine = GuardEngine(policy_path=args.policy, db_path=args.db, log_path=args.log, console_alerts=False)
    try:
        prof = engine.agent_profile(args.agent_id)
        suggested = engine.agent_learner.suggested_policy(args.agent_id) if prof else None
    finally:
        engine.stop()
    if not prof:
        print(f"[-] Sin perfil aprendido para '{args.agent_id}' (aun no se observo nada en modo aprendizaje).")
        return
    print(f"[+] Perfil aprendido de '{args.agent_id}' ({prof['sample_count']} muestras, "
          f"{prof['first_seen']} -> {prof['last_seen']}):")
    print(f"    comandos: {', '.join(prof['commands']) or '(ninguno)'}")
    print(f"    rutas: {', '.join(prof['paths']) or '(ninguna)'}")
    print(f"    hosts: {', '.join(prof['hosts']) or '(ninguno)'}")
    if suggested:
        print("    Politica sugerida:")
        print(f"      allowed_paths: {suggested['allowed_paths']}")
        print(f"      allowed_commands: {suggested['allowed_commands']}")
        print(f"      allowed_hosts: {suggested['allowed_hosts']}")
        print("    Para aplicarla: python3 -m ebpf_guard agent-apply-policy "
              f"{args.agent_id}")


def _cmd_agent_apply_policy(args) -> None:
    from .engine import GuardEngine

    engine = GuardEngine(policy_path=args.policy, db_path=args.db, log_path=args.log, console_alerts=False)
    try:
        suggested = engine.agent_learner.suggested_policy(args.agent_id)
        if suggested is None:
            sys.exit(f"[-] Sin perfil aprendido para '{args.agent_id}': nada que aplicar.")
        print(f"[i] Politica sugerida para '{args.agent_id}' ({suggested['observed_samples']} muestras):")
        print(f"    allowed_paths: {suggested['allowed_paths']}")
        print(f"    allowed_commands: {suggested['allowed_commands']}")
        print(f"    allowed_hosts: {suggested['allowed_hosts']}")
        print("    (Los limites denegados no se tocan y learning_mode pasara a false.)")
        if not args.yes:
            if not sys.stdin.isatty():
                sys.exit("[-] Sin terminal interactiva: usa --yes para aplicar sin confirmacion.")
            answer = input("    Escribe SI para aplicar esta politica: ").strip().lower()
            if answer not in ("si", "sí", "yes", "y"):
                print("[-] Cancelado: no se aplico nada.")
                return
        res = engine.apply_agent_policy(args.agent_id, actor="cli")
    finally:
        engine.stop()
    if res is None:
        sys.exit(f"[-] No se pudo aplicar: el agente '{args.agent_id}' no esta declarado en la politica.")
    print(f"[+] Politica aplicada a '{args.agent_id}': learning_mode=false, limites activos.")


def _cmd_unblock_ip(args) -> None:
    from .ipblock import IpBlocker, default_state_path
    from .policy import PolicyManager

    policy = PolicyManager(args.policy if Path(args.policy).exists() else None)
    state_path = args.state_file or default_state_path(getattr(args, "db", "ebpf_guard.db"))
    blocker = IpBlocker(
        allowlist_ips=lambda: {
            str(e.get("dst_ip")).strip()
            for e in policy.get_policy().get("allowlist", [])
            if e.get("dst_ip")
        },
        state_path=state_path,
    )
    res = blocker.unblock(args.ip)
    msgs = {
        "unblocked": f"[+] IP {args.ip} desbloqueada (regla iptables eliminada y quitada del archivo persistente).",
        "not_blocked": f"[-] La IP {args.ip} no tenia una regla de bloqueo de ebpf-guard.",
        "protected_ip": "[-] Esa IP nunca se bloquea (localhost) y no se puede desbloquear.",
        "invalid_ip": "[-] Direccion IP invalida.",
        "block_unavailable": "[-] No se pudo desbloquear: se necesita root y que exista iptables.",
        "unblock_failed": "[-] No se pudo quitar la regla iptables (revisa permisos o si la regla ya no existe).",
    }
    print(msgs.get(res, f"[-] Resultado: {res}"))
    if res != "unblocked":
        sys.exit(1)


def _cmd_install_service(args) -> None:
    from . import service

    if args.install:
        service.install(port=args.port)
    elif args.root:
        print(f"[+] Archivos preparados: {service.install_files(args.root, args.port, args.unit_dir)}")
    elif args.output:
        Path(args.output).write_text(service.unit_text(args.port), encoding="utf-8")
        print(f"[+] Archivo systemd generado en {args.output}")
    else:
        sys.stdout.write(service.unit_text(args.port))


def main(argv=None):
    ap = _build_parser()
    args = ap.parse_args(argv)

    if args.command == "doctor":
        rep = doctor.run_diagnostics()
        if args.json:
            print(json.dumps(rep, indent=2, ensure_ascii=False))
        else:
            doctor.print_diagnostics(rep)
        return

    if args.command == "ui":
        _cmd_ui(args)
        return

    if args.command == "report":
        _cmd_report(args)
        return

    if args.command == "add-user":
        _cmd_add_user(args)
        return

    if args.command == "list-users":
        _cmd_list_users(args)
        return

    if args.command == "desktop":
        _cmd_desktop(args)
        return

    if args.command == "simulate":
        _cmd_simulate(args)
        return

    if args.command == "export":
        _cmd_export(args)
        return

    if args.command == "install-service":
        _cmd_install_service(args)
        return

    if args.command == "uninstall-service":
        from . import service

        service.uninstall()
        return

    if args.command == "ensure-admin":
        from . import service

        if service.ensure_admin(args.users, args.token_file):
            print(f"[+] Administrador creado. Su clave esta en {args.token_file}")
        return

    if args.command == "unblock-ip":
        _cmd_unblock_ip(args)
        return

    if args.command == "agent-pause":
        _cmd_agent_action(args, "pause")
        return

    if args.command == "agent-isolate":
        _cmd_agent_action(args, "isolate")
        return

    if args.command == "agent-resume":
        _cmd_agent_action(args, "resume")
        return

    if args.command == "agent-list":
        _cmd_agent_list(args)
        return

    if args.command == "agent-profile":
        _cmd_agent_profile(args)
        return

    if args.command == "agent-apply-policy":
        _cmd_agent_apply_policy(args)
        return

    if args.mode == "ebpf" and os.geteuid() != 0:
        sys.exit("El modo 'ebpf' requiere root: ejecuta con sudo -E, o usa 'ebpf-guard ui' / '--mode procmon'.")

    sensor.run(args)


if __name__ == "__main__":
    main()
