"""Evidencia tecnica de apoyo para ISO/IEC 27001:2022, PCI DSS v4.0 y la Ley 1581 de 2012 (Colombia).

IMPORTANTE: no certifica cumplimiento. Muestra que evidencia produce la herramienta para cada control;
la decision de cumplimiento depende de politicas, procesos y personas de la organizacion.
"""
import datetime
import html

from .report import _CSS, configured_channels

OK, PARTIAL, GAP = "ok", "partial", "gap"
STATUS_ES = {OK: "Evidencia disponible", PARTIAL: "Parcial", GAP: "Falta configurar"}

DISCLAIMER = (
    "Este documento es evidencia tecnica de apoyo generada por ebpf-guard. No certifica cumplimiento de ninguna norma: "
    "eso depende de las politicas, procesos y personas de la organizacion y, cuando aplique, de una auditoria independiente. "
    "Las referencias a la Ley 1581 de 2012 son orientativas; confirma su alcance con tu asesor juridico."
)


def _c(fw: str, cid: str, title: str, status: str, evidence: list[str], note: str = "") -> dict:
    return {"framework": fw, "id": cid, "title": title, "status": status, "evidence": evidence, "note": note}


def build_compliance(engine, auth=None, days: int = 30, tenant: str | None = None) -> dict:
    """Evidencia del periodo. Con `tenant`, solo cifras de ese cliente."""
    days = max(1, min(int(days), 365))
    since = (datetime.datetime.now() - datetime.timedelta(days=days)).isoformat(timespec="seconds")
    a = engine.storage.report_aggregates(since, tenant=tenant, include_audit=engine.is_local_tenant(tenant))
    pol = engine.policy.get_policy()
    st = pol.get("settings", {})
    status = engine.get_status()
    rules_on = [r for r in pol.get("rules", []) if r.get("enabled", True)]
    ids_on = {r["id"] for r in rules_on}
    mitre = len({t for r in rules_on for t in r.get("mitre", [])})
    channels = configured_channels(st)
    mode = st.get("mode", "observe")
    sensor_real = status["backend"] in ("ebpf", "procmon")
    fim_paths = len(engine.fim.get_status()["watched_paths"])
    users = auth.list_users() if auth else []
    if tenant is not None:
        # Un informe de cumplimiento de un cliente no debe contar (ni delatar
        # la existencia de) usuarios de otros clientes.
        users = [u for u in users if u.get("tenant", "") == tenant]
    named = [u for u in users if u["role"] != "agent"]
    auth_on = bool(auth and auth.enabled)
    shared = bool(auth and auth.has_shared_token)
    malware_rules = ids_on & {"cryptominer_process", "cryptominer_cmdline", "ioc_match", "memfd_fileless_exec", "temp_or_memfd_exec", "ransomware_artifacts"}

    # --- Control de acceso ---
    if auth_on and named and not shared:
        acc = (OK, [f"{len(named)} usuario(s) nominales con roles viewer/analyst/admin; los tokens se guardan solo como hash."])
    elif auth_on:
        acc = (PARTIAL, ["Hay autenticacion, pero se usa un token compartido: no se puede atribuir cada accion a una persona."])
    else:
        acc = (GAP, ["La consola no exige autenticacion."])
    unique_id = (OK if auth_on and named and not shared else PARTIAL if auth_on else GAP)

    controls = [
        _c("ISO/IEC 27001:2022", "A.8.15", "Registro de eventos (Logging)", OK, [
            f"{a['events']} eventos y {a['total']} alertas en los ultimos {days} dias, con fecha, proceso, contenedor y accion.",
            f"{a['audit_total']} entradas de auditoria (quien hizo que). Exportable en JSONL, CSV y CEF/syslog."],
            "Define la retencion y protege los registros (cifrado de disco, copias) fuera de la herramienta."),
        _c("ISO/IEC 27001:2022", "A.8.16", "Actividades de seguimiento (Monitoring)",
           OK if sensor_real else PARTIAL if status["backend"] != "idle" else GAP, [
               f"Sensor activo: {status['backend']}.", f"{len(rules_on)} reglas activas que cubren {mitre} tecnicas MITRE ATT&CK."]),
        _c("ISO/IEC 27001:2022", "A.8.7", "Proteccion contra malware",
           (OK if mode == "enforce" else PARTIAL) if malware_rules else GAP, [
               f"Reglas de malware activas: {', '.join(sorted(malware_rules)) or 'ninguna'}.",
               f"Modo actual: {mode}. Lista automatica de IPs maliciosas: {'activa' if st.get('threat_feeds', {}).get('enabled') else 'apagada'}."],
           "Solo con el modo 'enforce' el sistema bloquea; en otros modos detecta y avisa."),
        _c("ISO/IEC 27001:2022", "A.5.24-A.5.26", "Gestion de incidentes: preparacion, evaluacion y respuesta",
           OK if channels else PARTIAL, [
               f"{a['incidents']} incidentes correlacionados y {a['total']} alertas con estado de seguimiento; {a['contained']} contenidas.",
               f"Canales de aviso: {', '.join(channels) or 'ninguno configurado'}."],
           "El procedimiento de respuesta y los roles son un documento de la organizacion."),
        _c("ISO/IEC 27001:2022", "A.5.28", "Recoleccion de evidencias",
           OK if st.get("playbooks", {}).get("enabled", True) else PARTIAL, [
               f"{a['forensics']} capturas forenses (procesos, conexiones, archivos) en el periodo; captura automatica en alertas criticas."]),
        _c("ISO/IEC 27001:2022", "A.5.15 / A.8.2", "Control de acceso y derechos privilegiados", acc[0], acc[1] + [f"{a['denied']} intento(s) denegado(s) registrado(s) en el periodo."]),
        _c("ISO/IEC 27001:2022", "A.8.9 / A.8.32", "Gestion de la configuracion y de cambios",
           OK if auth_on else PARTIAL, [f"{a['config_changes']} cambio(s) de politica, reglas o excepciones en auditoria durante el periodo."],
           "" if auth_on else "Sin usuarios nominales, la auditoria registra 'operator' en vez de la persona."),
        _c("PCI DSS v4.0", "10.2.1", "Registros de auditoria habilitados y activos", OK, [
            f"{a['audit_total']} registros de auditoria y {a['events']} eventos de seguridad en el periodo."]),
        _c("PCI DSS v4.0", "10.4.1.1", "Mecanismos automatizados de revision de registros", OK if rules_on else GAP, [
            f"Motor de reglas automatico: {len(rules_on)} reglas evaluan cada evento y generan alertas."],
           "La revision humana periodica debe documentarse aparte."),
        _c("PCI DSS v4.0", "11.5.1", "Tecnicas de deteccion/prevencion de intrusiones", OK if sensor_real and rules_on else PARTIAL, [
            f"Sensor {status['backend']} y {len(rules_on)} reglas; modo {mode}."]),
        _c("PCI DSS v4.0", "11.5.2", "Mecanismo de deteccion de cambios en archivos criticos",
           OK if status["fim_running"] and fim_paths else GAP, [
               f"Monitor de integridad SHA-256 {'activo' if status['fim_running'] else 'apagado'} sobre {fim_paths} ruta(s) (incluye cron, systemd y claves SSH)."]),
        _c("PCI DSS v4.0", "8.2.1", "Identificador unico por usuario", unique_id, [
            f"{len(named)} usuario(s) nominales." if named else "Sin usuarios nominales."]),
        _c("PCI DSS v4.0", "12.10", "Respuesta a incidentes", PARTIAL, [
            f"Aporta deteccion, contencion ({a['contained']} en el periodo) y evidencia; no sustituye el plan de respuesta documentado."]),
        _c("Ley 1581 de 2012 (Colombia)", "Art. 4 lit. g / Art. 17 lit. d", "Principio de seguridad: conservar la informacion con medidas que eviten acceso no autorizado",
           OK if sensor_real and auth_on and fim_paths else PARTIAL, [
               f"Monitoreo {status['backend']}, control de acceso {'activo' if auth_on else 'inactivo'} y monitor de integridad sobre {fim_paths} ruta(s)."]),
        _c("Ley 1581 de 2012 (Colombia)", "Art. 17 lit. n", "Informar a la SIC violaciones a los codigos de seguridad", PARTIAL, [
            f"{a['by_severity'].get('critical', 0)} alerta(s) critica(s) y {a['incidents']} incidente(s) en el periodo, con fecha y evidencia para evaluar si hay que reportar."],
           "Decidir y presentar el reporte ante la Superintendencia de Industria y Comercio es un proceso humano."),
    ]
    return {"generated": datetime.datetime.now().isoformat(timespec="seconds"), "days": days, "controls": controls, "disclaimer": DISCLAIMER}


def render_markdown(c: dict) -> str:
    L = [f"# Evidencia de cumplimiento (apoyo) - ultimos {c['days']} dias", "", f"Generado: {c['generated']}", "", f"> {c['disclaimer']}", ""]
    fw = ""
    for x in c["controls"]:
        if x["framework"] != fw:
            fw = x["framework"]
            L += [f"## {fw}", ""]
        L += [f"### {x['id']} - {x['title']}", f"**Estado:** {STATUS_ES[x['status']]}", ""] + [f"- {e}" for e in x["evidence"]]
        if x["note"]:
            L += ["", f"_Nota:_ {x['note']}"]
        L.append("")
    return "\n".join(L)


def render_html(c: dict) -> str:
    e = html.escape
    parts = [f"<h1>Evidencia de cumplimiento (apoyo)</h1><div class='sub'>Ultimos {c['days']} dias &middot; generado {e(c['generated'])}</div>",
             f"<div class='rec'>{e(c['disclaimer'])}</div>"]
    fw = ""
    for x in c["controls"]:
        if x["framework"] != fw:
            fw = x["framework"]
            parts.append(f"<h2>{e(fw)}</h2>")
        ev = "".join(f"<li>{e(t)}</li>" for t in x["evidence"])
        note = f"<div class='sub'>Nota: {e(x['note'])}</div>" if x["note"] else ""
        parts.append(f"<h3>{e(x['id'])} &mdash; {e(x['title'])} <span class='{x['status']}'>[{e(STATUS_ES[x['status']])}]</span></h3><ul>{ev}</ul>{note}")
    return f"<!doctype html><html lang='es'><meta charset='utf-8'><title>Evidencia de cumplimiento</title><style>{_CSS}</style><body>{''.join(parts)}</body></html>"
