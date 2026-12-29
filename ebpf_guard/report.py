"""Informe ejecutivo en lenguaje simple (HTML imprimible, Markdown o JSON)."""
import datetime
import html

from .storage import NO_TENANT

MODE_TEXT = {
    "observe": "Observar: el sistema avisa pero no toca nada.",
    "dryrun": "Simulacro: avisa y anota lo que habria bloqueado, sin bloquear.",
    "learning": "Aprendizaje: esta aprendiendo que es normal en cada servicio.",
    "enforce": "Proteccion activa: bloquea o aisla automaticamente segun las reglas.",
}
ACTION_TEXT = {"would_kill": "terminar el proceso", "would_pause": "congelar el proceso", "would_kill_tree": "terminar el proceso y sus hijos",
               "would_isolate": "cortar la red del contenedor"}
SEV_ORDER = ("critical", "high", "medium", "low")
SEV_ES = {"critical": "Critica", "high": "Alta", "medium": "Media", "low": "Baja"}


def configured_channels(settings: dict) -> list[str]:
    w = settings.get("webhooks", {})
    if not w.get("enabled"):
        return []
    names = {
        "Slack": w.get("slack_url"), "Discord": w.get("discord_url"), "SIEM (HTTP)": w.get("siem_url"),
        "SIEM (syslog)": w.get("syslog_host"), "Telegram": w.get("telegram_chat_id"),
        "Correo": w.get("email_to") and w.get("smtp_host"), "WhatsApp": w.get("whatsapp_to"),
    }
    return [n for n, v in names.items() if v]


def build_report(engine, days: int = 7, include_simulated: bool = False, tenant: str | None = None) -> dict:
    """Informe del periodo. Con `tenant`, solo cifras de ese cliente."""
    days = max(1, min(int(days), 365))
    since_dt = datetime.datetime.now() - datetime.timedelta(days=days)
    since = since_dt.isoformat(timespec="seconds")
    agg = engine.storage.report_aggregates(since, include_simulated=include_simulated, tenant=tenant,
                                           include_audit=engine.is_local_tenant(tenant))
    pol = engine.policy.get_policy()
    settings = pol.get("settings", {})
    status = engine.get_status(tenant=tenant)
    rules_on = [r for r in pol.get("rules", []) if r.get("enabled", True)]
    system = {
        "mode": settings.get("mode", "observe"),
        "mode_text": MODE_TEXT.get(settings.get("mode", "observe"), ""),
        "backend": status["backend"],
        "rules_enabled": len(rules_on),
        "mitre_techniques": len({t for r in rules_on for t in r.get("mitre", [])}),
        "fim_running": status["fim_running"],
        "channels": configured_channels(settings),
        "feeds_enabled": bool(settings.get("threat_feeds", {}).get("enabled")),
        "central_enabled": bool(settings.get("central", {}).get("enabled")),
        "canaries": len(settings.get("canary", {}).get("paths", [])),
    }
    return {
        "generated": datetime.datetime.now().isoformat(timespec="seconds"),
        "days": days, "since": since, "agent": settings.get("agent_name", "") or "",
        "tenant": "" if tenant == NO_TENANT else (tenant if tenant is not None else settings.get("tenant", "")),
        "system": system, "data": agg, "recommendations": _recommendations(agg, system),
    }


def _recommendations(agg: dict, system: dict) -> list[str]:
    recs: list[str] = []
    if agg["open_critical"]:
        recs.append(f"Hay {len(agg['open_critical'])} alerta(s) critica(s) sin resolver: revisalas primero.")
    if system["mode"] == "observe" and agg["total"] > 0:
        recs.append("Estas en modo Observar. Activa el modo Simulacro una semana para ver que se habria bloqueado antes de proteger de verdad.")
    if system["mode"] == "dryrun":
        if agg["would_have"]:
            recs.append(f"El simulacro habria tomado {agg['would_have']} accion(es). Revisalas: si ninguna afecta un servicio legitimo, puedes pasar a Proteccion activa.")
        else:
            recs.append("El simulacro no habria bloqueado nada en este periodo. Puedes considerar activar la Proteccion activa.")
    if agg["by_rule"] and agg["total"] >= 20 and agg["by_rule"][0]["n"] / agg["total"] > 0.5:
        recs.append(f"La regla '{agg['by_rule'][0]['rule']}' genera mas de la mitad de las alertas: si son falsas, agregalas a la lista de excepciones.")
    if not system["channels"]:
        recs.append("No hay ningun canal de aviso (Telegram, correo, WhatsApp, Slack) configurado: nadie se entera de una alerta si no mira el panel.")
    if not system["fim_running"]:
        recs.append("El monitor de integridad de archivos esta apagado: no se detectarian cambios en cron, systemd ni claves SSH.")
    if not recs:
        recs.append("Sin acciones urgentes. Sigue revisando el informe cada semana.")
    return recs


def _esc(v: object) -> str:
    return html.escape(str(v))


def render_markdown(r: dict) -> str:
    d, sy = r["data"], r["system"]
    sev = d["by_severity"]
    L = [f"# Informe de seguridad - ultimos {r['days']} dias", "",
         f"Generado: {r['generated']}" + (f" | Servidor: {r['agent']}" if r["agent"] else "") + (f" | Cliente: {r['tenant']}" if r["tenant"] else ""), "",
         "## Resumen", "",
         f"- Eventos vigilados: **{d['events']}**",
         f"- Alertas generadas: **{d['total']}** (criticas {sev.get('critical', 0)}, altas {sev.get('high', 0)}, medias {sev.get('medium', 0)}, bajas {sev.get('low', 0)})",
         f"- Contenidas automaticamente o por el equipo: **{d['contained']}**",
         f"- Sin resolver: **{d['open']}**",
         f"- Incidentes (alertas relacionadas): **{d['incidents']}**", "",
         "## Estado del sistema", "",
         f"- Modo: {sy['mode_text']}", f"- Sensor: {sy['backend']}",
         f"- Reglas activas: {sy['rules_enabled']} (cubren {sy['mitre_techniques']} tecnicas MITRE ATT&CK)",
         f"- Canales de aviso: {', '.join(sy['channels']) or 'ninguno'}", ""]
    if d["by_rule"]:
        L += ["## Que paso", "", "| Regla | Veces |", "|---|---|"] + [f"| {x['title'] or x['rule']} | {x['n']} |" for x in d["by_rule"]] + [""]
    if d["by_agent"] and len(d["by_agent"]) > 1:
        L += ["## Servidores mas afectados", "", "| Servidor | Alertas |", "|---|---|"] + [f"| {x['agent']} | {x['n']} |" for x in d["by_agent"]] + [""]
    if d["open_critical"]:
        L += ["## Criticas sin resolver", ""] + [f"- {x['ts']} - {x['title']} ({x['agent'] or 'local'})" for x in d["open_critical"]] + [""]
    L += ["## Recomendaciones", ""] + [f"- {x}" for x in r["recommendations"]]
    return "\n".join(L) + "\n"


_CSS = """
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#1f2937;max-width:860px;margin:32px auto;padding:0 20px;line-height:1.5}
h1{margin:0 0 4px}h2{margin-top:28px;border-bottom:2px solid #e5e7eb;padding-bottom:4px}.sub{color:#6b7280;font-size:.9rem}
.kpis{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0}.kpi{flex:1;min-width:130px;border:1px solid #e5e7eb;border-radius:10px;padding:12px}
.kpi b{display:block;font-size:1.8rem}.crit b{color:#dc2626}table{border-collapse:collapse;width:100%;margin:8px 0}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #e5e7eb;font-size:.92rem}th{background:#f9fafb}
.bar{background:#38bdf8;height:10px;border-radius:5px}.rec{background:#fffbeb;border-left:4px solid #f59e0b;padding:8px 12px;margin:6px 0}
.ok{color:#15803d;font-weight:600}.partial{color:#b45309;font-weight:600}.gap{color:#b91c1c;font-weight:600}
footer{margin-top:32px;color:#6b7280;font-size:.8rem}@media print{body{margin:0}.kpi{break-inside:avoid}h2{break-after:avoid}}
"""


def _table(headers: list[str], rows: list[list]) -> str:
    head = "".join(f"<th>{_esc(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{_esc(c)}</td>" for c in row) + "</tr>" for row in rows)
    return f"<table><tr>{head}</tr>{body}</table>"


def render_html(r: dict) -> str:
    d, sy = r["data"], r["system"]
    sev = d["by_severity"]
    kpi = lambda label, val, cls="": f'<div class="kpi {cls}"><b>{_esc(val)}</b>{_esc(label)}</div>'  # noqa: E731
    parts = [
        f"<h1>Informe de seguridad</h1><div class='sub'>Ultimos {r['days']} dias &middot; generado {_esc(r['generated'])}"
        + (f" &middot; servidor {_esc(r['agent'])}" if r["agent"] else "")
        + (f" &middot; cliente {_esc(r['tenant'])}" if r["tenant"] else "") + "</div>",
        '<div class="kpis">'
        + kpi("eventos vigilados", d["events"]) + kpi("alertas", d["total"])
        + kpi("criticas", sev.get("critical", 0), "crit") + kpi("contenidas", d["contained"]) + kpi("sin resolver", d["open"])
        + "</div>",
        "<h2>Estado del sistema</h2>",
        _table(["Aspecto", "Estado"], [
            ["Modo de proteccion", sy["mode_text"]], ["Sensor", sy["backend"]],
            ["Reglas activas", f"{sy['rules_enabled']} (cubren {sy['mitre_techniques']} tecnicas MITRE ATT&CK)"],
            ["Monitor de archivos criticos", "Activo" if sy["fim_running"] else "Apagado"],
            ["Canales de aviso", ", ".join(sy["channels"]) or "Ninguno configurado"],
            ["Lista de IPs maliciosas automatica", "Activa" if sy["feeds_enabled"] else "Apagada"],
        ]),
    ]
    if d["by_day"]:
        mx = max(x["n"] for x in d["by_day"]) or 1
        rows = "".join(f"<tr><td>{_esc(x['day'])}</td><td style='width:70%'><div class='bar' style='width:{max(2, int(100 * x['n'] / mx))}%'></div></td><td>{x['n']}</td></tr>" for x in d["by_day"])
        parts.append(f"<h2>Alertas por dia</h2><table>{rows}</table>")
    if d["by_rule"]:
        parts.append("<h2>Que paso</h2>" + _table(["Que se detecto", "Veces"], [[x["title"] or x["rule"], x["n"]] for x in d["by_rule"]]))
    if len(d["by_agent"]) > 1:
        parts.append("<h2>Servidores mas afectados</h2>" + _table(["Servidor", "Alertas"], [[x["agent"], x["n"]] for x in d["by_agent"]]))
    if d["open_critical"]:
        parts.append("<h2>Criticas sin resolver</h2>" + _table(["Cuando", "Que", "Servidor"], [[x["ts"], x["title"], x["agent"] or "local"] for x in d["open_critical"]]))
    parts.append("<h2>Recomendaciones</h2>" + "".join(f"<div class='rec'>{_esc(x)}</div>" for x in r["recommendations"]))
    parts.append("<footer>Generado por ebpf-guard. Para PDF: imprimir desde el navegador (Ctrl+P) y elegir 'Guardar como PDF'.</footer>")
    return f"<!doctype html><html lang='es'><meta charset='utf-8'><title>Informe de seguridad</title><style>{_CSS}</style><body>{''.join(parts)}</body></html>"
