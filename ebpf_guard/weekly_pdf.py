"""Informe semanal en PDF, en espanol y en lenguaje sencillo.

Se genera a partir del mismo informe HTML/Markdown (`report.build_report`) para
no duplicar la logica de agregacion. Requiere reportlab (extra opcional `pdf`):
si no esta instalado, se explica como instalarlo en lugar de fallar sin mas.
"""
import datetime
import html

from . import report as report_mod

SEV_ES = {"critical": "Critica", "high": "Alta", "medium": "Media", "low": "Baja"}
ACTION_ES = {
    "killed": "Procesos terminados",
    "tree_killed": "Procesos terminados (con sus hijos)",
    "kernel_killed": "Procesos terminados en el kernel",
    "paused": "Procesos congelados",
    "isolated": "Red de contenedor aislada",
    "resumed": "Procesos reanudados",
    "unisolated": "Aislamientos retirados",
    "observed": "Solo observadas (sin accion)",
    "would_kill": "Se habrian terminado (simulacro)",
    "would_kill_tree": "Se habrian terminado con sus hijos (simulacro)",
    "would_pause": "Se habrian congelado (simulacro)",
    "would_isolate": "Se habria aislado la red (simulacro)",
}


def _require_reportlab():
    try:
        from reportlab.lib import colors  # noqa: F401
        from reportlab.lib.pagesizes import A4  # noqa: F401
        from reportlab.lib.styles import getSampleStyleSheet  # noqa: F401
        from reportlab.platypus import SimpleDocTemplate  # noqa: F401
    except ImportError as exc:
        raise RuntimeError(
            "reportlab no esta instalado. Instala el extra PDF con:\n"
            "    pip install \"ebpf-guard[pdf]\"\n"
            "o bien:  pip install reportlab>=4.0"
        ) from exc


def _plain_summary(r: dict, actions: dict, ips_blocked: int) -> str:
    d = r["data"]
    total = d["total"]
    contained = d["contained"]
    would = d["would_have"]
    crit = d["by_severity"].get("critical", 0)
    if total == 0:
        return (
            "Esta semana no se detecto ningun ataque contra este servidor. "
            "El sistema estuvo vigilando y no encontro nada sospechoso que avisar."
        )
    parts = [f"Esta semana se detectaron {total} alerta(s) de seguridad"]
    if crit:
        parts.append(f", de las cuales {crit} fueron criticas")
    parts.append(". ")
    if contained:
        parts.append(f"Se frenaron {contained} ataque(s) de forma automatica o por el equipo ")
        parts.append("(procesos terminados, congelados o aislados). ")
    if ips_blocked:
        parts.append(f"Ademas, se bloquearon {ips_blocked} direccion(es) IP por intentar entrar por SSH muchas veces. ")
    if would:
        parts.append(
            f"En modo simulacro se habrian tomado {would} accion(es) mas, sin tocar ningun proceso. "
        )
    open_n = d["open"]
    if open_n:
        parts.append(f"Quedan {open_n} alerta(s) sin revisar: miralas primero en la consola. ")
    else:
        parts.append("No queda ninguna alerta sin revisar. ")
    return "".join(parts)


def build_weekly_pdf(engine, days: int = 7, output: str | None = None, tenant: str | None = None) -> str:
    """Genera el PDF semanal y devuelve la ruta del archivo creado.
    Con `tenant`, solo cifras de ese cliente."""
    _require_reportlab()
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    r = report_mod.build_report(engine, days, tenant=tenant)
    d = r["data"]
    actions = engine.storage.action_counts(r["since"], tenant=tenant)
    audit = d.get("audit", [])
    ips_blocked = sum(x["n"] for x in audit if x.get("action") == "ip_blocked")
    ips_would = sum(x["n"] for x in audit if x.get("action") == "ip_block_would")

    out = output or "informe-semanal.pdf"
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("Titulo", parent=styles["Title"], fontSize=20, spaceAfter=4 * mm)
    h2 = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=14, spaceBefore=6 * mm, spaceAfter=2 * mm)
    body = ParagraphStyle("Cuerpo", parent=styles["BodyText"], fontSize=11, leading=15)
    small = ParagraphStyle("Pequeno", parent=styles["BodyText"], fontSize=9, leading=12, textColor=colors.HexColor("#6b7280"))

    def tbl(headers, rows):
        data = [[Paragraph(f"<b>{html.escape(h)}</b>", body) for h in headers]]
        for row in rows:
            data.append([Paragraph(html.escape(str(c)), body) for c in row])
        t = Table(data, colWidths=[85 * mm, 85 * mm] if len(headers) == 2 else None, repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f3f4f6")]),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#d1d5db")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ]))
        return t

    story = []
    story.append(Paragraph("Informe semanal de seguridad", title_style))
    periodo = f"Periodo: ultimos {r['days']} dias ({r['since'][:10]} a {r['generated'][:10]}) - Generado: {r['generated']}"
    if r["agent"]:
        periodo += f" - Servidor: {html.escape(r['agent'])}"
    if r["tenant"]:
        periodo += f" - Cliente: {html.escape(r['tenant'])}"
    story.append(Paragraph(periodo, small))
    story.append(Spacer(1, 4 * mm))

    story.append(Paragraph("Resumen en lenguaje sencillo", h2))
    story.append(Paragraph(_plain_summary(r, actions, ips_blocked), body))

    sev = d["by_severity"]
    story.append(Paragraph("Cifras de la semana", h2))
    story.append(tbl(["Que", "Cantidad"], [
        ["Alertas generadas", d["total"]],
        ["Alertas criticas", sev.get("critical", 0)],
        ["Alertas altas", sev.get("high", 0)],
        ["Alertas medias", sev.get("medium", 0)],
        ["Alertas bajas", sev.get("low", 0)],
        ["Eventos vigilados", d["events"]],
        ["Incidentes correlacionados", d["incidents"]],
        ["Alertas sin resolver", d["open"]],
        ["Acciones tomadas (contenidas)", d["contained"]],
        ["IPs bloqueadas por fuerza bruta SSH", ips_blocked],
        ["IPs que se habrian bloqueado (simulacro)", ips_would],
    ]))

    story.append(Paragraph("Alertas por regla (las 5 mas frecuentes)", h2))
    top_rules = d["by_rule"][:5]
    if top_rules:
        story.append(tbl(["Regla", "Veces"], [[x["title"] or x["rule"], x["n"]] for x in top_rules]))
    else:
        story.append(Paragraph("No hubo alertas esta semana.", body))

    story.append(Paragraph("Acciones tomadas", h2))
    action_rows = [[ACTION_ES.get(k, k), v] for k, v in sorted(actions.items(), key=lambda kv: -kv[1]) if v]
    if ips_blocked:
        action_rows.append(["IPs bloqueadas por fuerza bruta SSH", ips_blocked])
    if action_rows:
        story.append(tbl(["Accion", "Veces"], action_rows))
    else:
        story.append(Paragraph("No se tomo ninguna accion esta semana.", body))

    story.append(Paragraph("Servidores y agentes que reportaron", h2))
    if d["by_agent"]:
        story.append(tbl(["Servidor", "Alertas"], [[x["agent"], x["n"]] for x in d["by_agent"]]))
    else:
        story.append(Paragraph("Sin datos de agentes esta semana.", body))

    if d["open_critical"]:
        story.append(Paragraph("Alertas criticas sin resolver", h2))
        story.append(tbl(["Cuando", "Que"], [[x["ts"], x["title"]] for x in d["open_critical"]]))

    story.append(Paragraph("Recomendaciones", h2))
    for rec in r["recommendations"]:
        story.append(Paragraph(f"- {html.escape(rec)}", body))
    story.append(Spacer(1, 6 * mm))
    story.append(Paragraph(
        "Generado por ebpf-guard. Este informe resume lo que el sistema detecto; "
        "no certifica cumplimiento de ninguna norma.",
        small,
    ))

    doc = SimpleDocTemplate(out, pagesize=A4, title="Informe semanal de seguridad - ebpf-guard",
                            author="ebpf-guard", lang="es")
    doc.build(story)
    return out
