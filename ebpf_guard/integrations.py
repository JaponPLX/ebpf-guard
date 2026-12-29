"""Integraciones externas asincronas: Slack, Discord, SIEM, syslog CEF, Telegram, correo SMTP y WhatsApp (Twilio)."""
import base64
import json
import os
import queue
import smtplib
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage
from typing import Callable

from .explain import explain_alert

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _post_json(url: str, payload: dict, timeout: int = 8) -> tuple[bool, str]:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={"content-type": "application/json", "user-agent": "ebpf-guard/1.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return True, f"HTTP {resp.status}"
    except urllib.error.HTTPError as exc:
        return False, f"HTTP {exc.code}"
    except Exception as exc:
        return False, type(exc).__name__


def _format_slack(alert: dict) -> dict:
    sev = str(alert.get("severity", "medium")).upper()
    scope = alert.get("container_runtime", "host")
    return {
        "text": (
            f"*[ebpf-guard | {sev}]* `{alert.get('rule')}` "
            f"| `{alert.get('parent')}({alert.get('ppid')})` -> `{alert.get('exec')}({alert.get('pid')})` "
            f"| ambito=`{scope}` accion=`{alert.get('action')}`\n{explain_alert(alert)['what']}"
        )
    }


def _format_discord(alert: dict) -> dict:
    sev = str(alert.get("severity", "medium")).upper()
    color_map = {"CRITICAL": 0xEF4444, "HIGH": 0xF97316, "MEDIUM": 0xEAB308, "LOW": 0x38BDF8}
    return {
        "embeds": [
            {
                "title": f"[{sev}] {alert.get('title') or alert.get('rule')}",
                "description": alert.get("description", ""),
                "color": color_map.get(sev, 0x38BDF8),
                "fields": [
                    {"name": "Proceso", "value": f"{alert.get('parent')} -> {alert.get('exec')}", "inline": True},
                    {"name": "PID / UID", "value": f"{alert.get('pid')} / {alert.get('uid')}", "inline": True},
                    {"name": "Accion", "value": str(alert.get("action", "observed")), "inline": True},
                ],
            }
        ]
    }


CEF_SEVERITY = {"low": 3, "medium": 5, "high": 8, "critical": 10}


def _cef_header(val: object) -> str:
    return str(val).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def _cef_ext(val: object) -> str:
    return str(val).replace("\\", "\\\\").replace("=", "\\=").replace("\n", "\\n").replace("\r", "\\n")


def format_cef(alert: dict, version: str = "1.0.0") -> str:
    """Alerta en formato CEF (ArcSight, Splunk, Sentinel, QRadar, Elastic lo ingieren de serie)."""
    sev = CEF_SEVERITY.get(str(alert.get("severity", "medium")).lower(), 5)
    header = "|".join(
        _cef_header(x)
        for x in (
            "CEF:0",
            "ebpf-guard",
            "ebpf-guard",
            version,
            alert.get("rule", "unknown"),
            alert.get("title") or alert.get("rule", "alert"),
            sev,
        )
    )
    fields = {
        "rt": alert.get("ts", ""),
        "act": alert.get("action", ""),
        "msg": alert.get("description", ""),
        "sproc": alert.get("parent", ""),
        "spid": alert.get("ppid", ""),
        "dproc": alert.get("exec", ""),
        "dpid": alert.get("pid", ""),
        "suid": alert.get("uid", ""),
        "dst": alert.get("dst_ip", ""),
        "dhost": alert.get("dst_host", ""),
        "dpt": alert.get("dst_port", "") or "",
        "cs1Label": "containerId",
        "cs1": alert.get("container_id", ""),
        "cs2Label": "mitre",
        "cs2": ",".join(alert.get("mitre", []) or []),
        "cs3Label": "alertId",
        "cs3": alert.get("alert_id", ""),
    }
    ext = " ".join(f"{k}={_cef_ext(v)}" for k, v in fields.items() if v not in ("", None))
    return f"{header}|{ext}"


def send_syslog(host: str, port: int, proto: str, message: str, severity: str = "medium", timeout: int = 5) -> tuple[bool, str]:
    """Envia un mensaje syslog (RFC 3164, facility local0) por UDP o TCP."""
    sev_num = {"low": 6, "medium": 5, "high": 4, "critical": 2}.get(str(severity).lower(), 5)
    pri = 16 * 8 + sev_num
    stamp = time.strftime("%b %d %H:%M:%S")
    line = f"<{pri}>{stamp} {socket.gethostname()} ebpf-guard: {message}"
    data = line.encode("utf-8", errors="replace")
    try:
        if str(proto).lower() == "tcp":
            with socket.create_connection((host, int(port)), timeout=timeout) as sock:
                sock.sendall(data + b"\n")
        else:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.sendto(data, (host, int(port)))
        return True, f"{proto}://{host}:{port}"
    except Exception as exc:
        return False, type(exc).__name__


def format_text(alert: dict) -> str:
    """Texto plano para canales de mensajeria (Telegram, WhatsApp, correo)."""
    sev = str(alert.get("severity", "medium")).upper()
    lines = [
        f"[{sev}] {alert.get('title') or alert.get('rule')}",
        f"Regla: {alert.get('rule')}",
    ]
    if alert.get("agent"):
        lines.append(f"Servidor: {alert['agent']}")
    if alert.get("exec") or alert.get("parent"):
        lines.append(f"Proceso: {alert.get('parent', '')} -> {alert.get('exec', '')} (pid {alert.get('pid', 0)})")
    if alert.get("container_id"):
        lines.append(f"Contenedor: {alert['container_id']}")
    if alert.get("dst_ip"):
        lines.append(f"IP: {alert['dst_ip']}" + (f" ({alert['dst_host']})" if alert.get("dst_host") else ""))
    lines.append(f"Accion: {alert.get('action', '')}")
    if alert.get("mitre"):
        lines.append(f"MITRE: {', '.join(alert['mitre'])}")
    info = explain_alert(alert)
    lines += ["", f"Que paso: {info['what']}", f"Que hacer: {info['todo']}"]
    return "\n".join(lines)


def send_telegram(cfg: dict, text: str) -> tuple[bool, str]:
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "")
    chat = cfg.get("telegram_chat_id", "")
    if not token or not chat:
        return False, "falta TELEGRAM_BOT_TOKEN o telegram_chat_id"
    base = str(cfg.get("telegram_api_base") or "https://api.telegram.org").rstrip("/")
    return _post_json(f"{base}/bot{token}/sendMessage", {"chat_id": chat, "text": text[:3900], "disable_web_page_preview": True})


def send_email(cfg: dict, subject: str, body: str, html: str | None = None, timeout: int = 15) -> tuple[bool, str]:
    recipients = [r.strip() for r in str(cfg.get("email_to", "")).split(",") if r.strip()]
    host = cfg.get("smtp_host", "")
    if not recipients or not host:
        return False, "falta email_to o smtp_host"
    msg = EmailMessage()
    msg["Subject"] = " ".join(str(subject).split())[:200]
    msg["From"] = cfg.get("email_from") or cfg.get("smtp_user") or "ebpf-guard@localhost"
    msg["To"] = ", ".join(recipients)
    msg.set_content(body)
    if html:
        msg.add_alternative(html, subtype="html")
    port = int(cfg.get("smtp_port", 587))
    ctx = ssl.create_default_context()
    try:
        if port == 465:
            server = smtplib.SMTP_SSL(host, port, timeout=timeout, context=ctx)
        else:
            server = smtplib.SMTP(host, port, timeout=timeout)
            if cfg.get("smtp_starttls", True):
                server.starttls(context=ctx)
        with server:
            password = os.environ.get("SMTP_PASSWORD", "")
            if cfg.get("smtp_user") and password:
                server.login(cfg["smtp_user"], password)
            server.send_message(msg)
        return True, f"smtp://{host}:{port}"
    except Exception as exc:
        return False, type(exc).__name__


def send_whatsapp(cfg: dict, text: str) -> tuple[bool, str]:
    """WhatsApp via Twilio. Fuera de la ventana de 24 h Meta exige plantillas aprobadas."""
    sid = cfg.get("twilio_account_sid", "")
    token = os.environ.get("TWILIO_AUTH_TOKEN", "")
    to, frm = cfg.get("whatsapp_to", ""), cfg.get("whatsapp_from", "")
    if not (sid and token and to and frm):
        return False, "falta twilio_account_sid, TWILIO_AUTH_TOKEN, whatsapp_to o whatsapp_from"
    base = str(cfg.get("twilio_api_base") or "https://api.twilio.com").rstrip("/")
    data = urllib.parse.urlencode(
        {"From": f"whatsapp:{frm}", "To": f"whatsapp:{to}", "Body": text[:1500]}
    ).encode()
    auth = base64.b64encode(f"{sid}:{token}".encode()).decode()
    req = urllib.request.Request(
        f"{base}/2010-04-01/Accounts/{urllib.parse.quote(sid)}/Messages.json",
        data=data, method="POST",
        headers={"Authorization": f"Basic {auth}", "content-type": "application/x-www-form-urlencoded"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return True, f"HTTP {resp.status}"
    except urllib.error.HTTPError as exc:
        return False, f"HTTP {exc.code}"
    except Exception as exc:
        return False, type(exc).__name__


class WebhookNotifier:
    """Despacha alertas a Slack, Discord y SIEM sin bloquear el hilo de sensores."""

    def __init__(self, get_cfg: Callable[[], dict]):
        self._get_cfg = get_cfg
        self._queue: "queue.Queue[dict]" = queue.Queue(maxsize=200)
        self._started = False
        self._sent_at: dict[tuple, float] = {}
        self._throttle_lock = threading.Lock()

    def _throttled(self, channel: str, alert: dict, window: float) -> bool:
        """True si ya se aviso por este canal lo mismo hace menos de `window` segundos."""
        if alert.get("rule") == "webhook_connectivity_test" or window <= 0:
            return False
        key = (channel, alert.get("rule"), alert.get("agent", ""), alert.get("exec"), alert.get("container_id"))
        now_ts = time.monotonic()
        with self._throttle_lock:
            last = self._sent_at.get(key)
            if last is not None and now_ts - last < window:
                return True
            if len(self._sent_at) > 2048:
                self._sent_at.clear()
            self._sent_at[key] = now_ts
            return False

    def start(self) -> None:
        if self._started:
            return
        self._started = True
        threading.Thread(target=self._loop, daemon=True, name="ebpf-guard-webhooks").start()

    def enqueue(self, alert: dict) -> None:
        cfg = self._get_cfg()
        if not cfg.get("enabled"):
            return
        min_rank = SEVERITY_RANK.get(cfg.get("min_severity", "high"), 3)
        alert_rank = SEVERITY_RANK.get(alert.get("severity", "medium"), 2)
        if alert_rank < min_rank:
            return
        if not self._started:
            self.start()
        try:
            self._queue.put_nowait(alert)
        except queue.Full:
            pass

    def dispatch_now(self, alert: dict, cfg: dict | None = None) -> dict[str, str]:
        conf = cfg or self._get_cfg()
        results: dict[str, str] = {}
        if conf.get("slack_url"):
            ok, msg = _post_json(conf["slack_url"], _format_slack(alert))
            results["slack"] = f"ok ({msg})" if ok else f"error ({msg})"
        if conf.get("discord_url"):
            ok, msg = _post_json(conf["discord_url"], _format_discord(alert))
            results["discord"] = f"ok ({msg})" if ok else f"error ({msg})"
        if conf.get("siem_url"):
            ok, msg = _post_json(conf["siem_url"], {"source": "ebpf-guard", "alert": alert})
            results["siem"] = f"ok ({msg})" if ok else f"error ({msg})"
        if conf.get("syslog_host"):
            ok, msg = send_syslog(
                conf["syslog_host"],
                conf.get("syslog_port", 514),
                conf.get("syslog_proto", "udp"),
                format_cef(alert),
                alert.get("severity", "medium"),
            )
            results["syslog"] = f"ok ({msg})" if ok else f"error ({msg})"

        window = float(conf.get("throttle_seconds", 60))
        text = format_text(alert)
        subject = f"[ebpf-guard {str(alert.get('severity', '')).upper()}] {alert.get('title') or alert.get('rule')}"
        channels = (
            ("telegram", conf.get("telegram_chat_id"), lambda: send_telegram(conf, text)),
            ("email", conf.get("email_to") and conf.get("smtp_host"), lambda: send_email(conf, subject, text)),
            ("whatsapp", conf.get("whatsapp_to"), lambda: send_whatsapp(conf, text)),
        )
        for name, configured, sender in channels:
            if not configured:
                continue
            if self._throttled(name, alert, window):
                results[name] = "omitido (aviso repetido reciente)"
                continue
            ok, msg = sender()
            results[name] = f"ok ({msg})" if ok else f"error ({msg})"
        return results

    def _loop(self) -> None:
        while True:
            alert = self._queue.get()
            try:
                self.dispatch_now(alert)
            except Exception:
                pass
