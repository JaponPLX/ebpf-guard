"""Ventana de escritorio PySide6 con System Tray y notificaciones de alertas criticas."""
import json
import sys
import urllib.request
import webbrowser

from ..server.api import start_server_background


def _fetch_json(url: str, timeout: float = 0.8) -> dict | None:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            if r.status == 200:
                return json.loads(r.read().decode("utf-8"))
    except Exception:
        pass
    return None


def launch_desktop(engine, host: str = "127.0.0.1", port: int = 8765) -> None:
    """Inicia la app de escritorio Qt conectada al daemon activo o al servidor embebido."""
    try:
        from PySide6.QtCore import Qt, QTimer, QUrl
        from PySide6.QtGui import QAction, QColor, QIcon, QPainter, QPixmap
        from PySide6.QtWebEngineWidgets import QWebEngineView
        from PySide6.QtWidgets import QApplication, QMainWindow, QMenu, QSystemTrayIcon, QToolBar
    except ImportError as exc:
        sys.exit(f"PySide6/QtWebEngine no disponible ({exc}). Usa 'ebpf-guard ui' en tu navegador.")

    base_url = f"http://{host}:{port}"
    srv = None
    if _fetch_json(f"{base_url}/api/status") is None:
        srv, _ = start_server_background(engine, host=host, port=port)

    app = QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName("ebpf-guard")

    # Icono vectorial simple para ventana y bandeja del sistema
    pm = QPixmap(64, 64)
    pm.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pm)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setBrush(QColor("#0ea5e9"))
    painter.setPen(Qt.PenStyle.NoPen)
    painter.drawRoundedRect(4, 4, 56, 56, 14, 14)
    painter.setPen(QColor("#04101c"))
    painter.drawText(pm.rect(), Qt.AlignmentFlag.AlignCenter, "eBPF")
    painter.end()
    app_icon = QIcon(pm)

    win = QMainWindow()
    win.setWindowTitle("ebpf-guard — Consola SOC Runtime")
    win.setWindowIcon(app_icon)
    win.resize(1400, 880)

    view = QWebEngineView(win)
    view.setUrl(QUrl(base_url))
    win.setCentralWidget(view)

    tb = QToolBar("Controles", win)
    win.addToolBar(tb)

    act_reload = QAction("Recargar", win)
    act_reload.triggered.connect(view.reload)
    tb.addAction(act_reload)

    act_browser = QAction("Abrir en Navegador", win)
    act_browser.triggered.connect(lambda: webbrowser.open(base_url))
    tb.addAction(act_browser)

    tray = None
    if QSystemTrayIcon.isSystemTrayAvailable():
        tray = QSystemTrayIcon(app_icon, win)
        menu = QMenu()
        show_act = menu.addAction("Mostrar Consola")
        show_act.triggered.connect(lambda: (win.showNormal(), win.raise_(), win.activateWindow()))
        hide_act = menu.addAction("Minimizar a Bandeja")
        hide_act.triggered.connect(win.hide)
        quit_act = menu.addAction("Salir")
        quit_act.triggered.connect(app.quit)
        tray.setContextMenu(menu)
        tray.setToolTip("ebpf-guard Runtime SOC")
        tray.show()

        seen_alert_ids: set[str] = set()
        timer = QTimer(win)

        def poll_critical() -> None:
            data = _fetch_json(f"{base_url}/api/alerts?limit=5&severity=critical", timeout=0.6)
            if not data:
                return
            for a in data.get("items", []):
                aid = a.get("alert_id")
                if aid and aid not in seen_alert_ids:
                    seen_alert_ids.add(aid)
                    if len(seen_alert_ids) > 1:
                        tray.showMessage(
                            f"Alerta CRÍTICA: {a.get('rule')}",
                            f"{a.get('parent')} -> {a.get('exec')} (accion: {a.get('action')})",
                            QSystemTrayIcon.MessageIcon.Critical,
                            4500,
                        )

        timer.timeout.connect(poll_critical)
        timer.start(3500)

    win.show()
    try:
        app.exec()
    finally:
        if srv is not None:
            srv.shutdown()
            srv.server_close()
