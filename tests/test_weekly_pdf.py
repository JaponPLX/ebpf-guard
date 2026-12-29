"""Pruebas del informe semanal en PDF (requiere reportlab, extra `pdf`)."""
import tempfile
import unittest
from pathlib import Path

try:
    import reportlab  # noqa: F401
    HAS_REPORTLAB = True
except ImportError:
    HAS_REPORTLAB = False

from ebpf_guard.engine import GuardEngine


def _alert(**kw):
    d = {
        "alert_id": "a1b2c3d4e5f6",
        "event_id": "e1",
        "ts": "2026-12-10T10:00:00",
        "rule": "ssh_bruteforce",
        "title": "Fuerza bruta contra SSH",
        "severity": "high",
        "score": 74,
        "sensor": "auth",
        "source": "authlog",
        "pid": 0, "ppid": 0, "uid": 0,
        "parent": "sshd", "comm": "sshd", "exec": "/usr/sbin/sshd",
        "container": False, "container_runtime": "host", "container_id": "",
        "action": "observed", "status": "open", "simulated": False,
        "mitre": ["T1110.001"], "triage": None, "forensics": None,
        "agent": "local", "tenant": "",
    }
    d.update(kw)
    return d


@unittest.skipUnless(HAS_REPORTLAB, "reportlab no instalado (extra pdf)")
class TestWeeklyPdf(unittest.TestCase):
    def engine(self):
        td = tempfile.mkdtemp()
        eng = GuardEngine(policy_path=None, db_path=str(Path(td) / "test.db"),
                          log_path=str(Path(td) / "alerts.jsonl"), console_alerts=False)
        self.addCleanup(eng.stop)
        return eng

    def test_pdf_exists_and_not_empty_with_alerts(self):
        from ebpf_guard.weekly_pdf import build_weekly_pdf

        eng = self.engine()
        eng.storage.insert_alert(_alert())
        eng.storage.insert_alert(_alert(alert_id="b2c3d4e5f6a7", rule="cryptominer_process",
                                        title="Proceso de mineria de criptomonedas",
                                        severity="critical", score=88, action="killed"))
        eng.storage.add_audit("system", "ip_blocked", "203.0.113.9", "Fuerza bruta SSH")
        with tempfile.TemporaryDirectory() as td:
            out = str(Path(td) / "informe-semanal.pdf")
            result = build_weekly_pdf(eng, days=3650, output=out)
            p = Path(result)
            self.assertTrue(p.exists())
            self.assertGreater(p.stat().st_size, 0)
            self.assertEqual(p.read_bytes()[:5], b"%PDF-")

    def test_pdf_with_no_alerts(self):
        from ebpf_guard.weekly_pdf import build_weekly_pdf

        eng = self.engine()
        with tempfile.TemporaryDirectory() as td:
            out = str(Path(td) / "informe-vacio.pdf")
            result = build_weekly_pdf(eng, days=7, output=out)
            p = Path(result)
            self.assertTrue(p.exists())
            self.assertGreater(p.stat().st_size, 0)
            self.assertEqual(p.read_bytes()[:5], b"%PDF-")


if __name__ == "__main__":
    unittest.main()
