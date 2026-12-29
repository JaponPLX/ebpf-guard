import json
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from ebpf_guard.engine import GuardEngine
from ebpf_guard.server.api import start_server_background


class TestServerAPI(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        root = Path(self.td.name)
        self.engine = GuardEngine(
            policy_path=str(root / "policy.yaml"),
            db_path=str(root / "test.db"),
            log_path=str(root / "alerts.jsonl"),
        )
        self.srv, _ = start_server_background(self.engine, host="127.0.0.1", port=0)
        port = self.srv.server_address[1]
        self.base = f"http://127.0.0.1:{port}"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.engine.stop()
        self.td.cleanup()

    def _req(self, path, method="GET", body=None):
        data = None if body is None else json.dumps(body).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base}{path}",
            data=data,
            method=method,
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8")

    def test_static_and_endpoints(self):
        st, html = self._req("/")
        self.assertEqual(st, 200)
        self.assertIn("ebpf-guard", html)

        st, css = self._req("/static/styles.css")
        self.assertEqual(st, 200)
        self.assertIn(".app-shell", css)

        st, js = self._req("/static/app.js")
        self.assertEqual(st, 200)
        self.assertIn("connectSSE", js)

        st, raw = self._req("/api/status")
        self.assertEqual(st, 200)
        self.assertIn("stats", json.loads(raw))

        # Run full killchain simulation
        st, sim_raw = self._req("/api/simulate", method="POST", body={"scenario": "full_killchain"})
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(sim_raw)["events_emitted"], 12)

        # Alerts populated
        _, alerts_raw = self._req("/api/alerts")
        alerts = json.loads(alerts_raw)["items"]
        self.assertGreaterEqual(len(alerts), 6)
        first_id = alerts[0]["alert_id"]

        # Contain action + triage + allowlist
        _, act_raw = self._req(f"/api/alerts/{first_id}/action", method="POST", body={"action": "pause"})
        self.assertEqual(json.loads(act_raw)["action"], "simulated_paused")

        _, tri_raw = self._req(f"/api/alerts/{first_id}/triage", method="POST", body={})
        self.assertIsNotNone(json.loads(tri_raw)["triage"])

        _, alw_raw = self._req(f"/api/alerts/{first_id}/allowlist", method="POST", body={})
        self.assertEqual(json.loads(alw_raw)["alert"]["status"], "false_positive")

        # Guided baseline learning + drift
        self._req("/api/simulate", method="POST", body={"scenario": "baseline_normal", "learn_baseline": True})
        self._req("/api/simulate", method="POST", body={"scenario": "baseline_drift_attack"})
        _, drift_raw = self._req("/api/alerts?rule=baseline_drift")
        self.assertGreaterEqual(len(json.loads(drift_raw)["items"]), 1)

        # Export CSV
        _, csv_raw = self._req("/api/export?format=csv")
        self.assertIn("alert_id,ts,severity", csv_raw)

        # New endpoints: topology, mitre, incidents + report, custom rule create/delete, forensics, fim demo
        _, topo_raw = self._req("/api/topology")
        self.assertGreater(len(json.loads(topo_raw)["nodes"]), 0)

        _, mitre_raw = self._req("/api/mitre")
        self.assertTrue(len(json.loads(mitre_raw)["tactics"]) >= 5)

        _, inc_raw = self._req("/api/incidents")
        incidents = json.loads(inc_raw)["items"]
        self.assertGreaterEqual(len(incidents), 1)
        inc_id = incidents[0]["incident_id"]
        _, md_report = self._req(f"/api/incidents/{inc_id}/report")
        self.assertIn("Reporte de Incidente SOC", md_report)

        _, for_raw = self._req(f"/api/alerts/{first_id}/forensics", method="POST", body={})
        self.assertIsNotNone(json.loads(for_raw)["forensics"])

        st, rule_raw = self._req("/api/rules", method="POST", body={
            "id": "api_custom_rule",
            "title": "Regla desde API",
            "sensor": "execve",
            "severity": "medium",
            "action": "observe",
            "match": {"exec_regex": "/usr/bin/id"},
        })
        self.assertEqual(st, 201)
        self.assertEqual(json.loads(rule_raw)["id"], "api_custom_rule")
        st, _ = self._req("/api/rules/api_custom_rule", method="DELETE")
        self.assertEqual(st, 200)

        _, fim_raw = self._req("/api/fim/demo", method="POST", body={})
        self.assertGreaterEqual(json.loads(fim_raw)["events_emitted"], 1)

        _, intel_raw = self._req("/api/intel")
        self.assertIn("default_ips", json.loads(intel_raw))

        # SSE stream emits initial status event
        with urllib.request.urlopen(f"{self.base}/api/stream", timeout=5) as resp:
            first_line = resp.readline().decode("utf-8")
            self.assertIn("event: status", first_line)

    def test_bearer_token_enforcement(self):
        td2 = tempfile.TemporaryDirectory()
        eng2 = GuardEngine(
            policy_path=str(Path(td2.name) / "p.yaml"),
            db_path=str(Path(td2.name) / "d.db"),
            log_path=str(Path(td2.name) / "a.jsonl"),
        )
        srv2, _ = start_server_background(eng2, host="127.0.0.1", port=0, auth_token="secret-tok-123")
        base2 = f"http://127.0.0.1:{srv2.server_address[1]}"
        try:
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"{base2}/api/status", timeout=3)
            self.assertEqual(ctx.exception.code, 401)
            ctx.exception.close()

            req = urllib.request.Request(
                f"{base2}/api/status",
                headers={"Authorization": "Bearer secret-tok-123"},
            )
            with urllib.request.urlopen(req, timeout=3) as r:
                self.assertEqual(r.status, 200)
        finally:
            srv2.shutdown()
            srv2.server_close()
            eng2.stop()
            td2.cleanup()

    def test_frontend_dom_ids_match_js(self):
        import re
        static_dir = Path(__file__).resolve().parent.parent / "ebpf_guard" / "server" / "static"
        html = (static_dir / "index.html").read_text(encoding="utf-8")
        js = (static_dir / "app.js").read_text(encoding="utf-8")
        ids_defined = set(re.findall(r'id=["\']([^"\']+)["\']', html + "\n" + js))
        ids_in_js = set(re.findall(r'\$\(["\']([^"\']+)["\']\)', js))
        missing = sorted(ids_in_js - ids_defined)
        self.assertEqual(missing, [], f"IDs referenciados en app.js no definidos: {missing}")


if __name__ == "__main__":
    unittest.main()
