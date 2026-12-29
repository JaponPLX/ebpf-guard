import tempfile
import unittest
from pathlib import Path

from ebpf_guard.ai_triage import offline_heuristic_triage
from ebpf_guard.baseline import BaselineProfiler
from ebpf_guard.doctor import run_diagnostics
from ebpf_guard.engine import GuardEngine
from ebpf_guard.enrichment import parse_cgroup_text
from ebpf_guard.policy import PolicyManager
from ebpf_guard.response import ResponseController
from ebpf_guard.rules import RuleEngine
from ebpf_guard.sensors.ebpf_bcc import get_bpf_source
from ebpf_guard.storage import Storage


class TestEnrichmentAndRules(unittest.TestCase):
    def test_parse_cgroup_variants(self):
        d = parse_cgroup_text("0::/system.slice/docker-0123456789abcdef0123456789abcdef.scope")
        self.assertTrue(d["container"])
        self.assertEqual(d["container_runtime"], "docker")
        self.assertEqual(d["container_id"], "0123456789ab")

        k = parse_cgroup_text("12:pids:/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-podabc12345_67.slice/cri-containerd-fedcba9876543210.scope")
        self.assertTrue(k["container"])
        self.assertEqual(k["container_runtime"], "containerd")
        self.assertTrue(k["k8s_pod"].startswith("abc12345"))

        h = parse_cgroup_text("0::/user.slice/user-1000.slice/session-1.scope")
        self.assertFalse(h["container"])
        self.assertEqual(h["container_runtime"], "host")

    def test_multi_sensor_rule_engine(self):
        pm = PolicyManager()
        re_engine = RuleEngine(pm)

        rce = re_engine.evaluate_event({
            "sensor": "execve", "pid": 100, "ppid": 90, "uid": 33,
            "comm": "sh", "pcomm": "nginx", "fname": "/bin/sh", "container": True,
        })
        self.assertEqual([a["rule"] for a in rce], ["service_spawned_shell"])

        dl = re_engine.evaluate_event({
            "sensor": "execve", "pid": 101, "ppid": 100, "uid": 33,
            "comm": "curl", "pcomm": "sh", "fname": "/usr/bin/curl", "container": True,
        })
        self.assertEqual([a["rule"] for a in dl], ["service_downloader_exec"])

        mem = re_engine.evaluate_event({
            "sensor": "execve", "pid": 102, "ppid": 90, "uid": 1000,
            "comm": "x", "pcomm": "python3", "fname": "/dev/shm/.x", "container": True,
        })
        self.assertEqual([a["rule"] for a in mem], ["temp_or_memfd_exec"])

        conn = re_engine.evaluate_event({
            "sensor": "connect", "pid": 103, "ppid": 90, "uid": 33,
            "comm": "bash", "pcomm": "node", "fname": "185.220.101.45:4444",
            "dst_ip": "185.220.101.45", "dst_port": 4444, "container": True,
        })
        self.assertEqual([a["rule"] for a in conn], ["service_outbound_reverse_shell", "ioc_match"])

        op = re_engine.evaluate_event({
            "sensor": "openat", "pid": 104, "ppid": 100, "uid": 0,
            "comm": "cat", "pcomm": "sh", "fname": "/etc/shadow", "container": True,
        })
        self.assertEqual([a["rule"] for a in op], ["sensitive_file_access"])

        pe = re_engine.evaluate_event({
            "sensor": "priv_esc", "pid": 105, "ppid": 100, "uid": 1000, "euid": 0,
            "old_uid": 1000, "new_uid": 0, "comm": "suidbin", "pcomm": "sh",
            "fname": "setuid(1000->0)", "container": True,
        })
        self.assertEqual([a["rule"] for a in pe], ["privilege_escalation"])

    def test_allowlist_suppresses_rule(self):
        pm = PolicyManager()
        pm.add_allowlist({"rule": "service_spawned_shell", "parent": "nginx", "exec": "/bin/sh"})
        re_engine = RuleEngine(pm)
        alerts = re_engine.evaluate_event({
            "sensor": "execve", "pid": 100, "ppid": 90, "uid": 33,
            "comm": "sh", "pcomm": "nginx", "fname": "/bin/sh", "container": True,
        })
        self.assertEqual(alerts, [])


class TestBaselineStorageResponse(unittest.TestCase):
    def test_baseline_learning_and_drift(self):
        st = Storage(":memory:")
        pm = PolicyManager()
        bp = BaselineProfiler(st, min_samples=3)

        pm.update_settings({"mode": "learning"})
        for idx in range(3):
            ev = {
                "sensor": "execve", "pid": 200 + idx, "ppid": 10, "uid": 33,
                "comm": "gunicorn", "pcomm": "nginx", "fname": "/usr/bin/gunicorn",
                "container": True, "container_runtime": "docker", "container_id": "abc123",
            }
            self.assertIsNone(bp.observe_or_detect(ev, pm.get_policy()))

        pm.update_settings({"mode": "observe"})
        drift = bp.observe_or_detect({
            "sensor": "execve", "pid": 250, "ppid": 10, "uid": 33,
            "comm": "nmap", "pcomm": "nginx", "fname": "/usr/bin/nmap",
            "container": True, "container_runtime": "docker", "container_id": "abc123",
        }, pm.get_policy())
        self.assertIsNotNone(drift)
        self.assertEqual(drift["rule"], "baseline_drift")
        st.close()

    def test_response_safety_and_cooldown(self):
        rc = ResponseController(cooldown_seconds=60)
        self.assertEqual(rc.execute("kill", 1), "protected_pid")
        self.assertEqual(rc.execute("kill", 999999, simulated=True, rule="r1", enforce_cooldown=True), "simulated_killed")
        self.assertEqual(rc.execute("kill", 999999, simulated=True, rule="r1", enforce_cooldown=True), "cooldown_skipped")

    def test_storage_export_and_offline_triage(self):
        with tempfile.TemporaryDirectory() as td:
            eng = GuardEngine(
                policy_path=str(Path(td) / "policy.yaml"),
                db_path=str(Path(td) / "test.db"),
                log_path=str(Path(td) / "alerts.jsonl"),
            )
            eng.policy.update_settings({"mode": "enforce"})
            res = eng.run_simulation("web_rce", delay_s=0)
            self.assertEqual(res["events_emitted"], 2)

            alerts = eng.storage.list_alerts()
            self.assertEqual(len(alerts), 2)
            self.assertEqual(alerts[0]["status"], "contained")

            triage = offline_heuristic_triage(alerts[0])
            self.assertIn("explanation", triage)
            self.assertEqual(triage["provider"], "offline-heuristic")

            csv_text = eng.storage.export_alerts(fmt="csv")
            self.assertIn("service_spawned_shell", csv_text)
            eng.stop()

    def test_bpf_source_and_doctor(self):
        src = get_bpf_source(kernel_enforce=True)
        self.assertIn("sys_enter_execve", src)
        self.assertIn("sys_enter_openat", src)
        self.assertIn("sys_enter_connect", src)
        self.assertIn("sys_enter_setuid", src)
        doc = run_diagnostics()
        self.assertIn(doc["recommended_mode"], ("ebpf", "procmon", "simulator"))
        self.assertTrue(len(doc["checks"]) >= 6)

    def test_procmon_detects_real_child_process(self):
        import subprocess
        import time
        from ebpf_guard.sensors.procmon import ProcMonSensor

        seen = []
        pm = ProcMonSensor(on_event=seen.append, interval=0.1)
        pm.start()
        proc = subprocess.Popen(["python3", "-c", "import time; time.sleep(0.5)"])
        try:
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and not any(e["pid"] == proc.pid for e in seen):
                time.sleep(0.08)
            self.assertTrue(any(e["pid"] == proc.pid and e["sensor"] == "execve" for e in seen))
        finally:
            pm.stop()
            proc.wait(timeout=2)

    def test_yaml_validation_and_webhook_dispatch(self):
        import json
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import threading
        from ebpf_guard.integrations import WebhookNotifier

        pm = PolicyManager()
        with self.assertRaises(ValueError):
            pm.replace_from_yaml("- not_a_dict")

        received = []

        class MockHook(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                received.append(json.loads(self.rfile.read(n).decode("utf-8")))
                self.send_response(200)
                self.end_headers()

        srv = HTTPServer(("127.0.0.1", 0), MockHook)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}/hook"
            wn = WebhookNotifier(lambda: {"enabled": True, "min_severity": "medium", "siem_url": url})
            res = wn.dispatch_now({"alert_id": "a1", "rule": "r1", "severity": "high"})
            self.assertEqual(res.get("siem"), "ok (HTTP 200)")
            self.assertEqual(len(received), 1)
            self.assertEqual(received[0]["alert"]["alert_id"], "a1")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
