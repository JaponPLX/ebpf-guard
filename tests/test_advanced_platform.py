import os
import stat
import tempfile
import unittest
from pathlib import Path

from ebpf_guard.correlation import CorrelationEngine
from ebpf_guard.engine import GuardEngine
from ebpf_guard.fim import FileIntegrityMonitor
from ebpf_guard.forensics import capture_process_forensics, render_incident_markdown
from ebpf_guard.policy import PolicyManager
from ebpf_guard.rules import RuleEngine, compute_mitre_matrix
from ebpf_guard.sensors.ebpf_bcc import get_bpf_source
from ebpf_guard.threat_intel import ThreatIntelMatcher


class TestAdvancedPlatform(unittest.TestCase):
    def test_ebpf_template_includes_kernel_enforce_and_ptrace_memfd(self):
        src = get_bpf_source(kernel_enforce=True)
        self.assertIn("EBPF_GUARD_KERNEL_ENFORCE", src)
        self.assertIn("bpf_send_signal(9)", src)
        self.assertIn("sys_enter_ptrace", src)
        self.assertIn("sys_enter_memfd_create", src)
        self.assertIn("watched_parents", src)
        self.assertIn("blocked_shells", src)

    def test_custom_declarative_rule_lifecycle_and_matching(self):
        pm = PolicyManager()
        created = pm.create_rule({
            "id": "custom_nc_listener",
            "title": "Netcat desde python",
            "sensor": "execve",
            "severity": "high",
            "action": "kill",
            "mitre": ["T1059"],
            "match": {
                "container_only": True,
                "parent_in": ["python3"],
                "exec_regex": r"/nc$|/ncat$",
                "args_regex": r"-l\s+-p\s+9999",
            },
        })
        self.assertTrue(created["custom"])
        re_engine = RuleEngine(pm)

        alerts = re_engine.evaluate_event({
            "sensor": "execve", "pid": 300, "ppid": 299, "uid": 1000,
            "comm": "nc", "pcomm": "python3", "fname": "/usr/bin/nc",
            "args": "nc -l -p 9999", "container": True,
        })
        ids = [a["rule"] for a in alerts]
        self.assertIn("custom_nc_listener", ids)
        self.assertTrue(pm.delete_rule("custom_nc_listener"))

    def test_threat_intel_cmdline_ip_and_sha256(self):
        with tempfile.TemporaryDirectory() as td:
            sample = Path(td) / "payload.bin"
            sample.write_bytes(b"ELF_LAB_PAYLOAD_TEST")
            ti = ThreatIntelMatcher()
            digest = ti.sha256_file(str(sample))
            self.assertEqual(len(digest), 64)

            hits = ti.inspect({
                "sensor": "execve",
                "fname": str(sample),
                "args": "bash -c 'echo test | base64 -d | sh'",
                "dst_ip": "198.51.100.99",
                "simulated": False,
            }, intel_cfg={"enabled": True, "bad_sha256": [digest]})
            types = {h["indicator_type"] for h in hits}
            self.assertIn("cmdline_pattern", types)
            self.assertIn("ip", types)
            self.assertIn("sha256", types)

    def test_fim_detects_modify_create_delete_and_suid(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "critical.conf"
            target.write_text("safe=1\n", encoding="utf-8")

            events = []
            fim = FileIntegrityMonitor(on_event=events.append, paths=[td])
            fim.capture_baseline()

            # Modify file
            target.write_text("safe=0\n", encoding="utf-8")
            # Add SUID bit to a new file
            suid_file = Path(td) / "helper"
            suid_file.write_text("#!/bin/sh\n", encoding="utf-8")

            res1 = fim.scan_once()
            self.assertTrue(any(e["change_type"] == "modified" for e in res1))
            self.assertTrue(any(e["change_type"] == "created" for e in res1))

            os.chmod(suid_file, 0o4755)
            res2 = fim.scan_once()
            self.assertTrue(any(e["change_type"] == "suid_added" for e in res2))

            target.unlink()
            res3 = fim.scan_once()
            self.assertTrue(any(e["change_type"] == "deleted" for e in res3))

    def test_forensics_does_not_leak_secret_env_values(self):
        import subprocess
        env = {**os.environ, "EBPF_GUARD_SECRET_CANARY": "ULTRA_SECRET_DO_NOT_LEAK"}
        proc = subprocess.Popen(["python3", "-c", "import time; time.sleep(1.0)"], env=env)
        try:
            bundle = capture_process_forensics({
                "alert_id": "test-forensics",
                "pid": proc.pid,
                "exec": "python3",
                "simulated": False,
            })
            self.assertTrue(bundle["process_alive"])
            self.assertIn("EBPF_GUARD_SECRET_CANARY", bundle["env_keys"])
            self.assertNotIn("ULTRA_SECRET_DO_NOT_LEAK", str(bundle))
        finally:
            proc.terminate()
            proc.wait(timeout=2)

    def test_correlation_playbooks_topology_and_mitre(self):
        with tempfile.TemporaryDirectory() as td:
            eng = GuardEngine(
                policy_path=str(Path(td) / "policy.yaml"),
                db_path=str(Path(td) / "test.db"),
                log_path=str(Path(td) / "alerts.jsonl"),
            )
            eng.policy.update_settings({"playbooks": {"enabled": True, "auto_contain_critical": True}})
            eng.run_simulation("full_killchain", delay_s=0)

            incidents = eng.storage.list_incidents()
            self.assertGreaterEqual(len(incidents), 1)
            inc = incidents[0]
            self.assertGreaterEqual(len(inc["stages"]), 2)

            alerts = eng.storage.get_alerts_by_ids(inc["alert_ids"])
            self.assertTrue(any(a.get("forensics") for a in alerts))
            self.assertTrue(any(a.get("action") == "simulated_paused" for a in alerts))

            md = render_incident_markdown(inc, alerts)
            self.assertIn("Reporte de Incidente SOC", md)

            topo = eng.get_topology()
            self.assertGreater(len(topo["nodes"]), 2)
            self.assertGreater(topo["summary"]["threat_edges"], 0)

            matrix = compute_mitre_matrix(eng.policy.get_policy(), eng.storage.list_alerts(limit=200))
            self.assertTrue(any(tech["hits"] > 0 for tac in matrix for tech in tac["techniques"]))
            eng.stop()

    def test_correlation_engine_window(self):
        ce = CorrelationEngine(window_seconds=60.0)
        a1 = {"alert_id": "a1", "rule": "r1", "severity": "high", "score": 80, "container": True, "container_id": "c1", "mitre": ["T1059"]}
        a2 = {"alert_id": "a2", "rule": "r2", "severity": "critical", "score": 92, "container": True, "container_id": "c1", "mitre": ["T1055"]}
        inc1, new1 = ce.correlate(a1)
        self.assertIsNone(inc1)
        self.assertFalse(new1)
        inc2, new2 = ce.correlate(a2)
        self.assertIsNotNone(inc2)
        self.assertTrue(new2)
        self.assertEqual(inc2["severity"], "critical")


if __name__ == "__main__":
    unittest.main()
