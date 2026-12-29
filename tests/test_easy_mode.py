"""Excepciones con alcance, agrupacion, explicaciones, asistente de bloqueo, DNS, ransomware, IA y servicio."""
import datetime
import json
import os
import socket
import struct
import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

import yaml

from ebpf_guard import ai_triage, service
from ebpf_guard.engine import GuardEngine
from ebpf_guard.explain import explain_alert
from ebpf_guard.policy import NEVER_SILENCED
from ebpf_guard.server.api import start_server_background
from ebpf_guard.sensors.dns import DnsWatcher, parse_dns

ME = os.getpid()


class EngineCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.engine = GuardEngine(policy_path=f"{self.tmp.name}/p.yaml", db_path=":memory:", log_path="")
        self.engine.policy.update_settings({"include_host": True, "relax_user_session": False, "ai": {"enabled": False}})
        self.addCleanup(self.engine.stop)

    def emit(self, **kw):
        ev = {"sensor": "execve", "source": "ebpf", "pid": 999999, "ppid": 1, "uid": 0, "comm": "nginx", "pcomm": "nginx",
              "fname": "/bin/sh", "container": True, "container_id": "abc", "container_runtime": "docker", **kw}
        return self.engine.process_event(ev)["alerts"]

    def files(self, **kw):
        return self.emit(sensor="files", pcomm="bash", comm="locker", fname="/opt/locker", exe="/opt/locker",
                         pattern="replaced", args="20 archivos", **kw)


class AllowlistScopeTests(EngineCase):
    def test_exact_only_covers_that_service(self):
        a = self.emit()[0]
        self.emit(pcomm="postgres")
        res = self.engine.allowlist_from_alert(a["alert_id"])
        self.assertEqual(res["similar"], 1)
        self.assertEqual(self.emit(), [])
        self.assertTrue(self.emit(pcomm="postgres"))
        open_parents = {g["parent"] for g in self.engine.storage.list_alert_groups(status="open")}
        self.assertEqual(open_parents, {"postgres"})

    def test_all_open_repeats_are_marked(self):
        ids = [self.emit()[0]["alert_id"] for _ in range(4)]
        self.assertEqual(self.engine.allowlist_from_alert(ids[1])["similar"], 4)
        self.assertEqual({self.engine.storage.get_alert(i)["status"] for i in ids}, {"false_positive"})

    def test_temporary_exception_expires(self):
        a = self.emit()[0]
        self.engine.allowlist_from_alert(a["alert_id"], hours=24)
        self.assertEqual(self.emit(), [])
        with mock.patch("ebpf_guard.policy.now", return_value="2999-01-01T00:00:00"):
            self.assertTrue(self.emit())

    def test_always_refuses_generic_or_unknown_programs(self):
        with self.assertRaises(ValueError):
            self.engine.allowlist_from_alert(self.emit()[0]["alert_id"], scope="always")
        nameless = self.emit(sensor="ptrace", comm="falso", exe="", fname="ptrace(req=16, target_pid=1)")[0]
        with self.assertRaises(ValueError):
            self.engine.allowlist_from_alert(nameless["alert_id"], scope="always")
        with self.assertRaises(ValueError):
            self.engine.allowlist_from_alert(nameless["alert_id"], scope="todo")

    def test_always_never_silences_strong_signals(self):
        a = self.emit(sensor="ptrace", comm="locker", exe="/opt/locker", fname="ptrace(req=16, target_pid=1)")[0]
        self.engine.allowlist_from_alert(a["alert_id"], scope="always")
        self.assertEqual(self.emit(sensor="ptrace", comm="locker", exe="/opt/locker", fname="ptrace(req=16, target_pid=2)"), [])
        self.assertIn("ransomware_behavior", {x["rule"] for x in self.files()})
        self.assertIn("ransomware_behavior", NEVER_SILENCED)

    def test_ransomware_can_be_accepted_for_one_program(self):
        self.engine.allowlist_from_alert(self.files()[0]["alert_id"])
        self.assertEqual(self.files(), [])
        self.assertTrue(self.emit(sensor="files", pcomm="bash", comm="x", fname="/opt/otro", exe="/opt/otro", pattern="replaced"))


class GroupingAndExplainTests(EngineCase):
    def test_groups_count_repeats(self):
        for _ in range(5):
            last = self.emit()[0]
        self.emit(pcomm="redis-server", fname="/bin/bash")
        groups = self.engine.storage.list_alert_groups()
        self.assertEqual(sorted(g["count"] for g in groups), [1, 5])
        big = next(g for g in groups if g["count"] == 5)
        self.assertEqual(big["alert_id"], last["alert_id"])
        self.assertLessEqual(big["first_seen"], big["last_seen"])

    def test_every_default_rule_has_its_own_text(self):
        for rule in self.engine.policy.get_policy()["rules"]:
            alert = {"rule": rule["id"], "comm": "x{y}", "parent": "{0}", "exec": "{evil}", "severity": rule["severity"], "title": "TITULO"}
            info = explain_alert(alert)
            self.assertTrue(info["what"] and info["why"] and info["todo"] and info["level"], rule["id"])
            self.assertNotIn("TITULO", info["what"], rule["id"])

    def test_custom_rule_text_is_not_a_template(self):
        info = explain_alert({"rule": "mia", "title": "usa {p}", "description": "{0} {x}"})
        self.assertEqual(info["what"], "usa {p}.")


class ReadinessTests(EngineCase):
    def age(self, days):
        since = (datetime.datetime.now() - datetime.timedelta(days=days)).isoformat(timespec="seconds")
        self.engine.policy.update_settings({"dryrun_since": since})

    def test_full_path(self):
        eng = self.engine
        with self.assertRaises(ValueError):
            eng.activate_enforce()  # todavia en modo observar
        eng.policy.update_settings({"mode": "dryrun"})
        mine, bad = self.emit()[0], self.emit(pcomm="postgres")[0]
        self.assertEqual(mine["action"], "would_kill")
        self.age(5)
        self.assertEqual(len(eng.readiness()["pending"]), 2)
        with self.assertRaises(ValueError):
            eng.activate_enforce()
        eng.allowlist_from_alert(mine["alert_id"])
        eng.storage.set_similar_status(bad, "acknowledged")
        self.assertTrue(eng.readiness()["ready"])
        self.assertEqual(eng.activate_enforce()["mode"], "enforce")

    def test_short_dryrun_needs_explicit_consent(self):
        self.engine.policy.update_settings({"mode": "dryrun"})
        with self.assertRaises(ValueError):
            self.engine.activate_enforce()
        self.assertEqual(self.engine.activate_enforce(accept_short=True)["mode"], "enforce")

    def test_days_restart_with_a_new_dryrun(self):
        self.engine.policy.update_settings({"mode": "dryrun"})
        self.age(10)
        self.engine.policy.update_settings({"mode": "dryrun"})
        self.assertGreater(self.engine.readiness()["days"], 9)
        self.engine.policy.update_settings({"mode": "observe"})
        self.engine.policy.update_settings({"mode": "dryrun"})
        self.assertLess(self.engine.readiness()["days"], 1)


class EbpfExecTests(EngineCase):
    def test_touching_tmp_from_a_shell_is_not_running_from_tmp(self):
        self.assertEqual(self.emit(pcomm="systemd", comm="bash", fname="/usr/bin/rm", args="rm /tmp/x"), [])
        rules = {a["rule"] for a in self.emit(pcomm="systemd", comm="bash", fname="/usr/bin/python3", args="python3 /tmp/x.py")}
        self.assertIn("temp_or_memfd_exec", rules)

    def test_policy_changes_apply_to_the_next_event(self):
        self.assertTrue(self.emit())
        self.engine.policy.set_rule_enabled("service_spawned_shell", False)
        self.assertEqual(self.emit(), [])


class RansomwareRuleTests(EngineCase):
    def test_trusted_tools_only_on_host_by_exact_path(self):
        gzip = dict(sensor="files", pcomm="bash", comm="gzip", pattern="replaced", fname="/usr/bin/gzip")
        host = dict(container=False, container_id="", container_runtime="host")
        self.assertEqual(self.emit(**gzip, exe="/usr/bin/gzip", **host), [])
        self.assertTrue(self.emit(**gzip, exe="/tmp/gzip", **host))
        self.assertTrue(self.emit(**gzip, exe="/usr/bin/gzip"))

    def test_mass_changes_only_warn(self):
        a = self.emit(sensor="files", pcomm="bash", comm="x", fname="/opt/x", exe="/opt/x", pattern="mass")
        self.assertEqual([(x["rule"], x["recommended_action"]) for x in a], [("mass_file_changes", "observe")])


def _name(n):
    return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\0"


def _dns(qid, name, ips=(), reply=False):
    out = struct.pack("!HHHHHH", qid, 0x8180 if reply else 0x0100, 1, len(ips), 0, 0) + _name(name) + struct.pack("!HH", 1, 1)
    for ip in ips:
        fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
        raw = socket.inet_pton(fam, ip)
        out += b"\xc0\x0c" + struct.pack("!HHIH", 28 if ":" in ip else 1, 1, 60, len(raw)) + raw
    return out


def _udp4(src, sport, dst, dport, data):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                       socket.inet_aton(src), socket.inet_aton(dst)) + udp


class DnsTests(EngineCase):
    def exchange(self, w, name, ips, qid=7):
        w._handle_packet(_udp4("10.0.0.2", 4000, "10.0.0.1", 53, _dns(qid, name)))
        w._handle_packet(_udp4("10.0.0.1", 53, "10.0.0.2", 4000, _dns(qid, name, ips, reply=True)))

    def test_learns_names_from_answered_questions(self):
        w = DnsWatcher()
        self.exchange(w, "Evil.Example", ["203.0.113.9", "2001:db8::1"])
        self.assertEqual(w.lookup("203.0.113.9"), ["evil.example"])
        self.assertEqual(w.lookup("2001:db8::1"), ["evil.example"])

    def test_ignores_answers_nobody_asked_for(self):
        w = DnsWatcher()
        w._handle_packet(_udp4("10.0.0.1", 53, "10.0.0.2", 4000, _dns(7, "github.com", ["203.0.113.9"], reply=True)))
        self.assertEqual(w.lookup("203.0.113.9"), [])

    def test_hostile_messages_do_not_crash_or_loop(self):
        loop = struct.pack("!HHHHHH", 1, 0x8180, 1, 1, 0, 0) + b"\xc0\x0c"
        good = _dns(1, "a.b", ["1.2.3.4"], reply=True)
        for bad in (b"", loop, *(good[:i] for i in range(len(good)))):
            with self.assertRaises(ValueError):
                parse_dns(bad)
            DnsWatcher()._handle_packet(_udp4("1.1.1.1", 53, "2.2.2.2", 5, bad))
        for i in range(300):
            DnsWatcher()._handle_packet(os.urandom(i))

    def test_bad_domain_alert(self):
        self.engine.policy.update_settings({"threat_intel": {"bad_domains": ["evil.example"]}})
        conn = dict(sensor="connect", pcomm="bash", comm="x", exe="/opt/x", fname="203.0.113.9:443", dst_ip="203.0.113.9", dst_port=443)
        self.engine.dns.remember("cdn.evil.example", ["203.0.113.9"])
        hit = next(a for a in self.emit(**conn) if a["rule"] == "ioc_match")
        self.assertEqual((hit["dst_host"], hit["severity"], hit["recommended_action"]), ("cdn.evil.example", "critical", "kill"))
        self.engine.dns.remember("bueno.example", ["203.0.113.9"])
        hit = next(a for a in self.emit(**conn) if a["rule"] == "ioc_match")
        self.assertEqual((hit["severity"], hit["recommended_action"]), ("high", "observe"))
        self.engine.dns.remember("notevil.example", ["198.51.100.4"])
        self.assertFalse([a for a in self.emit(**{**conn, "dst_ip": "198.51.100.4"}) if a["rule"] == "ioc_match"])


class AiTests(unittest.TestCase):
    def call(self, reply, model="claude-sonnet-4-20250514"):
        seen = {}

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                seen["headers"] = dict(self.headers)
                seen["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                data = json.dumps(reply).encode()
                self.send_response(200)
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with mock.patch.object(ai_triage, "AI_URL", f"http://127.0.0.1:{srv.server_port}"):
                return ai_triage.triage({"rule": "x"}, "k", model=model), seen
        finally:
            srv.shutdown()
            srv.server_close()

    def test_request_and_answer(self):
        answer = {"severity": "low", "explanation": "e", "recommendation": "r"}
        res, seen = self.call({"stop_reason": "end_turn", "content": [
            {"type": "thinking", "thinking": "", "text": "no"}, {"type": "text", "text": json.dumps(answer)}]})
        self.assertEqual(res, {**answer, "provider": "anthropic"})
        self.assertEqual(seen["body"]["model"], ai_triage.AI_MODEL)  # el modelo retirado se sustituye
        self.assertGreaterEqual(seen["body"]["max_tokens"], 2000)
        self.assertNotIn("temperature", seen["body"])

    def test_refusal_or_cut_is_an_error(self):
        for stop in ("refusal", "max_tokens", "schema_enforcement_failed"):
            res, _ = self.call({"stop_reason": stop, "content": []})
            self.assertIn(stop, res["error"])


class ServiceTests(unittest.TestCase):
    def test_first_admin_token_is_private_and_works(self):
        with tempfile.TemporaryDirectory() as d:
            users, token = f"{d}/etc/users.yaml", f"{d}/etc/admin-token"
            self.assertTrue(service.ensure_admin(users, token))
            self.assertEqual(os.stat(token).st_mode & 0o777, 0o600)
            user = service.AuthManager(users).authenticate(Path(token).read_text().strip())
            self.assertEqual(user["role"], "admin")
            self.assertFalse(service.ensure_admin(users, token))

    def test_service_admin_sees_local_alerts_but_not_other_clients(self):
        with tempfile.TemporaryDirectory() as d:
            service.ensure_admin(f"{d}/users.yaml", f"{d}/token")
            token = Path(d, "token").read_text().strip()
            eng = GuardEngine(policy_path=f"{d}/p.yaml", db_path=":memory:", log_path="")
            srv, _ = start_server_background(eng, host="127.0.0.1", port=0, auth=service.AuthManager(f"{d}/users.yaml"))
            try:
                for tenant, i in (("", 1), ("acme", 2)):
                    eng.storage.insert_alert({"alert_id": f"a{i}", "ts": "2026-01-01T00:00:00", "rule": "ioc_match", "tenant": tenant})
                req = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}/api/alert-groups",
                                             headers={"Authorization": f"Bearer {token}"})
                items = json.load(urllib.request.urlopen(req, timeout=5))["items"]
                self.assertEqual([a["alert_id"] for a in items], ["a1"])
                self.assertIn("what", items[0]["explain"])
            finally:
                srv.shutdown()
                srv.server_close()
                eng.stop()

    def test_installed_copy_runs_from_its_own_folder(self):
        with tempfile.TemporaryDirectory() as d:
            unit = service.install_files(d, 9000, "/usr/lib/systemd/system")
            text = unit.read_text()
            self.assertIn("--port 9000", text)
            self.assertIn("ExecStartPre=/usr/bin/ebpf-guard ensure-admin", text)
            self.assertTrue(Path(d, "usr/lib/ebpf-guard/ebpf_guard/data/policy.default.yaml").exists())
            self.assertFalse(list(Path(d).rglob("__pycache__")))
            compile(Path(d, "usr/bin/ebpf-guard").read_text(), "launcher", "exec")


if __name__ == "__main__":
    unittest.main()
