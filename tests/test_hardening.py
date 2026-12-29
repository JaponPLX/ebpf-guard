"""Regresiones de seguridad: falsos positivos en el host, PID reutilizados, CSRF, tenants y retencion."""
import http.client
import json
import os
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from ebpf_guard import logger, response, storage
from ebpf_guard.auth import AuthManager
from ebpf_guard.engine import GuardEngine
from ebpf_guard.enrichment import enrich_event, normalize_ip, parse_cgroup_text, proc_identity
from ebpf_guard.forensics import capture_process_forensics
from ebpf_guard.policy import PolicyManager
from ebpf_guard.rules import RuleEngine
from ebpf_guard.sensors.ebpf_bcc import EbpfSensor, _ipv6_text, decode_argv, get_bpf_source
from ebpf_guard.server.api import start_server_background
from ebpf_guard.storage import Storage


def make_engine(case, **settings):
    td = tempfile.TemporaryDirectory()
    case.addCleanup(td.cleanup)
    eng = GuardEngine(policy_path=f"{td.name}/p.yaml", db_path=f"{td.name}/t.db", log_path=f"{td.name}/a.jsonl")
    case.addCleanup(eng.stop)
    eng.policy.update_settings({"ai": {"enabled": False}, **settings})
    return eng


def ev(**kw):
    base = dict(sensor="execve", pid=999999, ppid=1, uid=1000, euid=1000, container=False,
                container_runtime="host", user_session=False, args="", comm="x", pcomm="systemd", fname="/opt/x")
    return {**base, **kw}


def spawn(case):
    proc = subprocess.Popen(["sleep", "30"])

    def end():
        proc.kill()
        proc.wait()
    case.addCleanup(end)
    return proc


def proc_state(pid):
    return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]


class TestNormalUseIsNotAnAttack(unittest.TestCase):
    def setUp(self):
        pm = PolicyManager()
        pm.update_settings({"include_host": True})
        self.pm, self.rules = pm, RuleEngine(pm)

    def alerts(self, **kw):
        return {a["rule"]: (a["severity"], a["recommended_action"]) for a in self.rules.evaluate_event(ev(**kw))}

    def test_user_session_comes_from_cgroup(self):
        self.assertTrue(parse_cgroup_text("0::/user.slice/user-1000.slice/session-1.scope")["user_session"])
        self.assertFalse(parse_cgroup_text("0::/system.slice/nginx.service")["user_session"])
        self.assertFalse(parse_cgroup_text("0::/user.slice/x/libpod-0123456789abcdef.scope")["user_session"])

    def test_editor_opening_a_shell_is_low_and_never_killed(self):
        self.assertEqual(self.alerts(comm="bash", pcomm="node", fname="/usr/bin/bash", user_session=True),
                         {"service_spawned_shell": ("low", "observe")})

    def test_same_shell_from_a_service_is_still_critical(self):
        self.assertEqual(self.alerts(comm="bash", pcomm="node", fname="/usr/bin/bash"),
                         {"service_spawned_shell": ("critical", "kill")})

    def test_versioned_runtimes_count_as_services(self):
        for parent in ("node-MainThread", "python3.14", "php-fpm8.3", "ruby3.2", "python3"):
            self.assertIn("service_spawned_shell", self.alerts(comm="sh", pcomm=parent, fname="/bin/sh"), parent)
            self.assertIn("service_persistence_exec", self.alerts(comm="crontab", pcomm=parent, fname="/usr/bin/crontab"), parent)
        self.assertEqual(self.alerts(comm="sh", pcomm="nodemon-x", fname="/bin/sh"), {})

    def test_curl_in_terminal(self):
        kw = dict(comm="curl", pcomm="bash", fname="/usr/bin/curl")
        self.assertEqual(self.alerts(user_session=True, **kw), {})
        self.assertIn("service_downloader_exec", self.alerts(**kw))

    def test_su_is_allowed_only_with_its_real_path(self):
        kw = dict(sensor="priv_esc", comm="su", pcomm="bash", old_uid=1000, new_uid=0, euid=0, user_session=True)
        self.assertEqual(self.alerts(fname="setuid(1000->0)", exe="/usr/bin/su", **kw), {})
        self.assertIn("privilege_escalation", self.alerts(fname="/home/x/su", exe="/home/x/su", **kw))
        kw.update(user_session=False, pcomm="nginx")
        self.assertIn("privilege_escalation", self.alerts(fname="/usr/bin/su", exe="/usr/bin/su", **kw))

    def test_debugger(self):
        kw = dict(sensor="ptrace", comm="gdb", pcomm="bash", user_session=True)
        self.assertEqual(self.alerts(exe="/usr/bin/gdb", **kw)["ptrace_injection"], ("low", "observe"))
        self.assertEqual(self.alerts(exe="/tmp/gdb", **kw)["ptrace_injection"], ("critical", "kill"))

    def test_containers_are_not_relaxed(self):
        self.assertEqual(self.alerts(comm="bash", pcomm="node", fname="/bin/bash", container=True)["service_spawned_shell"],
                         ("critical", "kill"))

    def test_local_ips_are_not_public(self):
        for ip in ("::ffff:127.0.0.1", "::1", "fe80::1", "fd00::5", "100.64.0.1", "10.1.1.1", "", "basura"):
            self.assertFalse(self.rules._is_public_ip(ip, []), ip)
        for ip in ("8.8.8.8", "::ffff:8.8.8.8", "2606:4700::1111"):
            self.assertTrue(self.rules._is_public_ip(ip, []), ip)
        self.assertEqual(normalize_ip("::ffff:185.220.101.45"), "185.220.101.45")

    def test_fileless_and_deleted_binaries_are_detected(self):
        self.assertIn("memfd_fileless_exec", self.alerts(fileless=True, fname="/memfd:x (deleted)"))
        self.assertEqual(self.alerts(deleted=True, fname="/opt/x (deleted)"), {"deleted_binary_exec": ("medium", "observe")})

    def test_creating_a_memfd_is_not_executing_it(self):
        self.assertEqual(self.alerts(sensor="memfd", memfd_created=True, comm="firefox", fname="memfd:x"), {})
        self.assertIn("memfd_fileless_exec", self.alerts(sensor="memfd", memfd_created=True, comm="python3", fname="memfd:x"))


class TestEnforceScope(unittest.TestCase):
    def fire(self, eng, proc, **kw):
        out = eng.process_event(ev(pid=proc.pid, comm="bash", pcomm="nginx", fname="/bin/bash", args="bash", **kw))
        return next(a for a in out["alerts"] if a["rule"] == "service_spawned_shell")

    def test_host_process_survives_enforce_by_default(self):
        eng = make_engine(self, mode="enforce", include_host=True, relax_user_session=False)
        proc = spawn(self)
        self.assertEqual(self.fire(eng, proc)["action"], "host_protected")
        self.assertIsNone(proc.poll())

    def test_scope_all_really_kills(self):
        eng = make_engine(self, mode="enforce", include_host=True, relax_user_session=False, enforce_scope="all")
        proc = spawn(self)
        self.assertEqual(self.fire(eng, proc)["action"], "tree_killed")
        self.assertEqual(proc.wait(timeout=3), -9)

    def test_container_process_is_killed_with_default_scope(self):
        eng = make_engine(self, mode="enforce")
        proc = spawn(self)
        self.assertEqual(self.fire(eng, proc, container=True, container_runtime="docker")["action"], "tree_killed")

    def test_children_of_the_shell_die_too(self):
        eng = make_engine(self, mode="enforce")
        proc = subprocess.Popen(["sh", "-c", "sleep 30 & echo $!; wait"], stdout=subprocess.PIPE, text=True)
        self.addCleanup(proc.stdout.close)
        child = int(proc.stdout.readline())
        start = proc_identity(child)
        self.assertEqual(self.fire(eng, proc, container=True)["action"], "tree_killed")
        self.assertEqual(proc.wait(timeout=3), -9)
        deadline = time.monotonic() + 3
        while proc_identity(child) == start and proc_state(child) != "Z" and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(proc_identity(child) != start or proc_state(child) == "Z")

    def test_finished_process_is_never_signalled(self):
        eng = make_engine(self, mode="enforce")
        gone = subprocess.Popen(["true"])
        gone.wait()
        with mock.patch.object(response, "_send_signal") as send:
            self.assertEqual(self.fire(eng, gone, container=True)["action"], "process_not_found")
            send.assert_not_called()

    def test_kernel_kill_is_limited_to_containers(self):
        self.assertNotIn("#define EBPF_GUARD_ENFORCE_HOST", get_bpf_source(True))
        self.assertIn("#define EBPF_GUARD_ENFORCE_HOST", get_bpf_source(True, enforce_host=True))

    def test_invalid_settings_are_rejected(self):
        pm = PolicyManager()
        for bad in ({"mode": "matar"}, {"enforce_scope": "todo"}):
            with self.assertRaises(ValueError):
                pm.update_settings(bad)


class TestPidReuse(unittest.TestCase):
    def test_every_action_refuses_a_reused_pid(self):
        proc = spawn(self)
        rc = response.ResponseController()
        for action in ("kill", "kill_tree", "pause", "resume", "isolate"):
            self.assertEqual(rc.execute(action, proc.pid, expected_start="otro:1"), "pid_reused", action)
        self.assertIsNone(proc.poll())

    def test_correct_identity_pauses_resumes_and_kills(self):
        proc = spawn(self)
        start = proc_identity(proc.pid)
        rc = response.ResponseController()
        self.assertEqual(rc.execute("pause", proc.pid, expected_start=start), "paused")
        deadline = time.monotonic() + 2
        while proc_state(proc.pid) != "T" and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(proc_state(proc.pid), "T")
        self.assertEqual(rc.execute("resume", proc.pid, expected_start=start), "resumed")
        self.assertEqual(rc.execute("kill_tree", proc.pid, expected_start=start), "tree_killed")
        self.assertEqual(proc.wait(timeout=3), -9)

    def test_old_alert_without_identity_cannot_kill(self):
        eng = make_engine(self)
        proc = spawn(self)
        eng.storage.insert_alert({"alert_id": "vieja", "ts": "2020-01-01T00:00:00", "rule": "r", "pid": proc.pid})
        with self.assertRaises(ValueError):
            eng.contain_alert("vieja", "kill")
        self.assertIsNone(proc.poll())

    def test_forensics_does_not_read_another_process(self):
        proc = spawn(self)
        bundle = capture_process_forensics({"alert_id": "a", "pid": proc.pid, "proc_start": "otro:1"})
        self.assertFalse(bundle["process_alive"])
        self.assertEqual(bundle["open_files"], [])

    def test_arguments_are_not_cached_across_execve(self):
        with mock.patch("ebpf_guard.enrichment.read_proc_cmdline", side_effect=["antes", "despues"]):
            got = [enrich_event({"pid": os.getpid(), "ppid": 1})["args"] for _ in range(2)]
        self.assertEqual(got, ["antes", "despues"])


class ApiCase(unittest.TestCase):
    def serve(self, eng, **kw):
        srv, _ = start_server_background(eng, host="127.0.0.1", port=0, **kw)
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        self.port = srv.server_address[1]
        return srv

    def req(self, method, path, body=None, **headers):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            hdrs = {k.replace("_", "-"): v for k, v in headers.items()}
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()


class TestBrowserAttacks(ApiCase):
    ENTRY = json.dumps({"rule": "service_spawned_shell", "parent": "nginx"})

    def setUp(self):
        self.eng = make_engine(self)
        self.serve(self.eng)

    def count(self):
        return len(self.eng.policy.get_policy().get("allowlist") or [])

    def test_foreign_website_cannot_write(self):
        js = "application/json"
        for headers in (
            {"Content_Type": "text/plain"},
            {"Content_Type": js, "Origin": "https://malo.example"},
            {"Content_Type": js, "Origin": "null"},
            {"Content_Type": js, "Sec_Fetch_Site": "cross-site"},
            {"Content_Type": js, "Host": "malo.example"},
        ):
            self.assertIn(self.req("POST", "/api/allowlist", self.ENTRY, **headers)[0], (403, 415), headers)
        self.assertEqual(self.count(), 0)

    def test_dns_rebinding_cannot_read(self):
        self.assertEqual(self.req("GET", "/api/policy", Host="malo.example:8765")[0], 403)

    def test_own_console_still_works(self):
        for host in (f"127.0.0.1:{self.port}", f"localhost:{self.port}"):
            st, _ = self.req("POST", "/api/allowlist", self.ENTRY, Content_Type="application/json",
                             Host=host, Origin=f"http://{host}", Sec_Fetch_Site="same-origin")
            self.assertEqual(st, 201)
        self.assertEqual(self.count(), 1, "la misma excepcion no se duplica")

    def test_blanket_exception_is_rejected(self):
        for body in ("{}", '{"rule": "*"}'):
            self.assertEqual(self.req("POST", "/api/allowlist", body, Content_Type="application/json")[0], 400)

    def test_bad_numbers_do_not_break_the_server(self):
        for q in ("limit=abc", "limit=-1", "limit=999999999"):
            self.assertEqual(self.req("GET", f"/api/alerts?{q}")[0], 200)

    def test_rejected_body_is_not_read_as_a_second_request(self):
        inner = b"GET /api/policy HTTP/1.1\r\nHost: localhost\r\n\r\n"
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
            s.sendall(b"POST /api/allowlist HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\n"
                      + f"Content-Length: {len(inner)}\r\n\r\n".encode() + inner)
            data = b""
            try:
                while chunk := s.recv(65536):
                    data += chunk
            except ConnectionResetError:
                pass
        self.assertEqual(data.count(b"HTTP/1.1 "), 1)


class TestTenantCannotTouchThisServer(ApiCase):
    def setUp(self):
        self.eng = make_engine(self, tenant="acme")
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        auth = AuthManager(f"{td.name}/users.yaml")
        self.tok = {f"{t}-{r}": auth.add_user(f"{t}-{r}", r, tenant=t) for t in ("acme", "beta") for r in ("analyst", "admin")}
        self.eng.storage.upsert_baseline({"scope_key": "host:nginx"})
        self.serve(self.eng, auth=auth)

    def call(self, who, method, path, body=None):
        st, raw = self.req(method, path, body and json.dumps(body), Content_Type="application/json",
                           Authorization=f"Bearer {self.tok[who]}")
        return st, json.loads(raw)

    def test_foreign_client_sees_nothing_local(self):
        for path in ("/api/baselines", "/api/ai-agents"):
            self.assertEqual(self.call("beta-analyst", "GET", path)[1]["items"], [])
            self.assertTrue(self.call("acme-analyst", "GET", path)[1]["items"])
        self.assertEqual(self.call("beta-analyst", "GET", "/api/status")[1]["ai_agents"], [])
        self.assertEqual(self.call("beta-analyst", "GET", "/api/fim")[1]["watched_paths"], [])

    def test_foreign_client_cannot_act(self):
        with mock.patch.object(self.eng, "agent_action", return_value={}) as act:
            self.assertEqual(self.call("beta-analyst", "POST", "/api/ai-agents/codex/pause", {"x": 1})[0], 403)
            act.assert_not_called()
            self.assertEqual(self.call("acme-analyst", "POST", "/api/ai-agents/codex/pause", {"x": 1})[0], 200)
        self.assertEqual(self.call("beta-admin", "PATCH", "/api/settings", {"mode": "observe"})[0], 403)
        self.assertEqual(self.call("beta-admin", "GET", "/api/policy")[0], 403)
        self.assertEqual(self.call("beta-admin", "GET", "/api/audit")[0], 403)
        self.assertEqual(self.call("acme-admin", "PATCH", "/api/settings", {"mode": "observe"})[0], 200)


class TestRetention(unittest.TestCase):
    def test_old_rows_are_pruned_and_new_ones_kept(self):
        st = Storage(":memory:")
        self.addCleanup(st.close)
        st.max_events = st.max_alerts = 20
        with mock.patch.object(storage, "PRUNE_EVERY", 10):
            for i in range(100):
                st.insert_event({"event_id": f"e{i}", "ts": "2026-01-01T00:00:00"})
                st.insert_alert({"alert_id": f"a{i}", "ts": "2026-01-01T00:00:00", "rule": "r"})
        self.assertEqual(st.get_stats()["total_events"], 20)
        self.assertEqual(st.get_stats()["total_alerts"], 20)
        self.assertIsNotNone(st.get_alert("a99"))
        self.assertIsNone(st.get_alert("a0"))

    def test_log_rotation(self):
        with tempfile.TemporaryDirectory() as td, \
             mock.patch.object(logger, "LOG_MAX_BYTES", 200), mock.patch.object(logger, "LOG_BACKUPS", 2):
            path = f"{td}/a.jsonl"
            for i in range(100):
                logger.log_line(path, {"i": i})
            self.assertEqual(sorted(os.listdir(td)), ["a.jsonl", "a.jsonl.1", "a.jsonl.2"])
            self.assertEqual(json.loads(Path(path).read_text().splitlines()[-1]), {"i": 99})


class TestEbpfDecoding(unittest.TestCase):
    def test_argv_slots(self):
        raw = b"".join(a.ljust(128, b"\0") for a in (b"bash", b"-c", b"id")) + b"\0viejo".ljust(128, b"\0")
        self.assertEqual(decode_argv(raw), "bash -c id")

    def test_ipv6(self):
        self.assertEqual(_ipv6_text(socket.inet_pton(socket.AF_INET6, "2001:db8::1")), "2001:db8::1")
        self.assertEqual(_ipv6_text(socket.inet_pton(socket.AF_INET6, "::ffff:1.2.3.4")), "1.2.3.4")

    def test_block_lists_are_loaded_even_if_bpf_object_is_falsy(self):
        class Table(list):
            def __setitem__(self, key, value):
                self.append((key, value.value))

        class FakeBPF(dict):  # como bcc.BPF: len() == 0 hasta usar la primera tabla
            def __missing__(self, name):
                self[name] = Table()
                return self[name]
        sensor = EbpfSensor(lambda e: None, kernel_enforce=True, shells=["sh"], service_parents=["node"])
        sensor._bpf = FakeBPF()
        sensor._populate_maps()
        self.assertEqual(len(sensor._bpf["blocked_shells"]), 1)
        self.assertEqual({k.name for k, _ in sensor._bpf["watched_parents"]}, {b"node", b"node-MainThread"})
        self.assertEqual([v for _, v in sensor._bpf["enforce_cfg"]], [1])

    def test_program_covers_all_variants(self):
        src = get_bpf_source(optional=["openat2"])
        for name in ("execveat", "setreuid", "setresuid", "openat2"):
            self.assertIn(f"sys_enter_{name})", src)
        self.assertIn("#define EBPF_GUARD_HAS_OPENAT2 1", src)


if __name__ == "__main__":
    unittest.main()
