import json
import os
import stat
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from ebpf_guard.auth import AuthManager, required_role
from ebpf_guard.engine import GuardEngine
from ebpf_guard.integrations import format_cef
from ebpf_guard.server.api import start_server_background


class TestRoles(unittest.TestCase):
    def test_required_role_matrix(self):
        self.assertEqual(required_role("GET", "/api/alerts"), "viewer")
        self.assertEqual(required_role("GET", "/api/export"), "analyst")
        self.assertEqual(required_role("GET", "/api/audit"), "admin")
        self.assertEqual(required_role("GET", "/api/policy"), "admin")
        self.assertEqual(required_role("POST", "/api/alerts/abc/action"), "analyst")
        self.assertEqual(required_role("POST", "/api/alerts/abc/allowlist"), "admin")
        self.assertEqual(required_role("POST", "/api/simulate"), "analyst")
        self.assertEqual(required_role("PUT", "/api/policy"), "admin")
        self.assertEqual(required_role("DELETE", "/api/baselines"), "admin")
        self.assertEqual(required_role("POST", "/api/ruta-nueva"), "admin")  # lo desconocido exige admin


class TestAuthManager(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.path = Path(self.td.name) / "users.yaml"

    def tearDown(self):
        self.td.cleanup()

    def test_token_is_never_stored_in_clear(self):
        auth = AuthManager(str(self.path))
        token = auth.add_user("ana", "analyst")
        self.assertNotIn(token, self.path.read_text())
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        self.assertEqual(auth.authenticate(token), {"name": "ana", "role": "analyst", "tenant": ""})
        self.assertIsNone(auth.authenticate(token + "x"))
        self.assertIsNone(auth.authenticate(""))

    def test_validation_and_duplicates(self):
        auth = AuthManager(str(self.path))
        auth.add_user("ana", "viewer")
        with self.assertRaises(ValueError):
            auth.add_user("ana", "admin")
        with self.assertRaises(ValueError):
            auth.add_user("x y", "viewer")
        with self.assertRaises(ValueError):
            auth.add_user("bob", "superuser")

    def test_legacy_token_is_admin_and_ticket_is_single_use(self):
        auth = AuthManager(legacy_token="secreto")
        self.assertTrue(auth.enabled)
        self.assertEqual(auth.authenticate("secreto")["role"], "admin")
        t = auth.issue_ticket({"name": "ana", "role": "viewer"})
        self.assertEqual(auth.redeem_ticket(t)["name"], "ana")
        self.assertIsNone(auth.redeem_ticket(t))

    def test_open_mode_when_nothing_configured(self):
        self.assertFalse(AuthManager(str(self.path)).enabled)


class TestServerRoles(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        root = Path(self.td.name)
        self.engine = GuardEngine(
            policy_path=str(root / "policy.yaml"),
            db_path=str(root / "t.db"),
            log_path=str(root / "alerts.jsonl"),
        )
        self.auth = AuthManager(str(root / "users.yaml"))
        self.tokens = {r: self.auth.add_user(f"{r}1", r) for r in ("viewer", "analyst", "admin")}
        self.srv, _ = start_server_background(self.engine, host="127.0.0.1", port=0, auth=self.auth)
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.engine.stop()
        self.td.cleanup()

    def req(self, path, method="GET", body=None, role=None, token=None):
        headers = {"Content-Type": "application/json"}
        tok = token if token is not None else (self.tokens[role] if role else None)
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        data = None if method == "GET" else json.dumps(body or {}).encode()
        r = urllib.request.Request(f"{self.base}{path}", data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(r, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode() or "{}")

    def test_unauthenticated_and_bad_token(self):
        self.assertEqual(self.req("/api/status")[0], 401)
        self.assertEqual(self.req("/api/status", token="nope")[0], 401)

    def test_query_string_token_no_longer_accepted(self):
        r = urllib.request.Request(f"{self.base}/api/status?token={self.tokens['admin']}")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(r, timeout=5)
        self.assertEqual(ctx.exception.code, 401)

    def test_viewer_reads_but_cannot_write(self):
        self.assertEqual(self.req("/api/status", role="viewer")[0], 200)
        self.assertEqual(self.req("/api/simulate", "POST", {"scenario": "web_rce"}, role="viewer")[0], 403)
        self.assertEqual(self.req("/api/audit", role="viewer")[0], 403)

    def test_analyst_can_respond_not_configure(self):
        st, _ = self.req("/api/simulate", "POST", {"scenario": "web_rce"}, role="analyst")
        self.assertEqual(st, 200)
        self.assertEqual(self.req("/api/policy", role="analyst")[0], 403)
        self.assertEqual(self.req("/api/settings", "PATCH", {"mode": "enforce"}, role="analyst")[0], 403)
        self.assertEqual(self.req("/api/rules", "POST", {"id": "x1"}, role="analyst")[0], 403)

    def test_admin_and_audit_names_real_user(self):
        self.req("/api/simulate", "POST", {"scenario": "web_rce"}, role="analyst")
        st, data = self.req("/api/audit", role="admin")
        self.assertEqual(st, 200)
        sim = [i for i in data["items"] if i["action"] == "simulate"]
        self.assertTrue(sim and sim[0]["actor"] == "analyst1")

    def test_denied_attempts_are_audited(self):
        self.req("/api/baselines", "DELETE", role="viewer")
        _, data = self.req("/api/audit", role="admin")
        self.assertTrue(any(i["action"] == "access_denied" and i["actor"] == "viewer1" for i in data["items"]))

    def test_login_me_and_stream_ticket(self):
        st, data = self.req("/api/login", "POST", {"token": self.tokens["analyst"]})
        self.assertEqual((st, data["role"]), (200, "analyst"))
        self.assertEqual(self.req("/api/login", "POST", {"token": "mal"})[0], 401)
        st, me = self.req("/api/me", role="viewer")
        self.assertEqual((st, me["name"], me["auth_enabled"]), (200, "viewer1", True))
        st, t = self.req("/api/stream-ticket", "POST", role="viewer")
        self.assertEqual(st, 200)
        self.assertTrue(self.srv.auth.redeem_ticket(t["ticket"]))

    def test_bruteforce_is_rate_limited(self):
        codes = [self.req("/api/status", token=f"mal{i}")[0] for i in range(12)]
        self.assertIn(429, codes)
        # incluso un token valido espera durante el bloqueo
        self.assertEqual(self.req("/api/status", role="admin")[0], 429)


class TestCEF(unittest.TestCase):
    def test_cef_escaping(self):
        line = format_cef({
            "rule": "r1", "title": "a|b", "severity": "critical", "action": "kill",
            "description": "x=y", "pid": 7, "exec": "sh", "mitre": ["T1059"], "alert_id": "abc",
        })
        self.assertTrue(line.startswith("CEF:0|ebpf-guard|ebpf-guard|1.0.0|r1|a\\|b|10|"))
        self.assertIn("msg=x\\=y", line)
        self.assertIn("cs2=T1059", line)


if __name__ == "__main__":
    unittest.main()
