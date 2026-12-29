"""Pruebas de bloqueo de IP por fuerza bruta SSH (sin iptables reales: todo con mocks)."""
import unittest

from ebpf_guard.authlog import AuthLogWatcher
from ebpf_guard.ipblock import BLOCK_COMMENT, IpBlocker

LINE = "Dec 10 10:00:01 srv sshd[1]: Failed password for root from {ip} port 4000 ssh2"


class _Result:
    def __init__(self, returncode):
        self.returncode = returncode


class FakeRunner:
    """Simula iptables con estado: -C devuelve 0 solo si la regla existe,
    -I la crea, -D la quita (1 si no existia)."""

    def __init__(self):
        self.calls = []
        self.blocked = set()

    def __call__(self, cmd):
        self.calls.append(list(cmd))
        op, ip = cmd[1], cmd[4]
        if op == "-C":
            return _Result(0 if ip in self.blocked else 1)
        if op == "-I":
            self.blocked.add(ip)
            return _Result(0)
        if op == "-D":
            if ip in self.blocked:
                self.blocked.discard(ip)
                return _Result(0)
            return _Result(1)
        return _Result(0)


class TestIpBlocker(unittest.TestCase):
    def blocker(self, **kw):
        kw.setdefault("runner", FakeRunner())
        kw.setdefault("is_root", True)
        kw.setdefault("cooldown_seconds", 3600)
        return IpBlocker(**kw)

    def test_block_inserts_drop_rule_and_is_idempotent(self):
        runner = FakeRunner()
        b = self.blocker(runner=runner)
        self.assertEqual(b.block("203.0.113.9"), "blocked")
        self.assertTrue(b.is_blocked("203.0.113.9"))
        self.assertEqual(b.block("203.0.113.9"), "already_blocked")
        self.assertIn(["iptables", "-I", "INPUT", "-s", "203.0.113.9", "-j", "DROP",
                       "-m", "comment", "--comment", BLOCK_COMMENT], runner.calls)

    def test_never_blocks_localhost(self):
        b = self.blocker()
        for ip in ("127.0.0.1", "::1"):
            self.assertEqual(b.block(ip), "protected_ip")
            self.assertFalse(b.is_blocked(ip))
        self.assertEqual(b._runner.calls, [])

    def test_never_blocks_allowlisted_ip(self):
        b = self.blocker(allowlist_ips=lambda: {"203.0.113.9"})
        self.assertEqual(b.block("203.0.113.9"), "allowlisted")
        self.assertEqual(b._runner.calls, [])

    def test_invalid_ip(self):
        self.assertEqual(self.blocker().block("no-es-una-ip"), "invalid_ip")

    def test_cooldown_after_failed_block(self):
        runner = FakeRunner()

        def failing(cmd):
            runner.calls.append(list(cmd))
            return _Result(1)

        b = IpBlocker(runner=failing, is_root=True, cooldown_seconds=3600)
        self.assertEqual(b.block("203.0.113.9"), "block_failed")
        self.assertEqual(b.block("203.0.113.9"), "cooldown_skipped")

    def test_dry_run_never_runs_iptables(self):
        runner = FakeRunner()
        b = self.blocker(runner=runner, dry_run=True)
        self.assertEqual(b.block("203.0.113.9"), "would_block_ip")
        self.assertEqual(runner.calls, [])
        self.assertFalse(b.is_blocked("203.0.113.9"))

    def test_block_unavailable_without_root(self):
        runner = FakeRunner()
        b = self.blocker(runner=runner, is_root=False)
        self.assertEqual(b.block("203.0.113.9"), "block_unavailable")
        self.assertEqual(runner.calls, [])

    def test_unblock(self):
        runner = FakeRunner()
        b = self.blocker(runner=runner)
        self.assertEqual(b.block("203.0.113.9"), "blocked")
        self.assertEqual(b.unblock("203.0.113.9"), "unblocked")
        self.assertFalse(b.is_blocked("203.0.113.9"))
        self.assertIn(["iptables", "-D", "INPUT", "-s", "203.0.113.9", "-j", "DROP",
                       "-m", "comment", "--comment", BLOCK_COMMENT], runner.calls)
        # sin regla existente, iptables devuelve 1 -> not_blocked
        self.assertEqual(b.unblock("203.0.113.10"), "not_blocked")

    def test_unblock_never_touches_localhost(self):
        self.assertEqual(self.blocker().unblock("127.0.0.1"), "protected_ip")


class TestAuthLogBlocking(unittest.TestCase):
    def watcher(self, blocker=None, dry_run=False, **cfg):
        events = []
        base = {"threshold": 8, "window_seconds": 60,
                "block_threshold": 5, "block_window_seconds": 600}
        base.update(cfg)
        w = AuthLogWatcher(events.append, lambda: base, blocker=blocker,
                           is_dry_run=lambda: dry_run)
        return w, events

    def test_blocks_after_block_threshold(self):
        runner = FakeRunner()
        blocker = IpBlocker(runner=runner, is_root=True, cooldown_seconds=3600)
        w, events = self.watcher(blocker=blocker)
        for i in range(4):
            w.feed_line(LINE.format(ip="203.0.113.9"), now_ts=100 + i)
        self.assertEqual(runner.calls, [])
        w.feed_line(LINE.format(ip="203.0.113.9"), now_ts=104)
        self.assertTrue(blocker.is_blocked("203.0.113.9"))
        self.assertTrue(any(c[1] == "-I" for c in runner.calls))

    def test_dry_run_would_block_without_iptables(self):
        runner = FakeRunner()
        blocker = IpBlocker(runner=runner, is_root=True, cooldown_seconds=3600)
        w, events = self.watcher(blocker=blocker, dry_run=True)
        for i in range(5):
            w.feed_line(LINE.format(ip="203.0.113.9"), now_ts=100 + i)
        self.assertEqual(runner.calls, [])
        self.assertEqual(w._last_block_result.get("203.0.113.9"), "would_block_ip")
        self.assertFalse(blocker.is_blocked("203.0.113.9"))

    def test_localhost_is_never_blocked_by_watcher(self):
        runner = FakeRunner()
        blocker = IpBlocker(runner=runner, is_root=True, cooldown_seconds=3600)
        w, events = self.watcher(blocker=blocker)
        for i in range(5):
            w.feed_line(LINE.format(ip="127.0.0.1"), now_ts=100 + i)
        self.assertEqual(runner.calls, [])
        self.assertEqual(w._last_block_result.get("127.0.0.1"), "protected_ip")

    def test_allowlisted_ip_is_never_blocked_by_watcher(self):
        runner = FakeRunner()
        blocker = IpBlocker(runner=runner, is_root=True, cooldown_seconds=3600,
                            allowlist_ips=lambda: {"203.0.113.9"})
        w, events = self.watcher(blocker=blocker)
        for i in range(5):
            w.feed_line(LINE.format(ip="203.0.113.9"), now_ts=100 + i)
        self.assertEqual(runner.calls, [])
        self.assertEqual(w._last_block_result.get("203.0.113.9"), "allowlisted")

    def test_block_disabled_by_policy(self):
        runner = FakeRunner()
        blocker = IpBlocker(runner=runner, is_root=True, cooldown_seconds=3600)
        w, events = self.watcher(blocker=blocker, block_enabled=False)
        for i in range(6):
            w.feed_line(LINE.format(ip="203.0.113.9"), now_ts=100 + i)
        self.assertEqual(runner.calls, [])


if __name__ == "__main__":
    unittest.main()
