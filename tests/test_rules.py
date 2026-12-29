import unittest

from ebpf_guard.rules import evaluate


def ev(pcomm, fname):
    return {"pid": 10, "ppid": 5, "uid": 33, "comm": "x", "pcomm": pcomm, "fname": fname}


class TestRules(unittest.TestCase):
    def test_service_spawns_shell_in_container(self):
        a = evaluate(ev("php-fpm", "/bin/sh"), container=True)
        self.assertIsNotNone(a)
        self.assertEqual(a["rule"], "service_spawned_shell")

    def test_non_shell_ignored(self):
        self.assertIsNone(evaluate(ev("nginx", "/usr/bin/ls"), container=True))

    def test_host_ignored_by_default(self):
        self.assertIsNone(evaluate(ev("nginx", "/bin/bash"), container=False))

    def test_host_included_when_flag(self):
        self.assertIsNotNone(evaluate(ev("nginx", "/bin/bash"), container=False, include_host=True))

    def test_unknown_parent_ignored(self):
        self.assertIsNone(evaluate(ev("systemd", "/bin/sh"), container=True))

    def test_any_shell_in_container(self):
        self.assertIsNotNone(evaluate(ev("systemd", "/bin/sh"), container=True, any_shell=True))

    def test_unknown_container_state_ignored(self):
        self.assertIsNone(evaluate(ev("nginx", "/bin/sh"), container=None))


if __name__ == "__main__":
    unittest.main()
