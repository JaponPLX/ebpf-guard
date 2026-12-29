"""Regresion del bug de procmon en VM real (2026-12-10):
- Los flags dados ANTES del subcomando (`--include-host run`) se perdian:
  argparse dejaba que los defaults del subparser los sobrescribieran, asi que
  el sensor arrancaba con include_host=False, mode=auto y --db/--log por defecto.
- `--dry-run` se ignoraba en el comando `run` (siempre caia en "observe").
- La regla temp_or_memfd_exec solo miraba `fname`: un script en /tmp se ejecuta
  con el interprete como fname (/usr/bin/bash) y el script va en `args`, asi
  que nunca disparaba.
"""
import unittest
from types import SimpleNamespace

from ebpf_guard.__main__ import _build_parser
from ebpf_guard.policy import PolicyManager
from ebpf_guard.rules import RuleEngine
from ebpf_guard.sensor import mode_patch


def _procmon_event(fname, args="", comm="bash", pcomm="bash", sensor="execve"):
    return {
        "pid": 1234, "ppid": 100, "uid": 0, "euid": 0,
        "comm": comm, "pcomm": pcomm, "fname": fname, "args": args,
        "sensor": sensor, "container": False, "simulated": False,
    }


class TestCliFlagsSurviveSubcommand(unittest.TestCase):
    def setUp(self):
        self.ap = _build_parser()

    def test_flags_before_subcommand_are_kept(self):
        a = self.ap.parse_args([
            "--mode", "procmon", "--include-host", "--dry-run",
            "--db", "/tmp/x.db", "--log", "/tmp/x.jsonl", "run",
        ])
        self.assertEqual(a.mode, "procmon")
        self.assertTrue(a.include_host)
        self.assertTrue(a.dry_run)
        self.assertEqual(a.db, "/tmp/x.db")
        self.assertEqual(a.log, "/tmp/x.jsonl")

    def test_flags_after_subcommand_still_work(self):
        a = self.ap.parse_args([
            "run", "--mode", "procmon", "--include-host", "--dry-run",
            "--db", "/tmp/x.db", "--log", "/tmp/x.jsonl",
        ])
        self.assertEqual(a.mode, "procmon")
        self.assertTrue(a.include_host)
        self.assertTrue(a.dry_run)
        self.assertEqual(a.db, "/tmp/x.db")
        self.assertEqual(a.log, "/tmp/x.jsonl")

    def test_defaults_when_no_flags(self):
        a = self.ap.parse_args(["run"])
        self.assertEqual(a.mode, "auto")
        self.assertFalse(a.include_host)
        self.assertFalse(a.dry_run)
        self.assertEqual(a.db, "ebpf_guard.db")
        self.assertEqual(a.log, "alerts.jsonl")

    def test_ui_flags_before_subcommand_are_kept(self):
        a = self.ap.parse_args(["--mode", "procmon", "--include-host", "ui"])
        self.assertEqual(a.mode, "procmon")
        self.assertTrue(a.include_host)
        self.assertEqual(a.port, 8765)


class TestRunDryRunMode(unittest.TestCase):
    def test_dry_run_maps_to_dryrun_mode(self):
        patch = mode_patch(SimpleNamespace(dry_run=True, enforce=False, learning=False, include_host=True))
        self.assertEqual(patch["mode"], "dryrun")
        self.assertTrue(patch["include_host"])

    def test_enforce_and_observe_unchanged(self):
        self.assertEqual(
            mode_patch(SimpleNamespace(dry_run=False, enforce=True, learning=False))["mode"], "enforce")
        self.assertEqual(
            mode_patch(SimpleNamespace(dry_run=False, enforce=False, learning=False))["mode"], "observe")


class TestTempExecRuleProcmon(unittest.TestCase):
    def setUp(self):
        self.engine = RuleEngine(PolicyManager())
        # include_host=True como lo dejaria --include-host ya corregido
        self.engine.policy_manager.update_settings({"include_host": True})

    def _rule_ids(self, ev):
        return [a["rule"] for a in self.engine.evaluate_event(ev)]

    def test_binary_in_tmp_triggers(self):
        self.assertIn("temp_or_memfd_exec", self._rule_ids(_procmon_event("/tmp/malware", comm="malware", pcomm="bash")))

    def test_script_in_tmp_triggers(self):
        # procmon ve el interprete como fname y el script en args
        ev = _procmon_event("/usr/bin/bash", args="/bin/bash /tmp/evil.sh", comm="bash", pcomm="bash")
        self.assertIn("temp_or_memfd_exec", self._rule_ids(ev))

    def test_script_in_tmp_via_sh_triggers(self):
        ev = _procmon_event("/bin/sh", args="/bin/sh /tmp/ebpf-real2/prueba.sh", comm="sh", pcomm="bash")
        self.assertIn("temp_or_memfd_exec", self._rule_ids(ev))

    def test_no_alert_without_include_host(self):
        self.engine.policy_manager.update_settings({"include_host": False})
        ev = _procmon_event("/tmp/malware", comm="malware", pcomm="bash")
        self.assertNotIn("temp_or_memfd_exec", self._rule_ids(ev))

    def test_normal_shell_no_tmp_does_not_trigger(self):
        ev = _procmon_event("/usr/bin/bash", args="/bin/bash /home/jhon/trabajo.sh", comm="bash", pcomm="bash")
        self.assertNotIn("temp_or_memfd_exec", self._rule_ids(ev))

    def test_tmp_path_as_data_does_not_trigger(self):
        # "cat /tmp/x" o "bash -c '... /tmp/x'" solo leen /tmp como dato:
        # la ruta temporal no es el programa que se ejecuta.
        ev = _procmon_event("/usr/bin/cat", args="/usr/bin/cat /tmp/ebpf-real3/alerts.jsonl", comm="cat", pcomm="bash")
        self.assertNotIn("temp_or_memfd_exec", self._rule_ids(ev))
        ev = _procmon_event(
            "/bin/bash", args="/bin/bash --norc -c cat /tmp/ebpf-real3/alerts.jsonl",
            comm="bash", pcomm="bash")
        self.assertNotIn("temp_or_memfd_exec", self._rule_ids(ev))

    def test_python_script_in_tmp_triggers(self):
        ev = _procmon_event("/usr/bin/python3", args="/usr/bin/python3 /tmp/evil.py", comm="python3", pcomm="bash")
        self.assertIn("temp_or_memfd_exec", self._rule_ids(ev))


if __name__ == "__main__":
    unittest.main()
