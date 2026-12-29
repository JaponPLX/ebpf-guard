"""Persistencia del bloqueo de IP tras reinicio (archivo blocked_ips.txt).

Se verifica el ciclo completo sin iptables reales (todo con mocks):
bloquear -> el archivo persistente contiene la IP -> simular reinicio
(nueva instancia del bloqueador leyendo el mismo archivo, con las reglas
del kernel vacias) -> la IP sigue bloqueada y la regla se reinsertó ->
desbloquear -> desaparece del archivo.
"""
import tempfile
import unittest
from pathlib import Path

from ebpf_guard.ipblock import BLOCK_COMMENT, IpBlocker, default_state_path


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


class TestIpBlockPersistence(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.state = Path(self.td.name) / "blocked_ips.txt"
        self.db = Path(self.td.name) / "ebpf_guard.db"

    def test_default_state_path_vive_junto_a_la_base(self):
        self.assertEqual(default_state_path(str(self.db)), str(Path(self.td.name) / "blocked_ips.txt"))
        self.assertIsNone(default_state_path(":memory:"))
        self.assertIsNone(default_state_path(""))

    def test_bloquear_guarda_en_archivo_y_sobrevive_a_reinicio(self):
        runner = FakeRunner()
        b = IpBlocker(runner=runner, is_root=True, cooldown_seconds=3600, state_path=self.state)
        self.assertEqual(b.block("203.0.113.9"), "blocked")
        self.assertIn("203.0.113.9", self.state.read_text(encoding="utf-8").splitlines())

        # Simular reinicio: kernel vacio (nuevo runner) y nueva instancia.
        runner2 = FakeRunner()
        b2 = IpBlocker(runner=runner2, is_root=True, cooldown_seconds=3600, state_path=self.state)
        self.assertTrue(b2.is_blocked("203.0.113.9"))
        self.assertIn("203.0.113.9", runner2.blocked)  # la regla se reinsertó
        self.assertIn(["iptables", "-I", "INPUT", "-s", "203.0.113.9", "-j", "DROP",
                       "-m", "comment", "--comment", BLOCK_COMMENT], runner2.calls)
        self.assertEqual(b2.block("203.0.113.9"), "already_blocked")

    def test_desbloquear_quita_la_ip_del_archivo(self):
        runner = FakeRunner()
        b = IpBlocker(runner=runner, is_root=True, cooldown_seconds=3600, state_path=self.state)
        b.block("203.0.113.9")
        b.block("203.0.113.10")
        self.assertEqual(b.unblock("203.0.113.9"), "unblocked")
        self.assertEqual(self.state.read_text(encoding="utf-8").splitlines(), ["203.0.113.10"])
        self.assertFalse(b.is_blocked("203.0.113.9"))
        # Tras otro reinicio, la IP desbloqueada no vuelve.
        b2 = IpBlocker(runner=FakeRunner(), is_root=True, cooldown_seconds=3600, state_path=self.state)
        self.assertFalse(b2.is_blocked("203.0.113.9"))
        self.assertTrue(b2.is_blocked("203.0.113.10"))

    def test_desbloquear_limpia_el_archivo_aunque_el_kernel_ya_perdio_la_regla(self):
        # Tras reiniciar el SISTEMA las reglas iptables ya no existen, pero el
        # archivo si: desbloquear debe quitar la IP del archivo igualmente.
        runner = FakeRunner()
        b = IpBlocker(runner=runner, is_root=True, cooldown_seconds=3600, state_path=self.state)
        b.block("203.0.113.9")
        kernel_vacio = FakeRunner()  # sin reglas: -D devolvera 1
        b2 = IpBlocker(runner=kernel_vacio, is_root=True, cooldown_seconds=3600,
                       state_path=self.state, restore=False)
        self.assertTrue(b2.is_blocked("203.0.113.9"))
        self.assertEqual(b2.unblock("203.0.113.9"), "unblocked")
        self.assertEqual(self.state.read_text(encoding="utf-8"), "")
        self.assertFalse(b2.is_blocked("203.0.113.9"))

    def test_sin_root_no_reinserta_pero_conserva_el_registro(self):
        runner = FakeRunner()
        b = IpBlocker(runner=runner, is_root=True, cooldown_seconds=3600, state_path=self.state)
        b.block("203.0.113.9")
        # Reinicio sin root: no se puede tocar iptables, pero el archivo y la
        # lista en memoria conservan el bloqueo para el proximo arranque.
        b2 = IpBlocker(runner=FakeRunner(), is_root=False, cooldown_seconds=3600, state_path=self.state)
        self.assertTrue(b2.is_blocked("203.0.113.9"))
        self.assertIn("203.0.113.9", self.state.read_text(encoding="utf-8").splitlines())

    def test_dry_run_no_escribe_el_archivo(self):
        runner = FakeRunner()
        b = IpBlocker(runner=runner, is_root=True, cooldown_seconds=3600,
                      state_path=self.state, dry_run=True)
        self.assertEqual(b.block("203.0.113.9"), "would_block_ip")
        self.assertFalse(self.state.exists())

    def test_sin_state_path_no_hay_persistencia(self):
        runner = FakeRunner()
        b = IpBlocker(runner=runner, is_root=True, cooldown_seconds=3600)
        self.assertEqual(b.block("203.0.113.9"), "blocked")
        self.assertFalse(self.state.exists())

    def test_archivo_con_lineas_invalidas_no_rompe_el_arranque(self):
        self.state.write_text("203.0.113.9\nno-es-una-ip\n127.0.0.1\n\n", encoding="utf-8")
        b = IpBlocker(runner=FakeRunner(), is_root=True, cooldown_seconds=3600, state_path=self.state)
        self.assertTrue(b.is_blocked("203.0.113.9"))
        self.assertFalse(b.is_blocked("127.0.0.1"))
        self.assertEqual(b.blocked_ips(), ["203.0.113.9"])


if __name__ == "__main__":
    unittest.main()
