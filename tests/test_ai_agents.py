"""Pruebas de seguridad para agentes de IA: identidad, guardrails, aprendizaje y panico.

Los eventos son simulados (simulated=True), asi que nunca se toca un proceso
real: el responder devuelve acciones `simulated_*` y el boton de panico se
prueba con mocks.
"""
import os
import unittest
from unittest import mock

from ebpf_guard.engine import GuardEngine


def _engine() -> GuardEngine:
    return GuardEngine(policy_path=None, db_path=":memory:", log_path="")


def _ev(**over):
    base = {
        "sensor": "execve",
        "pid": 4242,
        "ppid": 100,
        "uid": 1000,
        "comm": "claude",
        "pcomm": "claude",
        "fname": "/usr/bin/python3",
        "args": "python3 /srv/app/main.py",
        "simulated": True,
    }
    base.update(over)
    return base


def _guardrail_alerts(res: dict) -> list[dict]:
    return [a for a in res["alerts"] if str(a.get("rule", "")).startswith("agent_guardrail_")]


class TestAgentIdentity(unittest.TestCase):
    def test_marker_identifica_agente(self):
        eng = _engine()
        try:
            res = eng.process_event(_ev())
            self.assertEqual(res["event"]["agent_id"], "claude-code")
        finally:
            eng.stop()

    def test_env_var_identifica_agente_declarado(self):
        eng = _engine()
        try:
            with mock.patch.dict(os.environ, {"EBPF_GUARD_AGENT_ID": "codex"}):
                res = eng.process_event(_ev(comm="python3", pcomm="bash", fname="/usr/bin/python3", args=""))
            self.assertEqual(res["event"]["agent_id"], "codex")
        finally:
            eng.stop()

    def test_marcador_en_argumento_no_identifica(self):
        eng = _engine()
        try:
            # Un curl que llama a la API del agente no ES el agente.
            res = eng.process_event(_ev(comm="curl", pcomm="bash", fname="/usr/bin/curl",
                                        args="curl http://127.0.0.1:8899/api/ai-agents/claude-code/pause"))
            self.assertEqual(res["event"]["agent_id"], "")
            # Un hijo lanzado por el agente (pcomm=claude) si es del agente.
            res2 = eng.process_event(_ev(comm="bash", pcomm="claude", fname="/usr/bin/bash", args="bash -c ls"))
            self.assertEqual(res2["event"]["agent_id"], "claude-code")
        finally:
            eng.stop()

    def test_agente_desconocido_no_se_inventa(self):
        eng = _engine()
        try:
            res = eng.process_event(_ev(comm="herramienta-x", pcomm="bash", fname="/usr/bin/herramienta-x", args=""))
            self.assertEqual(res["event"]["agent_id"], "")
            self.assertEqual(_guardrail_alerts(res), [])
        finally:
            eng.stop()

    def test_task_id_se_conserva_en_evento_y_alerta(self):
        eng = _engine()
        try:
            eng.policy.update_agent("claude-code", {"learning_mode": False})
            res = eng.process_event(_ev(task_id="tarea-7", sensor="openat", fname="/etc/shadow"))
            self.assertEqual(res["event"]["task_id"], "tarea-7")
            guard = _guardrail_alerts(res)
            self.assertTrue(guard)
            self.assertEqual(guard[0]["task_id"], "tarea-7")
            self.assertEqual(guard[0]["agent_id"], "claude-code")
        finally:
            eng.stop()


class TestAgentGuardrails(unittest.TestCase):
    def _enforcing_engine(self) -> GuardEngine:
        eng = _engine()
        eng.policy.update_agent("claude-code", {"learning_mode": False})
        return eng

    def test_ruta_denegada(self):
        eng = self._enforcing_engine()
        try:
            res = eng.process_event(_ev(sensor="openat", fname="/etc/shadow", args=""))
            guard = _guardrail_alerts(res)
            self.assertEqual(len(guard), 1)
            self.assertEqual(guard[0]["rule"], "agent_guardrail_path_denied")
            self.assertEqual(guard[0]["severity"], "high")
            self.assertEqual(guard[0]["agent_id"], "claude-code")
        finally:
            eng.stop()

    def test_ruta_denegada_en_argumento_de_comando(self):
        eng = self._enforcing_engine()
        try:
            res = eng.process_event(_ev(fname="/usr/bin/cat", args="cat /etc/shadow"))
            guard = _guardrail_alerts(res)
            self.assertTrue(any(a["rule"] == "agent_guardrail_path_denied" for a in guard))
        finally:
            eng.stop()

    def test_comando_denegado_rm_rf_raiz(self):
        eng = self._enforcing_engine()
        try:
            res = eng.process_event(_ev(fname="/usr/bin/rm", args="rm -rf /"))
            guard = _guardrail_alerts(res)
            self.assertTrue(any(a["rule"] == "agent_guardrail_command_denied" for a in guard))
        finally:
            eng.stop()

    def test_comando_denegado_shutdown(self):
        eng = self._enforcing_engine()
        try:
            res = eng.process_event(_ev(fname="/usr/sbin/shutdown", args="shutdown -h now"))
            guard = _guardrail_alerts(res)
            self.assertTrue(any(a["rule"] == "agent_guardrail_command_denied" for a in guard))
        finally:
            eng.stop()

    def test_host_no_permitido(self):
        eng = self._enforcing_engine()
        eng.policy.update_agent("claude-code", {"allowed_hosts": ["10.0.0.0/8"]})
        try:
            res = eng.process_event(_ev(sensor="connect", fname="203.0.113.99:443",
                                        dst_ip="203.0.113.99", dst_port=443, args=""))
            guard = _guardrail_alerts(res)
            self.assertTrue(any(a["rule"] == "agent_guardrail_host_denied" for a in guard))
        finally:
            eng.stop()

    def test_host_permitido_no_alerta(self):
        eng = self._enforcing_engine()
        eng.policy.update_agent("claude-code", {"allowed_hosts": ["10.0.0.0/8"]})
        try:
            res = eng.process_event(_ev(sensor="connect", fname="10.1.2.3:443",
                                        dst_ip="10.1.2.3", dst_port=443, args=""))
            self.assertEqual(_guardrail_alerts(res), [])
        finally:
            eng.stop()

    def test_comando_normal_no_alerta(self):
        eng = self._enforcing_engine()
        try:
            res = eng.process_event(_ev())
            self.assertEqual(_guardrail_alerts(res), [])
        finally:
            eng.stop()

    def test_proceso_protegido_nunca_se_bloquea(self):
        eng = self._enforcing_engine()
        try:
            res = eng.process_event(_ev(pid=os.getpid(), sensor="openat", fname="/etc/shadow", args=""))
            self.assertEqual(_guardrail_alerts(res), [])
        finally:
            eng.stop()


class TestAgentLearning(unittest.TestCase):
    def test_modo_aprendizaje_no_bloquea_y_registra_perfil(self):
        eng = _engine()  # claude-code trae learning_mode: true por defecto
        try:
            res = eng.process_event(_ev(sensor="openat", fname="/etc/shadow", args=""))
            self.assertEqual(_guardrail_alerts(res), [])
            prof = eng.agent_profile("claude-code")
            self.assertIsNotNone(prof)
            self.assertGreaterEqual(prof["sample_count"], 1)
            self.assertIn("/etc", prof["paths"])
        finally:
            eng.stop()

    def test_perfil_aprendido_y_politica_sugerida(self):
        eng = _engine()
        try:
            eng.process_event(_ev(fname="/usr/bin/python3", args="python3 /srv/app/main.py"))
            eng.process_event(_ev(sensor="openat", fname="/srv/app/config.yml", args=""))
            eng.process_event(_ev(sensor="connect", fname="93.184.216.34:443",
                                  dst_ip="93.184.216.34", dst_port=443, args=""))
            prof = eng.agent_profile("claude-code")
            self.assertIn("python3", prof["commands"])
            self.assertIn("/srv/app", prof["paths"])
            self.assertIn("93.184.216.34:443", prof["hosts"])
            sugg = eng.agent_learner.suggested_policy("claude-code")
            self.assertIn("/srv/app", sugg["allowed_paths"])
            self.assertIn("python3", sugg["allowed_commands"])
            self.assertIn("93.184.216.34", sugg["allowed_hosts"])
        finally:
            eng.stop()

    def test_aplicar_politica_apaga_aprendizaje_y_activa_limites(self):
        eng = _engine()
        try:
            eng.process_event(_ev(fname="/usr/bin/python3", args="python3 /srv/app/main.py"))
            res = eng.apply_agent_policy("claude-code", actor="test")
            self.assertIsNotNone(res)
            cfg = next(a for a in eng.policy.get_policy()["agents"] if a["id"] == "claude-code")
            self.assertFalse(cfg["learning_mode"])
            self.assertIn("/usr/bin", cfg["allowed_paths"])
            # Ahora, con limites activos, una ruta prohibida si dispara alerta.
            out = eng.process_event(_ev(sensor="openat", fname="/etc/shadow", args=""))
            self.assertTrue(any(a["rule"] == "agent_guardrail_path_denied" for a in _guardrail_alerts(out)))
        finally:
            eng.stop()

    def test_aplicar_sin_perfil_devuelve_none(self):
        eng = _engine()
        try:
            self.assertIsNone(eng.apply_agent_policy("codex", actor="test"))
        finally:
            eng.stop()


class TestAgentPanicButton(unittest.TestCase):
    def test_pausa_y_reanudacion_con_mocks(self):
        eng = _engine()
        try:
            calls = []
            with mock.patch("ebpf_guard.agents.find_agent_pids", return_value=[4242, 4243]):
                with mock.patch.object(eng.responder, "execute",
                                      side_effect=lambda action, **kw: calls.append((action, kw["pid"])) or "paused") as m:
                    res = eng.agent_action("claude-code", "pause", actor="test")
                    self.assertEqual(res["pids"], [4242, 4243])
                    self.assertEqual(res["results"], {"4242": "paused", "4243": "paused"})
                    self.assertTrue(any(a["id"] == "claude-code" and a["paused"] for a in eng.list_ai_agents()))
                with mock.patch.object(eng.responder, "execute", return_value="resumed"):
                    res = eng.agent_action("claude-code", "resume", actor="test")
                    self.assertEqual(res["results"], {"4242": "resumed", "4243": "resumed"})
                    self.assertFalse(any(a["id"] == "claude-code" and a["paused"] for a in eng.list_ai_agents()))
            self.assertEqual(calls, [("pause", 4242), ("pause", 4243)])
        finally:
            eng.stop()

    def test_aislar_sin_procesos_no_falla(self):
        eng = _engine()
        try:
            with mock.patch("ebpf_guard.agents.find_agent_pids", return_value=[]):
                res = eng.agent_action("claude-code", "isolate", actor="test")
                self.assertEqual(res["pids"], [])
        finally:
            eng.stop()

    def test_agente_no_declarado_da_error(self):
        eng = _engine()
        try:
            with self.assertRaises(ValueError):
                eng.agent_action("agente-fantasma", "pause", actor="test")
        finally:
            eng.stop()

    def test_list_ai_agents_muestra_config_y_perfil(self):
        eng = _engine()
        try:
            eng.process_event(_ev())
            items = eng.list_ai_agents()
            self.assertEqual({a["id"] for a in items}, {"claude-code", "codex", "agente-propio"})
            claude = next(a for a in items if a["id"] == "claude-code")
            self.assertTrue(claude["learning_mode"])
            self.assertGreaterEqual(claude["samples"], 1)
        finally:
            eng.stop()


class TestAgentPanicSafety(unittest.TestCase):
    """Regresion: el boton de panico nunca toca al propio guard ni a quien lo invoca."""

    class _FakeProc:
        def __init__(self, pid, name, cmdline):
            self.pid = pid
            self.info = {"pid": pid, "name": name, "cmdline": cmdline}

        def environ(self):
            return {}

    def test_find_agent_pids_excluye_guard_y_shell_que_lo_invoca(self):
        from ebpf_guard import agents as ai_agents

        cfg = {"id": "claude-code", "process_markers": ["claude"]}
        fake = [
            self._FakeProc(5000, "claude", ["claude", "chat"]),
            self._FakeProc(5001, "bash", ["bash", "-c", "python -m ebpf_guard agent-pause claude-code"]),
            self._FakeProc(5002, "python3", ["python3", "-m", "ebpf_guard", "ui"]),
            self._FakeProc(5003, "curl", ["curl", "http://127.0.0.1:8899/api/ai-agents/claude-code/pause"]),
            self._FakeProc(5004, "node", ["node", "/usr/lib/claude-code/cli.js"]),
            self._FakeProc(1, "claude", ["claude"]),
        ]
        with mock.patch.object(ai_agents.psutil, "process_iter", return_value=fake):
            self.assertEqual(ai_agents.find_agent_pids(cfg), [5000, 5004])

    def test_evento_del_propio_guard_es_protegido(self):
        from ebpf_guard import agents as ai_agents

        ev = _ev(pid=9999, sensor="openat", fname="/etc/shadow",
                 args="python -m ebpf_guard agent-pause claude-code")
        self.assertTrue(ai_agents.is_protected_process(ev))
        self.assertIsNone(ai_agents.check_guardrails(ev, {"denied_paths": ["/etc/shadow"]}))


if __name__ == "__main__":
    unittest.main()
