"""Aislamiento real entre clientes (multi-tenant) en la consola y la API.

Reglas que se verifican aqui:
- Un usuario del tenant A solo ve alertas, eventos, incidentes, agentes e
  informes de A: ni en listados ni por id directo (404, sin filtrar que existe).
- El parametro ?tenant= de la URL se ignora: manda el tenant del token.
- Un usuario nominal sin tenant asignado no ve nada.
- Un token de agente solo puede enviar alertas de su propio tenant: lo que
  ponga en el cuerpo (agent/tenant) lo fija el servidor desde el token, y un
  agente sin tenant no puede ingerir (403).
"""
import datetime
import json
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from ebpf_guard.auth import AuthManager
from ebpf_guard.engine import GuardEngine
from ebpf_guard.server.api import start_server_background
from ebpf_guard.storage import NO_TENANT

# Reciente siempre: los informes solo cubren los ultimos 7 dias.
TS = (datetime.datetime.now() - datetime.timedelta(hours=1)).isoformat(timespec="seconds")


def _alert(alert_id, tenant, agent="srv-1", severity="high"):
    return {
        "alert_id": alert_id, "event_id": "e1", "ts": TS,
        "rule": "web_rce", "title": "RCE", "severity": severity, "score": 80,
        "sensor": "execve", "source": "test", "pid": 100, "ppid": 1, "uid": 0,
        "parent": "nginx", "comm": "sh", "exec": "/bin/sh", "container": 0,
        "container_runtime": "host", "container_id": "", "action": "observed",
        "status": "open", "simulated": 0, "mitre": [], "agent": agent,
        "tenant": tenant,
    }


def _event(event_id, tenant):
    return {
        "event_id": event_id, "ts": TS, "source": "test",
        "sensor": "execve", "pid": 100, "ppid": 1, "uid": 0, "comm": "sh",
        "pcomm": "nginx", "fname": "/bin/sh", "dst_ip": "", "dst_port": 0,
        "container": 0, "container_runtime": "host", "container_id": "",
        "simulated": 0, "tenant": tenant,
    }


class TestMultiTenantAPI(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        root = Path(self.td.name)
        self.engine = GuardEngine(
            policy_path=str(root / "policy.yaml"),
            db_path=str(root / "test.db"),
            log_path=str(root / "alerts.jsonl"),
        )
        self.addCleanup(self.engine.stop)
        # Datos de dos clientes y uno local sin tenant.
        self.engine.storage.insert_alert(_alert("a-acme-1", "acme", agent="srv-acme"))
        self.engine.storage.insert_alert(_alert("a-acme-2", "acme", agent="srv-acme", severity="critical"))
        self.engine.storage.insert_alert(_alert("a-beta-1", "beta", agent="srv-beta"))
        self.engine.storage.insert_event(_event("ev-acme", "acme"))
        self.engine.storage.insert_event(_event("ev-beta", "beta"))
        self.engine.storage.upsert_incident({
            "incident_id": "inc-acme", "scope_key": "host:x:1", "title": "Incidente acme",
            "severity": "high", "score": 80, "status": "open",
            "first_seen": TS, "last_seen": TS,
            "alert_ids": ["a-acme-1"], "tenant": "acme",
        })
        self.engine.storage.upsert_incident({
            "incident_id": "inc-beta", "scope_key": "host:y:1", "title": "Incidente beta",
            "severity": "high", "score": 80, "status": "open",
            "first_seen": TS, "last_seen": TS,
            "alert_ids": ["a-beta-1"], "tenant": "beta",
        })
        self.auth = AuthManager(str(root / "users.yaml"))
        self.tok = {
            "acme": self.auth.add_user("ana-acme", "analyst", tenant="acme"),
            "beta": self.auth.add_user("bea-beta", "analyst", tenant="beta"),
            "sin-tenant": self.auth.add_user("sin", "analyst"),
            "agent-acme": self.auth.add_user("ag-acme", "agent", tenant="acme"),
            "agent-sin-tenant": self.auth.add_user("ag-sin", "agent"),
        }
        self.srv, _ = start_server_background(self.engine, host="127.0.0.1", port=0, auth=self.auth)
        self.addCleanup(lambda: (self.srv.shutdown(), self.srv.server_close()))
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def req(self, path, method="GET", body=None, role=None):
        headers = {"Content-Type": "application/json"}
        if role is not None:
            headers["Authorization"] = f"Bearer {self.tok[role]}"
        data = None if method == "GET" else json.dumps(body or {}).encode()
        r = urllib.request.Request(f"{self.base}{path}", data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(r, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", "replace")
            try:
                return exc.code, json.loads(raw or "{}")
            except json.JSONDecodeError:
                return exc.code, {"raw": raw}

    def test_tenant_a_no_ve_alertas_de_b_ni_por_id_directo(self):
        st, data = self.req("/api/alerts", role="acme")
        self.assertEqual(st, 200)
        self.assertEqual({a["alert_id"] for a in data["items"]}, {"a-acme-1", "a-acme-2"})
        # Por id directo: la de B no existe para A (404, no 403 que delataria que existe).
        st, _ = self.req("/api/alerts/a-beta-1", role="acme")
        self.assertEqual(st, 404)
        st, data = self.req("/api/alerts/a-acme-1", role="acme")
        self.assertEqual(st, 200)
        self.assertEqual(data["alert_id"], "a-acme-1")

    def test_query_tenant_no_permite_suplantar_a_otro(self):
        # ?tenant=beta en la URL no le sirve a un usuario de acme.
        st, data = self.req("/api/alerts?tenant=beta", role="acme")
        self.assertEqual(st, 200)
        self.assertEqual({a["alert_id"] for a in data["items"]}, {"a-acme-1", "a-acme-2"})

    def test_usuario_sin_tenant_no_ve_nada(self):
        st, data = self.req("/api/alerts", role="sin-tenant")
        self.assertEqual(st, 200)
        self.assertEqual(data["items"], [])
        st, _ = self.req("/api/alerts/a-acme-1", role="sin-tenant")
        self.assertEqual(st, 404)
        st, data = self.req("/api/events", role="sin-tenant")
        self.assertEqual(data["items"], [])
        st, data = self.req("/api/incidents", role="sin-tenant")
        self.assertEqual(data["items"], [])
        st, data = self.req("/api/agents", role="sin-tenant")
        self.assertEqual(data["items"], [])
        st, data = self.req("/api/report?format=json", role="sin-tenant")
        self.assertEqual(st, 200)
        self.assertEqual(data["data"]["total"], 0)

    def test_eventos_incidentes_agentes_e_informes_con_ambito(self):
        st, data = self.req("/api/events", role="acme")
        self.assertEqual([e["event_id"] for e in data["items"]], ["ev-acme"])
        st, data = self.req("/api/incidents", role="beta")
        self.assertEqual([i["incident_id"] for i in data["items"]], ["inc-beta"])
        st, _ = self.req("/api/incidents/inc-acme", role="beta")
        self.assertEqual(st, 404)
        st, data = self.req("/api/agents", role="acme")
        self.assertEqual(len(data["items"]), 1)
        self.assertEqual(data["items"][0]["agent"], "srv-acme")
        self.assertEqual(data["items"][0]["tenant"], "acme")
        st, data = self.req("/api/report?format=json", role="acme")
        self.assertEqual(data["data"]["total"], 2)
        st, data = self.req("/api/report?format=json", role="beta")
        self.assertEqual(data["data"]["total"], 1)
        st, data = self.req("/api/status", role="acme")
        self.assertEqual(data["stats"]["total_alerts"], 2)
        # Accion sobre alerta ajena: 404, no se ejecuta nada.
        st, _ = self.req("/api/alerts/a-beta-1/status", "POST", {"status": "resolved"}, role="acme")
        self.assertEqual(st, 404)
        self.assertEqual(self.engine.storage.get_alert("a-beta-1")["status"], "open")

    def test_token_agente_solo_envia_de_su_propio_tenant(self):
        alert = {"alert_id": "z1", "rule": "r", "severity": "high",
                 "ts": TS, "agent": "malvado", "tenant": "beta", "pid": 1}
        st, data = self.req("/api/ingest", "POST", {"alert": alert}, role="agent-acme")
        self.assertEqual(st, 201)
        stored = self.engine.storage.get_alert(data["alert_id"])
        self.assertEqual((stored["agent"], stored["tenant"]), ("ag-acme", "acme"))

    def test_token_agente_sin_tenant_no_puede_ingerir(self):
        alert = {"alert_id": "z2", "rule": "r", "severity": "high",
                 "ts": TS, "pid": 1}
        st, _ = self.req("/api/ingest", "POST", {"alert": alert}, role="agent-sin-tenant")
        self.assertEqual(st, 403)
        self.assertIsNone(self.engine.storage.get_alert("ag-sin-z2"))

    def test_sin_autenticacion_sigue_sin_filtro_solo_en_loopback(self):
        # Modo abierto (sin users.yaml): no hay identidad que aislar.
        self.assertEqual(
            {a["tenant"] for a in self.engine.storage.list_alerts(tenant=None)}, {"acme", "beta"})
        self.assertEqual(
            {a["tenant"] for a in self.engine.storage.list_alerts(tenant="acme")}, {"acme"})
        self.assertEqual(self.engine.storage.list_alerts(tenant=NO_TENANT), [])
        self.assertIsNone(self.engine.storage.get_alert("a-beta-1", tenant="acme"))


if __name__ == "__main__":
    unittest.main()
