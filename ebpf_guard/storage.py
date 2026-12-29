"""Persistencia SQLite para eventos, alertas, incidentes, baseline, auditoria y exportacion."""
import csv
import io
import json
import sqlite3
import threading
from pathlib import Path

from .logger import now

MAX_EVENTS_KEPT = 5000
MAX_ALERTS_KEPT = 100_000
PRUNE_EVERY = 250  # limpiar en cada insercion costaba mas que la propia insercion

# Ambito de tenant que no coincide con ningun dato real: es lo que ve un
# usuario autenticado sin tenant asignado (no ve nada).
NO_TENANT = "__ebpf_guard_sin_tenant__"


class Storage:
    """Almacenamiento thread-safe en SQLite con soporte para memoria o archivo."""

    def __init__(self, db_path: str = "ebpf_guard.db"):
        self.db_path = db_path
        self._lock = threading.RLock()
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self.max_events = MAX_EVENTS_KEPT
        self.max_alerts = MAX_ALERTS_KEPT
        self._since_prune = {"events": 0, "alerts": 0}
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS events (
                    event_id TEXT PRIMARY KEY,
                    ts TEXT NOT NULL,
                    source TEXT NOT NULL,
                    sensor TEXT NOT NULL,
                    pid INTEGER,
                    ppid INTEGER,
                    uid INTEGER,
                    comm TEXT,
                    pcomm TEXT,
                    fname TEXT,
                    dst_ip TEXT,
                    dst_port INTEGER,
                    container INTEGER,
                    container_runtime TEXT,
                    container_id TEXT,
                    simulated INTEGER DEFAULT 0,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);
                CREATE INDEX IF NOT EXISTS idx_events_sensor ON events(sensor);

                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    event_id TEXT,
                    ts TEXT NOT NULL,
                    rule TEXT NOT NULL,
                    title TEXT,
                    severity TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    sensor TEXT NOT NULL,
                    source TEXT NOT NULL,
                    pid INTEGER,
                    ppid INTEGER,
                    uid INTEGER,
                    parent TEXT,
                    comm TEXT,
                    exec TEXT,
                    container INTEGER,
                    container_runtime TEXT,
                    container_id TEXT,
                    action TEXT NOT NULL,
                    status TEXT NOT NULL,
                    simulated INTEGER DEFAULT 0,
                    mitre_json TEXT NOT NULL,
                    triage_json TEXT,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts DESC);
                CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
                CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);

                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    scope_key TEXT NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_incidents_last ON incidents(last_seen DESC);

                CREATE TABLE IF NOT EXISTS baselines (
                    scope_key TEXT PRIMARY KEY,
                    container_runtime TEXT,
                    service TEXT,
                    executables_json TEXT NOT NULL,
                    outbound_json TEXT NOT NULL,
                    paths_json TEXT NOT NULL,
                    sample_count INTEGER DEFAULT 0,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT,
                    detail TEXT
                );

                CREATE TABLE IF NOT EXISTS agent_profiles (
                    agent_id TEXT PRIMARY KEY,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    commands_json TEXT NOT NULL,
                    paths_json TEXT NOT NULL,
                    hosts_json TEXT NOT NULL,
                    sample_count INTEGER DEFAULT 0
                );
                """
            )
            cols = {r[1] for r in cur.execute("PRAGMA table_info(alerts)").fetchall()}
            for col in ("agent", "tenant"):
                if col not in cols:
                    cur.execute(f"ALTER TABLE alerts ADD COLUMN {col} TEXT DEFAULT ''")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_alerts_agent ON alerts(agent)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_alerts_tenant ON alerts(tenant)")
            ev_cols = {r[1] for r in cur.execute("PRAGMA table_info(events)").fetchall()}
            if "tenant" not in ev_cols:
                cur.execute("ALTER TABLE events ADD COLUMN tenant TEXT DEFAULT ''")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_events_tenant ON events(tenant)")
            inc_cols = {r[1] for r in cur.execute("PRAGMA table_info(incidents)").fetchall()}
            if "tenant" not in inc_cols:
                cur.execute("ALTER TABLE incidents ADD COLUMN tenant TEXT DEFAULT ''")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_incidents_tenant ON incidents(tenant)")
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _maybe_prune(self, table: str, keep: int) -> None:
        """Borra lo mas antiguo por encima de `keep`, una vez cada PRUNE_EVERY inserciones."""
        self._since_prune[table] += 1
        if self._since_prune[table] < PRUNE_EVERY:
            return
        self._since_prune[table] = 0
        self._conn.execute(
            f"DELETE FROM {table} WHERE rowid <= (SELECT rowid FROM {table} ORDER BY rowid DESC LIMIT 1 OFFSET ?)",
            (max(1, int(keep)),),
        )

    def insert_event(self, ev: dict) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO events (
                    event_id, ts, source, sensor, pid, ppid, uid, comm, pcomm, fname,
                    dst_ip, dst_port, container, container_runtime, container_id, simulated, payload_json, tenant
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ev["event_id"],
                    ev["ts"],
                    ev.get("source", "unknown"),
                    ev.get("sensor", "execve"),
                    ev.get("pid", 0),
                    ev.get("ppid", 0),
                    ev.get("uid", 0),
                    ev.get("comm", ""),
                    ev.get("pcomm", ""),
                    ev.get("fname", ""),
                    ev.get("dst_ip", ""),
                    ev.get("dst_port", 0),
                    1 if ev.get("container") else 0,
                    ev.get("container_runtime", "host"),
                    ev.get("container_id", ""),
                    1 if ev.get("simulated") else 0,
                    json.dumps(ev, ensure_ascii=False),
                    ev.get("tenant", ""),
                ),
            )
            self._maybe_prune("events", self.max_events)
            self._conn.commit()

    def insert_alert(self, alert: dict) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO alerts (
                    alert_id, event_id, ts, rule, title, severity, score, sensor, source,
                    pid, ppid, uid, parent, comm, exec, container, container_runtime, container_id,
                    action, status, simulated, mitre_json, triage_json, payload_json, agent, tenant
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert["alert_id"],
                    alert.get("event_id", ""),
                    alert["ts"],
                    alert["rule"],
                    alert.get("title", alert["rule"]),
                    alert.get("severity", "medium"),
                    int(alert.get("score", 50)),
                    alert.get("sensor", "execve"),
                    alert.get("source", "unknown"),
                    alert.get("pid", 0),
                    alert.get("ppid", 0),
                    alert.get("uid", 0),
                    alert.get("parent", ""),
                    alert.get("comm", ""),
                    alert.get("exec", ""),
                    1 if alert.get("container") else 0,
                    alert.get("container_runtime", "host"),
                    alert.get("container_id", ""),
                    alert.get("action", "observed"),
                    alert.get("status", "open"),
                    1 if alert.get("simulated") else 0,
                    json.dumps(alert.get("mitre", []), ensure_ascii=False),
                    json.dumps(alert.get("triage"), ensure_ascii=False) if alert.get("triage") else None,
                    json.dumps(alert, ensure_ascii=False),
                    alert.get("agent", ""),
                    alert.get("tenant", ""),
                ),
            )
            self._maybe_prune("alerts", self.max_alerts)
            self._conn.commit()

    def list_agents(self, tenant: str | None = None) -> list[dict]:
        """Agentes que reportaron. Con `tenant` solo devuelve los de ese cliente
        (`tenant=NO_TENANT` no devuelve ninguno); sin el, todos (solo sin auth)."""
        clause, params = "", []
        if tenant is not None:
            clause, params = " AND tenant = ?", [tenant]
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT agent, tenant, COUNT(*) AS alerts, MAX(ts) AS last_alert,
                       SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END) AS critical,
                       SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END) AS open_alerts
                FROM alerts WHERE agent != ''{clause} GROUP BY agent, tenant ORDER BY last_alert DESC
                """,
                params,
            ).fetchall()
            return [dict(r) for r in rows]

    def _hydrate_alert(self, row: sqlite3.Row) -> dict:
        data = json.loads(row["payload_json"])
        data["action"] = row["action"]
        data["status"] = row["status"]
        if row["triage_json"]:
            data["triage"] = json.loads(row["triage_json"])
        return data

    def get_alert(self, alert_id: str, tenant: str | None = None) -> dict | None:
        """Una alerta por id. Con `tenant`, devuelve None si no es de ese cliente
        (asi un id directo de otro tenant responde 404, no 403 con filtracion)."""
        with self._lock:
            if tenant is None:
                row = self._conn.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
            else:
                row = self._conn.execute(
                    "SELECT * FROM alerts WHERE alert_id = ? AND tenant = ?", (alert_id, tenant)
                ).fetchone()
            return self._hydrate_alert(row) if row else None

    def update_alert_triage(self, alert_id: str, triage: dict) -> dict | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
            if not row:
                return None
            payload = self._hydrate_alert(row)
            payload["triage"] = triage
            self._conn.execute(
                "UPDATE alerts SET triage_json = ?, payload_json = ? WHERE alert_id = ?",
                (json.dumps(triage, ensure_ascii=False), json.dumps(payload, ensure_ascii=False), alert_id),
            )
            self._conn.commit()
            return payload

    def update_alert_forensics(self, alert_id: str, forensics: dict) -> dict | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
            if not row:
                return None
            payload = self._hydrate_alert(row)
            payload["forensics"] = forensics
            self._conn.execute(
                "UPDATE alerts SET payload_json = ? WHERE alert_id = ?",
                (json.dumps(payload, ensure_ascii=False), alert_id),
            )
            self._conn.commit()
            return payload

    def update_alert_action(self, alert_id: str, action: str, status: str | None = None) -> dict | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
            if not row:
                return None
            payload = self._hydrate_alert(row)
            new_status = status or payload.get("status", "open")
            payload["action"] = action
            payload["status"] = new_status
            self._conn.execute(
                "UPDATE alerts SET action = ?, status = ?, payload_json = ? WHERE alert_id = ?",
                (action, new_status, json.dumps(payload, ensure_ascii=False), alert_id),
            )
            self._conn.commit()
            return payload

    def update_alert_status(self, alert_id: str, status: str) -> dict | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
            if not row:
                return None
            payload = self._hydrate_alert(row)
            payload["status"] = status
            self._conn.execute(
                "UPDATE alerts SET status = ?, payload_json = ? WHERE alert_id = ?",
                (status, json.dumps(payload, ensure_ascii=False), alert_id),
            )
            self._conn.commit()
            return payload

    def list_alerts(
        self,
        limit: int = 100,
        severity: str = "",
        status: str = "",
        rule: str = "",
        search: str = "",
        agent: str = "",
        tenant: str | None = None,
    ) -> list[dict]:
        """`tenant=None` no filtra (solo sin autenticacion); cualquier otro valor
        filtra por igualdad, incluido `NO_TENANT`, que no coincide con nada."""
        clauses: list[str] = []
        params: list[object] = []
        if tenant is not None:
            clauses.append("tenant = ?")
            params.append(tenant)
        if agent:
            clauses.append("agent = ?")
            params.append(agent)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if status:
            clauses.append("status = ?")
            params.append(status)
        if rule:
            clauses.append("rule = ?")
            params.append(rule)
        if search:
            clauses.append("(parent LIKE ? OR exec LIKE ? OR rule LIKE ? OR container_id LIKE ? OR comm LIKE ? OR agent LIKE ?)")
            like = f"%{search}%"
            params.extend([like, like, like, like, like, like])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM alerts {where} ORDER BY ts DESC, rowid DESC LIMIT ?"
        params.append(int(limit))
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [self._hydrate_alert(r) for r in rows]

    # Lo que hace que dos alertas sean "la misma" para una persona.
    _GROUP_COLS = "rule, parent, comm, exec, container_id, action, status, simulated, agent, tenant"

    def list_alert_groups(self, limit: int = 100, severity: str = "", status: str = "", search: str = "",
                          tenant: str | None = None) -> list[dict]:
        """Alertas iguales agrupadas: la mas reciente de cada grupo con `count` y `first_seen`."""
        clauses, params = ["1 = 1"], []
        for col, val in (("tenant", tenant), ("severity", severity or None), ("status", status or None)):
            if val is not None:
                clauses.append(f"{col} = ?")
                params.append(val)
        if search:
            clauses.append("(parent LIKE ? OR exec LIKE ? OR rule LIKE ? OR container_id LIKE ? OR comm LIKE ? OR agent LIKE ?)")
            params.extend([f"%{search}%"] * 6)
        with self._lock:
            groups = self._conn.execute(
                f"""SELECT MAX(rowid) AS last_id, COUNT(*) AS n, MIN(ts) AS first_seen, MAX(ts) AS last_seen
                    FROM alerts WHERE {' AND '.join(clauses)}
                    GROUP BY {self._GROUP_COLS} ORDER BY last_id DESC LIMIT ?""",
                (*params, int(limit)),
            ).fetchall()
            out = []
            for g in groups:
                row = self._conn.execute("SELECT * FROM alerts WHERE rowid = ?", (g["last_id"],)).fetchone()
                out.append({**self._hydrate_alert(row), "count": g["n"], "first_seen": g["first_seen"], "last_seen": g["last_seen"]})
            return out

    def set_similar_status(self, alert: dict, status: str) -> int:
        """Cambia el estado de las alertas abiertas del mismo grupo que `alert`. Devuelve cuantas."""
        with self._lock:
            rows = self._conn.execute(
                """SELECT alert_id FROM alerts WHERE status = 'open' AND rule = ? AND parent = ? AND comm = ? AND exec = ?
                   AND container_id = ? AND tenant = ? AND simulated = ?""",
                (alert.get("rule", ""), alert.get("parent", ""), alert.get("comm", ""), alert.get("exec", ""),
                 alert.get("container_id", ""), alert.get("tenant", ""),
                 1 if alert.get("simulated") else 0),
            ).fetchall()
            for r in rows:
                self.update_alert_status(r["alert_id"], status)
            return len(rows)

    def pending_would_actions(self, tenant: str | None = None) -> list[dict]:
        """Lo que el simulacro habria cerrado o congelado de verdad y nadie ha revisado todavia."""
        return [
            g for g in self.list_alert_groups(limit=500, status="open", tenant=tenant)
            if str(g.get("action", "")).startswith("would_") and not g.get("simulated")
        ]

    def get_alerts_by_ids(self, alert_ids: list[str], tenant: str | None = None) -> list[dict]:
        if not alert_ids:
            return []
        placeholders = ",".join("?" for _ in alert_ids)
        clause, extra = "", list(alert_ids)
        if tenant is not None:
            clause, extra = " AND tenant = ?", [*alert_ids, tenant]
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM alerts WHERE alert_id IN ({placeholders}){clause} ORDER BY ts ASC",
                extra,
            ).fetchall()
            return [self._hydrate_alert(r) for r in rows]

    def list_events(
        self,
        limit: int = 120,
        sensor: str = "",
        container_only: bool = False,
        search: str = "",
        tenant: str | None = None,
    ) -> list[dict]:
        clauses: list[str] = []
        params: list[object] = []
        if tenant is not None:
            clauses.append("tenant = ?")
            params.append(tenant)
        if sensor:
            clauses.append("sensor = ?")
            params.append(sensor)
        if container_only:
            clauses.append("container = 1")
        if search:
            clauses.append("(comm LIKE ? OR pcomm LIKE ? OR fname LIKE ? OR dst_ip LIKE ? OR container_id LIKE ?)")
            like = f"%{search}%"
            params.extend([like, like, like, like, like])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT payload_json FROM events {where} ORDER BY ts DESC, rowid DESC LIMIT ?"
        params.append(int(limit))
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [json.loads(r["payload_json"]) for r in rows]

    def upsert_incident(self, inc: dict) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO incidents (
                    incident_id, scope_key, title, severity, score, status, first_seen, last_seen, payload_json, tenant
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    inc["incident_id"],
                    inc["scope_key"],
                    inc["title"],
                    inc["severity"],
                    int(inc["score"]),
                    inc.get("status", "open"),
                    inc["first_seen"],
                    inc["last_seen"],
                    json.dumps(inc, ensure_ascii=False),
                    inc.get("tenant", ""),
                ),
            )
            self._conn.commit()

    def get_incident(self, incident_id: str, tenant: str | None = None) -> dict | None:
        with self._lock:
            if tenant is None:
                row = self._conn.execute("SELECT payload_json, status FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
            else:
                row = self._conn.execute(
                    "SELECT payload_json, status FROM incidents WHERE incident_id = ? AND tenant = ?",
                    (incident_id, tenant),
                ).fetchone()
            if not row:
                return None
            data = json.loads(row["payload_json"])
            data["status"] = row["status"]
            return data

    def list_incidents(self, limit: int = 50, tenant: str | None = None) -> list[dict]:
        clause, params = "", [int(limit)]
        if tenant is not None:
            clause, params = " AND tenant = ?", [tenant, int(limit)]
        with self._lock:
            rows = self._conn.execute(
                f"SELECT payload_json, status FROM incidents WHERE 1 = 1{clause} ORDER BY last_seen DESC, rowid DESC LIMIT ?",
                params,
            ).fetchall()
            out = []
            for r in rows:
                d = json.loads(r["payload_json"])
                d["status"] = r["status"]
                out.append(d)
            return out

    def update_incident_status(self, incident_id: str, status: str) -> dict | None:
        with self._lock:
            inc = self.get_incident(incident_id)
            if not inc:
                return None
            inc["status"] = status
            self.upsert_incident(inc)
            return inc

    def report_aggregates(self, since: str, include_simulated: bool = False, tenant: str | None = None, include_audit: bool = True) -> dict:
        """Cifras de un periodo (ts >= since) para los informes. Con `tenant`,
        todas las cifras de alertas, eventos e incidentes son solo de ese cliente.
        La seccion de auditoria (`audit`, `audit_total`, `config_changes`,
        `denied`) no lleva tenant en la tabla y sigue siendo global: ver README."""
        sim = "" if include_simulated else " AND simulated = 0"
        tflt = "" if tenant is None else " AND tenant = ?"
        tp = [] if tenant is None else [tenant]
        contained = ("killed", "tree_killed", "paused", "isolated", "kernel_killed")
        with self._lock:
            q = self._conn.execute
            total = q(f"SELECT COUNT(*) FROM alerts WHERE ts >= ?{sim}{tflt}", (since, *tp)).fetchone()[0]
            by_sev = {r[0]: r[1] for r in q(f"SELECT severity, COUNT(*) FROM alerts WHERE ts >= ?{sim}{tflt} GROUP BY severity", (since, *tp))}
            by_rule = [dict(r) for r in q(
                f"SELECT rule, MAX(title) AS title, COUNT(*) AS n FROM alerts WHERE ts >= ?{sim}{tflt} GROUP BY rule ORDER BY n DESC LIMIT 10", (since, *tp))]
            by_day = [dict(r) for r in q(
                f"SELECT substr(ts,1,10) AS day, COUNT(*) AS n FROM alerts WHERE ts >= ?{sim}{tflt} GROUP BY day ORDER BY day", (since, *tp))]
            by_agent = [dict(r) for r in q(
                f"SELECT CASE WHEN agent = '' THEN '(local)' ELSE agent END AS agent, COUNT(*) AS n FROM alerts WHERE ts >= ?{sim}{tflt} GROUP BY 1 ORDER BY n DESC LIMIT 10", (since, *tp))]
            by_exec = [dict(r) for r in q(
                f"SELECT exec, COUNT(*) AS n FROM alerts WHERE ts >= ?{sim}{tflt} AND exec != '' GROUP BY exec ORDER BY n DESC LIMIT 8", (since, *tp))]
            marks = ",".join("?" for _ in contained)
            n_contained = q(f"SELECT COUNT(*) FROM alerts WHERE ts >= ?{sim}{tflt} AND action IN ({marks})", (since, *tp, *contained)).fetchone()[0]
            n_open = q(f"SELECT COUNT(*) FROM alerts WHERE ts >= ?{sim}{tflt} AND status = 'open'", (since, *tp)).fetchone()[0]
            n_would = q(f"SELECT COUNT(*) FROM alerts WHERE ts >= ?{sim}{tflt} AND action LIKE 'would_%'", (since, *tp)).fetchone()[0]
            n_forensics = q(f"SELECT COUNT(*) FROM alerts WHERE ts >= ?{sim}{tflt} AND payload_json LIKE '%\"forensics\": {{%'", (since, *tp)).fetchone()[0]
            open_critical = [dict(r) for r in q(
                f"SELECT alert_id, ts, title, rule, exec, agent FROM alerts WHERE ts >= ?{sim}{tflt} AND severity = 'critical' AND status = 'open' ORDER BY ts DESC LIMIT 10", (since, *tp))]
            events = q(f"SELECT COUNT(*) FROM events WHERE ts >= ?{tflt}", (since, *tp)).fetchone()[0]
            incidents = q(f"SELECT COUNT(*) FROM incidents WHERE last_seen >= ?{tflt}", (since, *tp)).fetchone()[0]
            audit = [dict(r) for r in q(
                "SELECT actor, action, COUNT(*) AS n FROM audit_log WHERE ts >= ? GROUP BY actor, action ORDER BY n DESC LIMIT 40", (since,))]
            audit_total = q("SELECT COUNT(*) FROM audit_log WHERE ts >= ?", (since,)).fetchone()[0]
            config_changes = q(
                "SELECT COUNT(*) FROM audit_log WHERE ts >= ? AND (action LIKE 'policy%' OR action LIKE 'settings%' OR action LIKE 'rule_%' OR action LIKE 'allowlist%')",
                (since,)).fetchone()[0]
            denied = q("SELECT COUNT(*) FROM audit_log WHERE ts >= ? AND action = 'access_denied'", (since,)).fetchone()[0]
            if not include_audit:
                # La auditoria es de este servidor: no se ensena a clientes que no lo administran.
                audit, audit_total, config_changes, denied = [], 0, 0, 0
            first_alert = q(f"SELECT MIN(ts) FROM alerts WHERE 1 = 1{tflt}", tuple(tp)).fetchone()[0] or ""
        return {
            "total": total, "by_severity": by_sev, "by_rule": by_rule, "by_day": by_day, "by_agent": by_agent,
            "by_exec": by_exec, "contained": n_contained, "open": n_open, "would_have": n_would,
            "forensics": n_forensics, "open_critical": open_critical, "events": events, "incidents": incidents,
            "audit": audit, "audit_total": audit_total, "config_changes": config_changes, "denied": denied,
            "first_alert": first_alert,
        }

    def action_counts(self, since: str, include_simulated: bool = False, tenant: str | None = None) -> dict[str, int]:
        """Cuantas alertas terminaron en cada accion (killed, paused, isolated, observed...)."""
        sim = "" if include_simulated else " AND simulated = 0"
        tflt = "" if tenant is None else " AND tenant = ?"
        tp = [] if tenant is None else [tenant]
        with self._lock:
            rows = self._conn.execute(
                f"SELECT action, COUNT(*) FROM alerts WHERE ts >= ?{sim}{tflt} GROUP BY action ORDER BY 2 DESC",
                (since, *tp),
            ).fetchall()
            return {str(r[0]): int(r[1]) for r in rows}

    def get_dryrun_summary(self, limit: int = 200, tenant: str | None = None) -> list[dict]:
        """Que habria hecho el modo simulacro, agrupado para revisarlo de un vistazo."""
        tflt = "" if tenant is None else " AND tenant = ?"
        tp = [] if tenant is None else [tenant]
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT rule, action, exec, parent, container_runtime, severity,
                       COUNT(*) AS n, MIN(ts) AS first_seen, MAX(ts) AS last_seen
                FROM alerts WHERE action LIKE 'would_%'{tflt}
                GROUP BY rule, action, exec, parent, container_runtime, severity
                ORDER BY n DESC LIMIT ?
                """,
                (*tp, int(limit)),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_stats(self, tenant: str | None = None) -> dict:
        """Estadisticas globales. Con `tenant`, solo las de ese cliente
        (baselines_count sigue siendo global: no lleva tenant)."""
        tflt = "" if tenant is None else " AND tenant = ?"
        tp = [] if tenant is None else [tenant]
        with self._lock:
            total_events = self._conn.execute(f"SELECT COUNT(*) FROM events WHERE 1 = 1{tflt}", tuple(tp)).fetchone()[0]
            total_alerts = self._conn.execute(f"SELECT COUNT(*) FROM alerts WHERE 1 = 1{tflt}", tuple(tp)).fetchone()[0]
            open_alerts = self._conn.execute(f"SELECT COUNT(*) FROM alerts WHERE status = 'open'{tflt}", tuple(tp)).fetchone()[0]
            contained = self._conn.execute(
                f"SELECT COUNT(*) FROM alerts WHERE action IN ('killed', 'paused', 'isolated', 'kernel_killed', 'tree_killed', 'simulated_killed', 'simulated_paused', 'simulated_isolated', 'simulated_tree_killed'){tflt}",
                tuple(tp),
            ).fetchone()[0]
            baselines_count = self._conn.execute("SELECT COUNT(*) FROM baselines").fetchone()[0]
            incidents_count = self._conn.execute(f"SELECT COUNT(*) FROM incidents WHERE 1 = 1{tflt}", tuple(tp)).fetchone()[0]
            open_incidents = self._conn.execute(f"SELECT COUNT(*) FROM incidents WHERE status = 'open'{tflt}", tuple(tp)).fetchone()[0]

            sev_rows = self._conn.execute(
                f"SELECT severity, COUNT(*) AS c FROM alerts WHERE 1 = 1{tflt} GROUP BY severity", tuple(tp)
            ).fetchall()
            by_severity = {r["severity"]: r["c"] for r in sev_rows}

            rule_rows = self._conn.execute(
                f"SELECT rule, COUNT(*) AS c FROM alerts WHERE 1 = 1{tflt} GROUP BY rule ORDER BY c DESC LIMIT 8", tuple(tp)
            ).fetchall()
            by_rule = [{"rule": r["rule"], "count": r["c"]} for r in rule_rows]

            sensor_rows = self._conn.execute(
                f"SELECT sensor, COUNT(*) AS c FROM events WHERE 1 = 1{tflt} GROUP BY sensor", tuple(tp)
            ).fetchall()
            by_sensor = {r["sensor"]: r["c"] for r in sensor_rows}

            timeline_rows = self._conn.execute(
                f"""
                SELECT substr(ts, 1, 16) AS bucket, COUNT(*) AS c
                FROM alerts WHERE 1 = 1{tflt}
                GROUP BY bucket
                ORDER BY bucket DESC
                LIMIT 20
                """,
                tuple(tp),
            ).fetchall()
            timeline = [{"bucket": r["bucket"], "count": r["c"]} for r in reversed(timeline_rows)]

            return {
                "total_events": total_events,
                "total_alerts": total_alerts,
                "open_alerts": open_alerts,
                "contained_count": contained,
                "baselines_count": baselines_count,
                "incidents_count": incidents_count,
                "open_incidents": open_incidents,
                "by_severity": by_severity,
                "by_rule": by_rule,
                "by_sensor": by_sensor,
                "timeline": timeline,
            }

    def upsert_baseline(self, profile: dict) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO baselines (
                    scope_key, container_runtime, service, executables_json,
                    outbound_json, paths_json, sample_count, first_seen, last_seen
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    profile["scope_key"],
                    profile.get("container_runtime", "host"),
                    profile.get("service", ""),
                    json.dumps(sorted(profile.get("executables", [])), ensure_ascii=False),
                    json.dumps(sorted(profile.get("outbound", [])), ensure_ascii=False),
                    json.dumps(sorted(profile.get("paths", [])), ensure_ascii=False),
                    int(profile.get("sample_count", 0)),
                    profile.get("first_seen") or now(),
                    profile.get("last_seen") or now(),
                ),
            )
            self._conn.commit()

    def list_baselines(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM baselines ORDER BY last_seen DESC").fetchall()
            return [
                {
                    "scope_key": r["scope_key"],
                    "container_runtime": r["container_runtime"],
                    "service": r["service"],
                    "executables": json.loads(r["executables_json"]),
                    "outbound": json.loads(r["outbound_json"]),
                    "paths": json.loads(r["paths_json"]),
                    "sample_count": r["sample_count"],
                    "first_seen": r["first_seen"],
                    "last_seen": r["last_seen"],
                }
                for r in rows
            ]

    def reset_baselines(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM baselines")
            self._conn.commit()

    def upsert_agent_profile(self, profile: dict) -> None:
        """Guarda el perfil aprendido de un agente de IA (comandos, rutas, hosts)."""
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO agent_profiles (
                    agent_id, first_seen, last_seen, commands_json, paths_json, hosts_json, sample_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    profile["agent_id"],
                    profile.get("first_seen") or now(),
                    profile.get("last_seen") or now(),
                    json.dumps(sorted(profile.get("commands", [])), ensure_ascii=False),
                    json.dumps(sorted(profile.get("paths", [])), ensure_ascii=False),
                    json.dumps(sorted(profile.get("hosts", [])), ensure_ascii=False),
                    int(profile.get("sample_count", 0)),
                ),
            )
            self._conn.commit()

    def get_agent_profile(self, agent_id: str) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM agent_profiles WHERE agent_id = ?", (agent_id,)
            ).fetchone()
            if not row:
                return None
            return {
                "agent_id": row["agent_id"],
                "commands": json.loads(row["commands_json"]),
                "paths": json.loads(row["paths_json"]),
                "hosts": json.loads(row["hosts_json"]),
                "sample_count": row["sample_count"],
                "first_seen": row["first_seen"],
                "last_seen": row["last_seen"],
            }

    def list_agent_profiles(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM agent_profiles ORDER BY last_seen DESC").fetchall()
            return [
                {
                    "agent_id": r["agent_id"],
                    "commands": json.loads(r["commands_json"]),
                    "paths": json.loads(r["paths_json"]),
                    "hosts": json.loads(r["hosts_json"]),
                    "sample_count": r["sample_count"],
                    "first_seen": r["first_seen"],
                    "last_seen": r["last_seen"],
                }
                for r in rows
            ]

    def add_audit(self, actor: str, action: str, target: str = "", detail: str = "") -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO audit_log (ts, actor, action, target, detail) VALUES (?, ?, ?, ?, ?)",
                (now(), actor, action, target, detail),
            )
            self._conn.commit()

    def list_audit(self, limit: int = 100) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, ts, actor, action, target, detail FROM audit_log ORDER BY id DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
            return [dict(r) for r in rows]

    def export_alerts(self, fmt: str = "jsonl", limit: int = 1000, tenant: str | None = None) -> str:
        alerts = self.list_alerts(limit=limit, tenant=tenant)
        if fmt == "csv":
            buf = io.StringIO()
            fieldnames = [
                "alert_id", "ts", "severity", "score", "rule", "sensor", "source",
                "pid", "ppid", "uid", "parent", "comm", "exec", "container",
                "container_runtime", "container_id", "action", "status", "simulated",
            ]
            writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            for a in alerts:
                writer.writerow(a)
            return buf.getvalue()
        return "\n".join(json.dumps(a, ensure_ascii=False) for a in alerts) + ("\n" if alerts else "")
