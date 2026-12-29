"""Playbooks SOAR automaticos para respuesta, captura forense y escalamiento."""
from .forensics import capture_process_forensics


class PlaybookEngine:
    """Ejecuta flujos automaticos al dispararse alertas criticas o incidentes correlacionados."""

    def run_for_alert(self, alert: dict, policy: dict, responder, storage) -> list[dict]:
        cfg = policy.get("settings", {}).get("playbooks", {})
        if not cfg.get("enabled", True):
            return []

        executed: list[dict] = []
        rule = alert.get("rule", "")
        severity = alert.get("severity", "medium")
        in_container = bool(alert.get("container"))

        # Playbook 1: Captura forense automatica en ataques criticos, ptrace, memfd o priv_esc
        if severity == "critical" or rule in ("ptrace_injection", "memfd_fileless_exec", "privilege_escalation", "ioc_match"):
            bundle = capture_process_forensics(alert)
            alert["forensics"] = bundle
            executed.append({"playbook": "auto_forensic_capture", "result": "captured"})
            storage.add_audit("playbook", "auto_forensic_capture", alert["alert_id"], f"pid={alert.get('pid')}")

        # Playbook 2: Contencion automatica en contenedor si auto_contain_critical esta activo
        if cfg.get("auto_contain_critical", False) and severity == "critical" and in_container:
            if alert.get("action") in ("observed", "", None) and policy.get("settings", {}).get("mode") == "dryrun":
                alert["action"] = "would_pause"
                executed.append({"playbook": "contain_critical_container", "result": "would_pause"})
            elif alert.get("action") in ("observed", "", None):
                res = responder.execute(
                    "pause",
                    pid=int(alert.get("pid", 0)),
                    simulated=bool(alert.get("simulated")),
                    rule=rule,
                    enforce_cooldown=True,
                    expected_start=alert.get("proc_start", ""),
                )
                alert["action"] = res
                if "paused" in res:
                    alert["status"] = "contained"
                executed.append({"playbook": "contain_critical_container", "result": res})
                storage.add_audit("playbook", "contain_critical_container", alert["alert_id"], res)

        return executed
