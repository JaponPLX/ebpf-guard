"""Gestion de politicas YAML, reglas personalizadas, listas y allowlist persistente."""
import copy
import datetime
import os
import re
import threading
import uuid
from pathlib import Path

import yaml

from .logger import now

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent / "data" / "policy.default.yaml"
VALID_MODES = ("observe", "dryrun", "learning", "enforce")
_RULE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,48}$")


# Ignorar uno de estos "siempre" silenciaria casi cualquier ataque: lo que importa es que hacen, no cuales son.
GENERIC_PROGRAMS = {
    "sh", "bash", "dash", "ash", "zsh", "ksh", "csh", "tcsh", "fish", "busybox", "python", "node", "nodejs",
    "perl", "ruby", "php", "php-fpm", "java", "curl", "wget", "nc", "ncat", "socat", "env", "sudo", "su",
}


# "Ignorar siempre este programa" no apaga estas: son senales de malware conocido o de secuestro de archivos.
NEVER_SILENCED = {"ioc_match", "ransomware_canary_tampered", "ransomware_behavior", "ransomware_artifacts"}


def event_program(ev: dict) -> str:
    """Ruta del programa que hizo la accion. En execve es lo que se ejecuta; en el resto, quien actua."""
    if ev.get("program"):
        return str(ev["program"])
    if ev.get("sensor", "execve") in ("execve", "mmap_exec"):
        return str(ev.get("fname") or "")
    return str(ev.get("exe") or ev.get("comm") or "")


def _deep_merge(base: dict, override: dict) -> dict:
    result = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(result.get(k), dict):
            result[k] = _deep_merge(result[k], v)
        else:
            result[k] = copy.deepcopy(v)
    return result


def _merge_missing_default_rules(policy: dict, defaults: dict) -> dict:
    """Anade las reglas integradas nuevas a politicas guardadas antes de una actualizacion.

    Sin esto, un policy.yaml existente (que guarda su lista completa de reglas) nunca recibiria
    las reglas que se agreguen despues. Las reglas que el usuario ya tiene no se tocan.
    """
    have = {r.get("id") for r in policy.get("rules", [])}
    for rule in defaults.get("rules", []):
        if rule.get("id") not in have:
            policy.setdefault("rules", []).append(copy.deepcopy(rule))
    return policy


class PolicyManager:
    """Mantiene en memoria y disco la politica activa de deteccion y respuesta."""

    def __init__(self, policy_path: str | None = None):
        self.policy_path = Path(policy_path) if policy_path else None
        self._lock = threading.RLock()
        with open(DEFAULT_POLICY_PATH, encoding="utf-8") as f:
            self._defaults = yaml.safe_load(f) or {}
        self._policy = copy.deepcopy(self._defaults)
        self._snapshot: dict | None = None
        if self.policy_path and self.policy_path.exists():
            self.load()

    def load(self) -> dict:
        with self._lock:
            if self.policy_path and self.policy_path.exists():
                with open(self.policy_path, encoding="utf-8") as f:
                    user_data = yaml.safe_load(f) or {}
                self._policy = _merge_missing_default_rules(_deep_merge(self._defaults, user_data), self._defaults)
            else:
                self._policy = copy.deepcopy(self._defaults)
            self._snapshot = None
            return copy.deepcopy(self._policy)

    def save(self) -> None:
        with self._lock:
            self._snapshot = None
            if not self.policy_path:
                return
            self.policy_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.policy_path.with_suffix(".tmp")
            with open(tmp, "w", encoding="utf-8") as f:
                yaml.safe_dump(self._policy, f, sort_keys=False, allow_unicode=True)
            os.replace(tmp, self.policy_path)

    def get_policy(self) -> dict:
        with self._lock:
            return copy.deepcopy(self._policy)

    def snapshot(self) -> dict:
        """Copia compartida de SOLO LECTURA, valida hasta el proximo cambio. Para el camino de cada evento."""
        with self._lock:
            if self._snapshot is None:
                self._snapshot = copy.deepcopy(self._policy)
            return self._snapshot

    def get_yaml(self) -> str:
        with self._lock:
            return yaml.safe_dump(self._policy, sort_keys=False, allow_unicode=True)

    def replace_from_yaml(self, raw_yaml: str) -> dict:
        parsed = yaml.safe_load(raw_yaml)
        if not isinstance(parsed, dict):
            raise ValueError("La politica YAML debe ser un objeto clave-valor.")
        if "rules" in parsed and not isinstance(parsed["rules"], list):
            raise ValueError("'rules' debe ser una lista.")
        with self._lock:
            self._policy = _merge_missing_default_rules(_deep_merge(self._defaults, parsed), self._defaults)
            self.save()
            return copy.deepcopy(self._policy)

    def update_settings(self, patch: dict) -> dict:
        if not isinstance(patch, dict):
            raise ValueError("Los ajustes deben ser un objeto.")
        if "mode" in patch and patch["mode"] not in VALID_MODES:
            raise ValueError(f"Modo invalido: usa {', '.join(VALID_MODES)}.")
        old = self._policy.get("settings", {})
        if patch.get("mode") == "dryrun" and (old.get("mode") != "dryrun" or not old.get("dryrun_since")):
            patch = {**patch, "dryrun_since": now()}
        if "enforce_scope" in patch and patch["enforce_scope"] not in ("containers", "all"):
            raise ValueError("enforce_scope invalido: usa containers o all.")
        with self._lock:
            self._policy["settings"] = _deep_merge(self._policy.get("settings", {}), patch)
            self.save()
            return copy.deepcopy(self._policy["settings"])

    def set_rule_enabled(self, rule_id: str, enabled: bool) -> dict | None:
        return self.update_rule(rule_id, {"enabled": bool(enabled)})

    def update_rule(self, rule_id: str, patch: dict) -> dict | None:
        allowed_fields = {"enabled", "severity", "score", "action", "description", "title", "match", "mitre", "sensor"}
        with self._lock:
            for rule in self._policy.get("rules", []):
                if rule.get("id") == rule_id:
                    for key, value in patch.items():
                        if key in allowed_fields:
                            rule[key] = value
                    self.save()
                    return copy.deepcopy(rule)
            return None

    def create_rule(self, payload: dict) -> dict:
        rule_id = str(payload.get("id", "")).strip().lower()
        if not _RULE_ID_RE.match(rule_id):
            raise ValueError("ID de regla invalido (usa minusculas, digitos, '-' o '_').")
        severity = payload.get("severity", "high")
        if severity not in ("low", "medium", "high", "critical"):
            raise ValueError("Severidad invalida.")
        sensor = payload.get("sensor", "execve")
        if sensor not in ("execve", "openat", "connect", "priv_esc", "ptrace", "memfd", "fim", "files", "any"):
            raise ValueError("Sensor invalido.")
        action = payload.get("action", "observe")
        if action not in ("observe", "pause", "kill", "kill_tree", "isolate"):
            raise ValueError("Accion invalida.")

        match_cfg = payload.get("match") or {}
        if not isinstance(match_cfg, dict) or not match_cfg:
            raise ValueError("Una regla personalizada requiere al menos una condicion en 'match'.")

        mitre = payload.get("mitre") or []
        if isinstance(mitre, str):
            mitre = [x.strip() for x in mitre.split(",") if x.strip()]

        rule = {
            "id": rule_id,
            "title": str(payload.get("title") or rule_id).strip(),
            "description": str(payload.get("description") or "Regla declarativa personalizada").strip(),
            "sensor": sensor,
            "enabled": bool(payload.get("enabled", True)),
            "severity": severity,
            "score": max(1, min(100, int(payload.get("score", 75)))),
            "action": action,
            "mitre": mitre,
            "custom": True,
            "match": match_cfg,
        }
        with self._lock:
            existing = [r for r in self._policy.get("rules", []) if r.get("id") == rule_id]
            if existing:
                raise ValueError(f"Ya existe una regla con id '{rule_id}'.")
            self._policy.setdefault("rules", []).append(rule)
            self.save()
            return copy.deepcopy(rule)

    def delete_rule(self, rule_id: str) -> bool:
        with self._lock:
            rules = self._policy.get("rules", [])
            kept = [r for r in rules if not (r.get("id") == rule_id and r.get("custom"))]
            if len(kept) == len(rules):
                return False
            self._policy["rules"] = kept
            self.save()
            return True

    def update_agent(self, agent_id: str, patch: dict) -> dict | None:
        """Actualiza la configuracion de un agente de IA declarado en la politica."""
        allowed_fields = {
            "trust_level", "learning_mode", "learning_days", "action",
            "process_markers", "allowed_paths", "denied_paths",
            "allowed_commands", "denied_commands", "allowed_hosts",
        }
        with self._lock:
            for entry in self._policy.get("agents", []) or []:
                if str(entry.get("id", "")) == str(agent_id):
                    for key, value in patch.items():
                        if key in allowed_fields:
                            entry[key] = value
                    self.save()
                    return copy.deepcopy(entry)
            return None

    def get_rule(self, rule_id: str) -> dict | None:
        with self._lock:
            for rule in self._policy.get("rules", []):
                if rule.get("id") == rule_id:
                    return copy.deepcopy(rule)
            return None

    @staticmethod
    def _expired(entry: dict) -> bool:
        limit = str(entry.get("expires_at") or "")
        return bool(limit) and limit <= now()

    def add_allowlist(self, entry: dict) -> dict:
        criteria = ("rule", "parent", "exec", "container_id", "dst_ip", "program")
        wanted = {k: str(entry.get(k) or "") for k in criteria}
        wanted["rule"] = wanted["rule"] or "*"
        if wanted["rule"] == "*" and not any(wanted[k] for k in criteria[1:]):
            raise ValueError("Una excepcion para todas las reglas necesita al menos parent, exec, program, container_id o dst_ip.")
        expires_at = str(entry.get("expires_at") or "")
        if entry.get("hours"):
            try:
                hours = min(max(float(entry["hours"]), 0.1), 24 * 365)
            except (TypeError, ValueError):
                raise ValueError("Duracion invalida.") from None
            expires_at = (datetime.datetime.now() + datetime.timedelta(hours=hours)).isoformat(timespec="seconds")
        with self._lock:
            self._policy["allowlist"] = [e for e in self._policy.get("allowlist") or [] if not self._expired(e)]
            for old in self._policy["allowlist"]:
                if str(old.get("expires_at") or "") == expires_at and all((str(old.get(k) or "") or ("*" if k == "rule" else "")) == wanted[k] for k in criteria):
                    return copy.deepcopy(old)  # ya existe: no se duplica
            item = {
                "id": entry.get("id") or uuid.uuid4().hex[:10],
                "rule": entry.get("rule", "*"),
                "parent": entry.get("parent", ""),
                "exec": entry.get("exec", ""),
                "container_id": entry.get("container_id", ""),
                "dst_ip": entry.get("dst_ip", ""),
                "program": wanted["program"],
                "expires_at": expires_at,
                "note": entry.get("note", ""),
                "created_at": entry.get("created_at") or now(),
            }
            self._policy.setdefault("allowlist", []).append(item)
            self.save()
            return copy.deepcopy(item)

    def remove_allowlist(self, entry_id: str) -> bool:
        with self._lock:
            items = self._policy.get("allowlist", [])
            new_items = [x for x in items if x.get("id") != entry_id]
            if len(new_items) == len(items):
                return False
            self._policy["allowlist"] = new_items
            self.save()
            return True

    def is_allowlisted(self, rule_id: str, ev: dict) -> bool:
        with self._lock:
            for entry in self._policy.get("allowlist", []):
                if self._expired(entry):
                    continue
                if entry.get("program"):
                    if entry["program"] != event_program(ev):
                        continue
                    if entry.get("rule", "*") == "*" and rule_id in NEVER_SILENCED:
                        continue
                erule = entry.get("rule") or "*"
                if erule not in ("*", rule_id):
                    continue
                if entry.get("parent") and entry["parent"] != ev.get("pcomm"):
                    continue
                if entry.get("exec") and entry["exec"] != ev.get("fname"):
                    continue
                if entry.get("container_id") and entry["container_id"] != ev.get("container_id"):
                    continue
                if entry.get("dst_ip") and entry["dst_ip"] != ev.get("dst_ip"):
                    continue
                return True
            return False
