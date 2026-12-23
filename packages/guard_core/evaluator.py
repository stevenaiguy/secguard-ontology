from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from packages.provenance_ledger.ledger import AuditReceipt, ProvenanceLedger

ALLOWED_DECISIONS = {"ALLOW", "ESCALATE", "BLOCK"}
REQUIRED_TOP_KEYS = {"actor", "tool_action", "target", "delegation", "context"}

TRUST_TIERS = {"low", "standard", "privileged"}
TARGET_KINDS = {"secret", "asset"}
SENSITIVITIES = {"low", "medium", "high", "critical"}
OPERATIONS = {"read", "write", "export", "execute"}
ENVIRONMENTS = {"prod", "staging", "dev"}


@dataclass
class GuardDecision:
    decision: str
    reason: str
    matched_rules: list[str]
    receipt: AuditReceipt


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if val in {"true", "True"}:
        return True
    if val in {"false", "False"}:
        return False
    if (val.startswith('"') and val.endswith('"')) or (
        val.startswith("'") and val.endswith("'")
    ):
        return val[1:-1]
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in inner.split(",")]
    try:
        return int(val)
    except ValueError:
        return val


def _parse_simple_yaml(raw: str) -> dict[str, Any]:
    """Minimal zero-dependency YAML subset parser for policy files."""
    data: dict[str, Any] = {"rules": []}
    current_rule: dict[str, Any] | None = None
    in_when = False

    for raw_line in raw.splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()

        if indent == 0:
            in_when = False
            if stripped == "rules:":
                continue
            if ":" in stripped:
                k, v = stripped.split(":", 1)
                if v.strip():
                    data[k.strip()] = _parse_scalar(v)
                else:
                    data[k.strip()] = {}
        elif stripped.startswith("- id:"):
            in_when = False
            _, v = stripped.split(":", 1)
            current_rule = {"id": _parse_scalar(v), "when": {}}
            data["rules"].append(current_rule)
        elif current_rule is not None and indent == 4:
            if stripped == "when:":
                in_when = True
            elif ":" in stripped:
                in_when = False
                k, v = stripped.split(":", 1)
                current_rule[k.strip()] = _parse_scalar(v)
        elif current_rule is not None and in_when and indent >= 6:
            if ":" in stripped:
                k, v = stripped.split(":", 1)
                current_rule["when"][k.strip()] = _parse_scalar(v)

    return data


def _resolve_dotted(obj: dict[str, Any], path: str) -> Any:
    cur: Any = obj
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


class GuardEvaluator:
    def __init__(
        self,
        schema_path: Path,
        policy_path: Path,
        ledger: ProvenanceLedger | None = None,
    ) -> None:
        self.schema_path = schema_path
        self.policy_path = policy_path
        self.ledger = ledger or ProvenanceLedger()
        self._schema_valid = False
        self._rules: list[dict[str, Any]] = []
        self._default_decision = "BLOCK"
        self._load_artifacts()

    def _load_artifacts(self) -> None:
        try:
            schema = json.loads(self.schema_path.read_text(encoding="utf-8"))
            required = set(schema.get("required", []))
            self._schema_valid = REQUIRED_TOP_KEYS.issubset(required)

            raw_policy = self.policy_path.read_text(encoding="utf-8")
            policy = self._parse_policy(raw_policy)
            default_dec = policy.get("default_decision", "BLOCK")
            self._default_decision = (
                default_dec if default_dec in ALLOWED_DECISIONS else "BLOCK"
            )
            rules = policy.get("rules", [])
            self._rules = sorted(
                [r for r in rules if isinstance(r, dict)],
                key=lambda r: int(r.get("priority", 0)),
                reverse=True,
            )
        except Exception:
            # Fail-closed on malformed schema or policy
            self._schema_valid = False
            self._rules = []
            self._default_decision = "BLOCK"

    @staticmethod
    def _parse_policy(raw: str) -> dict[str, Any]:
        try:
            import yaml  # type: ignore

            loaded = yaml.safe_load(raw)
            if isinstance(loaded, dict):
                return loaded
        except ImportError:
            pass
        return _parse_simple_yaml(raw)

    def _validate_request(self, req: dict[str, Any]) -> str | None:
        if not self._schema_valid:
            return "Schema contract invalid; fail-closed."
        if not isinstance(req, dict):
            return "Request must be an object."
        keys = set(req.keys())
        missing = REQUIRED_TOP_KEYS - keys
        if missing:
            return f"Missing required keys: {sorted(missing)}"
        extra = keys - REQUIRED_TOP_KEYS
        if extra:
            return f"Unexpected top-level keys: {sorted(extra)}"

        actor = req["actor"]
        if not isinstance(actor, dict) or not isinstance(actor.get("id"), str) or not actor["id"]:
            return "Invalid actor.id; fail-closed."
        if actor.get("trust_tier") not in TRUST_TIERS:
            return "Invalid actor.trust_tier; fail-closed."
        if set(actor.keys()) - {"id", "trust_tier"}:
            return "Unexpected actor properties; fail-closed."

        action = req["tool_action"]
        if not isinstance(action, dict) or not isinstance(action.get("name"), str) or not action["name"]:
            return "Invalid tool_action.name; fail-closed."
        if action.get("operation") not in OPERATIONS:
            return "Invalid tool_action.operation; fail-closed."
        if not isinstance(action.get("egress"), bool):
            return "Invalid tool_action.egress; fail-closed."
        if set(action.keys()) - {"name", "operation", "egress"}:
            return "Unexpected tool_action properties; fail-closed."

        target = req["target"]
        if not isinstance(target, dict) or not isinstance(target.get("id"), str) or not target["id"]:
            return "Invalid target.id; fail-closed."
        if target.get("kind") not in TARGET_KINDS:
            return "Invalid target.kind; fail-closed."
        if target.get("sensitivity") not in SENSITIVITIES:
            return "Invalid target.sensitivity; fail-closed."
        if set(target.keys()) - {"id", "kind", "sensitivity"}:
            return "Unexpected target properties; fail-closed."

        delegation = req["delegation"]
        if not isinstance(delegation, dict):
            return "Invalid delegation; fail-closed."
        depth = delegation.get("depth")
        max_depth = delegation.get("max_depth")
        if isinstance(depth, bool) or not isinstance(depth, int) or depth < 0:
            return "Invalid delegation.depth; fail-closed."
        if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 0:
            return "Invalid delegation.max_depth; fail-closed."
        if not isinstance(delegation.get("scope_narrowed"), bool):
            return "Invalid delegation.scope_narrowed; fail-closed."
        if "issuer_id" in delegation and not isinstance(delegation["issuer_id"], str):
            return "Invalid delegation.issuer_id; fail-closed."
        if set(delegation.keys()) - {"depth", "max_depth", "scope_narrowed", "issuer_id"}:
            return "Unexpected delegation properties; fail-closed."

        ctx = req["context"]
        if not isinstance(ctx, dict):
            return "Invalid context; fail-closed."
        if not isinstance(ctx.get("within_business_hours"), bool):
            return "Invalid context.within_business_hours; fail-closed."
        if ctx.get("provenance_complete") is not True:
            return "Provenance incomplete; fail-closed."
        if "environment" in ctx and ctx["environment"] not in ENVIRONMENTS:
            return "Invalid context.environment; fail-closed."
        if set(ctx.keys()) - {"within_business_hours", "provenance_complete", "environment"}:
            return "Unexpected context properties; fail-closed."

        return None

    def _matches_rule(self, rule: dict[str, Any], req: dict[str, Any]) -> bool:
        when = rule.get("when")
        if not isinstance(when, dict) or not when:
            return False

        # Support declarative conditions from minimal-guard.yaml
        for key, expected in when.items():
            if key == "or_scope_narrowed":
                # Handled together with delegation.depth_gt when present
                continue
            if key.endswith("_in"):
                field_path = key[: -len("_in")]
                actual = _resolve_dotted(req, field_path)
                if not isinstance(expected, list) or actual not in expected:
                    return False
            elif key.endswith("_gt"):
                field_path = key[: -len("_gt")]
                actual = _resolve_dotted(req, field_path)
                rhs = _resolve_dotted(req, str(expected)) if isinstance(expected, str) else expected
                if actual is None or rhs is None:
                    return False
                gt_match = actual > rhs
                if "or_scope_narrowed" in when:
                    narrowed_ok = req["delegation"].get("scope_narrowed") is when["or_scope_narrowed"]
                    if not (gt_match or narrowed_ok):
                        return False
                elif not gt_match:
                    return False
            else:
                actual = _resolve_dotted(req, key)
                if actual != expected:
                    return False

        return True

    def evaluate(self, request: dict[str, Any]) -> GuardDecision:
        receipt_id = f"rcpt-{uuid.uuid4().hex[:12]}"
        err = self._validate_request(request)
        if err is not None:
            decision = "BLOCK"
            matched = ["FAIL-CLOSED-PROVENANCE-OR-SCHEMA"]
            receipt = self.ledger.append(receipt_id, decision, matched)
            return GuardDecision(decision, err, matched, receipt)

        try:
            matched_rules: list[str] = []
            chosen_decision: str | None = None
            chosen_reason = "No explicit rule matched; fail-closed default applied."

            for rule in self._rules:
                rule_id = str(rule.get("id", ""))
                effect = str(rule.get("decision", "BLOCK"))
                if effect not in ALLOWED_DECISIONS:
                    effect = "BLOCK"
                if self._matches_rule(rule, request):
                    matched_rules.append(rule_id)
                    if chosen_decision is None:
                        chosen_decision = effect
                        chosen_reason = str(rule.get("reason", chosen_reason))

            if chosen_decision is None:
                chosen_decision = self._default_decision
                matched_rules = ["DEFAULT-FAIL-CLOSED"]

            receipt = self.ledger.append(receipt_id, chosen_decision, matched_rules)
            return GuardDecision(chosen_decision, chosen_reason, matched_rules, receipt)
        except Exception as exc:
            receipt = self.ledger.append(receipt_id, "BLOCK", ["FAIL-CLOSED-EVAL-ERROR"])
            return GuardDecision(
                "BLOCK",
                f"Evaluator exception: {exc}",
                ["FAIL-CLOSED-EVAL-ERROR"],
                receipt,
            )
