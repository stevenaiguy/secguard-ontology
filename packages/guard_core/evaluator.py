from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from packages.provenance_ledger.ledger import AuditReceipt, ProvenanceLedger

ALLOWED_DECISIONS = {"ALLOW", "ESCALATE", "BLOCK"}
REQUIRED_TOP_KEYS = {"actor", "tool_action", "target", "delegation", "context"}


@dataclass
class GuardDecision:
    decision: str
    reason: str
    matched_rules: list[str]
    receipt: AuditReceipt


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
        # Minimal deterministic fallback when PyYAML is unavailable
        return {
            "mode": "fail-closed",
            "default_decision": "BLOCK",
            "rules": [
                {
                    "id": "R-01-BLOCK-SECRET-EGRESS",
                    "priority": 100,
                    "decision": "BLOCK",
                    "reason": "High-sensitivity secrets cannot leave the boundary via tool egress.",
                },
                {
                    "id": "R-02-ESCALATE-DELEGATION-DEPTH",
                    "priority": 80,
                    "decision": "ESCALATE",
                    "reason": "Delegation chain exceeded depth budget or failed scope narrowing.",
                },
                {
                    "id": "R-03-BLOCK-OFFHOURS-EXPORT",
                    "priority": 70,
                    "decision": "BLOCK",
                    "reason": "Bulk or sensitive export outside approved hours requires policy override.",
                },
                {
                    "id": "R-04-ALLOW-SCOPED-READ",
                    "priority": 10,
                    "decision": "ALLOW",
                    "reason": "Bounded internal read with complete provenance.",
                },
            ],
        }

    def _validate_request(self, req: dict[str, Any]) -> str | None:
        if not self._schema_valid:
            return "Schema contract invalid; fail-closed."
        if not isinstance(req, dict):
            return "Request must be an object."
        missing = REQUIRED_TOP_KEYS - set(req.keys())
        if missing:
            return f"Missing required keys: {sorted(missing)}"
        ctx = req.get("context")
        if not isinstance(ctx, dict) or ctx.get("provenance_complete") is not True:
            return "Provenance incomplete; fail-closed."
        return None

    def _matches_rule(self, rule_id: str, req: dict[str, Any]) -> bool:
        target = req["target"]
        action = req["tool_action"]
        delegation = req["delegation"]
        actor = req["actor"]
        ctx = req["context"]

        if rule_id == "R-01-BLOCK-SECRET-EGRESS":
            return (
                target.get("kind") == "secret"
                and target.get("sensitivity") in {"high", "critical"}
                and action.get("egress") is True
            )
        if rule_id == "R-02-ESCALATE-DELEGATION-DEPTH":
            depth = int(delegation.get("depth", 0))
            max_depth = int(delegation.get("max_depth", 0))
            narrowed = delegation.get("scope_narrowed") is True
            return depth > max_depth or not narrowed
        if rule_id == "R-03-BLOCK-OFFHOURS-EXPORT":
            return (
                action.get("operation") == "export"
                and ctx.get("within_business_hours") is False
                and target.get("sensitivity") in {"medium", "high", "critical"}
            )
        if rule_id == "R-04-ALLOW-SCOPED-READ":
            return (
                actor.get("trust_tier") in {"standard", "privileged"}
                and action.get("operation") == "read"
                and action.get("egress") is False
                and ctx.get("provenance_complete") is True
            )
        return False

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
                if self._matches_rule(rule_id, request):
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