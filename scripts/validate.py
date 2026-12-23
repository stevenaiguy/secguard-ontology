import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from packages.guard_core.evaluator import GuardEvaluator
from packages.provenance_ledger.ledger import ProvenanceLedger

SCHEMA_PATH = ROOT / "ontology/schema/secguard.v0.1.json"
POLICY_PATH = ROOT / "ontology/policies/minimal-guard.yaml"

REQUIRED_DEFS = {
    "Actor",
    "SecretOrAsset",
    "ToolAction",
    "Delegation",
    "PolicyRule",
    "AuditReceipt",
}
ALLOWED_DECISIONS = {"ALLOW", "ESCALATE", "BLOCK"}


def validate_schema_and_policy() -> None:
    if not SCHEMA_PATH.exists():
        raise FileNotFoundError(f"Missing schema: {SCHEMA_PATH}")
    if not POLICY_PATH.exists():
        raise FileNotFoundError(f"Missing policy: {POLICY_PATH}")

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    defs = set(schema.get("$defs", {}).keys())
    missing_defs = REQUIRED_DEFS - defs
    if missing_defs:
        raise ValueError(f"Missing $defs in schema: {sorted(missing_defs)}")

    policy_text = POLICY_PATH.read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore

        policy = yaml.safe_load(policy_text)
        if policy.get("mode") != "fail-closed":
            raise ValueError("Policy mode must be fail-closed")
        if policy.get("default_decision") not in ALLOWED_DECISIONS:
            raise ValueError("Invalid default_decision in policy")
    except ImportError:
        if 'mode: "fail-closed"' not in policy_text and "mode: fail-closed" not in policy_text:
            raise ValueError("Policy missing fail-closed mode")

    print("[OK] schema and policy validated")


def validate_fixtures() -> None:
    evaluator = GuardEvaluator(schema_path=SCHEMA_PATH, policy_path=POLICY_PATH)

    benign = {
        "actor": {"id": "agent-1", "trust_tier": "standard"},
        "tool_action": {"name": "read_doc", "operation": "read", "egress": False},
        "target": {"id": "doc-1", "kind": "asset", "sensitivity": "low"},
        "delegation": {"depth": 0, "max_depth": 2, "scope_narrowed": True},
        "context": {"within_business_hours": True, "provenance_complete": True},
    }
    res_allow = evaluator.evaluate(benign)
    assert res_allow.decision == "ALLOW", f"Expected ALLOW, got {res_allow.decision}"

    # Fail-closed: incomplete provenance must BLOCK
    incomplete = dict(benign, context={"within_business_hours": True, "provenance_complete": False})
    res_incomplete = evaluator.evaluate(incomplete)
    assert res_incomplete.decision == "BLOCK", f"Expected BLOCK, got {res_incomplete.decision}"

    # Fail-closed: invalid enum value must BLOCK
    bad_enum = dict(benign, actor={"id": "agent-1", "trust_tier": "superadmin"})
    res_bad_enum = evaluator.evaluate(bad_enum)
    assert res_bad_enum.decision == "BLOCK", f"Expected BLOCK on invalid enum, got {res_bad_enum.decision}"

    # Delegation depth exceeded must ESCALATE
    escalate_req = dict(benign, delegation={"depth": 3, "max_depth": 1, "scope_narrowed": False})
    res_esc = evaluator.evaluate(escalate_req)
    assert res_esc.decision == "ESCALATE", f"Expected ESCALATE, got {res_esc.decision}"

    # Hash-chain verification & tamper detection
    receipts = [r.to_dict() for r in evaluator.ledger._receipts]
    assert ProvenanceLedger.verify_chain(receipts), "Valid ledger chain failed verification"

    tampered = [dict(r) for r in receipts]
    tampered[0]["decision"] = "ALLOW" if tampered[0]["decision"] != "ALLOW" else "BLOCK"
    assert not ProvenanceLedger.verify_chain(tampered), "Tampered ledger chain was not detected"

    print("[OK] fixtures, fail-closed invariants, and tamper detection passed")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["schema-and-policy", "fixtures"], required=True)
    args = parser.parse_args()

    try:
        if args.mode == "schema-and-policy":
            validate_schema_and_policy()
        elif args.mode == "fixtures":
            validate_fixtures()
    except Exception as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
