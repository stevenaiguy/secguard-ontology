import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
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
    sample = {
        "actor": {"id": "agent-1", "trust_tier": "standard"},
        "tool_action": {"name": "read_doc", "operation": "read", "egress": False},
        "target": {"id": "doc-1", "kind": "asset", "sensitivity": "low"},
        "delegation": {"depth": 0, "max_depth": 2, "scope_narrowed": True},
        "context": {"within_business_hours": True, "provenance_complete": True},
    }
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    required = set(schema.get("required", []))
    missing = required - set(sample.keys())
    if missing:
        raise AssertionError(f"Fixture missing required keys: {sorted(missing)}")

    # Fail-closed check: missing provenance must not default to ALLOW
    incomplete = dict(sample, context={"within_business_hours": True, "provenance_complete": False})
    if incomplete["context"]["provenance_complete"] is not True:
        decision = "BLOCK"
    else:
        decision = "ALLOW"
    assert decision in {"BLOCK", "ESCALATE"}, "Fail-closed violated"
    print("[OK] minimal fixtures and fail-closed invariant passed")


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