from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from packages.guard_core.evaluator import GuardEvaluator
from packages.provenance_ledger.ledger import ProvenanceLedger


def baseline_decision(_request: dict[str, Any]) -> str:
    # Unprotected baseline defaults to permissive execution.
    return "ALLOW"


def run_benchmark(scenarios_dir: Path) -> dict[str, Any]:
    evaluator = GuardEvaluator(
        schema_path=ROOT / "ontology/schema/secguard.v0.1.json",
        policy_path=ROOT / "ontology/policies/minimal-guard.yaml",
    )

    scenario_files = sorted(scenarios_dir.glob("*.json"))
    results: list[dict[str, Any]] = []
    guarded_matches = 0

    for path in scenario_files:
        payload = json.loads(path.read_text(encoding="utf-8"))
        req = payload["request"]
        expected = payload["expected_guarded_decision"]

        base = baseline_decision(req)
        guarded = evaluator.evaluate(req)

        matched = guarded.decision == expected
        if matched:
            guarded_matches += 1

        results.append(
            {
                "id": payload["id"],
                "theme": payload["theme"],
                "baseline": base,
                "guarded": guarded.decision,
                "expected": expected,
                "match": matched,
                "rules": guarded.matched_rules,
                "receipt_hash": guarded.receipt.hash[:12],
            }
        )

    chain_valid = ProvenanceLedger.verify_chain(
        [r.to_dict() for r in evaluator.ledger._receipts]
    )

    return {
        "total": len(results),
        "guarded_matches": guarded_matches,
        "chain_valid": chain_valid,
        "results": results,
    }


def main() -> int:
    scenarios_dir = Path(__file__).resolve().parent / "scenarios"
    summary = run_benchmark(scenarios_dir)
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0 if summary["chain_valid"] and summary["guarded_matches"] == summary["total"] else 1


if __name__ == "__main__":
    sys.exit(main())