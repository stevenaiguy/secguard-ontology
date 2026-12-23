---
trigger: model_decision
description: Enforce open-source scope, fail-closed security invariants, and verification gates for secguard-ontology.
---

# Guardrail Scope & Repository Rules

- **Dual objective:** Maintain a single repository that serves both the MIT open-source `secguard-ontology` core and 2027 Best AI Awards evaluation.
- **Architecture invariant:** Keep the ontology demand-driven (6 core entities: `Actor`, `Secret`, `ToolAction`, `Delegation`, `PolicyRule`, `AuditReceipt`), paired with a `fail-closed` PDP (`ALLOW | ESCALATE | BLOCK`) and hash-chained `ProvenanceLedger`. Reject graph maximalism.
- **Strict exclusions:** Do not add client overlays (`_base`, industry packs, tenant overrides), `OIDC`/`SAML`/`LDAP` wiring, `127.0.0.1` + `Caddy` deployment manifests, live credentials, customer identifiers, or GPL/AGPL/source-available dependencies.
- **Package imports:** Keep `__init__.py` intact in `packages/guard-core/` and `packages/provenance-ledger/` so `PYTHONPATH=.` or editable imports work reliably.
- **Required verification:** After modifying schemas, policies, or code, run `make validate`, `make test`, and `python3 benchmarks/redteam-2026/runner.py`, and inspect `git status` and `git diff` before concluding.