# secguard-ontology

Demand-driven ontology guardrails and hash-chained provenance receipts for AI Agent tool calls.

- **License:** MIT (core schema, PDP evaluator, offline 2026 red-team benchmark, CLI hook adapter)
- **Design thesis:** Traversal added 0.2 points; provenance and demand did the work. We reject graph maximalism and evaluate only the minimal dependency subgraph touched by an `Actor -> ToolAction -> Asset/Secret` request.
- **Safety posture:** Fail-closed (`ALLOW | ESCALATE | BLOCK`). Missing schema fields, ambiguous delegations, or policy timeouts default to `BLOCK` or `ESCALATE`.

# secguard-ontology Agent Rules

- **Project scope:** Single repo serving both MIT open-source release and 2027 Best AI Awards evaluation.
- **Architecture:** Demand-driven ontology (6 core entities) + fail-closed PDP (`ALLOW | ESCALATE | BLOCK`) + hash-chained `ProvenanceLedger`. Reject graph maximalism.
- **Boundaries:** Never add client overlays, SSO/LDAP wiring, live secrets, or GPL/AGPL dependencies.
- **Verification:** After any code or schema edit, run `make validate`, `make test`, and `python3 benchmarks/redteam-2026/runner.py`.

## 60-Second Local Verification

```bash
make validate
make test
make redteam
```

## Core Entities

- `Actor` (identity, trust tier, delegation depth)
- `Secret` / `Asset` (classification, environment, blast radius)
- `ToolAction` (read, write, export, external egress)
- `Delegation` (caller chain, scope narrowing, expiry)
- `PolicyRule` (deterministic fail-closed constraints)
- `AuditReceipt` (hash-chained decision record with `prev_hash` and rule ID)

## Open-Source vs. Private Commercial Boundary

- **Open-source (`secguard-ontology`):** Core ontology schema, minimal `guard-core` PDP, `provenance-ledger`, `cli-hook`, and anonymized 2026 red-team scenarios.
- **Private / commercial overlays:** Enterprise `OIDC` / `SAML` / `LDAP` integration, multi-tenant RBAC, `127.0.0.1` + `Caddy` isolation manifests, and client-specific `_base` / industry / tenant overlays.

## Repository Layout

```text
secguard-ontology/
├── LICENSE
├── README.md
├── llms.txt
├── SECURITY.md
├── CONTRIBUTING.md
├── Makefile
├── ontology/
│   ├── schema/secguard.v0.1.json
│   ├── policies/minimal-guard.yaml
│   └── mappings/ocsf-to-fact.yaml
├── packages/
│   ├── guard_core/
│   └── provenance_ledger/
├── benchmarks/redteam-2026/
│   ├── runner.py
│   └── scenarios/
└── docs/
    ├── contest-2027-mapping.md
    └── adr/0001-fail-closed-demand-ontology.md
```

## Scope & Limitations (v0.1)

- **What v0.1 enforces:** Deterministic structural schema validation, fail-closed policy evaluation (`ALLOW | ESCALATE | BLOCK`), and SHA-256 hash-chained `AuditReceipt` verification.
- **What v0.1 does not do:** Semantic prompt-injection classification on raw natural language (upstream adapters must extract structured `ToolAction` / `SecretOrAsset` / `Delegation` facts), multi-tenant RBAC, or enterprise SSO (`OIDC` / `SAML` / `LDAP`).

## License

Released under the [MIT License](./LICENSE).