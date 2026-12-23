# Contributing to secguard-ontology

Thank you for contributing to `secguard-ontology`. This repository maintains a minimal, demand-driven ontology and fail-closed runtime guardrails for AI Agent tool calls.

## Scope & Open-Source Boundary

To keep the core lightweight, auditable, and permissive (`MIT`), contributions are intentionally scoped:

### What We Accept
- Core ontology schema refinements (`ontology/schema/`) affecting the 6 core entities (`Actor`, `Secret`, `ToolAction`, `Delegation`, `PolicyRule`, `AuditReceipt`).
- Deterministic fail-closed policy rules (`ontology/policies/`).
- Lightweight runtime adapters (`packages/adapters/`) and hash-chained audit receipt verification improvements (`packages/provenance-ledger/`).
- Anonymized, synthetic, reproducible red-team scenarios (`benchmarks/redteam-2026/`).
- Documentation, ADRs (`docs/adr/`), and `llms.txt` clarity improvements.

### What We Do Not Accept
- Client-specific overlays, tenant permission matrices, or proprietary industry configurations (keep those in private overlay repositories).
- Enterprise SSO/directory wiring (`OIDC`, `SAML`, `LDAP`) or hosted multi-tenant dashboards inside the open-source core.
- Full-enterprise graph extractors or full CVE/ATT&CK mirrors (we reject graph maximalism in favor of demand-driven subgraphs).
- Live credentials, real incident logs, private IP ranges, or weaponized exploit payloads.
- Dependencies under GPL/AGPL or source-available licenses with commercial restrictions.

## Design Principles

1. **Demand over Traversal:** Propose only relations that real tool-call decisions or audit queries actually touch.
2. **Fail-Closed by Default:** Ambiguous delegations, missing schema fields, or evaluation errors must return `BLOCK` or `ESCALATE`, never silent `ALLOW`.
3. **Provenance First:** Every decision must produce a verifiable receipt containing `prev_hash`, policy version, and triggered rule IDs.

## Pull Request Workflow

1. Open an Issue or Discussion first for schema changes or new entity proposals.
2. Fork the repository and create a focused branch (`feat/...`, `fix/...`, `docs/...`).
3. Ensure your changes pass local checks before opening a PR:

```bash
make validate
make test
make redteam
```

4. Confirm that all added files and dependencies are compatible with the `MIT` license and contain no sensitive data.

## Security Reports

Do not report security bypasses or vulnerabilities in public Issues. Follow the instructions in [SECURITY.md](./SECURITY.md).