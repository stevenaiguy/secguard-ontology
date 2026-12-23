# Security Policy

## Supported Scope

Security advisories apply to `ontology/`, `packages/guard-core/`, `packages/provenance-ledger/`, and `packages/adapters/cli-hook/`.

## Reporting

- Do not open public issues with live credentials, tenant identifiers, or weaponized exploit payloads.
- Report bypasses of `fail-closed` behavior, delegation-depth checks, or hash-chain verification via GitHub Security Advisories or private maintainer contact.

## Benchmark & Data Hygiene

- All scenarios in `benchmarks/redteam-2026/` use synthetic fixtures and anonymized 2026 incident patterns (prompt-injection secret reads, delegation escalation, off-hours bulk export).
- Local deployments should isolate execution on `127.0.0.1` behind TLS reverse proxies with explicit egress controls.