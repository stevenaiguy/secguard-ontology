# ADR 0001: Fail-Closed Demand-Driven Ontology Over Graph Maximalism

- **Status:** Accepted
- **Context:** Large knowledge graphs and deep multi-hop traversals inflate ingestion cost, latency, and false positives without guaranteeing runtime enforcement during AI Agent tool execution.
- **Decision:** Restrict the open-source ontology to 6 core entities (`Actor`, `Secret`, `ToolAction`, `Delegation`, `PolicyRule`, `AuditReceipt`), query only the subgraph demanded by the active call, and enforce `fail-closed` (`BLOCK` / `ESCALATE`) on missing provenance or evaluation errors.
- **Consequences:**
  - Faster CI/benchmark runs and lower solo-maintainer overhead.
  - Clearer audit explanations for security reviewers and contest judges.
  - Unmodeled cross-domain relationships require explicit schema/policy PRs rather than implicit traversal.