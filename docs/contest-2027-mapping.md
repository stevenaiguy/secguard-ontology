# 2027 Best AI Awards Mapping & Compliance Checklist

- **Project framing:** Single codebase serving both open-source verification and contest evaluation.
- **Target 2026 pain points:** Agent privilege escalation, exposed API secrets/environment variables, weak secondary/staging jump hosts, delegated/third-party over-permission, and unverified off-hours data access.
- **Baseline vs. Guarded metrics:**
  - Block rate on unauthorized secret/tool calls
  - False-block rate on synthetic benign workflows
  - Decision latency (p50 / p95)
  - Audit chain completeness (verifiable `prev_hash` linkage)
- **Pre-submission checks:**
  - Verify `LICENSE` and every dependency is permissive (`MIT` / `Apache-2.0`) with zero restricted hardware/software sourcing.
  - Freeze core schema before recording the 60-second red-team demo.
  - Keep client overlays, SSO wiring, and proprietary datasets out of the public commit history.