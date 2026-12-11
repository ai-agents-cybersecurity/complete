# 0006. Observability, Auditability and Safety (OAS): every decision gets a correlation ID, metrics, a trace and a hashed audit record

**Status:** Accepted (retrospective, inferred 2026-12-11)

## Context
Autonomous security decisions must be replayable for auditors and incident responders (Appendix C lists EU AI Act, SOC 2, ISO 27001 and 7-year retention targets).

## Decision
Treat observability, auditability and safety as one framework:
- `appendix-c/production_oas.py` `ProductionOAS.record_decision`:
  - Opens a trace span per correlation ID and emits `agent.actions.total` and `agent.decision.latency`.
  - Builds an `AuditRecord` (decision factors, confidence, risk, security level classified from the action's flags).
  - Attaches three "signatures" (agent, system and TSA, each SHA-512 of the record plus a key *name*), appends it to a `BlockchainAuditStore`, and logs a masked JSON line.
  - Runs a `SafetyMonitor` whose `critical` result triggers the kill switch.
  - `replay_decision` checks the signatures before reconstruction.
- `appendix-c/oas_implementation.py` `OASManager`: a simpler policy store. Rules are `{action, conditions, result}`, first match wins, unmatched actions return `no_match`, and every evaluation is logged with a SHA-256 over the log fields.
- The target configuration is the `oas-production-config.yaml` in Appendix C: Jaeger/Datadog/X-Ray tracing, CloudWatch/Elastic/Splunk logs, a "blockchain" PBFT primary store with an AES-256-GCM append-only backup and a Glacier archive, RSA-4096/SHA3-512 integrity, chaos engineering and game days.

## Consequences
### Positive
- One correlation ID ties metrics, traces, logs and audit records together, which enables decision replay.
- Sensitive field names (`password`, `token`, `key`, `secret`) are masked before logging.
### Negative
- The "signatures" are unkeyed hashes (key *identifiers*, not key material, are hashed in), so anyone who can edit a record can recompute them. `_verify_signatures` only checks that there are at least 3. The blockchain store, tracer, metrics and safety monitor are placeholders.
- `production_oas.py` `record_decision` overwrites `self` with `context.get('self')` ("workaround for staticmethod"). Unless the caller passes itself in the context, the method fails with `AttributeError`.
- `oas_implementation.py` (repo) and J.C.5 (headed `# oas_implementation.py`) are different programs (ADR 0002).
- `OASManager` lets unmatched actions through as `no_match` rather than deny. The caller decides (A-008).

## Alternatives considered
- Plain application logging without signing or replay (inferred).
- A real signing service or TSA. Named in the YAML but not implemented.

## Evidence
- `appendix-c/production_oas.py`, `appendix-c/oas_implementation.py`, `appendix-c/hitl_production.py` (`_sign_record`), `chapter-04/compliance_framework.py` (`_hash_input_data`)
- `appendix-c/Appendix_C_Common_Controls_Reference.md` §"Observability, Auditability, and Safety (OAS) Framework"; Appendix J J.C.5
