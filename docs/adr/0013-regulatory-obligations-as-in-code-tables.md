# 0013. Encode compliance obligations (retention, explanation, oversight, review cadence) as static in-code tables

**Status:** Accepted (retrospective, inferred 2026-12-11)

## Context
Security AI decisions fall under HIPAA, PCI DSS, GDPR, SOX, FISMA and the EU AI Act. The book shows how agents can check their own compliance before acting.

## Decision
- `chapter-04/compliance_framework.py` maps a `ComplianceLevel` to a `ComplianceRequirement` (explanation required, human oversight required, retention days, audit detail): HIPAA 2,555 days (7 y), PCI DSS 365, GDPR 1,095 (3 y). `validate_decision_compliance` checks a decision dict against each listed regime and fingerprints the input with SHA-256 for the record.
- `chapter-10/ai_act_compliance_tracker.py` registers AI systems with a risk level and tracks per-item cadences (for example quarterly risk assessment). It computes next-due dates and overdue items from `YYYY-MM-DD` strings and exports JSON. J.10.1 is a fuller `datetime`-based variant with a board summary.
- `chapter-09/security_ai_explainer.py` `TrustThroughTransparencyFramework.create_regulatory_compliance_matrix` maps regulations to explanation requirements.
- Appendix C checklists add EU AI Act, SOC 2 Type 2 and ISO 27001 tags and 7-year archive retention (ADR 0006).

## Consequences
### Positive
- Requirements are explicit and reviewable next to the code that enforces them.
### Negative
- `ComplianceLevel` defines `SOX` and `FISMA`, but `requirements` has no entries for them, so `validate_decision_compliance` raises `KeyError` for those regimes.
- Retention values are fixed constants with no source citation in the code (A-014).
- The repo tracker and J.10.1 differ (ADR 0002).
- `assess_compliance_readiness` in the repo returns an empty dict, while J.09.1 contains the full implementation.

## Alternatives considered
- Externalised policy files (YAML/OPA) as in the Appendix C kill-switch policy (inferred).

## Evidence
- `chapter-04/compliance_framework.py`, `chapter-10/ai_act_compliance_tracker.py`, `chapter-09/security_ai_explainer.py`
- Appendix J J.04.5, J.09.1, J.10.1; `appendix-c/Appendix_C_Common_Controls_Reference.md` (policy header `compliance: [EU-AI-Act, SOC2-Type2, ISO27001]`)
