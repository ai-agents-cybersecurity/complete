# 0003. Route agent actions to a graduated oversight level (automated / HOTL / HITL / manual) by a weighted risk score

**Status:** Accepted (retrospective, inferred 2026-12-11)

## Context
The book's core idea is "human AND machine": agents act at machine speed while humans stay in control of the risky actions. The code needs a repeatable way to decide how much human involvement an action gets.

## Decision
Score every action on risk factors, map the score to an oversight tier, and let hard "special circumstances" force a higher tier:
- `chapter-04/oversight_decision_engine.py`: factors are asset criticality, business impact, reversibility and confidence, weighted 0.30/0.30/0.25/0.15. Weighted score bands are `<2.5` automated, `2.5–4` HOTL, `4–6` HITL, `≥6` manual. `regulatory_compliance_required`, `life_safety_impact`, `legal_investigation_active` and `known_threat_actor_involved` force manual. Customer data, financial transactions, privileged accounts and cross-tenant impact lift automated/HOTL up to HITL. Each decision returns an explanation dict.
- `chapter-04/graduated_autonomy_engine.py` ("air traffic control model"): a per-threat-type lookup of 2×2 risk × criticality cells to `AUTOMATED/ASSISTED/COLLABORATIVE/MANUAL`. Unknown types default to `MANUAL`, and circuit breakers force `MANUAL`. `approval_required` is true for collaborative and manual.
- Tier implementations: HITL gate (`chapter-04/hitl_security_agent.py`, risk ≥ 7 needs approval; `appendix-c/hitl_production.py`), HOTL veto window (`chapter-04/hotl_security_agent.py`, `appendix-c/hotl_production.py`), HIC policy/objective orchestration (`appendix-c/hic_production.py`).
- Progression between tiers is evidence-gated (Appendix C "Transition Criteria and Maturity Model"):
  - HITL→HOTL: 95% approval rate, under 2% reversals, 1,000+ actions, 30 days.
  - HOTL→HIC: under 5% intervention rate, 10,000+ actions, board approval, 90 days.
  - Emergency rollback is immediate.

## Consequences
### Positive
- Escalation is explicit and explainable (the risk breakdown and text explanation are returned with each decision).
- Defaults fail toward more human control (unknown threat type → manual; scores outside every band → manual).
### Negative
- There are two incompatible "oversight engines". `chapter-04/oversight_engine.py` uses integer weights `2·asset + 2·impact + 3·threat` with thresholds 7/12/18, a `threat_type` factor, and impact keys `minimal/low/moderate/high/critical` with values 1/2/3/5/7. `oversight_decision_engine.py` uses impact keys `minimal/low/medium/high/critical` (1/2/4/6/8) and no threat factor. The same `OversightLevel` enum is defined in both files. Which engine is canonical is not stated (Q1 in `../assumptions.md`).
- `oversight_engine.py` imports `numpy` without using it.
- Weights and thresholds are hard-coded, and no calibration data is in the repo (A-006).

## Alternatives considered
- Binary approve-everything or automate-everything. The book frames this as the problem being solved (inferred).
- Per-action allow-lists only. This appears as a complement in the Appendix C kill-switch policy (`allow-list-only: true` for the response agent), not as the routing mechanism.

## Evidence
- `chapter-04/oversight_decision_engine.py`, `chapter-04/oversight_engine.py`, `chapter-04/graduated_autonomy_engine.py`, `chapter-04/hitl_security_agent.py`, `chapter-04/hotl_security_agent.py`
- `appendix-c/hitl_production.py`, `appendix-c/hotl_production.py`, `appendix-c/hic_production.py`
- `appendix-c/Appendix_C_Common_Controls_Reference.md` §"Human Oversight Models" and the transition table; Appendix J J.04.1, J.04.6, J.C.2–J.C.4
- Commit `1e46129`
