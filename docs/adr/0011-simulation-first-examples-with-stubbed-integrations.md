# 0011. Illustrate patterns with simulated humans, data and integrations rather than live connectors

**Status:** Accepted (retrospective, inferred 2026-12-11)

## Context
The book's patterns involve SIEMs, EDR, ticketing, paging, threat-intel feeds, LLM providers and human approvers. A reader-run example cannot assume any of these exist.

## Decision
Most files run end-to-end on their own by simulating the outside world:
- Human approvals are randomised or fixed: `hitl_security_agent.py`/`hotl_security_agent.py` use `random`, and `hitl_production.py` `_send_to_channel` always approves.
- Notification, evidence, threat-intel, blockchain, TSA, tracer and metrics back ends are `pass`/placeholder methods (`kill_switch_advanced.py`, `production_oas.py`, `hic_production.py`).
- ML examples generate synthetic datasets (`chapter-07/predictive_threat_model.py`, `chapter-09/security_ai_explainer.py` `prepare_malware_data`).
- Sample addresses use the RFC 5737 documentation ranges (`203.0.113.0/24`, `198.51.100.0/24`).
- Each file ends with a `__main__` demo that prints the pattern working.

The only listings that call real external services are in Appendix J (FIRST EPSS API in J.07.2, Redis in J.05.2, AutoGen/OpenAI in J.02.1). In the repo `.py` files, LangChain/Redis are imported but unused (the alert triage fragment).

## Consequences
### Positive
- Examples run offline without accounts or keys (subject to dependency fixes, ADR 0007), and they cannot touch real systems.
### Negative
- Names promise more than the code does: "production", "quantum-safe", "blockchain", "MFA", "signature" (ADRs 0005, 0006). A reader copying them could ship placeholders as controls (A-013).
- Several "production" files are fragments that cannot run:
  - `production_alert_triage.py` (both copies) calls `enrich_alert`, `analyze_with_ai`, `determine_response_action`, `log_triage_decision` and `send_to_dead_letter_queue`, none of which are defined.
  - `hic_production.py` uses `asyncio` without importing it and awaits the synchronous `PolicyEngine.validate`.
  - `agent_state_foundation.py` runs its demo via `asyncio.run` at import time.
- No automated tests exist, so the simulations are the only check that the code runs. `CONTRIBUTING.md` requires pytest, >80% coverage, Black, flake8, mypy and pre-commit, but none of these is configured (no `tests/`, no `.pre-commit-config.yaml`, no CI).

## Alternatives considered
- Real integrations behind adapters configured from `.env.example` (inferred; the variables exist but nothing reads them, ADR 0010).
- Mock-based unit tests in place of runnable demos (inferred).

## Evidence
- `chapter-04/*.py`, `appendix-c/*.py`, `appendix-b/production_alert_triage.py`, `production_alert_triage.py`, `agent_state_foundation.py`, `chapter-07/predictive_threat_model.py`, `chapter-09/security_ai_explainer.py`
- `CONTRIBUTING.md` (Development Setup, Code Standards, Testing Requirements, Pull Request Process); `git ls-files` (no tests, CI or hook config)
