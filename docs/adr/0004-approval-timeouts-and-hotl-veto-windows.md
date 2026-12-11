# 0004. Approval timeouts: deny critical actions by default, allow low-risk ones under enhanced monitoring; HOTL executes after a risk-scaled veto window

**Status:** Accepted (retrospective, inferred 2026-12-11)

## Context
Human approval adds latency, and humans miss requests. Every HITL/HOTL implementation has to decide what happens when nobody answers in time.

## Decision
- **HITL production gate** (`appendix-c/hitl_production.py`): each priority has an SLA timeout (the demo uses LOW 120 s, MEDIUM 60 s, HIGH 30 s, CRITICAL 10 s). On timeout:
  - `CRITICAL` is denied ("critical action denied by default").
  - Otherwise, risk < 0.5 is **auto-approved** with `monitoring_level: enhanced`, and risk ≥ 0.5 is denied.
  - Risk > 0.7 requires MFA, and risk > 0.8 requires two approvers.
  - Requests go to channels by priority (PagerDuty/Slack/email for critical). The first response wins, the others are cancelled, and every decision is hashed into an audit record.
- **Chapter 4 HITL agent** (`chapter-04/hitl_security_agent.py`): actions with risk ≥ 7 need approval, and denial or timeout means the action does not run. Actions below 7 auto-execute.
- **HOTL** (`appendix-c/hotl_production.py`): the action is broadcast with an intervention window that scales with risk (`<0.3` 10 s, `<0.6` 30 s, `<0.8` 60 s, else 120 s). It **auto-executes** unless `veto_action()` removes it first. Vetoes are audited and fed to `_update_models`. The chapter 4 version uses a fixed 30 s window.

## Consequences
### Positive
- High-risk work fails closed, while routine work is not blocked by an absent approver.
- The intervention window grows with risk, giving humans more time where it matters.
### Negative
- Low-risk auto-approval on timeout is a fail-open path. It contradicts the "deny by default" reading of ADR 0003 and the chapter 4 HITL agent, which never proceeds on timeout. Whether this asymmetry is intended is a question for the owner (Q2).
- Bugs that stop the production gate from working as written:
  - The demo calls `gate.export_approval_log(...)`, which does not exist.
  - `_route_approval_request` passes bare coroutines to `asyncio.wait`, which Python 3.11+ rejects.
  - `_send_to_channel` always returns "approved".
- `hotl_production.py` and `hotl_production_monitor.py` both define a class named `HOTLProductionMonitor` with unrelated purposes. The second one tracks operator trust levels.

## Alternatives considered
- Uniform deny-on-timeout (what chapter 4 does) (inferred).
- Escalating to a higher channel on timeout instead of deciding automatically (inferred; not implemented).

## Evidence
- `appendix-c/hitl_production.py` (`request_approval`, `_handle_timeout`, `__main__` block), `appendix-c/hotl_production.py` (`_calculate_window`, `veto_action`), `appendix-c/hotl_production_monitor.py`
- `chapter-04/hitl_security_agent.py`, `chapter-04/hotl_security_agent.py`
- Appendix J J.C.2 comments ("Critical actions default to deny on timeout", "Non-critical might proceed with additional monitoring")
