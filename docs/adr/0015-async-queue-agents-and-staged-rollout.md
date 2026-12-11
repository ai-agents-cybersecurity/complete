# 0015. Scale with async queue-driven agents that shed load, and roll out in canary → blue-green → full stages with rollback criteria

**Status:** Accepted (retrospective, inferred 2026-12-11)

## Context
Chapter 5 covers moving from a pilot to enterprise scale without overload and with safe deployments.

## Decision
- `chapter-05/agent_state.py` (and the root `agent_state_foundation.py`): each agent owns an `asyncio.Queue`, tracks its state and metrics, and **drops** new events when the queue reaches `max_queue_size` (`submit_event` returns `False`) rather than blocking. `get_status()` exposes the queue depth for scaling decisions. J.05.2 adds Redis-backed role coordination.
- `chapter-05/pilot_configuration.py` defines pilot scope and success gates before expansion.
- `chapter-05/deployment_stage.py` deploys through `CANARY` (5% traffic) → `BLUE_GREEN` → `FULL`. Rollback triggers are error rate > 5%, latency > 5,000 ms or availability < 99%, with CPU 80%, memory 85% and queue depth 1,000 as monitoring thresholds.
- `chapter-05/cost_benefit.py`/`roi_analysis.py` justify the scale-up economically.

## Consequences
### Positive
- Load shedding keeps agents responsive under alert storms, and the staged rollout limits the blast radius of bad agent versions.
### Negative
- Dropped events are only printed, not dead-lettered. For security telemetry, silent loss is a risk (inferred; A-015).
- The deployment steps are simulated (sleep/print). J.05.4 contains a fuller orchestration with monitoring that the repo version trims.
- The two ROI files define different `BenefitModel`s (ADR 0001).

## Alternatives considered
- Blocking back-pressure or an external broker (Kafka/Redis Streams). Redis appears only in J.05.2 (inferred).

## Evidence
- `chapter-05/agent_state.py` (`submit_event`), `agent_state_foundation.py`, `chapter-05/deployment_stage.py`, `chapter-05/pilot_configuration.py`, `chapter-05/cost_benefit.py`, `chapter-05/roi_analysis.py`; Appendix J J.05.1–J.05.5
