# Architecture Decision Records

These are retrospective ADRs, inferred on 2026-12-11 from the repository at commit `ae31f22` (5 commits, 2025-08-29 → 2025-12-19, single author Nicolas Cravino). Where the repo does not state a rationale, the ADR marks it "(inferred)" and tracks it in [`../assumptions.md`](../assumptions.md). Places where the code and the docs disagree are recorded in each ADR's *Negative* consequences and collected as questions in the assumptions register. Nothing in the code was changed.

The repository is the companion code for the book *AI Agents in Cybersecurity: A Practitioner's Guide*. The "decisions" below are the design choices embodied in the examples and in the repo's packaging. They are not claims about any production deployment.

| # | Title | Status |
|---|-------|--------|
| [0001](0001-flat-chapter-appendix-layout-of-standalone-examples.md) | Ship the companion code as flat `chapter-NN/` and `appendix-X/` folders of standalone scripts | Accepted (retrospective) |
| [0002](0002-appendix-j-generated-listing-compilation.md) | Publish long manuscript listings as a generated Appendix J, alongside a partial set of runnable files | Accepted (retrospective) |
| [0003](0003-risk-scored-graduated-human-oversight-hitl-hotl-hic.md) | Route agent actions to a graduated oversight level (automated / HOTL / HITL / manual) by a weighted risk score | Accepted (retrospective) |
| [0004](0004-approval-timeouts-and-hotl-veto-windows.md) | Approval timeouts: deny critical actions by default, allow low-risk ones under enhanced monitoring; HOTL executes after a risk-scaled veto window | Accepted (retrospective) |
| [0005](0005-layered-kill-switch-with-graduated-threat-levels.md) | Multi-layer kill switch with graduated threat levels and MFA-gated reset | Accepted (retrospective) |
| [0006](0006-oas-framework-with-hashed-audit-records.md) | Observability, Auditability and Safety (OAS): every decision gets a correlation ID, metrics, a trace and a hashed audit record | Accepted (retrospective) |
| [0007](0007-exact-pinned-layered-requirements.md) | Exact-pinned, layered requirements files (base / dev / prod), with a ranged per-example file for the dashboard | Accepted (retrospective) |
| [0008](0008-multi-stage-docker-image-and-compose-stack.md) | Package agents as a multi-stage, non-root Docker image with a full compose stack and a minimal compose file | Accepted (retrospective) |
| [0009](0009-flask-sqlite-model-health-dashboard.md) | Chapter 13 model-health monitoring as a self-contained Flask + SQLite dashboard with fixed alert thresholds | Accepted (retrospective) |
| [0010](0010-env-var-configuration-and-secret-hygiene.md) | Configure through environment variables with a placeholder `.env.example`; keep secrets and data out of git; default to oversight on and auto-response off | Accepted (retrospective) |
| [0011](0011-simulation-first-examples-with-stubbed-integrations.md) | Illustrate patterns with simulated humans, data and integrations rather than live connectors | Accepted (retrospective) |
| [0012](0012-mit-licence-under-author-name.md) | License the companion code under MIT, copyright held by the author personally | Accepted (retrospective) |
| [0013](0013-regulatory-obligations-as-in-code-tables.md) | Encode compliance obligations (retention, explanation, oversight, review cadence) as static in-code tables | Accepted (retrospective) |
| [0014](0014-shap-and-lime-explanations-for-security-models.md) | Explain security ML decisions with both SHAP and LIME, and pick the best model by ROC-AUC | Accepted (retrospective) |
| [0015](0015-async-queue-agents-and-staged-rollout.md) | Scale with async queue-driven agents that shed load, and roll out in canary → blue-green → full stages with rollback criteria | Accepted (retrospective) |
| [0016](0016-local-first-lab-stack-documented-in-appendix-e.md) | A local-first hands-on lab (Python 3.11, LangChain/CrewAI/AutoGen, Ollama, n8n, Docker, Prometheus/Grafana), documented in Appendix E but not shipped as code | Accepted (retrospective) |

## Format
Each ADR has Title, Status, Context, Decision, Consequences (Positive/Negative), Alternatives considered and Evidence (paths and commit SHAs). Status `Accepted (retrospective, inferred 2026-12-11)` means the decision is visible in the repo. It does not mean the author has confirmed the rationale.
