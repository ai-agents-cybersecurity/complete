# 0007. Exact-pinned, layered requirements files (base / dev / prod), with a ranged per-example file for the dashboard

**Status:** Accepted (retrospective, inferred 2026-12-11)

## Context
The examples cover agent frameworks, classical ML, LLM APIs, XAI, threat-intel libraries, web and observability tooling. Readers need one install command that is reproducible for the book's code.

## Decision
- `requirements.txt` (header: "Python 3.8+ required") pins every package with `==` to mid-2023 to early-2024 versions. Examples: `langchain==0.1.0`, `langgraph==0.0.26`, `autogen==0.2.0`, `crewai==0.1.0`, `semantic-kernel==0.4.0`, `scikit-learn==1.3.0`, `tensorflow==2.13.0`, `torch==2.0.0`, `transformers==4.30.0`, `openai==1.3.0`, `anthropic==0.7.0`, `shap==0.42.0`, `msticpy`, `pymisp`, `stix2`, FastAPI/Flask, SQLAlchemy, Redis, Elasticsearch, Prometheus and OpenTelemetry.
- `requirements-dev.txt` and `requirements-prod.txt` start with `-r requirements.txt`. Dev adds lint, type, test, docs and security-scan tools (black, flake8, mypy, pylint, pre-commit, sphinx, bandit, safety, semgrep, locust). Prod adds the server, database, task-queue, APM and cloud SDKs (gunicorn, psycopg2, celery, sentry, ddtrace, splunk-sdk, boto3, azure, google-cloud).
- `chapter-13/requirements_dashboard.txt` is different. It uses compatible ranges (`flask>=2.3,<3`, `pandas>=2.2,<3`, `numpy>=1.26,<3`) so the dashboard can be installed on its own.
- There is no `pyproject.toml`, `setup.py` or lockfile.

## Consequences
### Positive
- The pins document the API versions the listings were written against (for example, the `langchain.agents`/`langchain.memory` imports in `production_alert_triage.py`).
- The dashboard installs without the heavy ML stack.
### Negative
- The base set cannot be installed as written. Checked against PyPI on 2026-12-11:
  - `autogen` has no 0.2.0 release (that version is published as `pyautogen`).
  - `semantic-kernel` has only `0.4.x.dev0` pre-releases, so `==0.4.0` does not resolve.
  - The prod pin `memcached==1.6.20` names a project that does not exist on PyPI.
- Modules imported by the repo code are not listed in any requirements file: `psutil` (chapter-05, root), `matplotlib` (chapter-05, -09, -13), `seaborn` and `plotly` (chapter-13 `ai_health_dashboard.py`). Appendix J listings also need `networkx`, `redis.asyncio`, `autogen`, `langgraph` and `plotly`. `joblib` is only available indirectly through scikit-learn.
- Most heavy pins (autogen, crewai, semantic-kernel, tensorflow, torch, transformers, anthropic, google-generativeai, msticpy, pymisp, stix2, OpenTelemetry) are not imported by any `.py` in the repo. They serve the book's broader material (inferred, A-010).
- The Python floor disagrees across files:
  - `README.md`/`requirements.txt`: 3.8+.
  - Code uses `tuple[...]` annotations (needs 3.9) and bare coroutines in `asyncio.wait` (rejected from 3.11).
  - `Dockerfile`, Appendix E and J.E.1 (`DeploymentValidator`: `>= (3, 11)`) use 3.11.
  - Appendix E pins `langchain==0.2.0` versus `0.1.0` here.
- Exact 2023 pins carry known CVEs. 25 VulnOps PRs (`vulnops/*`) were open on 2026-12-11. One re-pins everything (`vulnops/pin-20261104`) and 24 bump single packages, including `langchain` to 1.4.6 and `torch` to 2.13.0. Some of these are major-version jumps that would break the `langchain.agents`/`langchain.memory` imports (inferred).

## Alternatives considered
- Ranged or compatible-release specifiers everywhere, as chapter 13 does (inferred).
- Per-chapter requirements or optional extras in a `pyproject.toml` (inferred).

## Evidence
- `requirements.txt`, `requirements-dev.txt`, `requirements-prod.txt`, `chapter-13/requirements_dashboard.txt`, `README.md` Prerequisites
- `git grep` of imports across `*.py` (see `../assumptions.md` A-009/A-010)
- `appendix-e/Appendix_E_Hands_On_Lab_Environment.md` (framework install block); Appendix J J.E.1
- `gh pr list` on 2026-12-11 (open `vulnops/*` PRs #2–#27, #13 absent)
