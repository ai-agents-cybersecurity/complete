# 0009. Chapter 13 model-health monitoring as a self-contained Flask + SQLite dashboard with fixed alert thresholds

**Status:** Accepted (retrospective, inferred 2026-12-11)

## Context
Chapter 13 (AI operations) needs a runnable example of monitoring deployed models for latency, errors, drift, accuracy and resource use, without external infrastructure.

## Decision
- `chapter-13/model_health_dashboard.py` `ModelHealthDashboard`:
  - Writes to a local SQLite file (`model_health.db`, tables `model_metrics` and `alerts`).
  - Checks each metric against fixed thresholds: response time 2,000 ms, error rate 5%, drift 0.3, accuracy floor 0.85, CPU 80%. Breaches are recorded as alerts.
  - Serves `templates/index.html` and JSON endpoints under `/api/...`.
  - `/demo/seed/<model_id>` generates synthetic history.
  - `static/app.js` draws charts with Chart.js 4.4.3 from the jsDelivr CDN.
  - Host and port come from `HOST`/`PORT`, defaulting to `0.0.0.0:5000`, and debug from `DEBUG`, defaulting to `"1"`.
- A seeded `chapter-13/model_health.db` is committed. It holds 72 `model_metrics` rows and 10 alerts for `demo-model`, all dated 2025-08-18, so the dashboard shows data on first run.
- A second, earlier-style `ai_health_dashboard.py` (Flask + an async monitor + matplotlib/seaborn/plotly) sits alongside. It renders `dashboard.html`, which does not exist in `templates/`, and runs `debug=True`.
- Dashboard dependencies are listed separately (ADR 0007).

## Consequences
### Positive
- Runs with three packages and no services.
- The thresholds map directly to the chapter's alert types.
### Negative
- Debug-on by default while binding all interfaces exposes the Werkzeug debugger on the LAN if run as is (A-012).
- `app.js` builds alert rows with `innerHTML` from database fields. That is harmless with seeded data but an XSS pattern if the code is reused with untrusted input.
- A binary database under version control will churn if the demo is re-seeded and committed again. `.gitignore` excludes `*.json`/`*.csv` data but not `*.db`.
- `ai_health_dashboard.py` cannot render its index page, and the event loop that should run its monitor task never starts.
- The repo dashboard and J.13.1 differ (ADR 0002).

## Alternatives considered
- Prometheus + Grafana, as used in compose and Appendix E. Kept for the "production" path (inferred).
- An in-memory demo store without a committed database file (inferred).

## Evidence
- `chapter-13/model_health_dashboard.py`, `chapter-13/ai_health_dashboard.py`, `chapter-13/templates/index.html`, `chapter-13/static/app.js`, `chapter-13/static/styles.css`, `chapter-13/requirements_dashboard.txt`
- `chapter-13/model_health.db` (inspected by schema and row counts only)
- Appendix J J.13.1
