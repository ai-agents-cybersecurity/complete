# 0010. Configure through environment variables with a placeholder `.env.example`; keep secrets and data out of git; default to oversight on and auto-response off

**Status:** Accepted (retrospective, inferred 2026-12-11)

## Context
The examples talk to LLM providers, databases, SIEMs and clouds. A public companion repo must never carry credentials or customer-like data.

## Decision
- `.env.example` lists every setting with placeholder values: OpenAI/Anthropic/Google/Azure OpenAI models and keys, database/Redis/MongoDB URLs, app secrets, SIEM connections (Splunk, Elastic, Sentinel), AWS/Azure/GCP accounts, monitoring, rate limits, agent limits, webhooks, logging and feature flags. The feature flags default to `ENABLE_HUMAN_OVERSIGHT=true`, `ENABLE_EXPLAINABILITY=true` and **`ENABLE_AUTO_RESPONSE=false`**, with `ENVIRONMENT=development`. Compose passes configuration through environment variables (`${OPENAI_API_KEY}`, `DATABASE_URL`, `REDIS_URL`, ...). In the Python code, only the chapter 13 dashboard reads the environment (`HOST`, `PORT`, `DEBUG`).
- `.gitignore` excludes:
  - `.env` (not `.env.*`), key and certificate files (`*.key`, `*.pem`, `*.crt`, `*.p12`), and `secrets/`.
  - Data and model artefacts: `*.json`, `*.csv` and `*.xml` (with exceptions only for `examples/*.csv|json`, a folder that does not exist), `*.h5`/`*.pkl`/`*.pt`/`*.pth`, `api_keys.json`, `logs/` and `*.log`.
  - A "Lab hygiene" block, which appears twice.
  - `.dockerignore`.
- The scanner run for this review (current tree and full history) found no secret values.

## Consequences
### Positive
- There are no committed credentials, and the safe defaults mirror the book's oversight-first stance (ADR 0003).
### Negative
- Ignoring `*.json` repo-wide also blocks committing small JSON fixtures, sample alerts or Grafana dashboards. Appendix E describes Grafana dashboard JSON that therefore could not be committed as is (inferred).
- Ignoring `.dockerignore` contradicts the Docker hygiene in ADR 0008.
- The duplicated `.gitignore` block suggests it was assembled from several sources (inferred).
- None of the `ENABLE_*` flags (including `ENABLE_AUTO_RESPONSE`) are read by any `.py` in the repo, so the safe defaults are documentation, not enforcement.
- Appendix E's lab compose uses a literal Grafana admin password in documentation. It is a demo value, not a secret of this project, but readers may copy it.

## Alternatives considered
- A secrets manager (AWS Secrets Manager, Azure Key Vault, GCP Secret Manager). These SDKs are in `requirements-prod.txt` but unused (inferred: intended for production).

## Evidence
- `.env.example` (placeholders only; read in full), `.gitignore`, `docker-compose*.yml`, `chapter-13/model_health_dashboard.py` (`os.environ.get`)
- Scanner results summarised in the PR body and `../assumptions.md` A-017
