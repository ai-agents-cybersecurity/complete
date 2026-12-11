# 0008. Package agents as a multi-stage, non-root Docker image with a full compose stack and a minimal compose file

**Status:** Accepted (retrospective, inferred 2026-12-11)

## Context
The book presents the examples as deployable "production-ready" services that sit next to SIEM, data and observability infrastructure.

## Decision
- **`Dockerfile`**: a `python:3.11-slim` builder compiles `requirements-prod.txt` into `/opt/venv`. The runtime stage copies the venv, creates a system user `agent` and runs as that user. It copies the whole build context (`COPY --chown=agent:agent . .`), creates `logs/`, `data/` and `models/`, adds a `curl -f localhost:8000/health` HEALTHCHECK, exposes 8000 and 9090, and runs `python -m uvicorn production-ready.alert-triage.main:app --workers 4`.
- **`docker-compose.yml`**: orchestrator, alert-triage and threat-hunter agents, Postgres 15, Redis 7, Elasticsearch and Kibana 8.8.0, Prometheus, Grafana and an nginx front end, wired through environment variables (`OPENAI_API_KEY`, `DATABASE_URL`, `REDIS_URL`, ...).
- **`docker-compose.min.yml`**: only `alert-triage`, built from the root `Dockerfile` with `OPENAI_API_KEY` from the environment.
- Appendix E documents a different lab compose stack (agent, Ollama, n8n, Prometheus, Grafana), which is not committed (ADR 0016).

## Consequences
### Positive
- The image follows common hardening (multi-stage, non-root, health check), matching the book's guidance.
### Negative
- As committed, the image cannot build or run:
  - The runtime stage installs `libssl1.1`, which Debian bookworm (the base of current `python:3.11-slim`) does not ship (packages.debian.org search, 2026-12-11).
  - The `pip install` fails on the pins noted in ADR 0007.
  - `CMD` targets `production-ready.alert-triage.main`, which is not in the repo. It also is not an importable module path because of the hyphens.
  - No code serves `/health` on port 8000.
- `docker-compose.yml` references files that are not in the repo (`docker/Dockerfile.triage`, `docker/Dockerfile.hunter`, `docker/init.sql`, `docker/prometheus.yml`, `docker/grafana/*`, `docker/nginx.conf`, `docker/ssl`).
- Compose ships hard-coded demo credentials (a fixed Postgres password in `DATABASE_URL`/`POSTGRES_PASSWORD`, and a Grafana admin fallback), disables Elasticsearch security, and uses `:latest` images. That suits a local lab but contradicts the "production-ready" label.
- `.gitignore` ignores `.dockerignore`, so no ignore file can be committed. Everything in the context (manuscripts, `bookcover.png`, the committed SQLite file, and any future `docs/`) is copied into the image.

## Alternatives considered
- Per-agent Dockerfiles under `docker/`. These are referenced by compose but not committed (inferred: planned).
- Kubernetes/Helm/Terraform (`kubernetes/`, `helm-charts/`, `terraform/` in README). Not committed.

## Evidence
- `Dockerfile`, `docker-compose.yml`, `docker-compose.min.yml`, `.gitignore` (`.dockerignore` entry)
- `README.md` "Production Deployment"; `appendix-e/Appendix_E_Hands_On_Lab_Environment.md` Part 4
- Commit `1e46129`
