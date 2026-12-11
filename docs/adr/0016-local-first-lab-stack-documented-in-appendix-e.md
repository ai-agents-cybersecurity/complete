# 0016. A local-first hands-on lab (Python 3.11, LangChain/CrewAI/AutoGen, Ollama, n8n, Docker, Prometheus/Grafana), documented in Appendix E but not shipped as code

**Status:** Accepted (retrospective, inferred 2026-12-11)

## Context
Readers need a safe sandbox to build and attack agents without sending data to cloud LLMs.

## Decision
`appendix-e/Appendix_E_Hands_On_Lab_Environment.md` (commit `ae31f22`) prescribes:
- Python 3.11+ in a venv, pinning `langchain==0.2.0` plus CrewAI, AutoGen and Agno.
- Security tooling (bandit, safety, pre-commit with black/isort).
- `structlog` logging.
- n8n for workflow automation.
- Ollama local models (`llama3.2`, etc.) wrapped by LangChain with a fixed `OLLAMA_CONFIG` (`seed: 42`, `num_ctx: 4096`).
- A non-root, read-only multi-stage Dockerfile and a compose stack (agent, Ollama, n8n, Prometheus, Grafana) on a dedicated bridge network.
- Red-team tooling (ZAP, Metasploit, Caldera, Atomic Red Team, ART-based pytest security tests).
- A Prometheus/Grafana observability setup, a deployment-readiness checker (J.E.1), multi-cloud deploy commands, a post-quantum crypto lab (`liboqs` Kyber/Dilithium), a LangGraph multi-agent lab (J.E.2), and troubleshooting recipes (tenacity back-off, memory management, KS/PSI drift detection).

None of the files this appendix names (`src/`, `configs/`, `monitoring/`, `k8s/`, `tests/security_tests.py`, `quantum_safe/pqc_lab.py`, `solutions/*`) exist in the repo.

## Consequences
### Positive
- Local models keep lab data on the reader's machine, and the lab is reproducible.
### Negative
- It conflicts with the committed tooling:
  - Python 3.11 vs the README's 3.8+.
  - `langchain==0.2.0` vs `0.1.0`.
  - The Appendix E Dockerfile (`src/main.py`, port 8080, read-only app dir) vs the root `Dockerfile` (uvicorn, port 8000).
  - The Appendix E compose vs `docker-compose.yml`.
  - Pre-commit is configured in the appendix but not in the repo.
- The documentation includes a literal Grafana admin password and `caldera --insecure`, labelled "for testing only".

## Alternatives considered
- Committing the lab as a runnable `lab/` folder (inferred; Q7).

## Evidence
- `appendix-e/Appendix_E_Hands_On_Lab_Environment.md` (Parts 1–10); Appendix J J.E.1, J.E.2; root `Dockerfile`, `docker-compose.yml`, `requirements.txt`
