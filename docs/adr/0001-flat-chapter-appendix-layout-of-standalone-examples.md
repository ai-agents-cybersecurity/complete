# 0001. Ship the companion code as flat `chapter-NN/` and `appendix-X/` folders of standalone scripts

**Status:** Accepted (retrospective, inferred 2026-12-11)

## Context
The repository is the public companion to the book *AI Agents in Cybersecurity: A Practitioner's Guide* (Nicolas Cravino, 2025; ISBN in `README.md`). Readers need to find the code for a given chapter or appendix quickly. `README.md` and `REPOSITORY_STRUCTURE.md` describe a much larger, package-style tree (`quick-start/`, `chapter-examples/chNN-*/`, `production-ready/`, `integrations/`, `docker/`, `kubernetes/`, `terraform/`, `tests/`, `docs/api/`, "278+ code examples").

## Decision
What was actually committed is a flat layout keyed to the book's numbering:
- `chapter-04/`, `chapter-05/`, `chapter-07/`, `chapter-09/`, `chapter-10/`, `chapter-13/`, `chapter-16/`: one self-contained `.py` file per listing, usually with a `main()`/demo under `if __name__ == "__main__":`.
- `appendix-b/`, `appendix-c/`: the production-pattern listings; `appendix-c/`, `appendix-e/` and `appendix-j/` also hold manuscript chapters as Markdown (see ADR 0002).
- Two root-level scripts (`agent_state_foundation.py`, `production_alert_triage.py`) duplicate `chapter-05/agent_state.py`-style and `appendix-b/production_alert_triage.py` code. The root `production_alert_triage.py` is identical to the appendix-b copy apart from the appendix-b header comment.
- No package (`__init__.py`), no imports between files, and no tests. Each file is meant to be read or run on its own.

## Consequences
### Positive
- Readers can map a book section to one file with no install or package wiring.
- Files can be copied into another project on their own.
### Negative
- The top-level docs contradict the tree. The README Quick Start (`cd quick-start; python alert_triage_agent.py`), the production steps (`python manage.py migrate`, `python orchestrator/main.py`), the test commands (`pytest tests/unit/`), `kubectl apply -f kubernetes/`, `helm install ... ./helm-charts/...`, `THIRD_PARTY_LICENSES.md` and `/docs/api/` all point to paths that do not exist. The same goes for every directory listed in `REPOSITORY_STRUCTURE.md`.
- Code is duplicated (root vs `appendix-b/` alert triage; `agent_state_foundation.py` vs `chapter-05/agent_state.py`; `chapter-05/cost_benefit.py` vs `chapter-05/roi_analysis.py`, which carry different `BenefitModel` formulas), and the copies already drift.
- Chapters 1–3, 6, 8, 11, 12, 14 and 15 have no `.py` files. Their long listings exist only inside Appendix J (ADR 0002).
- The Build Status and Coverage badges at the end of `README.md` point at a `CI` workflow and Codecov project that do not exist (no `.github/`). The Book badge links to `https://www.example.com`.
- The README promises "practical, tested code you can deploy immediately", but the repo has no tests (ADR 0011).

## Alternatives considered
- The package-style tree that `README.md`/`REPOSITORY_STRUCTURE.md` describe. It looks like it was planned or drafted but was not committed (inferred; see A-002).
- One directory per chapter with a README per folder, as `CONTRIBUTING.md` "Project Structure" prescribes (`chapter-examples/chXX-topic/{README.md,__init__.py,core.py,tests/}`). Not followed.

## Evidence
- `git ls-files` at `ae31f22` (49 blobs); `README.md` lines 17–70, 95–186; `REPOSITORY_STRUCTURE.md`; `CONTRIBUTING.md` "Project Structure"
- `production_alert_triage.py` vs `appendix-b/production_alert_triage.py` (diff: one header-comment line)
- Commit `1e46129` (2025-08-29, "initial commit": all code, configs and docs added at once)
