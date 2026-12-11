# Assumptions register

This register accompanies the retrospective ADRs in [`adr/`](adr/), which were inferred on 2026-12-11 from commit `ae31f22`. It lists things the ADRs assume but the repo does not state outright, followed by read-coverage notes and questions for the owner.

| ID | Assumption | Why needed | Evidence/source | How to verify | Confidence | Status |
|----|-----------|-----------|-----------------|---------------|------------|--------|
| A-001 | All decisions are the single author's (Nicolas Cravino, committing as `spider`); there are no other contributors. | ADRs attribute decisions to "the project". | `git log` (4 content commits by one author after GitHub's initial `4d58fb6`); `LICENSE`; `README.md`. | Owner confirms. | high | open |
| A-002 | The larger tree in `README.md`/`REPOSITORY_STRUCTURE.md` (`quick-start/`, `chapter-examples/`, `production-ready/`, `integrations/`, `kubernetes/`, `terraform/`, `tests/`, "278+ files") was planned or drafted elsewhere and never committed. It was not deleted from this repo. | ADR 0001 treats the docs as aspirational. | No commit ever added or removed those paths (`git log --all --stat`). | Owner confirms whether a fuller tree exists elsewhere. | medium | open |
| A-003 | Most "Alternatives considered" entries are inferred; the repo rarely records rejected options. | The ADR format requires alternatives. | ADRs 0001–0016 mark them "(inferred)" except where Appendix C text names the simpler option. | Owner review. | medium | open |
| A-004 | Appendix J was machine-extracted from the manuscript Markdown (blocks over 90 lines) rather than written by hand. | ADR 0002. | Headings embed source heading markup; uniform `**Source**`/`**Lines**` metadata; every closing fence is ```` ```text ````. | Owner confirms the tool or script used. | medium | open |
| A-005 | Where an Appendix J listing and a repo `.py` differ, the Appendix J (book) version is the more recent or canonical one. | ADRs 0002, 0005, 0013, 0015 call the repo copies "trimmed". | J versions are longer supersets in most cases (J.04.1, J.16.1, J.09.1, J.10.1, J.05.4); `oas_implementation.py` vs J.C.5 is the exception. | Owner states which is canonical. | low | open |
| A-006 | Oversight weights and thresholds (0.30/0.30/0.25/0.15; 2.5/4/6; 7/12/18; risk ≥ 7) are illustrative, not calibrated on data. | ADR 0003 negative consequences. | No datasets, notebooks or calibration code in the repo. | Owner confirms. | medium | open |
| A-007 | Auto-approving low-risk (< 0.5) actions on approval timeout is deliberate design, not a bug. | ADR 0004. | `appendix-c/hitl_production.py` `_handle_timeout`; J.C.2 comment "Non-critical might proceed with additional monitoring". | Owner confirms (Q2). | medium | open |
| A-008 | `OASManager.evaluate_action` returning `no_match` (not deny) for unmatched actions leaves enforcement to the caller on purpose. | ADR 0006. | `appendix-c/oas_implementation.py` `evaluate_action`. | Owner confirms. | low | open |
| A-009 | `psutil`, `matplotlib`, `seaborn` and `plotly` are missing from the requirements by oversight, not by intent. | ADR 0007. | `git grep` imports vs all `requirements*.txt` files. | `pip install -r requirements.txt` in a clean venv, then run each script. | medium | open |
| A-010 | The heavy pins that nothing in the repo imports (autogen, crewai, semantic-kernel, tensorflow, torch, transformers, anthropic, google-generativeai, msticpy, pymisp, stix2, OpenTelemetry) are there for book content beyond the committed `.py` files. | ADR 0007. | Import census of `*.py` (see read-coverage notes). | Owner confirms. | medium | open |
| A-011 | The base and prod requirements were never install-tested as committed. | ADR 0007/0008 negative consequences. | PyPI on 2026-12-11: no `autogen` 0.2.0 release (it is `pyautogen`); `semantic-kernel` only has `0.4.x.dev0`; no `memcached` project. | `pip install --dry-run -r requirements-prod.txt` (not run here). | medium | open |
| A-012 | `model_health_dashboard.py` defaulting to `DEBUG=1` on `0.0.0.0` is a convenience for local demos, not an intended network exposure. | ADR 0009. | `chapter-13/model_health_dashboard.py` `__main__`. | Owner confirms; consider defaulting to `127.0.0.1` / debug off. | medium | open |
| A-013 | "Production", "quantum-safe", "blockchain", "MFA" and "signature" in class and method names are teaching placeholders, not claims of real controls. | ADRs 0005, 0006, 0011. | Code comments such as "Real implementation would use CRYSTALS-Dilithium" (J.C.1) and "Real implementation would use blockchain" (Appendix C); stub bodies. | Owner confirms; consider labelling them in docstrings. | high | open |
| A-014 | The retention constants (HIPAA 2,555 d, PCI DSS 365 d, GDPR 1,095 d) are the author's illustrative choices, not legal guidance. | ADR 0013. | `chapter-04/compliance_framework.py` (no citations). | Owner or legal review. | medium | open |
| A-015 | Dropping events when an agent queue is full is acceptable for the demo; production would dead-letter them. | ADR 0015. | `chapter-05/agent_state.py` `submit_event` (print and return `False`). | Owner confirms. | low | open |
| A-016 | The root `Dockerfile` has not been built against a current `python:3.11-slim` (Debian bookworm), where `libssl1.1` is unavailable. | ADR 0008. | `Dockerfile` runtime stage; packages.debian.org search for `libssl1.1` in bookworm returns no results (2026-12-11). | `docker build .` (not run here). | medium | open |
| A-017 | Adding `docs/adr/**` and `docs/assumptions.md` cannot break CI, Pages, packaging or the image. | PR safety statement. | `gh api .../actions/workflows` → 0 workflows; `gh api .../pages` → 404; no `mkdocs.yml`/Sphinx `conf.py`/`setup.py`/`pyproject.toml`; `.gitignore` has `docs/_build/` and `*.json` only (no `*.md`); the `Dockerfile` `COPY . .` would copy `docs/` into the image (inert text; no `.dockerignore`). | Re-check if CI or a docs build is added. | high | confirmed |
| A-018 | Commit `ae31f22`'s message "appendix c" is a typo for "appendix e". | ADR 0002 history note. | `git show --stat ae31f22` adds only `appendix-e/...md`. | Owner confirms. | high | open |
| A-019 | `chapter-13/model_health.db` was committed on purpose as seed data so the dashboard renders on first run. | ADR 0009. | 72 metric rows and 10 alerts, all for `demo-model` on 2025-08-18, which predates the 2025-08-29 commit. | Owner confirms keep vs. regenerate at startup. | medium | open |
| A-020 | The manuscript appendices and `bookcover.png` are intended to fall under the repo's MIT licence. | ADR 0012. | No separate licence notice in the appendices or for the image. | Owner confirms (Q9). | low | open |
| A-021 | The open VulnOps PRs (`vulnops/*`) are automated bumps that have not been checked against the code's API usage; ADR 0007 describes `main` as it stands, without them. | ADR 0007 negative consequences; PR body. | `gh pr list` 2026-12-11: 25 open, including `langchain` 0.1.0 → 1.4.6 and `torch` 2.0.0 → 2.13.0 (major jumps). | Owner reviews each PR, or runs the scripts on the bumped set. | medium | open |
| A-022 | Chapters 1–3, 6, 8, 11, 12, 14 and 15 are deliberately covered only by Appendix J (or not at all) rather than having been forgotten. | ADR 0001/0002. | No `chapter-0{1,2,3,6,8}`, `chapter-1{1,2,4,5}` folders; J has listings for 2, 3, 6, 8, 14 and 15. | Owner confirms. | low | open |

## Read coverage notes
- **Read in full as text:**
  - All 28 `.py` files.
  - `chapter-13/templates/index.html`, `static/app.js`, `static/styles.css`.
  - `README.md`, `REPOSITORY_STRUCTURE.md`, `CONTRIBUTING.md`, `LICENSE`, `.gitignore`.
  - `.env.example` (placeholders only).
  - `Dockerfile`, `docker-compose.yml`, `docker-compose.min.yml`, all `requirements*.txt`.
- **Manuscript appendices:** `appendix-c/Appendix_C_Common_Controls_Reference.md` and `appendix-e/Appendix_E_Hands_On_Lab_Environment.md` were read in full. Code blocks identical to repo `.py` files or to Appendix J listings were matched programmatically and not re-read line by line.
- **Appendix J (`appendix-j/Appendix_J_Source_Code_Reference.md`, 9,552 lines, 34 listings):**
  - The header, index and all section headers were read.
  - Each listing was compared programmatically with the repo `.py` files. Lines duplicated from a repo file were skipped.
  - Every non-duplicate line (about 3,800) was read: J.02.1, J.03.1, J.05.2, J.06.1, J.06.2, J.07.2, J.08.1, J.13.2, J.14.1, J.14.2, J.15.1, J.E.1, J.E.2, and the extended parts of J.04.1, J.05.3–J.05.5, J.09.1, J.10.1 and J.16.1.
- **Read by structure only:**
  - `bookcover.png`: 1024×1536 PNG, referenced from `README.md`; image contents were not inspected.
  - `chapter-13/model_health.db`: SQLite schema (`model_metrics` 14 columns, `alerts`, `sqlite_sequence`) and row counts and dates only.
- **Git history:** 5 commits (`4d58fb6`, `1e46129`, `16dbd0b`, `b100504`, `ae31f22`). The diffs were reviewed; nothing was deleted or rewritten after it was added.
- **Not run:** code was read but not executed. Install, build and runtime failures stated in the ADRs come from reading the code plus PyPI and Debian package lookups, not from running pip, Docker or the scripts.
- **Secret and sensitive-term scan:** the current tree and full history were scanned with a pre-tested scanner and returned 0 hits.

## Questions for the owner (judgement calls, not decided here)
1. **Which oversight engine is canonical?** `chapter-04/oversight_engine.py` (integer score, 7/12/18, `moderate`) and `oversight_decision_engine.py` (weighted 0–10, 2.5/4/6, `medium`) both define `OversightLevel` and route differently. Should one go, or should the two be named as two separate book examples?
2. **Fail-open on HITL timeout.** `hitl_production.py` auto-approves risk < 0.5 when no human answers, while the chapter 4 HITL agent never proceeds on timeout. Is the asymmetry intended?
3. **The kill switch cannot be reset after a halt.** `AdvancedKillSwitch.halt()` always sets `BLACK`, and `reset()` refuses `BLACK`. Appendix C's policy says `requires-manual-reset`. Should there be a security-review reset path?
4. **README and REPOSITORY_STRUCTURE vs reality.** The Quick Start, production, test and k8s instructions and the "278+ files" figure describe a tree that does not exist, and the badges point at a non-existent CI, Codecov and example.com. Should the docs be trimmed to the real layout, or are those folders coming?
5. **Docker and compose.** The image cannot build or run as committed (`libssl1.1`, uninstallable pins, a `CMD` module that does not exist), and compose references a missing `docker/` folder. Fix them, or label them as illustrative?
6. **Requirements.**
   - Python 3.8+ (README) vs 3.11 (Dockerfile, Appendix E, J.E.1).
   - `langchain` 0.1.0 vs Appendix E 0.2.0.
   - Uninstallable pins: `autogen==0.2.0`, `semantic-kernel==0.4.0`, `memcached`.
   - Missing `psutil`/`matplotlib`/`seaborn`/`plotly`.
   - How should the 25 open VulnOps PRs be treated, given that several are major-version jumps (`langchain` 1.4.6) that would break the current imports?
7. **Appendix E lab.** Should the lab (`src/`, `configs/`, `monitoring/`, Ollama/n8n compose, security tests) be committed as a runnable folder, or stay documentation-only?
8. **Repo `.py` vs Appendix J.** Which version is canonical where they differ? Should the roughly 13 J-only listings be extracted to chapter folders? The J index numbering, titles and line counts should probably be regenerated (for example, J.07.2 and J.C.4/J.C.5 are mislabelled).
9. **Licence scope.** Is MIT meant to cover the manuscript text in Appendices C, E and J and the cover image? `README.md` also links a missing `THIRD_PARTY_LICENSES.md`.
10. **Dashboard defaults.** Should `model_health_dashboard.py` default to `DEBUG` off or `127.0.0.1`? Should the seeded `model_health.db` stay in git? `ai_health_dashboard.py` renders a missing `dashboard.html`. Keep it or remove it?
11. **Contribution standards.** `CONTRIBUTING.md` requires Black, flake8, mypy, pre-commit, pytest, >80% coverage and maintainer approval, but none of this is configured. Add the tooling, or relax the guide?
12. **Known code defects** (left untouched, since this PR is docs-only). Should any of these be fixed?
    - `hitl_production.py`: calls the non-existent `export_approval_log`, and passes bare coroutines to `asyncio.wait`.
    - `hic_production.py`: `asyncio` is not imported, and the synchronous `validate` is awaited.
    - `production_oas.py`: `self = context.get('self')`.
    - `compliance_framework.py`: `KeyError` for `SOX`/`FISMA`.
    - `production_alert_triage.py`: undefined methods (both copies).
    - `agent_state_foundation.py`: runs `asyncio.run` at import time.
    - Two classes named `HOTLProductionMonitor`.
13. **Commit message.** `ae31f22` says "appendix c" but adds Appendix E. No action is needed unless you want a note in the changelog.
