# 0002. Publish long manuscript listings as a generated Appendix J, alongside a partial set of runnable files

**Status:** Accepted (retrospective, inferred 2026-12-11)

## Context
The book cuts Python listings longer than about 90 lines short in the chapters. Readers still need the full code. Only some listings were extracted into runnable `.py` files in the August 2025 commit.

## Decision
Add `appendix-j/Appendix_J_Source_Code_Reference.md` (9,552 lines, commit `16dbd0b`, 2025-12-18). It is one Markdown file with 34 fenced Python blocks, each headed `## J.<chapter>.<n> - <title>` with `**Source**: <manuscript file>.md` and `**Lines**: N`. The appendix says it contains "the complete source code for all Python implementations that exceeded 90 lines in the main chapters". The Appendix C and Appendix E manuscripts were added the next day as Markdown too (commits `b100504`, `ae31f22`).

Structure shows the file was machine-extracted from the manuscript:
- Headings embed the original heading markup (`## J.B.1 - ## 3. Production Alert Triage Agent`, `## J.09.1 - # 9.6 ...`).
- Every closing fence is written as ```` ```text ````.
- Source filenames such as `Chapter_05_Scaling_AI_Agents_for_Enterprise_Security.md` are listed.

The extraction method itself is inferred (A-004).

## Consequences
### Positive
- All long listings are in the repo, including about 13 with no `.py` counterpart: Redis `AgentCoordinator` (J.05.2), EPSS integration (J.07.2), AI incident response (J.13.2), AutoGen brute-force agent (J.02.1), deployment validator and LangGraph coordination lab (J.E.1/E.2), digital twin and its ROI (J.06.1/06.2), UEBA baseline engine (J.08.1), red-team framework (J.15.1), agent framework (J.03.1), technology radar and career roadmap (J.14.1/14.2), plus the full hardening suite (J.16.1, 720 lines vs the 253-line `chapter-16/ai_agent_hardening.py`).
### Negative
- Two sources of truth. Where a `.py` exists, it is often a shortened or edited copy of the J listing. Examples: `chapter-04/graduated_autonomy_engine.py` initialises circuit breakers to `0.0` and kill switches to `{'global': False}`, while J.04.1 uses thresholds 0.05/0.8/0.7/10 and an `emergency_stop()` method. `chapter-16/ai_agent_hardening.py` stops after the control catalogue ("Additional controls ... would be defined below"). `appendix-c/oas_implementation.py` is a different `OASManager`, while J.C.5 (headed `# oas_implementation.py`) matches `appendix-c/production_oas.py`.
- The Appendix J index (lines 10–60) does not match the sections. It numbers entries `J.2.1`, `J.5.1`, … where the sections are `J.02.1`, `J.05.1`, …. It lists "J.7.1 EPSS Integration" and "J.7.2 Threat Intelligence API Integration", but J.07.1 is the predictive threat model and J.07.2 is EPSS. It lists "J.C.4 Operational Autonomy Specification", but J.C.4 is the HIC orchestrator and OAS is J.C.5. Its line counts differ from the `**Lines**` headers (for example J.16.1: index 813, header 720). J.B.1, J.03.1, J.04.3–J.04.6, J.06.2, J.10.1, J.13.2 and J.E.2 are not in the index at all.
- Code inside Markdown is not linted, tested or importable.
- The last commit message ("appendix c", `ae31f22`) does not describe its content (it adds Appendix E).

## Alternatives considered
- Extracting every listing to a `.py` file in the chapter folders, as was done for chapters 4, 5, 7, 9, 10, 13 and 16 (inferred).
- Linking to the book only, without the listings (inferred).

## Evidence
- `appendix-j/Appendix_J_Source_Code_Reference.md` (header lines 1–60; section headers listed in the read-coverage notes in `../assumptions.md`)
- Commits `16dbd0b` (2025-12-18 11:56 -0500), `b100504` (2025-12-19 13:20 -0500), `ae31f22` (2025-12-19 13:24 -0500)
- Line-level comparison of each J block with the repo `.py` files (method in `../assumptions.md` read-coverage notes)
