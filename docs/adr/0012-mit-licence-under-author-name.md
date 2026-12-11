# 0012. License the companion code under MIT, copyright held by the author personally

**Status:** Accepted (retrospective, inferred 2026-12-11)

## Context
Book companion code is meant to be copied into readers' own tooling.

## Decision
`LICENSE` is the standard MIT text. GitHub created the repository with copyright "2025 ai-agents-cybersecurity" (the organisation, commit `4d58fb6`). The author's first content commit changed it to "Copyright (c) 2025 Nicolas Cravino" (`1e46129`). `README.md` states "This project is licensed under the MIT License" and lists third-party licences (SHAP, LangChain: MIT).

## Consequences
### Positive
- Permissive reuse, including commercial use, which suits readers building security tooling.
- Copyright sits clearly with the author rather than with the GitHub organisation.
### Negative
- `README.md` links a `THIRD_PARTY_LICENSES.md` that does not exist.
- The book manuscripts (Appendices C, E and J) are covered by the same MIT licence because they live in the repo. Whether the author intends manuscript text, as opposed to code, to be MIT-licensed is not stated (Q9).
- `bookcover.png` likewise has no separate licence notice.

## Alternatives considered
- Not stated. (inferred) Apache-2.0 or a split code/content licence (for example MIT for code and CC BY-NC for text).

## Evidence
- `LICENSE`; `git show 1e46129 -- LICENSE`; `README.md` "License" / "Third-Party Licenses"
