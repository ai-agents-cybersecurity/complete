# 0014. Explain security ML decisions with both SHAP and LIME, and pick the best model by ROC-AUC

**Status:** Accepted (retrospective, inferred 2026-12-11)

## Context
Analysts and regulators need to know why a model flagged something (ADR 0013). The book's predictive chapters use classical tabular ML.

## Decision
- `chapter-09/security_ai_explainer.py`:
  - Trains random forest, gradient boosting and logistic regression on synthetic malware features.
  - Explains with SHAP (`TreeExplainer` for tree models, `LinearExplainer` for linear ones) and LIME (`LimeTabularExplainer`) side by side.
  - Turns the explanations into stakeholder-specific narratives (`TrustThroughTransparencyFramework`).
- `chapter-07/predictive_threat_model.py` trains random forest, gradient boosting and XGBoost (200 estimators each, `random_state=42`), keeps the model with the highest ROC-AUC on the held-out split, and persists it with `joblib`. EPSS-based prioritisation is only in Appendix J (J.07.2).

## Consequences
### Positive
- Global (SHAP) and local surrogate (LIME) views can be compared. Fixed seeds make the demos repeatable.
### Negative
- A single AUC on one split is a thin selection criterion for security data with heavy class imbalance (inferred).
- Synthetic features mean the explanations show the method, not real malware signal.
- `shap`/`lime` are pinned to 2023 versions (ADR 0007).

## Alternatives considered
- Only one explainer; inherently interpretable models only (inferred).

## Evidence
- `chapter-09/security_ai_explainer.py`, `chapter-07/predictive_threat_model.py`; Appendix J J.07.1, J.07.2, J.09.1
