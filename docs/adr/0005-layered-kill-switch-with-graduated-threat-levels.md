# 0005. Multi-layer kill switch with graduated threat levels and MFA-gated reset

**Status:** Accepted (retrospective, inferred 2026-12-11)

## Context
Appendix C calls the kill switch "your last line of defense, a critical safety mechanism that must never fail". Agents must be stoppable by people and must also stop themselves when their behaviour looks compromised.

## Decision
Two tiers of implementation:
- **Chapter 4 `ComprehensiveKillSwitch`**: four independent layers, all checked before each action. These are a global enable flag, a manual emergency stop, an error-rate threshold (>20%) and a time-based expiry (60 min).
- **Appendix C `AdvancedKillSwitch`**: config defaults follow the YAML policy in Appendix C (10 actions/min, 5 hosts, anomaly 0.85, confidence floor 0.70, cooldown 300 s). Checks run in order: halted, confidence floor, rate limit, host spread / lateral movement, kill-chain sequence match, composite anomaly risk.
  - Threat levels run `GREEN→YELLOW→ORANGE→RED→BLACK`. With `graduated_response`, a rate breach escalates one level and tightens the limit (×0.75, ×0.5, then 1/min) instead of halting.
  - `halt()` sets `BLACK`, writes a hashed forensic snapshot, and schedules broadcast, evidence-preservation, incident-response and threat-intel hooks (stubs).
  - `reset(authorized_by, mfa_token)` requires MFA, refuses when the level is `BLACK` ("requiring security review"), and otherwise resumes at `YELLOW` with trust 0.5.

## Consequences
### Positive
- Defence in depth. Any one layer stops the agent, and graduated throttling avoids hard stops for noisy but benign bursts.
- Halts keep context for forensics.
### Negative
- **Code contradicts policy.** `halt()` always sets `BLACK`, and `reset()` refuses `BLACK`, so a halted `AdvancedKillSwitch` can never be reset through the API. Appendix C's policy describes `requires-manual-reset: true`, which implies a reset path (Q3).
- Security controls are placeholders presented under production names:
  - `_verify_mfa` accepts any 6-digit string (the same check is in `hic_production.py`).
  - `_quantum_safe_sign` is an unkeyed SHA-256 (the J.C.1 comment says the real one "would use CRYSTALS-Dilithium").
  - `KillSwitchConfig.quantum_safe=True` by default.
- `_contains_sequence` matches a comma-joined substring, so a dangerous sequence only matches if it is strictly consecutive.
- `ComprehensiveKillSwitch.is_safe_to_proceed` uses the `tuple[bool, str]` annotation, which needs Python ≥3.9. That conflicts with the "Python 3.8+" claim (ADR 0007).

## Alternatives considered
- A single global on/off switch. This is the chapter 4 baseline that Appendix C explicitly goes beyond ("Modern implementations go beyond simple on/off switches").
- Automatic recovery after cooldown without human reset (inferred; the policy uses cooldowns only for throttling).

## Evidence
- `chapter-04/comprehensive_kill_switch.py`; `appendix-c/kill_switch_advanced.py` (`halt`, `reset`, `_check_rate_limit`, `_verify_mfa`, `_quantum_safe_sign`)
- `appendix-c/Appendix_C_Common_Controls_Reference.md` (`kill-switch-policy.yaml`, operational checklist, T+0…T+7d incident protocol); Appendix J J.C.1, J.04.4
