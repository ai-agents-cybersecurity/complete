def innate_immune_response(input_text: str) -> Tuple[bool, str]:
    """Rule-based detection of known attack patterns"""
    # Pattern matching for known attack signatures
    attack_patterns = load_attack_signatures()
    for pattern in attack_patterns:
        if pattern.matches(input_text):
            return False, f"Blocked: {pattern.attack_type}"
    return True, "Clean"
