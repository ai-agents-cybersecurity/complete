def immune_memory_update(attack_details: Dict):
    """Learn from attacks to improve future detection"""
    # Update attack pattern database
    pattern_database.add_new_pattern(attack_details)
    # Retrain adaptive models with new data
    ml_models.update_with_new_samples(attack_details)
