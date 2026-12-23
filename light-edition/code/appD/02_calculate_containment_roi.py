def calculate_containment_roi(metrics):
    """
    Calculate ROI for automated containment implementation
    Based on real enterprise data
    """

    # Cost factors
    avg_incident_cost = 4_350_000  # IBM Cost of Data Breach 2024
    incidents_per_year = metrics['annual_incidents']
    containment_improvement = 0.70  # 70% MTTR reduction

    # Time savings
    analyst_hours_saved = (
        metrics['manual_containment_hours'] * 
        containment_improvement * 
        incidents_per_year
    )

    # Damage reduction from faster containment
    damage_prevented = (
        avg_incident_cost * 
        0.40 *  # 40% of damage occurs post-detection
        containment_improvement *
        (incidents_per_year * 0.15)  # 15% would spread without containment
    )

    # Implementation costs
    implementation_cost = {
        'software_licenses': 150_000,
        'integration_effort': 200_000,
        'training': 50_000,
        'maintenance_annual': 80_000
    }

    annual_savings = (
        (analyst_hours_saved * 150) +  # $150/hour fully loaded cost
        damage_prevented
    )

    roi_months = (
        sum(implementation_cost.values()) / 
        (annual_savings / 12)
    )

    return {
        'annual_savings': annual_savings,
        'roi_months': roi_months,
        'break_even_date': datetime.now() + timedelta(days=roi_months*30)
    }
