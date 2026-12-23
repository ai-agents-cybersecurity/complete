def calculate_comprehensive_roi(use_cases, organization_profile):
    """
    Comprehensive ROI calculation for AI agent deployment
    Includes direct savings, risk reduction, and opportunity costs
    """

    # Direct cost savings
    direct_savings = {
        'labor_reduction': 0,
        'tool_consolidation': 0,
        'incident_prevention': 0
    }

    # Calculate for each use case
    for use_case in use_cases:
        # Labor savings
        hours_saved = use_case['automation_rate'] * use_case['current_hours']
        direct_savings['labor_reduction'] += hours_saved * 150  # $150/hour

        # Tool consolidation
        if use_case['replaces_tools']:
            direct_savings['tool_consolidation'] += use_case['tool_costs']

        # Incident prevention
        incidents_prevented = (
            use_case['detection_improvement'] * 
            organization_profile['annual_incidents'] *
            use_case['prevention_rate']
        )
        direct_savings['incident_prevention'] += (
            incidents_prevented * 
            organization_profile['avg_incident_cost']
        )

    # Risk reduction value
    risk_reduction = calculate_risk_reduction(
        organization_profile['current_risk_score'],
        expected_improvement=0.40  # 40% risk reduction
    )

    # Opportunity value
    opportunity_value = {
        'faster_innovation': organization_profile['innovation_value'] * 0.20,
        'competitive_advantage': organization_profile['market_value'] * 0.05,
        'talent_retention': organization_profile['retention_value'] * 0.30
    }

    # Implementation costs
    implementation_costs = {
        'software_licenses': len(use_cases) * 50000,
        'infrastructure': len(use_cases) * 30000,
        'integration': len(use_cases) * 40000,
        'training': organization_profile['team_size'] * 5000,
        'consulting': len(use_cases) * 25000,
        'ongoing_operations': len(use_cases) * 20000  # Annual
    }

    # Calculate metrics
    total_annual_value = (
        sum(direct_savings.values()) +
        risk_reduction +
        sum(opportunity_value.values())
    )

    total_implementation = sum(implementation_costs.values())

    roi_percentage = (
        (total_annual_value - implementation_costs['ongoing_operations']) /
        total_implementation
    ) * 100

    payback_months = total_implementation / (total_annual_value / 12)

    return {
        'total_annual_value': total_annual_value,
        'implementation_cost': total_implementation,
        'roi_percentage': roi_percentage,
        'payback_months': payback_months,
        'direct_savings': direct_savings,
        'risk_value': risk_reduction,
        'opportunity_value': opportunity_value,
        'break_even_date': datetime.now() + timedelta(days=payback_months*30)
    }
