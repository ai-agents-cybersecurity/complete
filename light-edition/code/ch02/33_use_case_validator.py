class UseCaseValidator:
    def validate_use_case(self, proposed_use_case):
        required_elements = [
            'specific_problem_statement',
            'measurable_success_criteria', 
            'baseline_performance_metrics',
            'stakeholder_acceptance_criteria',
            'risk_tolerance_levels'
        ]

        return all(element in proposed_use_case for element in required_elements)
