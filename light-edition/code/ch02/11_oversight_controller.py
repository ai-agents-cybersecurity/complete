class OversightController:
    def determine_oversight_level(self, proposed_action):
        risk_factors = {
            'user_impact': self.assess_user_impact(proposed_action),
            'system_criticality': self.assess_system_criticality(proposed_action),
            'reversibility': self.assess_reversibility(proposed_action),
            'compliance_risk': self.assess_compliance_risk(proposed_action)
        }

        total_risk = sum(risk_factors.values())

        if total_risk < 0.3:
            return "HOTL"  # Proceed with monitoring
        elif total_risk < 0.7:
            return "HITL_DELAYED"  # Require approval within 15 minutes
        else:
            return "HITL_IMMEDIATE"  # Require immediate approval
