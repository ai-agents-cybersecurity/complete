class ContextualSensor:
    def build_threat_context(self, initial_alert):
        context = {
            'technical_indicators': self.gather_technical_evidence(initial_alert),
            'business_context': self.assess_business_impact(initial_alert),
            'historical_patterns': self.find_similar_incidents(initial_alert),
            'environmental_factors': self.check_environmental_conditions(),
            'threat_landscape': self.query_threat_intelligence()
        }

        # Correlate across dimensions
        return self.correlate_indicators(context)

    def assess_business_impact(self, alert):
        return {
            'affected_systems': self.identify_critical_systems(alert),
            'user_population': self.count_potentially_affected_users(alert),
            'business_hours': self.check_business_schedule(),
            'compliance_implications': self.assess_regulatory_impact(alert)
        }
