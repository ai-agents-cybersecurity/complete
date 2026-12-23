class ExplainableSecurityAgent:
    def detect_threat(self, event_data):
        # Make prediction
        threat_score = self.model.predict(event_data)

        # Generate explanation
        explanation = {
            'score': threat_score,
            'contributing_factors': self.get_shap_values(event_data),
            'similar_past_incidents': self.find_similar_cases(event_data),
            'recommended_actions': self.generate_response_plan(threat_score),
            'confidence_level': self.calculate_confidence(event_data),
            'evidence_chain': self.build_evidence_trail(event_data)
        }

        # Present to human analyst with full context
        return self.format_for_analyst(explanation)
