class ExplainableAgent:
    def make_decision(self, inputs):
        # Make the decision
        decision = self.decision_engine.decide(inputs)

        # Generate explanation
        explanation = self.explanation_generator.explain(
            inputs=inputs,
            decision=decision,
            reasoning_chain=self.decision_engine.get_reasoning_chain(),
            confidence_factors=self.decision_engine.get_confidence_breakdown()
        )

        return {
            'decision': decision,
            'explanation': explanation,
            'confidence': self.calculate_confidence(decision),
            'alternative_options': self.get_alternative_decisions(inputs)
        }
