# Simplified version of the bank's AI triage system
class BankSOCAgent:
    def __init__(self):
        self.siem_connector = SIEMConnector()
        self.threat_intel = ThreatIntelligence()
        self.mitre_mapper = MITREMapper()

    def triage_alert(self, alert):
        # 1. SENSE: Gather contextual data
        context = self.gather_context(alert)

        # 2. PLAN: Generate investigation hypothesis  
        hypothesis = self.generate_hypothesis(alert, context)

        # 3. ACT: Create structured investigation plan
        plan = self.create_investigation_plan(hypothesis)

        # 4. REFLECT: Present to analyst with confidence score
        return {
            'summary': self.generate_summary(alert, context),
            'mitre_techniques': self.mitre_mapper.map(alert),
            'recommendations': plan,
            'confidence': self.calculate_confidence(alert, context),
            'evidence_trail': context
        }
