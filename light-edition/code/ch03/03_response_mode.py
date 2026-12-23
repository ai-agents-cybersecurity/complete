from enum import Enum
from typing import Union

class ResponseMode(Enum):
    REACTIVE = "reactive"
    DELIBERATIVE = "deliberative"
    ESCALATED = "escalated"

class HybridSecurityAgent:
    def __init__(self):
        self.reactive_engine = ReactiveSecurityAgent()
        self.deliberative_engine = DeliberativeSecurityAgent()
        self.escalation_thresholds = self.load_escalation_rules()

    async def process_security_event(self, event):
        """Intelligent mode selection based on event characteristics"""
        mode = self.determine_response_mode(event)

        if mode == ResponseMode.REACTIVE:
            # Fast path: immediate response for known threats
            return self.reactive_engine.process_event(event)

        elif mode == ResponseMode.DELIBERATIVE:
            # Slow path: comprehensive analysis for complex threats
            return await self.deliberative_engine.analyze_incident(event)

        else:  # ESCALATED
            # Human-in-the-loop for high-risk situations
            return await self.escalate_to_human(event)

    def determine_response_mode(self, event):
        """Smart mode selection based on event characteristics"""
        risk_score = self.calculate_risk_score(event)
        complexity_score = self.calculate_complexity_score(event)

        # High-risk events always escalate to humans
        if risk_score > 0.9:
            return ResponseMode.ESCALATED

        # Complex events need deliberative analysis
        if complexity_score > 0.7:
            return ResponseMode.DELIBERATIVE

        # Simple, known threats use reactive responses
        return ResponseMode.REACTIVE

    def calculate_risk_score(self, event):
        """Risk assessment algorithm"""
        factors = {
            'asset_criticality': self.get_asset_criticality(event.targets),
            'threat_severity': self.get_threat_severity(event.type),
            'potential_impact': self.estimate_business_impact(event),
            'confidence': event.confidence_score
        }

        # Weighted risk calculation
        weights = {'asset_criticality': 0.3, 'threat_severity': 0.3, 
                  'potential_impact': 0.3, 'confidence': 0.1}

        return sum(factors[k] * weights[k] for k in factors)

# Example: Dynamic response to varying threat types
hybrid_agent = HybridSecurityAgent()

# Simple brute force attack - reactive mode
brute_force = SecurityEvent(
    type='brute_force',
    source_ip='198.51.100.10',
    target='web-server-01',
    confidence=0.95
)
response1 = await hybrid_agent.process_security_event(brute_force)
# Result: Immediate IP block (reactive mode)

# Complex APT activity - deliberative mode
apt_activity = SecurityEvent(
    type='apt_campaign',
    indicators=['multiple_ttp', 'zero_day_exploit', 'data_exfiltration'],
    targets=['domain_controller', 'database_server'],
    confidence=0.85
)
response2 = await hybrid_agent.process_security_event(apt_activity)
# Result: Comprehensive analysis and strategic response plan

# Critical infrastructure attack - escalated mode
critical_attack = SecurityEvent(
    type='infrastructure_attack',
    targets=['power_grid_controller'],
    potential_casualties=True,
    confidence=0.92
)
response3 = await hybrid_agent.process_security_event(critical_attack)
# Result: Immediate human escalation with prepared analysis
