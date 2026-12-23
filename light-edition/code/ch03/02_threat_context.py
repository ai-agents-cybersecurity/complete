from dataclasses import dataclass
from typing import List, Dict, Optional
import asyncio

@dataclass
class ThreatContext:
    indicators: List[str]
    affected_assets: List[str]
    business_impact: str
    timeline: Dict[str, str]
    confidence_score: float

class DeliberativeSecurityAgent:
    def __init__(self):
        self.knowledge_base = ThreatIntelligence()
        self.asset_inventory = AssetManager()
        self.playbooks = PlaybookLibrary()

    async def analyze_incident(self, initial_alert):
        """Comprehensive threat analysis with planning"""
        # Phase 1: Gather intelligence
        threat_context = await self.build_threat_context(initial_alert)

        # Phase 2: Assess impact
        impact_analysis = await self.assess_business_impact(threat_context)

        # Phase 3: Generate response options
        response_plans = await self.generate_response_plans(
            threat_context, impact_analysis
        )

        # Phase 4: Optimize and recommend
        optimal_plan = self.select_optimal_response(response_plans)

        return {
            'threat_assessment': threat_context,
            'impact_analysis': impact_analysis,
            'recommended_plan': optimal_plan,
            'confidence': optimal_plan.confidence_score
        }

    async def build_threat_context(self, alert):
        """Gather comprehensive threat intelligence"""
        tasks = [
            self.knowledge_base.lookup_indicators(alert.indicators),
            self.asset_inventory.get_affected_systems(alert.targets),
            self.get_historical_context(alert.attack_pattern),
            self.analyze_attack_timeline(alert.events)
        ]

        intel, assets, history, timeline = await asyncio.gather(*tasks)

        return ThreatContext(
            indicators=intel.indicators,
            affected_assets=[asset.id for asset in assets],
            business_impact=self.calculate_business_impact(assets),
            timeline=timeline,
            confidence_score=intel.confidence * 0.4 + history.relevance * 0.6
        )

# Example: Sophisticated APT investigation
agent = DeliberativeSecurityAgent()
apt_alert = SecurityAlert(
    type='lateral_movement',
    indicators=['powershell_execution', 'credential_dumping', 'persistence'],
    affected_systems=['DC01', 'FILE-SRV-02', 'WS-ADMIN-15']
)

analysis = await agent.analyze_incident(apt_alert)
# Result: 15-30 second analysis with comprehensive response plan
