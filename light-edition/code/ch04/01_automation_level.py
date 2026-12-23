from enum import Enum
from typing import Dict, Any, Optional
from dataclasses import dataclass
from datetime import datetime

class AutomationLevel(Enum):
    AUTOMATED = 1      # Full automation for routine tasks
    ASSISTED = 2       # AI recommendations with one-click approval  
    COLLABORATIVE = 3  # Human-AI partnership for complex decisions
    MANUAL = 4        # Full human control for critical situations

@dataclass
class SecurityDecision:
    threat_type: str
    risk_level: int  # 1-10 scale
    asset_criticality: int  # 1-10 scale
    business_impact: str
    confidence_score: float
    recommended_action: str
    automation_level: AutomationLevel
    approval_required: bool = False
    escalation_path: Optional[str] = None

class GraduatedAutonomyEngine:
    """
    Implements graduated autonomy for cybersecurity decisions
    using the air traffic control model
    """

    def __init__(self):
        self.decision_matrix = self._build_decision_matrix()
        self.circuit_breakers = self._initialize_circuit_breakers()
        self.kill_switches = self._initialize_kill_switches()

    def _build_decision_matrix(self) -> Dict[str, Dict[str, AutomationLevel]]:
        """
        Define automation levels based on risk and asset criticality
        Similar to air traffic control routing rules
        """
        return {
# ... [Code continues for 184 total lines]
