from dataclasses import dataclass
from typing import Dict, List, Any, Optional
from enum import Enum
import matplotlib.pyplot as plt
import numpy as np

class CostCategory(Enum):
    INFRASTRUCTURE = "infrastructure"
    OPERATIONS = "operations"
    DEVELOPMENT = "development"
    COMPLIANCE = "compliance"
    TRAINING = "training"

class BenefitCategory(Enum):
    TIME_SAVINGS = "time_savings"
    ERROR_REDUCTION = "error_reduction"
    IMPROVED_RESPONSE = "improved_response_time"
    REDUCED_INCIDENTS = "reduced_incidents"
    ANALYST_PRODUCTIVITY = "analyst_productivity"

@dataclass
class CostModel:
    """Model for calculating costs at different scales"""
    base_infrastructure_cost_monthly: float = 5000  # Base infrastructure cost
    cost_per_agent_monthly: float = 150            # Per-agent operational cost
    development_cost_per_agent: float = 25000      # One-time development cost
    compliance_audit_cost_annual: float = 50000    # Annual compliance costs
    training_cost_per_person: float = 5000         # Training cost per person

    def calculate_monthly_cost(self, 
                             agent_count: int, 
                             team_size: int,
                             include_compliance: bool = True) -> Dict[str, float]:
        """Calculate total monthly cost for given scale"""

        # Infrastructure scales with agent count (non-linear due to efficiency gains)
        infrastructure_cost = self.base_infrastructure_cost_monthly * (1 + np.log(agent_count + 1) * 0.2)

        # Operational cost per agent
        operations_cost = agent_count * self.cost_per_agent_monthly
# ... [Code continues for 205 total lines]
