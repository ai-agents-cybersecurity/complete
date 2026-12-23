from enum import Enum
from typing import Dict, Tuple
import numpy as np

class OversightLevel(Enum):
    AUTOMATED = "automated"        # No human involvement
    HOTL = "human_on_the_loop"    # Human monitoring
    HITL = "human_in_the_loop"    # Human approval required
    MANUAL = "manual_only"        # Human-only decision

class RiskFactors:
    """Define risk factors for oversight decisions"""

    ASSET_CRITICALITY = {
        'low': 1,      # Development systems
        'medium': 3,   # Staging systems  
        'high': 5,     # Production systems
        'critical': 7  # Life-safety systems
    }

    BUSINESS_IMPACT = {
        'minimal': 1,   # < $10K impact
        'low': 2,       # $10K - $100K
        'medium': 4,    # $100K - $1M  
        'high': 6,      # $1M - $10M
        'critical': 8   # > $10M impact
    }

    REVERSIBILITY = {
        'fully_reversible': 1,    # Can be undone automatically
        'reversible': 2,          # Can be undone manually
        'partially_reversible': 4, # Some effects permanent
        'irreversible': 6         # Cannot be undone
    }

    CONFIDENCE_SCORE = {
        'very_high': 1,  # > 95% confidence
        'high': 2,       # 85-95% confidence
        'medium': 4,     # 70-85% confidence
        'low': 6,        # 50-70% confidence
# ... [Code continues for 206 total lines]
