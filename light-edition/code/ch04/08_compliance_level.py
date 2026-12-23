from dataclasses import dataclass
from enum import Enum
from typing import List, Optional
import json
import hashlib
from datetime import datetime

class ComplianceLevel(Enum):
    HIPAA = "hipaa"
    PCI_DSS = "pci_dss" 
    SOX = "sox"
    GDPR = "gdpr"
    FISMA = "fisma"

@dataclass
class ComplianceRequirement:
    level: ComplianceLevel
    explanation_required: bool
    human_oversight_required: bool
    audit_trail_required: bool
    data_retention_days: int
    notification_required: bool

class ComplianceFramework:
    """Framework for ensuring automated decisions meet compliance requirements"""

    def __init__(self):
        self.requirements = {
            ComplianceLevel.HIPAA: ComplianceRequirement(
                level=ComplianceLevel.HIPAA,
                explanation_required=True,
                human_oversight_required=True,
                audit_trail_required=True,
                data_retention_days=2555,  # 7 years
                notification_required=True
            ),
            ComplianceLevel.PCI_DSS: ComplianceRequirement(
                level=ComplianceLevel.PCI_DSS,
                explanation_required=True,
                human_oversight_required=False,
# ... [Code continues for 151 total lines]
