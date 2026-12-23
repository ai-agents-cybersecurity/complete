# EU AI Act Compliance Tracker
from datetime import datetime, timedelta
import json

class AIActComplianceTracker:
    def __init__(self):
        self.systems = {}
        self.compliance_requirements = {
            'risk_assessment': {'required': True, 'frequency': 'quarterly'},
            'bias_audit': {'required': True, 'frequency': 'monthly'},
            'human_oversight': {'required': True, 'frequency': 'continuous'},
            'transparency_docs': {'required': True, 'frequency': 'annual'},
            'technical_docs': {'required': True, 'frequency': 'on_change'},
            'record_keeping': {'required': True, 'frequency': 'continuous'}
        }

    def register_ai_system(self, system_id, risk_level, deployment_date):
        """Register a new AI system for compliance tracking"""
        self.systems[system_id] = {
            'risk_level': risk_level,
            'deployment_date': deployment_date,
            'compliance_status': {},
            'last_review': None,
            'overdue_items': []
        }

    def update_compliance_item(self, system_id, item, status, date_completed):
        """Update compliance status for a specific requirement"""
        if system_id in self.systems:
            self.systems[system_id]['compliance_status'][item] = {
                'status': status,
                'date_completed': date_completed,
                'next_due': self._calculate_next_due_date(item, date_completed)
            }

    def _calculate_next_due_date(self, item, completion_date):
        """Calculate when the next compliance check is due"""
        freq = self.compliance_requirements[item]['frequency']
        if freq == 'monthly':
            return completion_date + timedelta(days=30)
# ... [Code continues for 92 total lines]
