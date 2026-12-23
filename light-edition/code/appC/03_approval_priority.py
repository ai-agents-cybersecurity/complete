# hitl_production.py
import asyncio
import time
from typing import Dict, Optional, List, Tuple
from dataclasses import dataclass
from enum import Enum
import json
import uuid

class ApprovalPriority(Enum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

@dataclass
class ApprovalRequest:
    id: str
    agent_id: str
    action: Dict
    context: Dict
    risk_score: float
    priority: ApprovalPriority
    requested_at: float
    expires_at: float
    requires_mfa: bool = False
    minimum_approvers: int = 1

class HITLProductionGate:
    def __init__(self, sla_seconds: Dict[ApprovalPriority, int]):
        self.sla_seconds = sla_seconds
        self.pending_approvals: Dict[str, ApprovalRequest] = {}
        self.approval_metrics = {
            'total_requests': 0,
            'approved': 0,
            'denied': 0,
            'expired': 0,
            'avg_response_time': 0
        }

    async def request_approval(
        self, 
        action: Dict, 
        context: Dict,
        priority: ApprovalPriority = ApprovalPriority.MEDIUM
    ) -> Tuple[bool, Dict]:
        """
        Request human approval with full context
        Returns: (approved, decision_details)
        """
        request_id = str(uuid.uuid4())

        # Calculate risk score based on action characteristics
        risk_score = self._calculate_risk_score(action, context)

        # Determine approval requirements
        requires_mfa = risk_score > 0.7
        minimum_approvers = 2 if risk_score > 0.8 else 1

        # Create approval request
        request = ApprovalRequest(
            id=request_id,
            agent_id=context.get('agent_id', 'unknown'),
            action=action,
            context=context,
            risk_score=risk_score,
            priority=priority,
            requested_at=time.time(),
            expires_at=time.time() + self.sla_seconds[priority],
            requires_mfa=requires_mfa,
            minimum_approvers=minimum_approvers
        )

        self.pending_approvals[request_id] = request
        self.approval_metrics['total_requests'] += 1

        # Send to approval system with appropriate urgency
        approval_task = asyncio.create_task(
            self._route_approval_request(request)
        )

        # Wait for response or timeout
        try:
            response = await asyncio.wait_for(
                approval_task,
                timeout=self.sla_seconds[priority]
            )

            # Update metrics
            response_time = time.time() - request.requested_at
            self._update_metrics(response, response_time)

            # Audit log with complete trail
            await self._audit_decision(request, response)

            return response['approved'], response

        except asyncio.TimeoutError:
            self.approval_metrics['expired'] += 1

            # Handle timeout based on criticality
            if priority == ApprovalPriority.CRITICAL:
                # Critical actions default to deny on timeout
                return False, {
                    'approved': False,
                    'reason': 'Timeout - critical action denied by default',
                    'request_id': request_id
                }
            else:
                # Non-critical might proceed with additional monitoring
                return self._handle_timeout(request)

    async def _route_approval_request(self, request: ApprovalRequest) -> Dict:
        """Route request to appropriate approval channel"""

        # Determine routing based on priority and context
        if request.priority == ApprovalPriority.CRITICAL:
            channels = ['pagerduty', 'slack_critical', 'email_oncall']
        elif request.priority == ApprovalPriority.HIGH:
            channels = ['slack_security', 'teams_soc']
        else:
            channels = ['slack_general', 'approval_queue']

        # Format request for human consumption
        formatted_request = self._format_for_human(request)

        # Send to all channels in parallel
        tasks = [
            self._send_to_channel(channel, formatted_request)
            for channel in channels
        ]

        # Wait for first response
        done, pending = await asyncio.wait(
            tasks, 
            return_when=asyncio.FIRST_COMPLETED
        )

        # Cancel remaining tasks
        for task in pending:
            task.cancel()

        # Return first response
        return await list(done)[0]

    def _calculate_risk_score(self, action: Dict, context: Dict) -> float:
        """Calculate risk score based on multiple factors"""
        score = 0.0

        # Action type risk
        high_risk_actions = ['delete', 'shutdown', 'modify_config', 'escalate_privileges']
        if action.get('type') in high_risk_actions:
            score += 0.3

        # Scope risk
        affected_count = action.get('affected_resources', 0)
        if affected_count > 100:
            score += 0.3
        elif affected_count > 10:
            score += 0.2

        # Time risk (actions during off-hours)
        hour = time.localtime().tm_hour
        if hour < 6 or hour > 22:
            score += 0.2

        # Historical risk (new or unusual action)
        if context.get('first_time_action', False):
            score += 0.2

        # Anomaly score from ML models
        score += context.get('anomaly_score', 0) * 0.3

        return min(1.0, score)

    def _format_for_human(self, request: ApprovalRequest) -> Dict:
        """Format request for human readability"""
        return {
            'id': request.id,
            'title': f"Approval Required: {request.action.get('type', 'Unknown Action')}",
            'agent': request.agent_id,
            'description': request.action.get('description', 'No description provided'),
            'risk_level': self._risk_to_text(request.risk_score),
            'affected_resources': request.action.get('affected_resources', []),
            'justification': request.context.get('justification', 'Automated action'),
            'expires_in_seconds': int(request.expires_at - time.time()),
            'approve_link': f"https://approval.system/approve/{request.id}",
            'deny_link': f"https://approval.system/deny/{request.id}",
            'details_link': f"https://approval.system/details/{request.id}",
            'requires_mfa': request.requires_mfa,
            'minimum_approvers': request.minimum_approvers
        }

    def _risk_to_text(self, score: float) -> str:
        """Convert risk score to human-readable text"""
        if score < 0.3:
            return "LOW"
        elif score < 0.6:
            return "MEDIUM"
        elif score < 0.8:
            return "HIGH"
        else:
            return "CRITICAL"

    async def _audit_decision(self, request: ApprovalRequest, response: Dict):
        """Create immutable audit record"""
        audit_record = {
            'timestamp': time.time(),
            'request_id': request.id,
            'agent_id': request.agent_id,
            'action': request.action,
            'risk_score': request.risk_score,
            'decision': response.get('approved'),
            'approver': response.get('approver_id'),
            'reason': response.get('reason'),
            'response_time': response.get('response_time'),
            'mfa_verified': response.get('mfa_verified', False)
        }

        # Sign record for non-repudiation
        audit_record['signature'] = self._sign_record(audit_record)

        # Store in immutable audit log
        await self._store_audit_record(audit_record)

    def _update_metrics(self, response: Dict, response_time: float):
        """Update operational metrics"""
        if response['approved']:
            self.approval_metrics['approved'] += 1
        else:
            self.approval_metrics['denied'] += 1

        # Update rolling average response time
        total = self.approval_metrics['total_requests']
        avg = self.approval_metrics['avg_response_time']
        self.approval_metrics['avg_response_time'] = (
            (avg * (total - 1) + response_time) / total
        )

    def _handle_timeout(self, request: ApprovalRequest) -> Tuple[bool, Dict]:
        """Handle approval timeout with fallback logic"""
        # For non-critical actions, check if we can proceed safely
        if request.risk_score < 0.5:
            # Low risk - proceed with enhanced monitoring
            return True, {
                'approved': True,
                'reason': 'Timeout - low risk action auto-approved',
                'monitoring_level': 'enhanced',
                'request_id': request.id
            }
        else:
            # Medium/high risk - deny by default
            return False, {
                'approved': False,
                'reason': 'Timeout - action denied by default',
                'request_id': request.id
            }

    async def _send_to_channel(self, channel: str, request: Dict) -> Dict:
        """Send approval request to specific channel"""
        # Channel-specific implementation
        # This would integrate with Slack, Teams, PagerDuty, etc.
        await asyncio.sleep(0.1)  # Simulate network call
        return {
            'approved': True,
            'approver_id': 'human_operator_1',
            'reason': 'Action verified and approved',
            'response_time': time.time(),
            'channel': channel,
            'mfa_verified': True
        }

    def _sign_record(self, record: Dict) -> str:
        """Sign audit record for non-repudiation"""
        # Real implementation would use proper cryptographic signing
        import hashlib
        return hashlib.sha256(
            json.dumps(record, sort_keys=True).encode()
        ).hexdigest()

    async def _store_audit_record(self, record: Dict):
        """Store in immutable audit log"""
        # Real implementation would use append-only storage
        pass

    def get_metrics_summary(self) -> Dict:
        """Get operational metrics for monitoring"""
        approval_rate = (
            self.approval_metrics['approved'] / 
            max(1, self.approval_metrics['total_requests'])
        )

        return {
            **self.approval_metrics,
            'approval_rate': approval_rate,
            'pending_count': len(self.pending_approvals),
            'oldest_pending': min(
                [r.requested_at for r in self.pending_approvals.values()],
                default=None
            )
        }
