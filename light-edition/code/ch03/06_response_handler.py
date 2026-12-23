# response_handler.py
import asyncio
from typing import Dict, Any

class ResponseHandler:
    """Handles agent responses and actions"""

    def __init__(self):
        self.blocked_ips = set()
        self.alerts = []

    async def execute_response(self, response: Dict[str, Any]) -> bool:
        """Execute the recommended response action"""
        action = response.get('action')

        if action == 'block':
            return await self.block_ip(response)
        elif action == 'alert':
            return await self.create_alert(response)
        elif action == 'allow':
            return True  # No action needed

        return False

    async def block_ip(self, response: Dict[str, Any]) -> bool:
        """Simulate IP blocking"""
        ip = response.get('source')
        duration = response.get('recommended_duration', 3600)

        print(f"🚫 BLOCKING IP: {ip} for {duration} seconds")
        print(f"   Reason: {response.get('reason')}")
        print(f"   Confidence: {response.get('confidence', 'N/A')}")

        self.blocked_ips.add(ip)

        # Schedule automatic unblock (in production, use proper job scheduling)
        asyncio.create_task(self.unblock_ip_after_delay(ip, duration))

        return True

    async def create_alert(self, response: Dict[str, Any]) -> bool:
        """Create security alert"""
        alert = {
            'timestamp': time.time(),
            'reason': response.get('reason'),
            'anomaly_score': response.get('anomaly_score'),
            'confidence': response.get('confidence')
        }

        self.alerts.append(alert)

        print(f"⚠️  SECURITY ALERT: {response.get('reason')}")
        print(f"   Anomaly Score: {response.get('anomaly_score', 'N/A')}")
        print(f"   Confidence: {response.get('confidence', 'N/A')}")

        return True

    async def unblock_ip_after_delay(self, ip: str, delay: int):
        """Automatically unblock IP after specified delay"""
        await asyncio.sleep(delay)
        if ip in self.blocked_ips:
            self.blocked_ips.remove(ip)
            print(f"✅ UNBLOCKED IP: {ip} (automatic expiration)")
