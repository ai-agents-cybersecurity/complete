from datetime import datetime, timedelta
import asyncio

class TimeBasedKillSwitch:
    """Kill switch that activates after a specified time period"""

    def __init__(self, timeout_minutes: int = 60):
        self.timeout_minutes = timeout_minutes
        self.activation_time = datetime.now()
        self.expired = False

    def is_expired(self) -> bool:
        """Check if the kill switch has expired"""
        if not self.expired:
            elapsed = datetime.now() - self.activation_time
            self.expired = elapsed > timedelta(minutes=self.timeout_minutes)
        return self.expired

    def reset(self):
        """Reset the kill switch timer"""
        self.activation_time = datetime.now()
        self.expired = False
        print(f"⏰ Kill switch reset: {self.timeout_minutes} minute timer started")

# Usage
kill_switch = TimeBasedKillSwitch(timeout_minutes=30)
if not kill_switch.is_expired():
    # Safe to proceed with automation
    pass
