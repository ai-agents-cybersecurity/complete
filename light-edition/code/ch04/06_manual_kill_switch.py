class ManualKillSwitch:
    """Manual kill switch for emergency situations"""

    def __init__(self):
        self.active = True
        self.reason = None
        self.triggered_by = None
        self.triggered_at = None

    def emergency_stop(self, reason: str, triggered_by: str):
        """Emergency stop - immediately halt all automation"""
        self.active = False
        self.reason = reason
        self.triggered_by = triggered_by
        self.triggered_at = datetime.now()

        print("🛑 EMERGENCY STOP ACTIVATED")
        print(f"   Reason: {reason}")
        print(f"   Triggered by: {triggered_by}")
        print(f"   Time: {self.triggered_at}")

        # In production, this would:
        # 1. Send emergency alerts
        # 2. Log to security systems  
        # 3. Notify all operators
        # 4. Halt all active agents

    def is_active(self) -> bool:
        return self.active

    def manual_reset(self, reset_by: str, reason: str):
        """Manual reset after emergency stop"""
        self.active = True
        print(f"✅ System reactivated by {reset_by}: {reason}")

# Critical system protection
manual_switch = ManualKillSwitch()

# Emergency situation
manual_switch.emergency_stop(
    reason="Suspected security agent compromise",
    triggered_by="SOC Manager"
)

# Later, after investigation
if not manual_switch.is_active():
    manual_switch.manual_reset(
        reset_by="CISO", 
        reason="Threat contained, systems verified clean"
    )
