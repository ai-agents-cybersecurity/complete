class ComprehensiveKillSwitch:
    """
    Multi-layered kill switch system combining all protection mechanisms
    """

    def __init__(self):
        self.time_switch = TimeBasedKillSwitch(timeout_minutes=60)
        self.threshold_switch = ThresholdKillSwitch()
        self.manual_switch = ManualKillSwitch()
        self.global_enabled = True

    def is_safe_to_proceed(self) -> tuple[bool, str]:
        """
        Check all kill switches to determine if automation should proceed
        Returns (is_safe, reason)
        """
        if not self.global_enabled:
            return False, "Global automation disabled"

        if not self.manual_switch.is_active():
            return False, f"Manual kill switch: {self.manual_switch.reason}"

        if self.threshold_switch.is_triggered():
            return False, "Error threshold exceeded"

        if self.time_switch.is_expired():
            return False, "Time-based kill switch expired"

        return True, "All systems nominal"

    def record_action_result(self, success: bool):
        """Record action result for threshold monitoring"""
        self.threshold_switch.record_action_result(success)

    def emergency_stop_all(self, reason: str, triggered_by: str):
        """Activate all kill switches for maximum safety"""
        self.manual_switch.emergency_stop(reason, triggered_by)
        self.global_enabled = False
        print("🚨 ALL KILL SWITCHES ACTIVATED - SYSTEM SHUTDOWN")

# ... [Code continues for 113 total lines]
