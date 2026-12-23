class ThresholdKillSwitch:
    """Kill switch that triggers based on error rates or other metrics"""

    def __init__(self):
        self.error_count = 0
        self.total_actions = 0
        self.max_error_rate = 0.1  # 10% maximum error rate
        self.max_consecutive_errors = 5
        self.consecutive_errors = 0
        self.triggered = False

    def record_action_result(self, success: bool):
        """Record the result of an automated action"""
        self.total_actions += 1

        if success:
            self.consecutive_errors = 0
        else:
            self.error_count += 1
            self.consecutive_errors += 1

            # Check thresholds
            current_error_rate = self.error_count / self.total_actions

            if (current_error_rate > self.max_error_rate or 
                self.consecutive_errors >= self.max_consecutive_errors):
                self.trigger()

    def trigger(self):
        """Trigger the kill switch"""
        self.triggered = True
        error_rate = self.error_count / max(self.total_actions, 1)
        print(f"🚨 KILL SWITCH TRIGGERED")
        print(f"   Error rate: {error_rate:.1%}")
        print(f"   Consecutive errors: {self.consecutive_errors}")
        print(f"   Total actions: {self.total_actions}")

    def is_triggered(self) -> bool:
        return self.triggered

    def reset(self):
        """Reset the kill switch (requires manual intervention)"""
        self.error_count = 0
        self.total_actions = 0
        self.consecutive_errors = 0
        self.triggered = False
        print("🔄 Kill switch manually reset")

# Usage example
threshold_switch = ThresholdKillSwitch()
for i in range(10):
    success = random.random() > 0.2  # 80% success rate
    threshold_switch.record_action_result(success)

    if threshold_switch.is_triggered():
        print("Automation halted due to high error rate")
        break
