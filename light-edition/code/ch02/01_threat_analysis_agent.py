# Example: Simple planning logic for credential stuffing detection
class ThreatAnalysisAgent:
    def plan_response(self, suspicious_events):
        # Assess threat severity
        risk_score = self.calculate_risk(suspicious_events)

        # Consider business context
        if self.is_business_hours() and risk_score < 0.7:
            return "monitor_and_alert"
        elif self.involves_privileged_accounts(suspicious_events):
            return "immediate_containment"
        else:
            return "standard_response"

    def calculate_risk(self, events):
        # Combine multiple risk factors
        velocity_score = len(events) / self.time_window
        geo_anomaly_score = self.assess_geographic_anomalies(events)
        account_value_score = self.assess_account_criticality(events)

        return min(1.0, (velocity_score + geo_anomaly_score + account_value_score) / 3)
