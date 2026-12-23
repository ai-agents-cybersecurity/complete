class HealthcareZeroTrustAgent:
    def evaluate_access_request(self, user, device, resource):
        # Real-time risk assessment
        risk_score = 0

        # User behavior analysis
        user_risk = self.analyze_user_behavior(user)
        risk_score += user_risk * 0.4

        # Device trust evaluation  
        device_risk = self.evaluate_device_security(device)
        risk_score += device_risk * 0.3

        # Resource sensitivity assessment
        data_sensitivity = self.classify_resource(resource)
        risk_score += data_sensitivity * 0.3

        # Decision with human oversight for high-risk scenarios
        if risk_score > 0.7:  # High risk - require additional verification
            return self.request_human_approval(user, device, resource, risk_score)
        elif risk_score > 0.4:  # Medium risk - allow with additional monitoring
            return self.grant_conditional_access(user, device, resource)
        else:  # Low risk - allow with standard logging
            return self.grant_standard_access(user, device, resource)
