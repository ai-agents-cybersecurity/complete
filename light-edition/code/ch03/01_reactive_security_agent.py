class ReactiveSecurityAgent:
    def __init__(self):
        self.rules = self.load_security_rules()
        self.actions = {
            'block_ip': self.block_ip,
            'quarantine_file': self.quarantine_file,
            'alert_soc': self.alert_soc
        }

    def process_event(self, security_event):
        """Process events with sub-second response times"""
        for rule in self.rules:
            if rule.matches(security_event):
                confidence = rule.calculate_confidence(security_event)
                if confidence > rule.threshold:
                    return self.execute_action(rule.action, security_event)
        return None

    def block_ip(self, ip_address, duration=3600):
        """Block IP with automatic expiration"""
        block_rule = {
            'action': 'deny',
            'source': ip_address,
            'expires': time.time() + duration,
            'reason': 'automated_threat_response'
        }
        return self.firewall_api.add_rule(block_rule)

# Example usage for immediate threat response
agent = ReactiveSecurityAgent()
malicious_login = {
    'source_ip': '203.0.113.42',
    'failed_attempts': 50,
    'time_window': 60,  # seconds
    'pattern': 'credential_stuffing'
}

response = agent.process_event(malicious_login)
# Result: IP blocked within 100ms
