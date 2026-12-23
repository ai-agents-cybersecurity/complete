from langchain.schema import HumanMessage, SystemMessage

class SmartSecurityAgent(SecurityAgent):
    """Enhanced agent with AI-powered analysis"""

    def __init__(self):
        super().__init__()
        self.system_prompt = """You are an expert cybersecurity analyst. 
        Analyze log entries for security threats. Consider:
        - Authentication anomalies
        - Suspicious IP addresses
        - Potential malware indicators
        - Unusual system behavior

        Respond with: THREAT_LEVEL (HIGH/MEDIUM/LOW) and brief explanation."""

    def ai_analyze(self, log_entry):
        """Use AI to analyze log entries"""
        messages = [
            SystemMessage(content=self.system_prompt),
            HumanMessage(content=f"Analyze this log: {log_entry}")
        ]

        response = self.llm.predict_messages(messages)
        return response.content

    def smart_correlation(self, logs):
        """Find patterns across multiple logs"""
        correlation_prompt = f"""
        Analyze these logs for correlated threats or attack patterns:
        {json.dumps(logs, indent=2)}

        Identify:
        1. Attack patterns
        2. Targeted systems
        3. Threat actors
        4. Recommended mitigations
        """

        response = self.llm.predict(correlation_prompt)
        return response

# Test the smart agent
smart_agent = SmartSecurityAgent()

print("\n🧠 AI-Powered Analysis:")
for log in test_logs[:3]:
    analysis = smart_agent.ai_analyze(log)
    print(f"\nLog: {log}")
    print(f"AI Analysis: {analysis}")

print("\n🔍 Correlation Analysis:")
correlation = smart_agent.smart_correlation(test_logs)
print(correlation)
