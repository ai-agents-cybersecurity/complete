from langchain.agents import Tool, AgentExecutor, create_react_agent
from langchain.llms import OpenAI
from langchain.prompts import PromptTemplate
import json
from datetime import datetime
import random

class SecurityAgent:
    """Your first AI security agent - ready in minutes"""

    def __init__(self):
        self.llm = OpenAI(temperature=0.7)
        self.alerts = []
        self.threat_level = "LOW"

    def analyze_log_entry(self, log_entry):
        """Analyze a single log entry for threats"""
        # Simulated threat detection - replace with real logic
        threat_keywords = ['failed login', 'unauthorized', 'malware', 'suspicious']

        threat_score = sum(1 for keyword in threat_keywords if keyword in log_entry.lower())

        if threat_score > 0:
            alert = {
                'timestamp': datetime.now().isoformat(),
                'log_entry': log_entry,
                'threat_score': threat_score,
                'severity': 'HIGH' if threat_score > 2 else 'MEDIUM'
            }
            self.alerts.append(alert)
            return f"⚠️ THREAT DETECTED: {alert['severity']} severity"
        return "✅ Log entry appears normal"

    def generate_report(self):
        """Generate executive summary of threats"""
        if not self.alerts:
            return "🛡️ No threats detected. Systems operating normally."

        report = f"""
# SECURITY REPORT - {datetime.now().strftime('%Y-%m-%d %H:%M')}

## Executive Summary
- Total Alerts: {len(self.alerts)}
- High Severity: {sum(1 for a in self.alerts if a['severity'] == 'HIGH')}
- Medium Severity: {sum(1 for a in self.alerts if a['severity'] == 'MEDIUM')}

## Recommended Actions:
1. Investigate high-severity alerts immediately
2. Review authentication logs for patterns
3. Update firewall rules based on threat sources

## Alert Details:
"""
        for alert in self.alerts[:5]:  # Show first 5
            report += f"\n- [{alert['severity']}] {alert['log_entry'][:100]}..."

        return report

# Initialize your agent
print("🚀 Initializing Security Agent...")
agent = SecurityAgent()

# Test with sample logs
test_logs = [
    "User admin logged in successfully from 192.168.1.1",
    "Failed login attempt for user root from 185.234.218.12",
    "Suspicious file detected: malware.exe in /tmp directory",
    "Database backup completed successfully",
    "Unauthorized access attempt to /admin panel from 45.142.182.99",
    "System update installed: security-patch-2024-001",
]

print("\n📊 Analyzing logs...")
for log in test_logs:
    result = agent.analyze_log_entry(log)
    print(f"  {result}: {log[:50]}...")

print("\n" + "="*60)
print(agent.generate_report())
