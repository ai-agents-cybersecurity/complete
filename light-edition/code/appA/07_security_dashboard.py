import matplotlib.pyplot as plt
from IPython.display import clear_output
import numpy as np

class SecurityDashboard:
    """Visual dashboard for security metrics"""

    def __init__(self, agent):
        self.agent = agent
        self.threat_history = []

    def update_dashboard(self):
        """Create real-time dashboard"""
        clear_output(wait=True)

        fig, ((ax1, ax2), (ax3, ax4)) = plt.subplots(2, 2, figsize=(12, 8))

        # Threat Level Gauge
        threat_levels = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
        current_level = len(self.agent.alerts) // 2
        current_level = min(current_level, 3)

        ax1.barh(threat_levels, [1 if i == current_level else 0.3 for i in range(4)],
                color=['green', 'yellow', 'orange', 'red'])
        ax1.set_title('Current Threat Level')
        ax1.set_xlim(0, 1)

        # Alert Timeline
        if self.agent.alerts:
            times = range(len(self.agent.alerts))
            severities = [2 if a['severity'] == 'HIGH' else 1 for a in self.agent.alerts]
            ax2.plot(times, severities, 'ro-')
            ax2.set_title('Alert Timeline')
            ax2.set_ylabel('Severity')
            ax2.set_ylim(0, 3)
        else:
            ax2.text(0.5, 0.5, 'No Alerts', ha='center', va='center')
            ax2.set_title('Alert Timeline')

        # Alert Distribution
        high_count = sum(1 for a in self.agent.alerts if a['severity'] == 'HIGH')
        medium_count = len(self.agent.alerts) - high_count

        if self.agent.alerts:
            ax3.pie([high_count, medium_count], labels=['HIGH', 'MEDIUM'],
                   colors=['red', 'orange'], autopct='%1.0f%%')
        else:
            ax3.pie([1], labels=['No Alerts'], colors=['green'])
        ax3.set_title('Alert Distribution')

        # Response Metrics
        metrics = {
            'Alerts Analyzed': len(self.agent.alerts),
            'Threats Blocked': max(0, len(self.agent.alerts) - 2),
            'Systems Protected': 10,
            'Uptime': '99.9%'
        }

        ax4.axis('off')
        ax4.text(0.1, 0.8, 'Security Metrics', fontsize=14, fontweight='bold')
        for i, (metric, value) in enumerate(metrics.items()):
            ax4.text(0.1, 0.6 - i*0.15, f'{metric}: {value}', fontsize=11)

        plt.tight_layout()
        plt.show()

        return fig

# Create and display dashboard
dashboard = SecurityDashboard(agent)
dashboard.update_dashboard()
