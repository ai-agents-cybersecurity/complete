import time
import threading
from collections import deque

class RealTimeMonitor:
    """Monitor logs in real-time with AI analysis"""

    def __init__(self, agent):
        self.agent = agent
        self.log_queue = deque(maxlen=1000)
        self.monitoring = False
        self.alert_threshold = 3  # Alert after 3 threats

    def simulate_log_stream(self):
        """Simulate incoming logs - replace with real log source"""
        log_templates = [
            "Login from IP: {ip}",
            "File accessed: {file}",
            "Process started: {process}",
            "Network connection to: {dest}",
            "Failed authentication from: {ip}",
            "Suspicious activity detected: {action}"
        ]

        while self.monitoring:
            # Generate random log
            template = random.choice(log_templates)
            log = template.format(
                ip=f"{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}",
                file=f"/path/file_{random.randint(1,100)}.txt",
                process=f"process_{random.randint(1,50)}",
                dest=f"server{random.randint(1,10)}.com",
                action=f"action_{random.randint(1,20)}"
            )

            self.log_queue.append(log)

            # Analyze log
            result = self.agent.analyze_log_entry(log)

            if "THREAT" in result:
                print(f"🚨 {datetime.now().strftime('%H:%M:%S')} - {result}")

                if len(self.agent.alerts) >= self.alert_threshold:
                    print("\n⚠️ ALERT THRESHOLD REACHED! Initiating response...")
                    self.initiate_response()

            time.sleep(2)  # Log every 2 seconds

    def initiate_response(self):
        """Automated response to threats"""
        print("""
        🛡️ AUTOMATED RESPONSE INITIATED:
        1. Isolating affected systems
        2. Blocking suspicious IPs
        3. Generating incident report
        4. Notifying security team
        """)
        self.agent.alerts = []  # Reset after response

    def start_monitoring(self):
        """Start real-time monitoring"""
        self.monitoring = True
        monitor_thread = threading.Thread(target=self.simulate_log_stream)
        monitor_thread.daemon = True
        monitor_thread.start()
        print("✅ Real-time monitoring started. Press Ctrl+C to stop.")

        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            self.monitoring = False
            print("\n🛑 Monitoring stopped.")

# Start real-time monitoring
monitor = RealTimeMonitor(agent)
# Uncomment to run: monitor.start_monitoring()
