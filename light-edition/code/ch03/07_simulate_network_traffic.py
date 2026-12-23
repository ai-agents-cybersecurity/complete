# main.py
import asyncio
import random
import time
from agent_framework import ThreatDetectionAgent, SecurityEvent
from response_handler import ResponseHandler

async def simulate_network_traffic():
    """Simulate incoming network events for testing"""
    events = []

    # Normal traffic
    for i in range(20):
        events.append(SecurityEvent(
            timestamp=time.time(),
            event_type='connection',
            source=f'192.168.1.{random.randint(1, 50)}',
            target='web-server',
            data={'connection_count': random.randint(1, 10)},
        ))

    # Malicious traffic
    events.append(SecurityEvent(
        timestamp=time.time(),
        event_type='connection',
        source='203.0.113.0',  # Known bad IP
        target='web-server',
        data={'connection_count': 1},
    ))

    # Anomalous traffic
    events.append(SecurityEvent(
        timestamp=time.time(),
        event_type='connection',
        source='192.168.1.100',
        target='web-server',
        data={'connection_count': 1000},  # Unusually high
    ))

    return events

async def main():
    print("🚀 Starting Security Agent Demo")
    print("=" * 50)

    # Initialize agent and response handler
    agent = ThreatDetectionAgent()
    response_handler = ResponseHandler()

    # Simulate network traffic
    events = await simulate_network_traffic()

    print(f"Processing {len(events)} security events...")
    print()

    # Process each event
    for i, event in enumerate(events, 1):
        response = await agent.process_event(event)
        await response_handler.execute_response(response)

        # Add small delay for demo visualization
        await asyncio.sleep(0.1)

    print()
    print("=" * 50)
    print("📊 AGENT STATISTICS")
    stats = agent.get_stats()
    for key, value in stats.items():
        print(f"   {key}: {value}")

    print()
    print(f"🚫 Blocked IPs: {len(response_handler.blocked_ips)}")
    print(f"⚠️  Generated Alerts: {len(response_handler.alerts)}")

if __name__ == "__main__":
    asyncio.run(main())
