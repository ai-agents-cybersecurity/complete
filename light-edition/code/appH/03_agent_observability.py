# Example: Comprehensive observability
class AgentObservability:
    def __init__(self):
        self.metrics = PrometheusClient()
        self.traces = JaegerTracer()
        self.logs = StructuredLogger()
        self.events = EventStream()

    def record_decision(self, decision):
        # Metrics
        self.metrics.increment('decisions_total')
        self.metrics.observe('decision_latency', decision.duration)

        # Distributed tracing
        with self.traces.span('agent_decision'):
            self.traces.tag('confidence', decision.confidence)
            self.traces.tag('risk_level', decision.risk)

        # Structured logging
        self.logs.info('decision_made', 
                      decision_id=decision.id,
                      action=decision.action,
                      factors=decision.factors)

        # Event streaming
        self.events.publish('agent.decision', decision)
