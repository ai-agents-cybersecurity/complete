import opentelemetry
from opentelemetry import trace, metrics

class ProductionAgent:
    def __init__(self):
        self.tracer = trace.get_tracer(__name__)
        self.meter = metrics.get_meter(__name__)
        self.response_time_histogram = self.meter.create_histogram(
            name="agent_response_time_seconds",
            description="Agent response time in seconds"
        )
        self.error_counter = self.meter.create_counter(
            name="agent_errors_total", 
            description="Total number of agent errors"
        )

    def execute_with_observability(self, action):
        with self.tracer.start_as_current_span("agent_action") as span:
            start_time = time.time()

            try:
                span.set_attribute("agent.action", action['type'])
                span.set_attribute("agent.risk_level", action['risk_level'])

                result = self.execute_action(action)

                span.set_attribute("agent.result", "success")
                return result

            except Exception as e:
                self.error_counter.add(1, {"error_type": type(e).__name__})
                span.set_attribute("agent.result", "error")
                span.set_attribute("agent.error", str(e))
                raise

            finally:
                response_time = time.time() - start_time
                self.response_time_histogram.record(response_time)
