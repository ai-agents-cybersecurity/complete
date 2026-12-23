class AgentMetricsCollector:
    def __init__(self):
        self.metrics_store = MetricsDatabase()
        self.performance_tracker = PerformanceTracker()

    def record_detection_event(self, agent_id, threat_detected, ground_truth, 
                             detection_time, confidence_score):
        """Record detection performance metrics"""
        metrics = {
            'agent_id': agent_id,
            'timestamp': datetime.now(),
            'detection_time_ms': detection_time,
            'confidence_score': confidence_score,
            'true_positive': threat_detected and ground_truth,
            'false_positive': threat_detected and not ground_truth,
            'false_negative': not threat_detected and ground_truth,
            'true_negative': not threat_detected and not ground_truth
        }

        self.metrics_store.insert('detection_metrics', metrics)

    def calculate_performance_summary(self, agent_id, time_period):
        """Generate performance summary for reporting"""
        raw_metrics = self.metrics_store.query_time_range(
            agent_id, time_period
        )

        total_events = len(raw_metrics)
        true_positives = sum(1 for m in raw_metrics if m['true_positive'])
        false_positives = sum(1 for m in raw_metrics if m['false_positive'])
        false_negatives = sum(1 for m in raw_metrics if m['false_negative'])

        precision = true_positives / (true_positives + false_positives) if (true_positives + false_positives) > 0 else 0
        recall = true_positives / (true_positives + false_negatives) if (true_positives + false_negatives) > 0 else 0
        f1_score = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0

        avg_detection_time = sum(m['detection_time_ms'] for m in raw_metrics) / total_events

        return {
            'agent_id': agent_id,
            'period': time_period,
            'total_events': total_events,
            'precision': precision,
            'recall': recall,
            'f1_score': f1_score,
            'avg_detection_time_ms': avg_detection_time,
            'false_positive_rate': false_positives / total_events
        }
