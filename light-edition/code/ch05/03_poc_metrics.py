from dataclasses import dataclass
from typing import Dict, List, Any
from enum import Enum

class POCMetrics(Enum):
    ACCURACY = "accuracy"
    RESPONSE_TIME = "response_time" 
    FALSE_POSITIVE_RATE = "false_positive_rate"
    THROUGHPUT = "throughput"
    AVAILABILITY = "availability"

@dataclass
class POCSuccessCriteria:
    """Define clear success criteria for POC phase"""
    minimum_accuracy: float = 0.85  # 85% accuracy
    maximum_response_time_ms: int = 5000  # 5 second max response
    maximum_false_positive_rate: float = 0.1  # 10% max false positives
    minimum_throughput_per_second: int = 10  # 10 events/second
    minimum_availability: float = 0.99  # 99% uptime

    def evaluate_poc(self, metrics: Dict[POCMetrics, float]) -> Dict[str, Any]:
        """Evaluate POC against success criteria"""
        results = {
            'passed': True,
            'detailed_results': {},
            'recommendations': []
        }

        # Check each criterion
        checks = [
            (POCMetrics.ACCURACY, metrics.get(POCMetrics.ACCURACY, 0), 
             self.minimum_accuracy, ">=", "Improve model training or feature engineering"),
            (POCMetrics.RESPONSE_TIME, metrics.get(POCMetrics.RESPONSE_TIME, float('inf')), 
             self.maximum_response_time_ms, "<=", "Optimize processing pipeline or add caching"),
            (POCMetrics.FALSE_POSITIVE_RATE, metrics.get(POCMetrics.FALSE_POSITIVE_RATE, 1.0), 
             self.maximum_false_positive_rate, "<=", "Tune detection thresholds or add contextual filters"),
            (POCMetrics.THROUGHPUT, metrics.get(POCMetrics.THROUGHPUT, 0), 
             self.minimum_throughput_per_second, ">=", "Implement async processing or horizontal scaling"),
            (POCMetrics.AVAILABILITY, metrics.get(POCMetrics.AVAILABILITY, 0), 
             self.minimum_availability, ">=", "Add health checks, monitoring, and failover mechanisms")
        ]

        for metric, actual, threshold, operator, recommendation in checks:
            if operator == ">=" and actual >= threshold:
                passed = True
            elif operator == "<=" and actual <= threshold:
                passed = True
            else:
                passed = False
                results['passed'] = False
                results['recommendations'].append(recommendation)

            results['detailed_results'][metric.value] = {
                'actual': actual,
                'threshold': threshold,
                'passed': passed,
                'operator': operator
            }

        return results

# POC Evaluation Example
poc_criteria = POCSuccessCriteria()
poc_metrics = {
    POCMetrics.ACCURACY: 0.87,
    POCMetrics.RESPONSE_TIME: 3500,  # 3.5 seconds
    POCMetrics.FALSE_POSITIVE_RATE: 0.12,  # 12% - too high
    POCMetrics.THROUGHPUT: 25,
    POCMetrics.AVAILABILITY: 0.995
}

evaluation = poc_criteria.evaluate_poc(poc_metrics)
print("POC Evaluation Results:")
print(f"Overall Passed: {evaluation['passed']}")
for metric, result in evaluation['detailed_results'].items():
    status = "✅" if result['passed'] else "❌"
    print(f"{status} {metric}: {result['actual']} {result['operator']} {result['threshold']}")

if evaluation['recommendations']:
    print("\nRecommendations:")
    for rec in evaluation['recommendations']:
        print(f"- {rec}")
