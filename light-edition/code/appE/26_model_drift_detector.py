# solutions/model_monitoring.py
from scipy import stats
import numpy as np

class ModelDriftDetector:
    def __init__(self, baseline_predictions):
        self.baseline = baseline_predictions
        self.drift_threshold = 0.05  # p-value threshold

    def detect_drift(self, recent_predictions):
        """Detect model drift using statistical tests"""
        # Kolmogorov-Smirnov test for distribution shift
        ks_statistic, p_value = stats.ks_2samp(
            self.baseline,
            recent_predictions
        )

        if p_value < self.drift_threshold:
            return {
                'drift_detected': True,
                'p_value': p_value,
                'recommendation': 'Retrain model with recent data'
            }

        return {
            'drift_detected': False,
            'p_value': p_value,
            'status': 'Model performance stable'
        }

    def calculate_psi(self, expected, actual, buckets=10):
        """Population Stability Index for drift detection"""
        def calculate_psi_value(expected_array, actual_array):
            psi_values = (expected_array - actual_array) * \
                        np.log(expected_array / actual_array)
            return np.sum(psi_values)

        # Create bins
        breakpoints = np.linspace(0, 1, buckets + 1)
        expected_percents = np.histogram(expected, breakpoints)[0] / len(expected)
        actual_percents = np.histogram(actual, breakpoints)[0] / len(actual)

        # Add small value to avoid division by zero
        expected_percents = expected_percents + 0.0001
        actual_percents = actual_percents + 0.0001

        psi = calculate_psi_value(expected_percents, actual_percents)

        if psi < 0.1:
            return "No significant drift"
        elif psi < 0.25:
            return "Moderate drift - monitor closely"
        else:
            return "Significant drift - immediate action required"
