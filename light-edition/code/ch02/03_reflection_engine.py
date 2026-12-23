class ReflectionEngine:
    def process_outcome(self, action_taken, actual_result, analyst_feedback):
        """Learn from both successful and failed actions"""

        # Update success metrics
        if analyst_feedback.get('accurate', False):
            self.accuracy_tracker.record_success(action_taken)
        else:
            self.accuracy_tracker.record_failure(action_taken)

        # Adjust decision thresholds
        if actual_result.get('false_positive', False):
            self.tune_thresholds(action_taken, direction='decrease_sensitivity')
        elif actual_result.get('missed_threat', False):
            self.tune_thresholds(action_taken, direction='increase_sensitivity')

        # Document lessons learned
        self.knowledge_base.add_case_study({
            'scenario': action_taken,
            'outcome': actual_result,
            'lesson': analyst_feedback.get('improvement_suggestion'),
            'timestamp': datetime.now()
        })
