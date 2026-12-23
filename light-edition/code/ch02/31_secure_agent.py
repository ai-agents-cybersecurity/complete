class SecureAgent:
    def __init__(self):
        self.input_validator = InputValidator()
        self.output_sanitizer = OutputSanitizer()
        self.audit_logger = AuditLogger()

    def secure_execute(self, user_input, context):
        # Validate and sanitize inputs
        clean_input = self.input_validator.validate_and_clean(user_input)

        # Execute with audit trail
        with self.audit_logger.audit_context(
            action="agent_execution",
            user=context.get('user_id'),
            inputs=clean_input
        ):
            result = self.execute_action(clean_input, context)

            # Sanitize outputs
            clean_result = self.output_sanitizer.sanitize(result)

            return clean_result
