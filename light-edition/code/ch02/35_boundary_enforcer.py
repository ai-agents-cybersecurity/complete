class BoundaryEnforcer:
    def __init__(self, agent_scope):
        self.allowed_actions = agent_scope['allowed_actions']
        self.resource_limits = agent_scope['resource_limits']
        self.escalation_triggers = agent_scope['escalation_triggers']

    def validate_action(self, proposed_action):
        if proposed_action['type'] not in self.allowed_actions:
            return self.escalate_to_human(
                f"Action {proposed_action['type']} outside agent scope"
            )

        if self.exceeds_resource_limits(proposed_action):
            return self.apply_circuit_breaker("Resource limit exceeded")

        return "approved"
