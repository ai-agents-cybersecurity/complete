class GraduatedScalingStrategy:
    """Implement graduated scaling to avoid big bang failures"""

    def __init__(self):
        self.scaling_gates = [
            {'agents': 1, 'requirements': ['basic_monitoring', 'health_checks']},
            {'agents': 5, 'requirements': ['coordination_layer', 'shared_state']},
            {'agents': 15, 'requirements': ['load_balancing', 'auto_scaling']},
            {'agents': 50, 'requirements': ['multi_region', 'disaster_recovery']},
            {'agents': 100, 'requirements': ['advanced_analytics', 'predictive_scaling']}
        ]

    def validate_scaling_readiness(self, current_agents: int, target_agents: int) -> Dict[str, Any]:
        """Validate readiness for next scaling phase"""
        current_gate = self._find_current_gate(current_agents)
        target_gate = self._find_current_gate(target_agents)

        if target_gate['agents'] - current_gate['agents'] > 20:
            return {
                'approved': False,
                'reason': 'Scaling increment too large',
                'recommended_target': current_gate['agents'] + 15,
                'required_capabilities': target_gate['requirements']
            }

        return {
            'approved': True,
            'required_capabilities': target_gate['requirements'],
            'scaling_increment': target_gate['agents'] - current_gate['agents']
        }

    def _find_current_gate(self, agent_count: int) -> Dict[str, Any]:
        """Find appropriate scaling gate for agent count"""
        for gate in reversed(self.scaling_gates):
            if agent_count >= gate['agents']:
                return gate
        return self.scaling_gates[0]
