# Example: Auto-scaling configuration
class AgentScalingManager:
    def __init__(self):
        self.min_agents = 2
        self.max_agents = 50
        self.scale_up_threshold = 0.8  # CPU utilization
        self.scale_down_threshold = 0.3

    async def monitor_and_scale(self):
        """Monitor agent performance and scale automatically"""
        current_load = await self.get_system_load()
        current_agents = await self.get_active_agent_count()

        if current_load > self.scale_up_threshold:
            if current_agents < self.max_agents:
                await self.deploy_additional_agent()

        elif current_load < self.scale_down_threshold:
            if current_agents > self.min_agents:
                await self.terminate_excess_agent()
