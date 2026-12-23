class AgentCoordinator:
    def __init__(self):
        self.shared_context = {}
        self.agent_states = {}
        self.coordination_lock = asyncio.Lock()

    async def update_shared_context(self, agent_id: str, context_update: Dict):
        async with self.coordination_lock:
            # Merge context updates safely
            self.shared_context.update(context_update)

            # Notify other agents of context changes
            await self.broadcast_context_update(agent_id, context_update)

    async def coordinate_response(self, initiating_agent: str, proposed_actions: List):
        # Check for conflicts with other active responses
        conflicts = self.detect_action_conflicts(proposed_actions)

        if conflicts:
            return await self.resolve_conflicts(conflicts, proposed_actions)
        else:
            return await self.approve_coordinated_actions(proposed_actions)
