class ResourceManager:
    def __init__(self):
        self.resource_locks = defaultdict(asyncio.Lock)
        self.active_operations = {}

    async def acquire_resource(self, agent_id: str, resource_id: str, operation: str):
        async with self.resource_locks[resource_id]:
            # Check if resource is available for this operation
            if self.is_resource_available(resource_id, operation):
                self.active_operations[resource_id] = {
                    'agent_id': agent_id,
                    'operation': operation,
                    'timestamp': datetime.now()
                }
                return True
            else:
                return False
