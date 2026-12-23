class SafetyGuard:
    def __init__(self, kv_store):
        self.kv = kv_store  # e.g., Redis
    def kill_switch_on(self, agent_id): return self.kv.get(f"kill:{agent_id}") == "1"
    def circuit_open(self, tool): return self.kv.get(f"circuit:{tool}") == "open"

def execute_tool(agent_id, tool_name, args):
    guard = SafetyGuard(kv_store)
    if guard.kill_switch_on(agent_id):
        raise RuntimeError("Agent paused by operator")
    if guard.circuit_open(tool_name):
        return {"status":"blocked", "reason":"circuit_open"}
    return tools[tool_name](**args)
