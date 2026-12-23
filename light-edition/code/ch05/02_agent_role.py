import asyncio
import json
import redis
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, asdict
from enum import Enum
import uuid
from datetime import datetime, timedelta

class AgentRole(Enum):
    DETECTION = "detection"
    ANALYSIS = "analysis"
    RESPONSE = "response" 
    INTELLIGENCE = "intelligence"

@dataclass
class AgentRegistration:
    agent_id: str
    role: AgentRole
    capabilities: List[str]
    endpoint: str
    health_status: str
    last_heartbeat: datetime
    load_score: float  # 0.0 = idle, 1.0 = fully loaded

class AgentCoordinator:
    """Coordinates agents in the 10-100 agent range"""

    def __init__(self, redis_url: str = "redis://localhost"):
        self.redis = redis.Redis.from_url(redis_url)
        self.agents: Dict[str, AgentRegistration] = {}
        self.shared_state = {}
        self.coordination_tasks = []
        self.heartbeat_timeout = 60  # seconds

    async def start_coordination(self):
        """Start coordination services"""
        print("🎯 Starting agent coordination layer")

        # Start background coordination tasks
# ... [Code continues for 306 total lines]
