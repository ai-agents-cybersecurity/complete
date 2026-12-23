# multi_agent/coordination_lab.py
from langgraph import StateGraph, START, END
from typing import Dict, List, TypedDict
import asyncio

class SecurityState(TypedDict):
    """Shared state for multi-agent coordination"""
    threat_indicators: List[str]
    risk_score: float
    recommended_actions: List[str]
    consensus_reached: bool
    agent_votes: Dict[str, str]

class MultiAgentCoordinator:
    """Coordinate multiple security agents"""

    def __init__(self):
        self.graph = StateGraph(SecurityState)
        self.agents = {}
        self._setup_workflow()

    def _setup_workflow(self):
        """Define multi-agent workflow"""
        # Add agent nodes
        self.graph.add_node("detector", self.detection_agent)
        self.graph.add_node("analyzer", self.analysis_agent)
        self.graph.add_node("responder", self.response_agent)
        self.graph.add_node("validator", self.validation_agent)

        # Define edges with conditions
        self.graph.add_edge(START, "detector")
        self.graph.add_conditional_edges(
            "detector",
            self.should_analyze,
            {
                True: "analyzer",
                False: END
            }
        )
        self.graph.add_conditional_edges(
            "analyzer",
            self.should_respond,
            {
                True: "responder",
                False: "validator"
            }
        )
        self.graph.add_edge("responder", "validator")
        self.graph.add_edge("validator", END)

        # Compile workflow
        self.workflow = self.graph.compile()

    async def detection_agent(self, state: SecurityState) -> SecurityState:
        """Agent 1: Threat Detection"""
        # Simulate threat detection
        indicators = await self.detect_threats()

        state["threat_indicators"] = indicators
        state["agent_votes"]["detector"] = "investigate" if indicators else "ignore"

        return state

    async def analysis_agent(self, state: SecurityState) -> SecurityState:
        """Agent 2: Threat Analysis"""
        # Analyze detected threats
        risk_score = await self.analyze_risk(state["threat_indicators"])

        state["risk_score"] = risk_score
        state["agent_votes"]["analyzer"] = "respond" if risk_score > 0.7 else "monitor"

        return state

    async def response_agent(self, state: SecurityState) -> SecurityState:
        """Agent 3: Response Generation"""
        # Generate response actions
        actions = await self.generate_response(
            state["threat_indicators"],
            state["risk_score"]
        )

        state["recommended_actions"] = actions
        state["agent_votes"]["responder"] = "execute" if actions else "escalate"

        return state

    async def validation_agent(self, state: SecurityState) -> SecurityState:
        """Agent 4: Consensus Validation"""
        # Validate consensus among agents
        votes = state["agent_votes"].values()
        consensus = len(set(votes)) == 1

        state["consensus_reached"] = consensus
        state["agent_votes"]["validator"] = "approved" if consensus else "review"

        return state

    def should_analyze(self, state: SecurityState) -> bool:
        """Decide whether to proceed with analysis"""
        return len(state.get("threat_indicators", [])) > 0

    def should_respond(self, state: SecurityState) -> bool:
        """Decide whether to generate response"""
        return state.get("risk_score", 0) > 0.5

    async def detect_threats(self) -> List[str]:
        """Simulate threat detection"""
        await asyncio.sleep(0.1)  # Simulate processing
        return ["suspicious_login", "data_exfiltration_attempt"]

    async def analyze_risk(self, indicators: List[str]) -> float:
        """Simulate risk analysis"""
        await asyncio.sleep(0.1)  # Simulate processing
        risk_scores = {
            "suspicious_login": 0.6,
            "data_exfiltration_attempt": 0.9,
            "port_scan": 0.4
        }

        if not indicators:
            return 0.0

        return max(risk_scores.get(ind, 0.3) for ind in indicators)

    async def generate_response(self, indicators: List[str], risk: float) -> List[str]:
        """Simulate response generation"""
        await asyncio.sleep(0.1)  # Simulate processing

        if risk > 0.8:
            return ["isolate_host", "disable_account", "alert_soc"]
        elif risk > 0.5:
            return ["increase_monitoring", "notify_user"]
        else:
            return ["log_activity"]

    async def execute(self, initial_state: SecurityState) -> SecurityState:
        """Execute the multi-agent workflow"""
        result = await self.workflow.ainvoke(initial_state)
        return result

# Usage Example
async def test_coordination():
    coordinator = MultiAgentCoordinator()

    initial_state = SecurityState(
        threat_indicators=[],
        risk_score=0.0,
        recommended_actions=[],
        consensus_reached=False,
        agent_votes={}
    )

    final_state = await coordinator.execute(initial_state)

    print("Multi-Agent Coordination Results:")
    print(f"Threats Detected: {final_state['threat_indicators']}")
    print(f"Risk Score: {final_state['risk_score']}")
    print(f"Recommended Actions: {final_state['recommended_actions']}")
    print(f"Consensus Reached: {final_state['consensus_reached']}")
    print(f"Agent Votes: {final_state['agent_votes']}")

# Run the test
if __name__ == "__main__":
    asyncio.run(test_coordination())
