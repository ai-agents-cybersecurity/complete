# agents/local_llm_agent.py
from langchain_community.llms import Ollama
from langchain.agents import AgentExecutor, create_react_agent
from langchain.tools import Tool

class LocalSecurityAgent:
    def __init__(self, model="llama3.2"):
        self.llm = Ollama(
            model=model,
            base_url="http://localhost:11434",
            temperature=0.1  # Low temperature for consistency
        )
        self.tools = self._setup_tools()
        self.agent = self._create_agent()

    def _setup_tools(self):
        return [
            Tool(
                name="AnalyzeThreat",
                func=self.analyze_threat,
                description="Analyze security threat indicators"
            ),
            Tool(
                name="GenerateResponse",
                func=self.generate_response,
                description="Generate incident response plan"
            )
        ]

    def _create_agent(self):
        prompt = """You are a security analyst AI agent.
        Use the following tools to help with security tasks:
        {tools}

        Current task: {input}
        {agent_scratchpad}
        """

        agent = create_react_agent(
            llm=self.llm,
            tools=self.tools,
            prompt=prompt
        )

        return AgentExecutor(
            agent=agent,
            tools=self.tools,
            verbose=True,
            handle_parsing_errors=True
        )

    def analyze_threat(self, threat_data: str) -> str:
        # Your threat analysis logic
        return f"Analyzed: {threat_data}"

    def generate_response(self, incident: str) -> str:
        # Your response generation logic
        return f"Response plan for: {incident}"

# Usage
agent = LocalSecurityAgent()
result = agent.agent.invoke({
    "input": "Analyze suspicious login attempts from IP 192.168.1.100"
})
print(result)
