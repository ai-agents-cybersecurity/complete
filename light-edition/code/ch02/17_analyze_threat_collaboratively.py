# Example: AutoGen multi-agent threat analysis
from autogen import ConversableAgent, initiate_chats

# Define specialized agents
threat_analyst = ConversableAgent(
    name="threat_analyst",
    system_message="Analyze threat indicators and assess severity",
    llm_config={"config_list": config_list}
)

response_coordinator = ConversableAgent(
    name="response_coordinator", 
    system_message="Coordinate incident response actions",
    llm_config={"config_list": config_list}
)

# Orchestrate analysis conversation
def analyze_threat_collaboratively(threat_data):
    return initiate_chats([
        {"sender": threat_analyst, "recipient": response_coordinator, 
         "message": f"Analyze this threat data: {threat_data}"}
    ])
