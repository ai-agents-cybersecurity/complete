# Example: CrewAI security investigation crew
from crewai import Agent, Task, Crew

# Define agent roles
investigator = Agent(
    role='Security Investigator',
    goal='Thoroughly investigate security incidents',
    backstory='Expert in digital forensics and threat analysis'
)

responder = Agent(
    role='Incident Responder', 
    goal='Execute appropriate containment actions',
    backstory='Experienced in rapid threat containment'
)

# Define collaborative tasks
investigation_task = Task(
    description='Investigate the security incident and determine scope',
    agent=investigator
)

response_task = Task(
    description='Execute containment based on investigation findings',
    agent=responder
)

# Create coordinated crew
security_crew = Crew(
    agents=[investigator, responder],
    tasks=[investigation_task, response_task],
    verbose=True
)
