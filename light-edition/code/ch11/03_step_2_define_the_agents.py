from langgraph import Graph
from my_agents import scan_agent, parse_agent, fix_agent

g = Graph()
g.add_node('scan', scan_agent)
g.add_node('parse', parse_agent)
g.add_node('fix', fix_agent)

g.add_edge('scan', 'parse')
g.add_edge('parse', 'fix')

# Run the workflow
findings, recommendations = g.run(repository_path='.')
