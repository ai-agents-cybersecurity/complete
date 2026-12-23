from langgraph import Graph, Condition
from nodes import scan, parse, validate, fix, reflect

g = Graph()
g.add_node("scan", scan)
g.add_node("parse", parse)
g.add_node("validate", validate)
g.add_node("fix", fix)
g.add_node("reflect", reflect)

g.add_edge("scan", "parse")
g.add_edge("parse", "validate")

# Only attempt fix if severity >= threshold and confidence high
def should_fix(ctx):
    return ctx["severity"] in ["High", "Critical"] and ctx["confidence"] >= 0.8

g.add_edge("validate", "fix", condition=Condition(should_fix))
g.add_edge("validate", "reflect", condition=Condition(lambda ctx: not should_fix(ctx)))
g.add_edge("fix", "reflect")

result = g.run(repo=".")
