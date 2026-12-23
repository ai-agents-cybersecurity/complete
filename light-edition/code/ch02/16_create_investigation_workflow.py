# Example: LangGraph workflow for incident investigation
from langgraph.graph import StateGraph
from langgraph.checkpoint.sqlite import SqliteSaver

def create_investigation_workflow():
    workflow = StateGraph(InvestigationState)

    # Define investigation steps
    workflow.add_node("gather_evidence", gather_evidence_node)
    workflow.add_node("analyze_timeline", analyze_timeline_node)
    workflow.add_node("assess_impact", assess_impact_node)
    workflow.add_node("generate_report", generate_report_node)

    # Define conditional flows
    workflow.add_conditional_edges(
        "analyze_timeline",
        should_escalate,
        {"escalate": "assess_impact", "continue": "generate_report"}
    )

    return workflow.compile(checkpointer=SqliteSaver.from_conn_string(":memory:"))
