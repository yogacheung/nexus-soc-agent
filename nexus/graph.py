"""
LangGraph graph builder and runner for the SOC pipeline.
"""

import logging
from typing import Dict, Any

from langgraph.graph import StateGraph, END # type: ignore

from .state import SOCState
from .agents.detector import DetectorAgent
from .agents.analyst import AnalystAgent
from .agents.human_gate import HumanGateAgent
from .agents.responder import ResponderAgent

logger = logging.getLogger(__name__)


def build_soc_graph() -> StateGraph:
    """Build the LangGraph pipeline."""
    graph = StateGraph(SOCState)

    # Initialize agents
    detector = DetectorAgent()
    analyst = AnalystAgent()
    human_gate = HumanGateAgent()
    responder = ResponderAgent()

    # Define nodes
    graph.add_node("detect", detector.process)
    graph.add_node("analyze", analyst.process)
    graph.add_node("human_gate", human_gate.process)
    graph.add_node("respond", responder.process)
    
    # A simple dummy node for reporting/closing
    def report(state: SOCState) -> SOCState:
        logger.info(f"Report node: Incident {state['alert_id']} finished with status {state['status']}")
        return state
    graph.add_node("report", report)

    # Define routing logic
    def route_after_analysis(state: SOCState) -> str:
        if state.get("severity") in ["HIGH", "CRITICAL"]:
            return "human_gate"
        return "respond"
        
    def route_after_gate(state: SOCState) -> str:
        if state.get("human_approved"):
            return "respond"
        if state.get("status") == "PENDING_APPROVAL":
            # Interrupt the graph (LangGraph supports explicit interrupts, 
            # but for simplicity we just route to END and let API handle resumption)
            return END
        return END

    # Define edges
    graph.set_entry_point("detect")
    graph.add_edge("detect", "analyze")
    
    # Conditional edge from analyze
    graph.add_conditional_edges("analyze", route_after_analysis, {
        "human_gate": "human_gate",
        "respond": "respond"
    })
    
    # Conditional edge from human_gate
    graph.add_conditional_edges("human_gate", route_after_gate, {
        "respond": "respond",
        END: END
    })
    
    graph.add_edge("respond", "report")
    graph.add_edge("report", END)

    return graph.compile()


# Global instance of the compiled graph
soc_graph = build_soc_graph()


def run_pipeline(alert: Dict[str, Any]) -> SOCState:
    """
    Convenience function to initialize state and run the pipeline.
    """
    import uuid
    
    initial_state: SOCState = {
        "alert_id": alert.get("id", f"ALR-{str(uuid.uuid4())[:8].upper()}"),
        "raw_alert": alert,
        "alert_type": "UNKNOWN",
        "severity": "UNKNOWN",
        "source_ip": "",
        "device_id": None,
        "enrichment": {},
        "mitre_tactic": "",
        "mitre_technique": "",
        "recommended_playbook": "",
        "human_approved": False,
        "action_taken": "",
        "incident_report": "",
        "notifications_sent": [],
        "status": "DETECTED"
    }
    
    logger.info(f"Starting SOC pipeline for alert {initial_state['alert_id']}")
    
    # Run the graph
    try:
        final_state = soc_graph.invoke(initial_state)
        return final_state
    except Exception as e:
        logger.error(f"Pipeline execution failed: {e}")
        initial_state["status"] = "FAILED"
        initial_state["action_taken"] = str(e)
        return initial_state
