"""
Human Gate Agent.
Pauses the pipeline for human approval for high severity alerts.
"""

import logging
from ..state import SOCState

logger = logging.getLogger(__name__)


# In-memory store for pending approvals (in production, use Redis/DB)
PENDING_APPROVALS = {}


class HumanGateAgent:
    
    def process(self, state: SOCState) -> SOCState:
        logger.info(f"HumanGateAgent processing alert {state['alert_id']}")
        
        # Auto-approve low/medium severity
        if state.get("severity") in ["LOW", "MEDIUM"]:
            logger.info("Severity is LOW/MEDIUM. Auto-approving.")
            state["human_approved"] = True
            return state
            
        # Already approved?
        if state.get("human_approved"):
            return state
            
        # Needs approval
        logger.warning(f"Alert {state['alert_id']} is HIGH/CRITICAL. Pending human approval.")
        state["status"] = "PENDING_APPROVAL"
        
        # Store it so the API can approve it later
        PENDING_APPROVALS[state['alert_id']] = state
        
        # In a real system, this would send a Slack message with approve/reject buttons
        # For now, the pipeline will pause here (handled in graph.py)
        
        return state
