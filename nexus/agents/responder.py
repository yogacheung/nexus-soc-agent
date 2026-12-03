"""
Responder Agent.
Executes the recommended playbook and sends notifications.
"""

import logging
import os
import httpx
from ..state import SOCState
from ..playbooks.mqtt_flood import MQTTFloodPlaybook
from ..playbooks.rogue_device import RogueDevicePlaybook
from ..playbooks.ip_block import IPBlockPlaybook

logger = logging.getLogger(__name__)


class ResponderAgent:
    
    def __init__(self):
        self.slack_url = os.getenv("SLACK_WEBHOOK_URL")
        self.dry_run = os.getenv("DRY_RUN", "true").lower() == "true"
        
        self.playbooks = {
            "MQTTFloodPlaybook": MQTTFloodPlaybook(),
            "RogueDevicePlaybook": RogueDevicePlaybook(),
            "IPBlockPlaybook": IPBlockPlaybook()
        }
        
    def process(self, state: SOCState) -> SOCState:
        logger.info(f"ResponderAgent processing alert {state['alert_id']}")
        
        # Verify approval
        if state.get("severity") in ["HIGH", "CRITICAL"] and not state.get("human_approved"):
            logger.error("ResponderAgent invoked without human approval! Aborting.")
            state["action_taken"] = "Aborted: No human approval"
            state["status"] = "REJECTED"
            return state
            
        playbook_name = state.get("recommended_playbook")
        playbook = self.playbooks.get(playbook_name)
        
        if not playbook:
            logger.warning(f"Playbook {playbook_name} not found. Using IPBlockPlaybook fallback.")
            playbook = self.playbooks["IPBlockPlaybook"]
            
        # Execute
        action_result = playbook.execute(state, dry_run=self.dry_run)
        state["action_taken"] = action_result
        state["status"] = "NEUTRALIZED"
        
        # Notify
        if self.slack_url:
            self._notify_slack(state)
        else:
            state["notifications_sent"].append("local_log")
            
        return state
        
    def _notify_slack(self, state: SOCState):
        msg = f"*Incident {state['alert_id']} Neutralized*\n"
        msg += f"Type: {state['alert_type']} | Severity: {state['severity']}\n"
        msg += f"Action: {state['action_taken']}"
        
        try:
            httpx.post(self.slack_url, json={"text": msg}, timeout=5.0)
            state["notifications_sent"].append("slack")
        except Exception as e:
            logger.error(f"Failed to send Slack notification: {e}")
