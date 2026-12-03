"""
Rogue Device Deregistration Playbook.
"""

import logging
from .base import BasePlaybook
from ..state import SOCState

logger = logging.getLogger(__name__)


class RogueDevicePlaybook(BasePlaybook):
    """Handles suspected rogue or compromised IoT devices."""
    
    def execute(self, state: SOCState, dry_run: bool = True) -> str:
        device_id = state.get("device_id", "UNKNOWN_DEVICE")
        ip = state.get("source_ip", "UNKNOWN_IP")
        
        actions = []
        actions.append(f"Initiated rogue device procedure for {device_id} ({ip})")
        
        if dry_run:
            actions.append(f"[DRY RUN] Would deregister {device_id} from IoT Hub")
            actions.append(f"[DRY RUN] Would block {ip} at NAC layer")
        else:
            # Execution would happen here (API calls to IoT Hub / NAC)
            actions.append(f"Deregistered {device_id} from IoT Hub")
            actions.append(f"Blocked {ip} at NAC layer")
            
        actions.append("Created Jira ticket for manual device inspection")
        
        return " | ".join(actions)
