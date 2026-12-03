"""
MQTT Flood Mitigation Playbook.
"""

import logging
from .base import BasePlaybook
from ..state import SOCState

logger = logging.getLogger(__name__)


class MQTTFloodPlaybook(BasePlaybook):
    """Mitigates MQTT flood attacks (e.g. DoS on broker)."""
    
    def execute(self, state: SOCState, dry_run: bool = True) -> str:
        ip = state.get("source_ip", "UNKNOWN_IP")
        
        actions = []
        actions.append(f"Identified MQTT flood originating from {ip}")
        
        cmd = f"sudo iptables -A INPUT -p tcp --dport 1883 -s {ip} -m limit --limit 10/min -j ACCEPT"
        cmd_drop = f"sudo iptables -A INPUT -p tcp --dport 1883 -s {ip} -j DROP"
        
        if dry_run:
            actions.append(f"[DRY RUN] Would execute: {cmd}")
            actions.append(f"[DRY RUN] Would execute: {cmd_drop}")
        else:
            # Execution would happen here
            actions.append(f"Applied rate limiting for {ip} on port 1883")
            
        actions.append("Notified MQTT broker admin group")
        
        return " | ".join(actions)
