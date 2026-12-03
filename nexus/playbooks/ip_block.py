"""
General IP Block Playbook.
"""

import logging
from .base import BasePlaybook
from ..state import SOCState
from ..tools.firewall import FirewallTool

logger = logging.getLogger(__name__)


class IPBlockPlaybook(BasePlaybook):
    """Standard IP blocking for malicious network traffic."""
    
    def __init__(self):
        self.firewall = FirewallTool()
        
    def execute(self, state: SOCState, dry_run: bool = True) -> str:
        ip = state.get("source_ip")
        
        if not ip:
            return "No source IP provided. Cannot execute block."
            
        actions = []
        
        cmd = self.firewall.block_ip(ip, dry_run=dry_run)
        
        if dry_run:
            actions.append(f"[DRY RUN] Simulated block: {cmd}")
        else:
            actions.append(f"Executed firewall block: {cmd}")
            
        return " | ".join(actions)
