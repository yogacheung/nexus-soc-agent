"""
Firewall Management Tool.
"""

import logging
import os
import subprocess

logger = logging.getLogger(__name__)


class FirewallTool:
    """Utility for generating and executing firewall commands."""
    
    def block_ip(self, ip: str, dry_run: bool = True) -> str:
        """
        Generate and optionally execute an iptables block command.
        """
        cmd = f"sudo iptables -A INPUT -s {ip} -j DROP"
        
        if dry_run:
            logger.info(f"[DRY RUN] FirewallTool would execute: {cmd}")
            return cmd
            
        try:
            logger.warning(f"EXECUTING FIREWALL RULE: {cmd}")
            # Note: In production this should be via a privileged agent/API
            # rather than direct subprocess calls, or using python-iptables.
            subprocess.run(cmd, shell=True, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            return cmd
        except subprocess.CalledProcessError as e:
            logger.error(f"Firewall rule failed: {e}")
            return f"FAILED: {cmd}"
