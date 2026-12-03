"""
Detector Agent.
Ingests raw alerts, parses basic info, and classifies the alert type and severity.
"""

import logging
from ..state import SOCState

logger = logging.getLogger(__name__)


class DetectorAgent:
    
    def process(self, state: SOCState) -> SOCState:
        """Process incoming raw alert and classify it."""
        logger.info(f"DetectorAgent processing alert {state['alert_id']}")
        
        raw = state.get("raw_alert", {})
        # Flatten raw alert to a single string for simple keyword matching
        raw_str = str(raw).lower()
        
        # Keyword-based classification
        if "mqtt" in raw_str:
            state["alert_type"] = "MQTT_ATTACK"
        elif "prompt injection" in raw_str or "jailbreak" in raw_str:
            state["alert_type"] = "LLM_INJECTION"
        elif "port scan" in raw_str:
            state["alert_type"] = "NETWORK_SCAN"
        elif "malware" in raw_str or "c2" in raw_str:
            state["alert_type"] = "MALWARE"
        else:
            state["alert_type"] = "GENERIC"
            
        # Keyword-based severity
        if "critical" in raw_str:
            state["severity"] = "CRITICAL"
        elif "high" in raw_str:
            state["severity"] = "HIGH"
        elif "medium" in raw_str:
            state["severity"] = "MEDIUM"
        else:
            state["severity"] = "LOW"
            
        # Extract IP and Device ID if present
        state["source_ip"] = raw.get("src_ip", raw.get("source_ip", ""))
        state["device_id"] = raw.get("device_id", raw.get("host", ""))
        
        state["status"] = "ANALYZING"
        
        logger.info(f"Detector classified alert as {state['alert_type']} ({state['severity']})")
        return state
