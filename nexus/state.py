"""
State definition for the LangGraph SOC pipeline.
"""

from typing import Dict, List, Optional, TypedDict


class SOCState(TypedDict):
    """
    Represents the state of an incident as it flows through the SOC pipeline.
    """
    alert_id: str
    raw_alert: dict
    alert_type: str          # "MQTT_ATTACK", "LLM_INJECTION", "NETWORK_SCAN", "MALWARE", "GENERIC"
    severity: str            # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    source_ip: str
    device_id: Optional[str]
    enrichment: dict         # Filled by AnalystAgent (VT, Shodan)
    mitre_tactic: str
    mitre_technique: str
    recommended_playbook: str
    human_approved: bool     # True if HumanGateAgent approved or severity < HIGH
    action_taken: str        # Summary of actions executed
    incident_report: str     # Final LLM summary
    notifications_sent: List[str]
    status: str              # "DETECTED", "ANALYZING", "PENDING_APPROVAL", "NEUTRALIZED", "CLOSED", "REJECTED"
