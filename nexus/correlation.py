"""
Multi-Stage Alert Correlation & Kill-Chain Escalation Engine for Nexus SOC Agent.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set


KILL_CHAIN_STAGE: Dict[str, int] = {
    "NETWORK_SCAN": 1,
    "LLM_INJECTION": 2,
    "ROGUE_DEVICE": 2,
    "MQTT_ATTACK": 3,
    "OPCUA_ABUSE": 3,
    "FIRMWARE_TAMPERING": 4,
    "MODBUS_ICS_ATTACK": 5,
    "ALARM_SUPPRESSION": 5,
}


@dataclass
class CorrelatedIncident:
    incident_id: str
    source_ip: str
    alert_types: List[str] = field(default_factory=list)
    first_seen: float = 0.0
    last_seen: float = 0.0
    event_count: int = 0
    max_stage: int = 0
    escalated_severity: str = "LOW"


class AlertCorrelator:
    """Groups related alerts by source IP within a sliding window and detects multi-stage escalation."""

    def __init__(self, window_seconds: float = 300.0):
        self.window_seconds = window_seconds
        self._incidents: Dict[str, CorrelatedIncident] = {}
        self._counter = 0

    def ingest(
        self,
        source_ip: str,
        alert_type: str,
        timestamp: Optional[float] = None,
    ) -> CorrelatedIncident:
        ts = timestamp if timestamp is not None else time.time()
        key = alert_type.upper()
        stage = KILL_CHAIN_STAGE.get(key, 1)

        existing = self._incidents.get(source_ip)
        if existing is None or (ts - existing.last_seen) > self.window_seconds:
            self._counter += 1
            inc = CorrelatedIncident(
                incident_id=f"INC-{self._counter:04d}",
                source_ip=source_ip,
                alert_types=[key],
                first_seen=ts,
                last_seen=ts,
                event_count=1,
                max_stage=stage,
            )
            self._incidents[source_ip] = inc
        else:
            inc = existing
            inc.last_seen = ts
            inc.event_count += 1
            if key not in inc.alert_types:
                inc.alert_types.append(key)
            inc.max_stage = max(inc.max_stage, stage)

        unique_stages: Set[int] = {KILL_CHAIN_STAGE.get(a, 1) for a in inc.alert_types}
        if inc.max_stage >= 5 or len(unique_stages) >= 3:
            inc.escalated_severity = "CRITICAL"
        elif inc.max_stage >= 3 or len(unique_stages) >= 2:
            inc.escalated_severity = "HIGH"
        elif inc.event_count >= 5:
            inc.escalated_severity = "MEDIUM"
        else:
            inc.escalated_severity = "LOW"
        return inc
