"""
MITRE ATT&CK for ICS & Enterprise Mapping Tool.
"""

from typing import Dict, Tuple


class MITRETool:
    """
    Maps SOC alert types to MITRE ATT&CK for ICS/IoT tactics, techniques, and remediation guidance.
    """

    MAPPING: Dict[str, Tuple[str, str, str, str]] = {
        "MQTT_ATTACK": (
            "TA0101",
            "T0869.002 Publish/Subscribe Protocols",
            "Command and Control",
            "Enforce MQTT TLS (port 8883), disable anonymous broker access, and restrict wildcard topic ACLs.",
        ),
        "MODBUS_ICS_ATTACK": (
            "TA0106",
            "T0855 Unauthorized Command Message",
            "Impair Process Control",
            "Switch PLC gateway to read-only inspection mode, block unauthorized Modbus write function codes (FC05/06/15/16), and verify setpoints.",
        ),
        "FIRMWARE_TAMPERING": (
            "TA0110",
            "T0857 System Firmware",
            "Persistence",
            "Quarantine affected IoT subnet, verify SHA-256 against signed golden firmware image, and re-flash via verified OTA channel.",
        ),
        "OPCUA_ABUSE": (
            "TA0104",
            "T0836 Modify Parameter",
            "Impair Process Control",
            "Require OPC-UA Basic256Sha256 SignAndEncrypt with X.509 mutual authentication.",
        ),
        "ALARM_SUPPRESSION": (
            "TA0107",
            "T0878 Alarm Suppression",
            "Inhibit Response Function",
            "Restore safety telemetry feeds immediately and trigger out-of-band operator verification.",
        ),
        "ROGUE_DEVICE": (
            "TA0108",
            "T0848 Rogue Master",
            "Initial Access",
            "Revoke rogue device MAC/certificate at NAC/switch port and isolate VLAN segment.",
        ),
        "LLM_INJECTION": (
            "TA0043",
            "T1598 Phishing for Information",
            "Collection",
            "Apply input sanitization, block hidden tool instructions, and enforce least-privilege tool schemas.",
        ),
        "NETWORK_SCAN": (
            "TA0102",
            "T0840 Network Connection Enumeration",
            "Discovery",
            "Rate-limit scanning source IP and alert OT network monitoring team.",
        ),
        "MALWARE": (
            "TA0104",
            "T0853 Scripting",
            "Execution",
            "Terminate unauthorized processes, isolate host, and collect forensic memory/disk artifacts.",
        ),
        "GENERIC": (
            "TA0105",
            "T0882 Theft of Operational Information",
            "Impact",
            "Escalate to Tier-2 SOC analyst for manual triage.",
        ),
    }

    def map_to_attack(self, alert_type: str) -> Tuple[str, str]:
        key = alert_type.upper()
        entry = self.MAPPING.get(key, self.MAPPING["GENERIC"])
        return entry[0], entry[1]

    def get_remediation(self, alert_type: str) -> Dict[str, str]:
        key = alert_type.upper()
        tactic_id, technique, tactic_name, guidance = self.MAPPING.get(key, self.MAPPING["GENERIC"])
        return {
            "alert_type": key,
            "tactic_id": tactic_id,
            "tactic_name": tactic_name,
            "technique": technique,
            "guidance": guidance,
        }
