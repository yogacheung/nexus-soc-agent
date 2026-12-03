import unittest

from nexus.correlation import AlertCorrelator
from nexus.playbooks.firmware_integrity import FirmwareIntegrityPlaybook
from nexus.playbooks.modbus_ics_response import ModbusICSPlaybook
from nexus.tools.mitre import MITRETool


class TestNexusEnhanced(unittest.TestCase):
    def test_mitre_ics_mappings(self):
        mitre = MITRETool()
        tactic, tech = mitre.map_to_attack("MODBUS_ICS_ATTACK")
        self.assertEqual(tactic, "TA0106")
        self.assertIn("T0855", tech)

        rem = mitre.get_remediation("FIRMWARE_TAMPERING")
        self.assertIn("T0857", rem["technique"])
        self.assertIn("SHA-256", rem["guidance"])

    def test_alert_correlator_multi_stage_escalation(self):
        corr = AlertCorrelator(window_seconds=300.0)
        inc1 = corr.ingest("10.0.0.44", "NETWORK_SCAN", timestamp=1000.0)
        self.assertEqual(inc1.escalated_severity, "LOW")

        inc2 = corr.ingest("10.0.0.44", "MQTT_ATTACK", timestamp=1020.0)
        self.assertEqual(inc2.incident_id, inc1.incident_id)
        self.assertEqual(inc2.escalated_severity, "HIGH")

        inc3 = corr.ingest("10.0.0.44", "MODBUS_ICS_ATTACK", timestamp=1050.0)
        self.assertEqual(inc3.escalated_severity, "CRITICAL")
        self.assertEqual(inc3.event_count, 3)

    def test_new_playbooks(self):
        modbus_pb = ModbusICSPlaybook()
        res1 = modbus_pb.execute(
            {"alert": {"source_ip": "10.0.0.99", "target_ip": "10.20.30.15", "function_code": 6}},
            dry_run=True,
        )
        self.assertIn("FC06", res1)
        self.assertIn("T0855", res1)

        fw_pb = FirmwareIntegrityPlaybook()
        res2 = fw_pb.execute(
            {"alert": {"device_id": "cam-04", "source_ip": "10.0.1.40", "observed_sha256": "deadbeef"}},
            dry_run=True,
        )
        self.assertIn("cam-04", res2)
        self.assertIn("T0857", res2)


if __name__ == "__main__":
    unittest.main()
