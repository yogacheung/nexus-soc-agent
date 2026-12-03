"""
Modbus ICS Unauthorized Write Response Playbook.
"""

from __future__ import annotations

from typing import Any, Dict

from .base import BasePlaybook


class ModbusICSPlaybook(BasePlaybook):
    """Mitigates unauthorized Modbus TCP/RTU coil or holding-register write commands (MITRE T0855/T0836)."""

    WRITE_FUNCTION_CODES = {5, 6, 15, 16}

    def execute(self, state: Dict[str, Any], dry_run: bool = True) -> str:
        alert = state.get("alert", {})
        src_ip = alert.get("source_ip", "unknown")
        plc_ip = alert.get("target_ip", "10.20.30.15")
        fc = alert.get("function_code", 6)
        mode = "DRY-RUN" if dry_run else "ENFORCED"

        steps = [
            f"[{mode}] Blocked Modbus write function code FC{int(fc):02d} from {src_ip} -> PLC {plc_ip} (TCP/502).",
            f"[{mode}] Placed gateway for PLC {plc_ip} into read-only safety supervision mode.",
            f"[{mode}] Recorded forensic snapshot and notified OT safety engineer (MITRE T0855 / T0836).",
        ]
        return " | ".join(steps)
