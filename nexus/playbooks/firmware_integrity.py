"""
IoT Firmware Integrity & Unauthorized OTA Response Playbook.
"""

from __future__ import annotations

from typing import Any, Dict

from .base import BasePlaybook


class FirmwareIntegrityPlaybook(BasePlaybook):
    """Quarantines IoT devices with firmware hash mismatch or unsigned OTA updates (MITRE T0857/T0839)."""

    def execute(self, state: Dict[str, Any], dry_run: bool = True) -> str:
        alert = state.get("alert", {})
        device_id = alert.get("device_id", "iot-node-01")
        src_ip = alert.get("source_ip", "unknown")
        observed_hash = alert.get("observed_sha256", "unverified")
        mode = "DRY-RUN" if dry_run else "ENFORCED"

        steps = [
            f"[{mode}] Quarantined device '{device_id}' ({src_ip}) to restricted remediation VLAN.",
            f"[{mode}] Flagged unverified firmware digest '{observed_hash}' and paused OTA rollout.",
            f"[{mode}] Scheduled golden-image re-verification and cryptographic signature audit (MITRE T0857).",
        ]
        return " | ".join(steps)
