"""
VirusTotal API Tool for IP reputation lookups.
"""

import os
import logging
import httpx

logger = logging.getLogger(__name__)


class VirusTotalTool:
    """Wrapper for the VirusTotal v3 API."""
    def __init__(self):
        self.api_key = os.getenv("VIRUSTOTAL_API_KEY")
        self.base_url = "https://www.virustotal.com/api/v3"

    def lookup_ip(self, ip: str) -> dict:
        """Query VT for an IP address."""
        if not self.api_key:
            logger.info("VIRUSTOTAL_API_KEY not set. Returning mock data.")
            return {
                "malicious": 0,
                "suspicious": 0,
                "reputation": 0,
                "mock": True
            }

        headers = {"x-apikey": self.api_key}
        try:
            # We use a short timeout as this is in the SOC pipeline critical path
            response = httpx.get(f"{self.base_url}/ip_addresses/{ip}", headers=headers, timeout=5.0)
            if response.status_code == 200:
                data = response.json()
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                return {
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "reputation": data.get("data", {}).get("attributes", {}).get("reputation", 0),
                    "mock": False
                }
            logger.warning(f"VT API returned {response.status_code} for {ip}")
            return {"error": f"HTTP {response.status_code}", "mock": False}
        except Exception as e:
            logger.error(f"VT lookup failed: {e}")
            return {"error": str(e), "mock": False}
