"""
Shodan API Tool for device/IP reconnaissance.
"""

import os
import logging
from typing import Dict, Any

logger = logging.getLogger(__name__)


class ShodanTool:
    """Wrapper for the Shodan API."""
    def __init__(self):
        self.api_key = os.getenv("SHODAN_API_KEY")
        self.client = None
        
        if self.api_key:
            try:
                import shodan
                self.client = shodan.Shodan(self.api_key)
            except ImportError:
                logger.warning("shodan package not installed. Using mock mode.")

    def lookup_ip(self, ip: str) -> Dict[str, Any]:
        """Query Shodan for an IP address."""
        if not self.client:
            logger.info("Shodan client not initialized (no key). Returning mock data.")
            return {
                "ports": [80, 443, 1883],
                "org": "Mock ISP",
                "country": "US",
                "os": "Linux",
                "mock": True
            }

        try:
            host = self.client.host(ip)
            return {
                "ports": host.get("ports", []),
                "org": host.get("org", "Unknown"),
                "country": host.get("country_name", "Unknown"),
                "os": host.get("os", "Unknown"),
                "hostnames": host.get("hostnames", []),
                "mock": False
            }
        except Exception as e:
            logger.error(f"Shodan lookup failed: {e}")
            return {"error": str(e), "mock": False}
