"""
Send mock alerts to the Nexus SOC Agent API.
"""

import argparse
import json
import time
import httpx
from rich.console import Console

console = Console()

ALERTS = [
    {
        "id": "TEST-001",
        "description": "High volume of connection requests to MQTT broker on port 1883 detected.",
        "source_ip": "192.168.1.55",
        "device_id": "mqtt-broker-01",
    },
    {
        "id": "TEST-002",
        "description": "CRITICAL: Malicious prompt injection payload detected in LLM gateway log. User attempting to jailbreak.",
        "source_ip": "203.0.113.42",
        "device_id": "llm-gateway",
    },
    {
        "id": "TEST-003",
        "description": "Sequential port scan detected originating from internal device.",
        "source_ip": "10.0.0.15",
        "device_id": "iot-camera-front",
    }
]

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://localhost:8000/alert", help="Webhook URL")
    args = parser.parse_args()
    
    for alert in ALERTS:
        console.print(f"\n[bold cyan]Sending Alert:[/] {alert['id']}")
        try:
            resp = httpx.post(args.url, json=alert, timeout=10.0)
            console.print(f"Status: {resp.status_code}")
            console.print_json(json.dumps(resp.json()))
        except Exception as e:
            console.print(f"[bold red]Error:[/] {e}")
        time.sleep(1)
        
    console.print("\n[bold green]Test complete.[/] Use `curl http://localhost:8000/incidents` to view status.")

if __name__ == "__main__":
    main()
