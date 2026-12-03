# Nexus SOC Agent 🤖🛡️

![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)
![LangGraph](https://img.shields.io/badge/LangGraph-%23E2F4ED.svg?logo=python&logoColor=black)
![License MIT](https://img.shields.io/badge/license-MIT-green.svg)

Autonomous multi-agent SOC system with a Detect → Analyze → Neutralize pipeline built on LangGraph.

## Architecture

```text
       [ Raw Alerts from SIEM / Sensors ]
                       │
                       ▼
             ┌──────────────────┐
             │  Detector Agent  │ (Parses & Classifies)
             └─────────┬────────┘
                       │
                       ▼
             ┌──────────────────┐      ┌─────────────────┐
             │  Analyst Agent   │◄────►│ VirusTotal /    │
             └─────────┬────────┘      │ Shodan Tools    │
                       │               └─────────────────┘
           [HIGH/CRIT] │ [LOW/MED]
             ┌─────────┴────────┐
             ▼                  ▼
   ┌──────────────────┐ ┌──────────────────┐
   │ Human Gate Agent │ │ Responder Agent  │
   │ (Pending Apprvl) │ │ (Exec Playbook)  │
   └─────────┬────────┘ └────────┬─────────┘
      [Apprv]│                   │
             └─────────►─────────┘
```

## Quick Start

### Installation

```bash
pip install -r requirements.txt
pip install -e .
cp .env.example .env
```

### Run the API Server

```bash
uvicorn nexus.api.server:app --host 0.0.0.0 --port 8000 --reload
```

### Test the Pipeline

In a new terminal, send test alerts to the webhook:
```bash
python scripts/send_test_alert.py
```

### Human-in-the-Loop Interaction

Check status of all incidents:
```bash
curl http://localhost:8000/incidents
```

Approve a pending high-severity action:
```bash
curl -X POST http://localhost:8000/approve/TEST-002
```

## Playbooks

| Playbook | Triggered By | Action |
|---|---|---|
| `MQTTFloodPlaybook` | `MQTT_ATTACK` | Applies `iptables` rate limit to port 1883 |
| `RogueDevicePlaybook` | `MALWARE` | Deregisters device from IoT Hub and blocks IP |
| `IPBlockPlaybook` | `NETWORK_SCAN` / `GENERIC` | Hard drops source IP in firewall |

*Note: Mitigation commands run in `DRY_RUN=true` mode by default. They will only print to the log unless explicitly configured for active neutralization.*

## Tool Integrations

- **VirusTotal**: IP Reputation scoring
- **Shodan**: Open ports and OS fingerprinting
- **MITRE ATT&CK**: Automatic tactic/technique mapping (TA0040, T0886, etc.)
- **Firewall**: Local `iptables` execution

## Environment Variables

| Variable | Description |
|---|---|
| `OPENAI_API_KEY` | Key for Analyst Agent LLM |
| `VIRUSTOTAL_API_KEY` | Key for VT lookup tool |
| `SHODAN_API_KEY` | Key for Shodan lookup tool |
| `SLACK_WEBHOOK_URL` | URL for Responder Agent notifications |
| `DRY_RUN` | Set to `false` to enable active firewall changes |
