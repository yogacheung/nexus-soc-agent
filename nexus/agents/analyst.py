"""
Analyst Agent.
Enriches alert data using tools (VT, Shodan) and uses an LLM to synthesize analysis.
"""

import logging
import os
import json
from ..state import SOCState
from ..tools.virustotal import VirusTotalTool
from ..tools.shodan import ShodanTool
from ..tools.mitre import MITRETool

logger = logging.getLogger(__name__)


class AnalystAgent:
    
    def __init__(self):
        self.vt = VirusTotalTool()
        self.shodan = ShodanTool()
        self.mitre = MITRETool()
        self._setup_llm()
        
    def _setup_llm(self):
        self.llm = None
        openai_key = os.getenv("OPENAI_API_KEY")
        anthropic_key = os.getenv("ANTHROPIC_API_KEY")
        
        try:
            if anthropic_key:
                from langchain_anthropic import ChatAnthropic # type: ignore
                self.llm = ChatAnthropic(model="claude-3-5-sonnet-20241022", api_key=anthropic_key, temperature=0.1)
            elif openai_key:
                from langchain_openai import ChatOpenAI # type: ignore
                self.llm = ChatOpenAI(model="gpt-4o-mini", api_key=openai_key, temperature=0.1)
        except Exception as e:
            logger.warning(f"Could not initialize LLM: {e}. Will use mock analysis.")
            
    def process(self, state: SOCState) -> SOCState:
        logger.info(f"AnalystAgent processing alert {state['alert_id']}")
        
        ip = state.get("source_ip")
        enrichment = {}
        
        if ip:
            enrichment["vt"] = self.vt.lookup_ip(ip)
            enrichment["shodan"] = self.shodan.lookup_ip(ip)
            
        state["enrichment"] = enrichment
        
        # MITRE Mapping
        tactic, tech = self.mitre.map_to_attack(state["alert_type"])
        state["mitre_tactic"] = tactic
        state["mitre_technique"] = tech
        
        # Determine Playbook
        playbook_map = {
            "MQTT_ATTACK": "MQTTFloodPlaybook",
            "NETWORK_SCAN": "IPBlockPlaybook",
            "MALWARE": "RogueDevicePlaybook",
            "GENERIC": "IPBlockPlaybook"
        }
        state["recommended_playbook"] = playbook_map.get(state["alert_type"], "IPBlockPlaybook")
        
        # LLM Synthesis
        if self.llm:
            try:
                from langchain_core.prompts import ChatPromptTemplate # type: ignore
                prompt = ChatPromptTemplate.from_messages([
                    ("system", "You are an expert SOC analyst. Analyze the provided data and return a brief JSON object with a single 'summary' key containing a 2 sentence explanation of the threat."),
                    ("human", f"Alert: {state['alert_type']}\nSeverity: {state['severity']}\nEnrichment: {json.dumps(enrichment)}")
                ])
                chain = prompt | self.llm
                result = chain.invoke({})
                content = result.content if hasattr(result, "content") else str(result)
                content = content.strip()
                if content.startswith("```"):
                    content = content.split("```")[1]
                    if content.startswith("json"):
                        content = content[4:]
                
                data = json.loads(content.strip())
                state["incident_report"] = data.get("summary", "LLM Analysis completed.")
            except Exception as e:
                logger.error(f"LLM synthesis failed: {e}")
                state["incident_report"] = f"Automated analysis completed. Correlated with MITRE {tactic}."
        else:
            state["incident_report"] = f"Mock analysis: Alert classified as {state['alert_type']} mapping to {tactic}."
            
        return state
