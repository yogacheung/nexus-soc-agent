"""
FastAPI Server for Nexus SOC Agent.
Provides webhooks for receiving alerts and managing human approvals.
"""

import logging
from typing import Dict, Any

from fastapi import FastAPI, HTTPException, BackgroundTasks
from pydantic import BaseModel, Field

from ..graph import run_pipeline, soc_graph
from ..agents.human_gate import PENDING_APPROVALS
from ..state import SOCState

logger = logging.getLogger(__name__)

app = FastAPI(
    title="Nexus SOC Agent API",
    description="Autonomous multi-agent SOC system",
    version="0.1.0"
)

# In-memory store for incidents
INCIDENTS: Dict[str, SOCState] = {}


class AlertPayload(BaseModel):
    id: str = Field(None, description="Optional alert ID")
    source_ip: str = Field(None, description="Source IP address")
    device_id: str = Field(None, description="Target device ID")
    description: str = Field(..., description="Raw text description of the alert")
    
    model_config = {
        "extra": "allow" # Allow arbitrary additional fields
    }


def background_pipeline_run(alert_dict: dict):
    """Run the pipeline in the background."""
    final_state = run_pipeline(alert_dict)
    INCIDENTS[final_state["alert_id"]] = final_state


@app.post("/alert")
async def receive_alert(alert: AlertPayload, background_tasks: BackgroundTasks):
    """Webhook to receive a new alert and trigger the SOC pipeline."""
    alert_dict = alert.model_dump(exclude_unset=True)
    # The pipeline will generate an ID if none is provided
    # For a synchronous API, we'd wait for run_pipeline. 
    # For a webhook, we'll kick it off and return immediately.
    
    # Run synchronously for the sake of returning the ID immediately
    # In a real high-throughput SOC, this should be purely async
    initial_result = run_pipeline(alert_dict)
    alert_id = initial_result["alert_id"]
    INCIDENTS[alert_id] = initial_result
    
    return {
        "message": "Alert accepted into SOC pipeline",
        "alert_id": alert_id,
        "status": initial_result["status"]
    }


@app.get("/status/{alert_id}")
async def get_status(alert_id: str):
    """Get the current state of an incident."""
    if alert_id in INCIDENTS:
        return INCIDENTS[alert_id]
    if alert_id in PENDING_APPROVALS:
        return PENDING_APPROVALS[alert_id]
    raise HTTPException(status_code=404, detail="Alert ID not found")


@app.post("/approve/{alert_id}")
async def approve_action(alert_id: str, background_tasks: BackgroundTasks):
    """Human-in-the-loop approval endpoint."""
    if alert_id not in PENDING_APPROVALS:
        raise HTTPException(status_code=404, detail="Alert ID not found in pending approvals queue")
        
    state = PENDING_APPROVALS.pop(alert_id)
    state["human_approved"] = True
    state["status"] = "APPROVED_CONTINUING"
    
    # Resume the pipeline
    # In a real LangGraph setup with checkpointer, we'd resume the graph.
    # Here, we'll manually invoke the remaining nodes for simplicity.
    def resume_pipeline(s: SOCState):
        from ..agents.responder import ResponderAgent
        responder = ResponderAgent()
        final_state = responder.process(s)
        final_state["status"] = "CLOSED"
        INCIDENTS[alert_id] = final_state
        logger.info(f"Incident {alert_id} completed post-approval.")

    background_tasks.add_task(resume_pipeline, state)
    
    return {"message": "Action approved. Pipeline resuming."}


@app.get("/incidents")
async def list_incidents():
    """List all processed incidents."""
    return [
        {
            "id": k, 
            "type": v.get("alert_type"), 
            "severity": v.get("severity"), 
            "status": v.get("status")
        } 
        for k, v in INCIDENTS.items()
    ]


@app.get("/health")
async def health_check():
    return {"status": "healthy", "pending_approvals": len(PENDING_APPROVALS)}
