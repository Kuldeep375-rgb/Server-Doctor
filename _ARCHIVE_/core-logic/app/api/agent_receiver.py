from fastapi import APIRouter, Request
from app.core.doctor_state import DOCTOR_MEMORY
import datetime

router = APIRouter(prefix="/api/v1/agent", tags=["Server Doctor - Agent Listener"])

@router.post("/heartbeat")
async def receive_heartbeat(request: Request):
    data = await request.json()
    node_id = data.get("node_id")
    
    if not node_id:
        return {"status": "error", "message": "Identity missing"}

    # Light-speed In-Memory Update (Fast & Smooth)
    DOCTOR_MEMORY["active_agents"][node_id] = {
        "id": node_id,
        "hostname": data.get("hostname", node_id.replace("NODE-", "")),
        "ip_address": data.get("ip_address", request.client.host),
        "os_type": data.get("os_type", "Linux"),
        "is_online": True,
        "last_sync": datetime.datetime.now().strftime("%I:%M:%S %p"),
        "uptime": data.get("uptime", "0h 0m"),
        "cpu": data.get("cpu_usage", 0.0),
        "ram": data.get("ram_usage", 0.0),
        "disk": data.get("disk_usage", 0.0)
    }
    
    return {"status": "success", "message": "Heartbeat accepted by Server Doctor"}
