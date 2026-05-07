from fastapi import APIRouter
from app.core.state import REALTIME_NODES, BANNED_NODES, LIVE_GRAPHS_CACHE, LICENSE_LIMIT
from app.core.db import get_node_graph_data
from app.api.settings import get_async_db
import datetime
import time
import uuid
import json
import asyncio

SERVICE_CACHE = {}
LOGS_CACHE = {}

router = APIRouter(prefix="/api/v1/nodes", tags=["Node Management"])

async def log_lifecycle_event(node_id, event_type, message, status="INFO"):
    safe_message = f"{message} | No deep logs required for this system event."
    try:
        conn = await get_async_db()
        await conn.execute("INSERT INTO incident_logs (timestamp, node_id, service, type, message, status) VALUES (datetime('now', 'localtime'), ?, 'SYSTEM', ?, ?, ?)", (node_id, event_type, safe_message, status))
        await conn.commit()
        await conn.close()
    except Exception as e: pass
    try:
        with open("/root/server-doctor/telemetry.log", "a") as f:
            now = datetime.datetime.now().strftime("%H:%M:%S %p")
            f.write(f"{now} | [{status}] | @{node_id} | SYSTEM | {message}\n")
    except: pass

async def _refresh_node_status():
    now = datetime.datetime.now()
    for n_id, node_data in list(REALTIME_NODES.items()):
        try:
            last_ping = datetime.datetime.fromisoformat(node_data["last_heartbeat"])
            if (now - last_ping).total_seconds() > 15:
                if node_data.get("is_online", True):
                    REALTIME_NODES[n_id]["is_online"] = False
                    asyncio.create_task(log_lifecycle_event(n_id, "NODE_OFFLINE", "Agent stopped sending heartbeats. Machine powered off or network dropped.", "CRITICAL"))
        except: pass

async def _dispatch_to_agent(node_id, action, payload, timeout=15):
    cmd_id = str(uuid.uuid4())
    try:
        conn = await get_async_db()
        await conn.execute("INSERT INTO command_queue (cmd_id, node_id, action, payload, status) VALUES (?, ?, ?, ?, 'PENDING')", (cmd_id, node_id, action, json.dumps(payload)))
        await conn.commit()

        start = time.time()
        result = None
        while time.time() - start < timeout:
            async with conn.execute("SELECT status, result FROM command_queue WHERE cmd_id=?", (cmd_id,)) as cursor:
                row = await cursor.fetchone()
                if row and row[0] == 'COMPLETED':
                    result = row[1]
                    break
            await asyncio.sleep(1.5)
        await conn.close()
        return result
    except: return None

@router.get("")
async def get_all_nodes():
    await _refresh_node_status()
    nodes_list = list(REALTIME_NODES.values())
    return sorted(nodes_list, key=lambda x: x.get("hostname", ""))

@router.delete("/{node_id}")
async def delete_node(node_id: str):
    if node_id in REALTIME_NODES:
        del REALTIME_NODES[node_id]
        if node_id in LIVE_GRAPHS_CACHE: del LIVE_GRAPHS_CACHE[node_id]
        asyncio.create_task(log_lifecycle_event(node_id, "NODE_DELETED", "Node decommissioned. Kill signal dispatched to Agent.", "WARNING"))

    BANNED_NODES.add(node_id)
    try:
        conn = await get_async_db()
        now_str = datetime.datetime.now().isoformat()
        await conn.execute("INSERT OR REPLACE INTO banned_nodes (node_id, ban_time) VALUES (?, ?)", (node_id, now_str))
        await conn.commit()
        await conn.close()
    except Exception as e: print(f"Error banning node: {e}")
    return {"status": "success"}

@router.post("/{node_id}/action")
async def perform_action(node_id: str, payload: dict):
    action = payload.get("action", "").lower()
    if action in ['reboot', 'poweroff']:
        asyncio.create_task(_dispatch_to_agent(node_id, action, {}, timeout=5))
        return {"status": "success"}
    return {"status": "error"}

@router.get("/{node_id}/stats")
async def get_node_stats(node_id: str, range: str = "live"):
    if range == "live":
        ram_data = list(LIVE_GRAPHS_CACHE.get(node_id, []))
        if ram_data: return ram_data
    return get_node_graph_data(node_id, range)

@router.get("/{node_id}/services")
async def scan_services(node_id: str):
    node = REALTIME_NODES.get(node_id)
    if not node or not node.get("is_online"): return []

    # 🟢 TITANIUM FIX: Deep Cache keeps CPU at 0% and prevents UI Jumping
    if node_id in SERVICE_CACHE:
        cached_data, timestamp = SERVICE_CACHE[node_id]
        if time.time() - timestamp < 300:  # 5 minutes cache
            return cached_data

    res = await _dispatch_to_agent(node_id, "scan_services", {}, timeout=20)
    if res:
        try:
            data = json.loads(res)
            SERVICE_CACHE[node_id] = (data, time.time())
            return data
        except: pass

    if node_id in SERVICE_CACHE:
        return SERVICE_CACHE[node_id][0]
    return []

@router.get("/{node_id}/services/{service_name}/logs")
async def get_service_logs(node_id: str, service_name: str, type: str = "systemd"):
    cache_key = f"{node_id}_{service_name}"
    # 🟢 TITANIUM FIX: Log Caching to prevent 13% CPU spikes
    if cache_key in LOGS_CACHE:
        cached_logs, timestamp = LOGS_CACHE[cache_key]
        if time.time() - timestamp < 30: return {"logs": cached_logs}

    res = await _dispatch_to_agent(node_id, "fetch_logs", {"service": service_name}, timeout=20)
    
    if res:
        LOGS_CACHE[cache_key] = (res, time.time())
        return {"logs": res}
    return {"logs": "Failed to fetch logs. Queue timeout or node offline."}

@router.post("/{node_id}/services/action")
async def service_action(node_id: str, payload: dict):
    asyncio.create_task(_dispatch_to_agent(node_id, "service_action", {"command": payload.get("action"), "service": payload.get("service_name")}, timeout=10))
    # Invalidate cache so UI refreshes status immediately
    if node_id in SERVICE_CACHE: del SERVICE_CACHE[node_id]
    return {"status": "success"}

@router.post("/{node_id}/services/watchdog")
async def set_watchdog_rule(node_id: str, payload: dict):
    action_payload = {
        "service": payload.get("service_name"),
        "auto_start": payload.get("auto_start", True),
        "max_retries": payload.get("max_retries", 3),
        "cpu_alert_threshold": payload.get("cpu_alert_threshold", 0),
        "maintenance_until": payload.get("maintenance_until", 0) # Support for Pause logic
    }
    asyncio.create_task(_dispatch_to_agent(node_id, "set_rule", action_payload, timeout=10))
    # 🟢 TITANIUM FIX: Cache invalidation forces Watchdog UI to update instantly
    if node_id in SERVICE_CACHE: del SERVICE_CACHE[node_id]
    return {"status": "success", "message": f"Watchdog rule deployed to {node_id}"}
