from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from app.core.state import REALTIME_NODES
from app.core.db import get_aggregated_fleet_data, get_node_graph_data, get_enterprise_report_data, get_report_summary, get_node_hostname
from app.core.auth import require_permission, get_current_user
from typing import Optional
import io
import csv
import datetime

router = APIRouter(prefix="/api/v1", tags=["UI Provider"])

RANGE_LABELS = {"live": "Live (Last Hour)", "24h": "Last 24 Hours", "7d": "Last 7 Days", "30d": "Last 30 Days"}

@router.get("/dashboard/summary")
async def get_summary(_auth: dict = Depends(get_current_user)):
    # Phase 4: nodes carry the same derived liveness state
    # (shared liveness states) as the Servers page.
    from app.core import alerts as _alerts_dash
    from app.core.dashboard_guard import scrub
    nodes = [scrub(_alerts_dash.with_derived_state(n))
             for n in REALTIME_NODES.values()]
    total_nodes = len(nodes)
    online_nodes = [n for n in nodes if n.get("is_online", False)]
    active_count = len(online_nodes)
    stale_count = len([n for n in nodes if n.get("derived_state") == "reporting_late"])
    unknown_count = len([n for n in nodes if n.get("derived_state") == "unknown"])
    if total_nodes == 0:
        return {"total_nodes": 0, "online_nodes": 0, "stale_nodes": 0, "unknown_nodes": 0, "cpuUsage": 0, "memoryUsage": 0, "diskUsage": 0, "nodes": []}
    if active_count == 0:
        return {"total_nodes": total_nodes, "online_nodes": 0, "stale_nodes": stale_count, "unknown_nodes": unknown_count, "cpuUsage": 0, "memoryUsage": 0, "diskUsage": 0, "nodes": nodes}
    return {
        "total_nodes": total_nodes,
        "online_nodes": active_count,
        "stale_nodes": stale_count,
        "unknown_nodes": unknown_count,
        "cpuUsage": round(sum(float(n.get("cpu_usage") or 0) for n in online_nodes) / active_count, 1),
        "memoryUsage": round(sum(float(n.get("ram_usage") or 0) for n in online_nodes) / active_count, 1),
        "diskUsage": round(sum(float(n.get("disk_usage") or 0) for n in online_nodes) / active_count, 1),
        "nodes": nodes
    }

@router.get("/fleet/stats")
async def get_fleet_stats(range: str = "live", _auth: dict = Depends(get_current_user)):
    if range not in RANGE_LABELS:
        raise HTTPException(status_code=400, detail="Invalid range. Use live, 24h, 7d or 30d.")
    return get_aggregated_fleet_data(range)

FLEET_UPTIME_CACHE = {}
FLEET_UPTIME_CACHE_TTL = 300  # seconds

@router.get("/dashboard/uptime")
async def get_fleet_uptime(range: str = "30d", _auth: dict = Depends(get_current_user)):
    """Average uptime % across all currently known nodes. Cached 5 min."""
    if range not in ("24h", "7d", "30d"):
        raise HTTPException(status_code=400, detail="Invalid range. Use 24h, 7d or 30d.")
    cached = FLEET_UPTIME_CACHE.get(range)
    if cached and (datetime.datetime.now().timestamp() - cached[1]) < FLEET_UPTIME_CACHE_TTL:
        return {"fleet_uptime_pct": cached[0], "range": range}
    from app.core.db import get_node_uptime
    node_ids = list(REALTIME_NODES.keys())
    vals = [v for v in (get_node_uptime(nid, range) for nid in node_ids) if v is not None]
    pct = round(sum(vals) / len(vals), 2) if vals else None
    FLEET_UPTIME_CACHE[range] = (pct, datetime.datetime.now().timestamp())
    return {"fleet_uptime_pct": pct, "range": range}

@router.get("/report")
async def download_report(range: str = "live", _auth = Depends(require_permission("report_dashboard"))):
    if range not in RANGE_LABELS:
        raise HTTPException(400, "Invalid range")
    generated_at = datetime.datetime.now().strftime("%d-%m-%Y %H:%M:%S")
    summary = get_report_summary(range)
    online_count = len([n for n in REALTIME_NODES.values() if n.get("is_online")])

    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow(["SERVER DOCTOR - ENTERPRISE FLEET REPORT"])
    writer.writerow(["Generated At", generated_at])
    writer.writerow(["Time Range", RANGE_LABELS.get(range, range)])
    writer.writerow(["Nodes Online", online_count])
    writer.writerow(["Avg CPU (%)", summary["avg_cpu"], "Peak CPU (%)", summary["peak_cpu"]])
    writer.writerow(["Avg RAM (%)", summary["avg_ram"], "Peak RAM (%)", summary["peak_ram"]])
    writer.writerow(["Avg Disk (%)", summary["avg_disk"], "Peak Disk (%)", summary["peak_disk"]])
    writer.writerow([])
    writer.writerow(["Timestamp", "Scope", "Node Name", "Data Type", "CPU (%)", "RAM (%)", "Disk (%)"])

    enterprise_data = get_enterprise_report_data(range)
    for row in enterprise_data:
        writer.writerow([row['t'], row['scope'], row['display_name'], row['type'], row['cpu'], row['ram'], row['disk']])

    output.seek(0)
    return StreamingResponse(
        output, media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=ServerDoctor_Fleet_Report_{range}.csv"}
    )

@router.get("/report/node")
async def download_node_report(node_id: str, range: str = "live", _auth = Depends(require_permission("report_node"))):
    if range not in RANGE_LABELS:
        raise HTTPException(400, "Invalid range")
    hostname = get_node_hostname(node_id)
    generated_at = datetime.datetime.now().strftime("%d-%m-%Y %H:%M:%S")
    data = get_node_graph_data(node_id, range)

    if data:
        cpus = [d["cpu"] for d in data]
        rams = [d["ram"] for d in data]
        disks = [d["disk"] for d in data]
        avg_cpu, avg_ram, avg_disk = round(sum(cpus)/len(cpus), 1), round(sum(rams)/len(rams), 1), round(sum(disks)/len(disks), 1)
        peak_cpu, peak_ram, peak_disk = round(max(cpus), 1), round(max(rams), 1), round(max(disks), 1)
    else:
        avg_cpu = avg_ram = avg_disk = peak_cpu = peak_ram = peak_disk = 0

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([f"SERVER DOCTOR - NODE REPORT: {hostname.upper()}"])
    writer.writerow(["Generated At", generated_at])
    writer.writerow(["Time Range", RANGE_LABELS.get(range, range)])
    writer.writerow(["Node ID", node_id])
    writer.writerow(["Avg CPU (%)", avg_cpu, "Peak CPU (%)", peak_cpu])
    writer.writerow(["Avg RAM (%)", avg_ram, "Peak RAM (%)", peak_ram])
    writer.writerow(["Avg Disk (%)", avg_disk, "Peak Disk (%)", peak_disk])
    writer.writerow([])
    writer.writerow(["Timestamp", "CPU (%)", "RAM (%)", "Disk (%)"])
    for row in data:
        writer.writerow([row['time'], row['cpu'], row['ram'], row['disk']])

    output.seek(0)
    return StreamingResponse(
        output, media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=ServerDoctor_{hostname}_Report_{range}.csv"}
    )
