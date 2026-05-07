from fastapi import APIRouter
from fastapi.responses import StreamingResponse
from app.core.state import REALTIME_NODES
from app.core.db import get_aggregated_fleet_data, get_node_graph_data, get_enterprise_report_data
from app.api.nodes import _refresh_node_status # Status update call
from typing import Optional
import io
import csv

router = APIRouter(prefix="/api/v1", tags=["UI Provider"])

@router.get("/dashboard/summary")
async def get_summary():
    await _refresh_node_status()
    nodes = list(REALTIME_NODES.values())
    total_nodes = len(nodes)
    online_nodes = [n for n in nodes if n.get("is_online", False)]
    active_count = len(online_nodes)

    if total_nodes == 0:
        return {"total_nodes": 0, "online_nodes": 0, "cpuUsage": 0, "memoryUsage": 0, "diskUsage": 0, "nodes": []}

    if active_count == 0:
        return {"total_nodes": total_nodes, "online_nodes": 0, "cpuUsage": 0, "memoryUsage": 0, "diskUsage": 0, "nodes": nodes}

    return {
        "total_nodes": total_nodes,
        "online_nodes": active_count,
        "cpuUsage": round(sum(n.get("cpu_usage", 0) for n in online_nodes) / active_count, 1),
        "memoryUsage": round(sum(n.get("ram_usage", 0) for n in online_nodes) / active_count, 1),
        "diskUsage": round(sum(n.get("disk_usage", 0) for n in online_nodes) / active_count, 1),
        "nodes": nodes
    }

@router.get("/fleet/stats")
async def get_fleet_stats(range: str = "live"):
    return get_aggregated_fleet_data(range)
@router.get("/report")
async def download_report(range: str = "live", node_id: Optional[str] = None):
    output = io.StringIO()
    writer = csv.writer(output)

    if node_id:
        # 🟢 Single Node Report
        data = get_node_graph_data(node_id, range)
        clean_name = node_id.replace("NODE-LINUX-", "") if "NODE-LINUX-" in node_id else node_id
        file_prefix = f"Node_{clean_name}"
        writer.writerow(["Timestamp", "CPU (%)", "RAM (%)", "Disk (%)"])
        for row in data:
            writer.writerow([row['time'], row['cpu'], row['ram'], row['disk']])
    else:
        # 🟢 BIG TOOL FIX: Infinite Scale Long Format
        file_prefix = "Enterprise_Fleet"
        enterprise_data = get_enterprise_report_data(range)
        
        writer.writerow(["Timestamp", "Scope", "Data Type", "CPU (%)", "RAM (%)", "Disk (%)"])
        for row in enterprise_data:
            # Clean node names for the report
            clean_scope = row['scope'].replace("NODE-LINUX-", "") if "NODE-LINUX-" in row['scope'] else row['scope']
            writer.writerow([row['t'], clean_scope, row['type'], row['cpu'], row['ram'], row['disk']])

    output.seek(0)
    return StreamingResponse(
        output, media_type="text/csv", headers={"Content-Disposition": f"attachment; filename=ServerDoctor_{file_prefix}_{range}.csv"}
    )
