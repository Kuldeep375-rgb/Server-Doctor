from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from app.core.db import get_incident_audit_logs
from app.core.auth import get_current_user, require_permission
import io
import csv
import datetime

router = APIRouter(prefix="/api/v1/audit", tags=["Incident Forensics"])

def _clean_logs():
    raw_logs = get_incident_audit_logs()
    final_logs = []
    for log in raw_logs:
        if not isinstance(log, dict): continue
        safe_log = {
            "id": log.get("rowid") or log.get("id") or "",
            "timestamp": str(log.get("timestamp") or ""),
            "node_id": str(log.get("node_id") or "Unknown"),
            "hostname": str(log.get("hostname") or ""),
            "node_ip": str(log.get("node_ip") or ""),
            "service": str(log.get("service") or "SYSTEM"),
            "type": str(log.get("type") or "INFO"),
            "status": str(log.get("status") or "INFO"),
            "message": str(log.get("message") or "System Event | No details"),
            "occurrence_count": int(log.get("occurrence_count") or 1),
            "acknowledged_by": str(log.get("acknowledged_by") or ""),
            "acknowledged_at": str(log.get("acknowledged_at") or "")
        }
        if " | " not in safe_log["message"]:
            safe_log["message"] = f"{safe_log['message']} | No deep logs available."
        final_logs.append(safe_log)
    return final_logs

@router.get("/logs")
async def get_all_audit_logs(limit: int = 200, current_user: dict = Depends(get_current_user)):
    try:
        return _clean_logs()[: max(1, min(limit, 200))]
    except Exception as e:
        print(f"Audit API Error: {e}")
        return []

@router.post("/logs/{log_id}/acknowledge")
async def acknowledge_incident(log_id: int, current_user: dict = Depends(get_current_user)):
    """SD-022: audit history is read-only. This historical endpoint
    never acknowledges anything and never matches a live case by
    node+condition; acknowledgement happens on the active incident
    (Dashboard case / escalation) with its exact generation."""
    raise HTTPException(
        status_code=409,
        detail="Audit history is read-only. Acknowledge the active incident instead.")

@router.get("/export")
async def export_audit_logs(_auth = Depends(require_permission("report_audit"))):
    logs = _clean_logs()
    generated_at = datetime.datetime.now().strftime("%d-%m-%Y %H:%M:%S")

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["SERVER DOCTOR - AUDIT & INCIDENT LOG"])
    writer.writerow(["Generated At", generated_at])
    writer.writerow(["Total Records", len(logs)])
    writer.writerow([])
    writer.writerow(["Timestamp", "Node", "Service", "Incident Type", "Status", "Message"])
    for log in logs:
        writer.writerow([log["timestamp"], log["node_id"], log["service"], log["type"], log["status"], log["message"]])

    output.seek(0)
    return StreamingResponse(
        output, media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=ServerDoctor_Audit_Log.csv"}
    )

@router.delete("/clear")
async def clear_audit_logs(_auth = Depends(require_permission("settings"))):
    from app.api.settings import get_db
    try:
        conn = get_db()
        conn.execute("DELETE FROM incident_logs")
        conn.commit()
        conn.close()
        return {"status": "success", "message": "All logs cleared. System stabilized."}
    except Exception as e:
        return {"status": "error", "message": str(e)}
