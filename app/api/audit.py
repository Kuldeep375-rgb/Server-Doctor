from fastapi import APIRouter
import sqlite3
from app.api.settings import get_db
from app.core.db import get_incident_audit_logs

router = APIRouter(prefix="/api/v1/audit", tags=["Incident Forensics"])

@router.get("/logs")
async def get_all_audit_logs():
    try:
        # DB se raw data nikalna
        raw_logs = get_incident_audit_logs()
        
        final_logs = []
        for log in raw_logs:
            if not isinstance(log, dict): continue

            # 🟢 CRITICAL FIX FOR FRONTEND:
            # Kisi bhi field ko null nahi rehne dena, warna React .includes() crash ho jayega
            safe_log = {
                "timestamp": str(log.get("timestamp") or ""),
                "node_id": str(log.get("node_id") or "Unknown"),
                "service": str(log.get("service") or "SYSTEM"),
                "type": str(log.get("type") or "INFO"),
                "status": str(log.get("status") or "INFO"),
                "message": str(log.get("message") or "System Event | No details")
            }

            # 🟢 Split Guard: UI split(' | ') ke liye message check
            if " | " not in safe_log["message"]:
                safe_log["message"] = f"{safe_log['message']} | No deep logs available."
            
            final_logs.append(safe_log)
            
        return final_logs
    except Exception as e:
        print(f"Audit API Error: {e}")
        return []

@router.delete("/clear")
async def clear_audit_logs():
    try:
        conn = get_db()
        # 🟢 Pehle sara kachra saaf kar dete hain fresh start ke liye
        conn.execute("DELETE FROM incident_logs")
        conn.commit()
        conn.close()
        return {"status": "success", "message": "All logs cleared. System stabilized."}
    except Exception as e:
        return {"status": "error", "message": str(e)}
