from fastapi import APIRouter, Depends
from app.core.auth import get_current_user
import sqlite3
from app.api.settings import get_db
from app.core.db import get_incident_audit_logs

router = APIRouter(prefix="/api/v1/remediation", tags=["Automated Remediation"])
@router.get("/policies")
async def get_active_policies(_auth: dict = Depends(get_current_user)):
    try:
        conn = get_db()
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        # 🟢 STRICT FIX: Select 'channel' from DB too!
        cur.execute("SELECT service_name, max_retries, channel FROM global_policies WHERE auto_start = 1")
        rows = cur.fetchall()
        conn.close()

        policies = []
        for i, row in enumerate(rows):
            policies.append({
                "id": i + 1,
                "service": row["service_name"],
                "max_retries": row["max_retries"],
                "channel": row["channel"], # 🟢 NEW: Sending Channel to UI
                "type": "Global Policy",
                "status": "ACTIVE"
            })
        return policies
    except Exception as e:
        print(f"Error fetching active policies: {e}")
        return []
@router.get("/incidents")
async def get_recent_incidents(_auth: dict = Depends(get_current_user)):
    try:
        logs = get_incident_audit_logs()
        auto_heals = [
            log for log in logs 
            if log['type'] in ['CRASH_RESTART', 'RECOVERY_SUCCESS', 'WATCHDOG_HALTED']
        ]
        # 🟢 FIX: Reverse the list so NEWEST logs appear at the TOP
        return auto_heals[::-1] 
    except Exception as e:
        print(f"Error fetching incidents: {e}")
        return []
