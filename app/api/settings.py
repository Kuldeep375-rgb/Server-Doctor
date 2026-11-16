from fastapi import APIRouter, Depends
import requests
import sqlite3
import json
import smtplib
from email.mime.text import MIMEText
import aiosqlite
import os
from app.core.auth import require_permission

router = APIRouter(prefix="/api/v1/settings", tags=["System Configuration"])

# 🟢 BIG TOOL FIX: Absolute path is mandatory for Async SQLite
DB_PATH = "/root/server-doctor/sentinel_graphs.db"

async def get_async_db():
    try:
        # Ensure directory exists just in case
        os.makedirs("/root/server-doctor", exist_ok=True)
        conn = await aiosqlite.connect(DB_PATH)
        conn.row_factory = aiosqlite.Row
        return conn
    except Exception as e:
        print(f"Async DB connection failed: {e}")
        return None

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute('''CREATE TABLE IF NOT EXISTS system_settings
                    (channel TEXT PRIMARY KEY, config TEXT)''')
    conn.commit()
    return conn

@router.get("/integrations")
async def get_integrations(_auth = Depends(require_permission("settings"))):
    conn = get_db()
    cur = conn.execute("SELECT channel, config FROM system_settings WHERE channel != 'agent_token'")
    rows = cur.fetchall()
    conn.close()
    return [{**json.loads(row[1]), "channel": row[0]} for row in rows]

@router.post("/integrations")
async def save_integration(payload: dict, _auth = Depends(require_permission("settings"))):
    conn = get_db()
    conn.execute("INSERT OR REPLACE INTO system_settings (channel, config) VALUES (?, ?)", (payload.get("channel"), json.dumps(payload)))
    conn.commit()
    conn.close()
    return {"status": "success"}

@router.post("/integrations/test")
async def test_integration(payload: dict, _auth = Depends(require_permission("settings"))):
    channel = payload.get("channel")

    if channel == "telegram":
        bot_token = payload.get("bot_token")
        chat_id = payload.get("chat_id")
        if not bot_token or not chat_id: return {"status": "error", "message": "Bot token and Chat ID required."}
        try:
            test_msg = "🟢 *Server Doctor Alert System Verified!*\n\nServer Doctor is successfully connected to this channel. Watchdog auto-healing and critical alerts will be routed here."
            res = requests.post(f"https://api.telegram.org/bot{bot_token}/sendMessage", json={"chat_id": chat_id, "text": test_msg, "parse_mode": "Markdown"}, timeout=5)
            if res.status_code == 200: return {"status": "success"}
            return {"status": "error", "message": "Invalid Bot Token or Chat ID."}
        except Exception as e: return {"status": "error", "message": str(e)}

    elif channel == "email":
        smtp_host = payload.get("smtp_host")
        smtp_port = int(payload.get("smtp_port", 587))
        username = payload.get("username")
        password = payload.get("password")
        to_email = payload.get("to_email")

        if not all([smtp_host, username, password, to_email]):
            return {"status": "error", "message": "All SMTP fields are required."}

        try:
            msg = MIMEText("🟢 Server Doctor Alert System Verified!\n\nYour SMTP configuration is successful. Watchdog auto-healing and critical alerts will be routed to this inbox.")
            msg['Subject'] = "Server Doctor Integration Test"
            msg['From'] = f"Server Doctor <{username}>"
            msg['To'] = to_email

            server = smtplib.SMTP(smtp_host, smtp_port)
            server.starttls()
            server.login(username, password)
            server.send_message(msg)
            server.quit()
            return {"status": "success"}
        except Exception as e:
            return {"status": "error", "message": f"SMTP Auth Failed: Check App Password or Port. Error: {str(e)}"}

    elif channel == "whatsapp":
        sid = payload.get("twilio_sid")
        auth = payload.get("twilio_auth")
        from_no = payload.get("from_number")
        to_no = payload.get("to_number")

        if not all([sid, auth, from_no, to_no]):
            return {"status": "error", "message": "All Twilio fields are required."}

        try:
            url = f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json"
            text = "🟢 *Server Doctor Alert System Verified!*\n\nTwilio WhatsApp integration is successful. Critical alerts will be routed here."
            data = {"From": f"whatsapp:{from_no}", "To": f"whatsapp:{to_no}", "Body": text}
            res = requests.post(url, data=data, auth=(sid, auth), timeout=5)
            if res.status_code in [200, 201]:
                return {"status": "success"}
            return {"status": "error", "message": f"Twilio Error: {res.text}"}
        except Exception as e:
            return {"status": "error", "message": f"Request Failed: {str(e)}"}

    return {"status": "error", "message": "Channel not supported yet."}
