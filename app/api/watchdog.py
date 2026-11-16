import os
import asyncio
from fastapi import APIRouter, WebSocket, WebSocketDisconnect, Depends
from datetime import datetime
from app.core.state import REALTIME_NODES
from app.api.settings import get_db
from app.core.db import save_incident
from app.core.auth import require_permission
import sqlite3
import requests
import json
import threading
from app.api.nodes import SERVICE_CACHE
from app.api.installers import get_valid_agent_tokens

router = APIRouter(prefix="/api/v1/watchdog", tags=["Auto-Healing Watchdog"])

TELEMETRY_LOG_FILE = "/root/server-doctor/telemetry.log"

def _send_agent_post(url, payload):
    try:
        requests.post(url, json=payload, timeout=3)
    except Exception:
        pass

def auto_migrate_rules():
    try:
        conn = get_db()
        try: conn.execute("ALTER TABLE resource_rules ADD COLUMN duration INTEGER DEFAULT 1")
        except: pass
        try: conn.execute("ALTER TABLE resource_rules ADD COLUMN warning_threshold INTEGER DEFAULT 0")
        except: pass
        conn.commit()
        conn.close()
    except: pass

# 🟢 TITANIUM FIX: Enterprise Date Format (MM/DD HH:MM:SS)
def append_telemetry_log(node_name, service, alert_type, message):
    timestamp = datetime.now().strftime("%b %d %H:%M:%S")
    level_map = {
        "CRASH_RESTART": "CRITICAL",
        "CPU_WARNING": "WARNING",
        "RECOVERY_SUCCESS": "SUCCESS",
        "AUDIT": "INFO",
        "WATCHDOG_HALTED": "CRITICAL"
    }
    level = level_map.get(alert_type, "INFO")
    clean_message = message.replace('\n', ' | ')
    log_line = f"{timestamp} | [{level}] | @{node_name} | {service} | {clean_message}\n"
    try:
        with open(TELEMETRY_LOG_FILE, "a") as f:
            f.write(log_line)
    except: pass

@router.delete("/resource-rule/{rule_id}")
async def delete_resource_rule(rule_id: int, _auth = Depends(require_permission("servers_control"))):
    try:
        conn = get_db()
        conn.execute("DELETE FROM resource_rules WHERE id = ?", (rule_id,))
        conn.commit()
        conn.close()
        append_telemetry_log("Admin", "SYSTEM", "INFO", f"Deleted Resource Rule ID: {rule_id}")
        return {"status": "success"}
    except Exception as e:
        return {"status": "error"}

@router.put("/resource-rule/{rule_id}")
async def update_resource_rule(rule_id: int, payload: dict, _auth = Depends(require_permission("servers_control"))):
    auto_migrate_rules()
    try:
        conn = get_db()
        conn.execute("UPDATE resource_rules SET node_id=?, metric=?, threshold=?, channel=?, duration=?, warning_threshold=? WHERE id=?",
                     (payload.get("node_id"), payload.get("metric"), payload.get("threshold"), payload.get("channel"), payload.get("duration", 1), payload.get("warning_threshold", 0), rule_id))
        conn.commit()
        conn.close()
        append_telemetry_log("Admin", "SYSTEM", "INFO", f"Updated Resource Rule ID: {rule_id}")
        return {"status": "success"}
    except Exception as e:
        return {"status": "error"}

@router.websocket("/telemetry/stream")
async def telemetry_stream(websocket: WebSocket):
    await websocket.accept()
    if not os.path.exists(TELEMETRY_LOG_FILE):
        with open(TELEMETRY_LOG_FILE, 'w') as f:
            f.write("--- TELEMETRY STREAM INITIALIZED ---\n")
    try:
        last_mtime = 0
        last_sent_lines = []
        ping_counter = 0
        while True:
            try:
                if os.path.exists(TELEMETRY_LOG_FILE):
                    current_mtime = os.path.getmtime(TELEMETRY_LOG_FILE)
                    if current_mtime != last_mtime:
                        with open(TELEMETRY_LOG_FILE, "r") as f:
                            current_lines = f.readlines()
                        new_lines = [line for line in current_lines if line not in last_sent_lines]
                        for line in new_lines:
                            if line.strip():
                                await websocket.send_text(line.strip())
                        last_sent_lines = current_lines[-100:]
                        last_mtime = current_mtime
            except: pass
            ping_counter += 1
            if ping_counter >= 20:
                try: await websocket.send_text("__PING__")
                except: pass
                ping_counter = 0
            await asyncio.sleep(0.5)
    except WebSocketDisconnect: pass
    except Exception as e: pass

@router.post("/deploy-global")
async def deploy_global_rule(payload: dict, _auth = Depends(require_permission("servers_control"))):
    node_ids = payload.get("node_ids", [])
    if not isinstance(node_ids, list): node_ids = [node_ids]
    service_name = payload.get("service_name", "").strip().lower()
    max_retries = payload.get("max_retries", 3)
    is_auto_start = max_retries != -1
    alert_channel = payload.get("alert_channel", "TELEGRAM")
    is_global = "ALL" in [str(n).upper() for n in node_ids]

    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute('''CREATE TABLE IF NOT EXISTS global_policies (service_name TEXT PRIMARY KEY, max_retries INTEGER, auto_start INTEGER)''')
        try: cur.execute("ALTER TABLE global_policies ADD COLUMN channel TEXT DEFAULT 'TELEGRAM'")
        except: pass
        try: cur.execute("ALTER TABLE node_services ADD COLUMN channel TEXT DEFAULT 'TELEGRAM'")
        except: pass

        if is_global:
            if not is_auto_start: cur.execute("DELETE FROM global_policies WHERE service_name = ?", (service_name,))
            else: cur.execute("INSERT OR REPLACE INTO global_policies (service_name, max_retries, auto_start, channel) VALUES (?, ?, 1, ?)", (service_name, max_retries, alert_channel))
        else:
            for n_id in node_ids:
                cur.execute("INSERT OR IGNORE INTO nodes (id, hostname) VALUES (?, ?)", (n_id, n_id))
                db_node = cur.execute("SELECT id FROM nodes WHERE hostname = ? OR id = ?", (n_id, n_id)).fetchone()
                if db_node:
                    if not is_auto_start: cur.execute("UPDATE node_services SET auto_start = 0, max_retries = -1 WHERE node_id = ? AND name = ?", (db_node[0], service_name))
                    else:
                        existing = cur.execute("SELECT id FROM node_services WHERE node_id = ? AND name = ?", (db_node[0], service_name)).fetchone()
                        if existing: cur.execute("UPDATE node_services SET auto_start = 1, max_retries = ?, fallback = 'HALT_ALERT', channel = ? WHERE id = ?", (max_retries, alert_channel, existing[0]))
                        else: cur.execute("INSERT INTO node_services (node_id, name, type, status, auto_start, max_retries, fallback, channel) VALUES (?, ?, 'systemd', 'unknown', 1, ?, 'HALT_ALERT', ?)", (db_node[0], service_name, max_retries, alert_channel))
        conn.commit()
        conn.close()
    except Exception as e: print(f"DB Error: {e}")

    target_nodes = list(REALTIME_NODES.keys()) if is_global else node_ids

    def broadcast_to_fleet():
        import uuid as _w_uuid
        for n_id in target_nodes:
            node = REALTIME_NODES.get(n_id)
            if node and node.get("is_online"):
                rule_payload = {
                    "service": service_name, "auto_start": is_auto_start,
                    "max_retries": max_retries if is_auto_start else -1, "cpu_alert_threshold": payload.get("cpu_alert_threshold", 0),
                    "fallback": "HALT_ALERT", "alert_channel": alert_channel, "custom_message": payload.get("custom_message", "")
                }
                try:
                    _qconn = get_db()
                    _qconn.execute(
                        "INSERT INTO command_queue (cmd_id, node_id, action, payload, status, install_id) VALUES (?, ?, 'set_rule', ?, 'PENDING', ?)",
                        (str(_w_uuid.uuid4()), n_id, json.dumps(rule_payload), node.get("install_id"))
                    )
                    _qconn.commit()
                    _qconn.close()
                except Exception:
                    pass
                if "win" not in str(node.get("os_type", "")).lower():
                    try:
                        _atk = get_valid_agent_tokens()
                        requests.post(f"http://{node.get('ip_address')}:5000/", json={"action": "set_rule", **rule_payload, "agent_tokens": _atk}, timeout=2)
                    except Exception:
                        pass

    threading.Thread(target=broadcast_to_fleet, daemon=True).start()

    action_type = "Global" if is_global else "Local Node"
    action_str = "Deployed" if is_auto_start else "Disabled"
    
    # 🟢 TITANIUM FIX: Show which nodes were targeted
    target_names = "ALL NODES" if is_global else ", ".join(target_nodes)
    append_telemetry_log(f"Admin -> {target_names}", service_name, "AUDIT", f"{action_str} {action_type} Watchdog Policy.")
    save_incident("GLOBAL", "Admin", service_name, "AUDIT", f"{action_str} {action_type} Watchdog Policy on {target_names}.", "INFO")

    for n_id in target_nodes:
        if n_id in SERVICE_CACHE:
            del SERVICE_CACHE[n_id]

    return {"status": "success"}

@router.post("/alert")
async def receive_agent_alert(payload: dict):
    node_id = payload.get("node_id", "Unknown")
    node_info = REALTIME_NODES.get(node_id, {})
    hostname = node_info.get("hostname", node_id)
    service = payload.get("service", "Unknown")
    alert_type = payload.get("type", "UNKNOWN")
    custom_message = payload.get("custom_message", "")
    initial_message = payload.get("message", "No logs provided")
    deep_logs = payload.get("deep_logs", "")

    alert_channel = "TELEGRAM"
    try:
        conn = get_db()
        g_row = conn.execute("SELECT channel FROM global_policies WHERE service_name = ?", (service,)).fetchone()
        if g_row and g_row[0]: alert_channel = g_row[0]
        else:
            db_node = conn.execute("SELECT id FROM nodes WHERE hostname = ? OR id = ?", (hostname, node_id)).fetchone()
            if db_node:
                n_row = conn.execute("SELECT channel FROM node_services WHERE node_id = ? AND name = ?", (db_node[0], service)).fetchone()
                if n_row and n_row[0]: alert_channel = n_row[0]
        conn.close()
    except: pass

    if alert_type == "RECOVERY_SUCCESS": db_message = f"Service Stable | {initial_message}"
    else: db_message = f"{initial_message} | {deep_logs}"

    append_telemetry_log(hostname, service, alert_type, initial_message)

    if alert_type in ["CRASH_RESTART", "WATCHDOG_HALTED"]:
        save_incident(node_id, hostname, service, alert_type, db_message, "RESOLVING" if alert_type == "CRASH_RESTART" else "FAILED")
    elif alert_type == "RECOVERY_SUCCESS":
        save_incident(node_id, hostname, service, alert_type, db_message, "RESOLVED")

    if node_id in SERVICE_CACHE:
        del SERVICE_CACHE[node_id]

    # Sync watchdog auto-heal state to Page 3 service_catalog and service_events
    try:
        import time as _wt
        _wconn = get_db()
        _wnow = int(_wt.time())
        if alert_type in ("RECOVERY_SUCCESS", "CRASH_RESTART"):
            _wconn.execute(
                "UPDATE service_catalog SET status='running', last_seen=? WHERE node_id=? AND LOWER(service_name)=LOWER(?)",
                (_wnow, node_id, service)
            )
        elif alert_type == "WATCHDOG_HALTED":
            _wconn.execute(
                "UPDATE service_catalog SET status='failed', last_seen=? WHERE node_id=? AND LOWER(service_name)=LOWER(?)",
                (_wnow, node_id, service)
            )
        _wconn.execute(
            "INSERT INTO service_events (ts, node_id, service, type, actor, details) VALUES (?,?,?,?,?,?)",
            (_wnow, node_id, service, "auto_heal", "watchdog", json.dumps({"event": alert_type, "message": initial_message[:200]}))
        )
        _wconn.commit()
        _wconn.close()
    except Exception:
        pass

    if alert_channel == "NONE": return {"status": "logged_silently"}

    from app.api.receiver import queue_alert

    if alert_type == "CRASH_RESTART": header, status, action_text = "🔄 *RECOVERY INITIATED*", "🔴 CRASHED", "Auto-Restarting"
    elif alert_type == "RECOVERY_SUCCESS": header, status, action_text = "✅ *AUTO-HEAL SUCCESSFUL*", "🟢 RUNNING STABLY", "Issue Resolved"
    elif alert_type == "WATCHDOG_HALTED": header, status, action_text = "⛔ *WATCHDOG HALTED*", "🔴 CRASH LOOP DETECTED", "Max retries reached."
    else: header, status, action_text = "⚠️ *HIGH LOAD DETECTED*", "🟡 WARNING", "System Warning"

    msg_body = f"Status: {status}\n"
    if custom_message and alert_type != "RECOVERY_SUCCESS": msg_body += f"\n📝 Admin Note: {custom_message}\n"
    if alert_type != "RECOVERY_SUCCESS":
        log_lines = str(deep_logs).strip().split('\n')
        short_logs = '\n'.join(log_lines[-8:])
        if len(short_logs) > 1000: short_logs = short_logs[-1000:]
        msg_body += f"\nCrash Logs:\n{short_logs.replace('`', '')}"

    queue_alert(hostname, service, header, action_text, msg_body, alert_channel)
    return {"status": "alert_sent"}

@router.post("/toggle")
async def toggle_rule(payload: dict, _auth = Depends(require_permission("servers_control"))):
    node_id = payload.get("node_id")
    service_name = payload.get("service_name")
    auto_start = payload.get("auto_start", False)
    node = REALTIME_NODES.get(node_id)
    if not node or not node.get("is_online"): return {"status": "error"}
    try:
        import uuid as _w_uuid2
        _rule_p = {"service": service_name, "auto_start": auto_start, "max_retries": 3 if auto_start else -1, "cpu_alert_threshold": 0}
        try:
            _qc2 = get_db()
            _qc2.execute(
                "INSERT INTO command_queue (cmd_id, node_id, action, payload, status, install_id) VALUES (?, ?, 'set_rule', ?, 'PENDING', ?)",
                (str(_w_uuid2.uuid4()), node_id, json.dumps(_rule_p), node.get("install_id"))
            )
            _qc2.commit()
            _qc2.close()
        except Exception:
            pass
        if "win" not in str(node.get("os_type", "")).lower():
            try:
                _atk2 = get_valid_agent_tokens()
                asyncio.create_task(asyncio.to_thread(_send_agent_post, f"http://{node.get('ip_address')}:5000/", {"action": "set_rule", "service": service_name, "auto_start": auto_start, "agent_tokens": _atk2}))
            except Exception:
                pass
        action_str = "Enabled" if auto_start else "Disabled"
        
        # 🟢 TITANIUM FIX: Show which node was targeted
        append_telemetry_log(f"Admin -> {node.get('hostname')}", service_name, "AUDIT", f"{action_str} Auto-Heal rule on {node.get('hostname')}.")
        save_incident(node_id, "Admin", service_name, "AUDIT", f"{action_str} Auto-Heal rule on {node.get('hostname')}.", "INFO")

        if node_id in SERVICE_CACHE:
            del SERVICE_CACHE[node_id]

        return {"status": "success"}
    except: return {"status": "error"}

@router.post("/maintenance")
async def set_maintenance(payload: dict, _auth = Depends(require_permission("servers_control"))):
    node_id = payload.get("node_id")
    service_name = payload.get("service_name")
    hours = payload.get("hours", 0)
    node = REALTIME_NODES.get(node_id)
    if not node or not node.get("is_online"): return {"status": "error"}
    try:
        import uuid as _w_uuid3
        _maint_p = {"service": service_name, "hours": hours}
        try:
            _qc3 = get_db()
            _qc3.execute(
                "INSERT INTO command_queue (cmd_id, node_id, action, payload, status, install_id) VALUES (?, ?, 'maintenance', ?, 'PENDING', ?)",
                (str(_w_uuid3.uuid4()), node_id, json.dumps(_maint_p), node.get("install_id"))
            )
            _qc3.commit()
            _qc3.close()
        except Exception:
            pass
        if "win" not in str(node.get("os_type", "")).lower():
            try:
                _atk3 = get_valid_agent_tokens()
                asyncio.create_task(asyncio.to_thread(_send_agent_post, f"http://{node.get('ip_address')}:5000/", {"action": "maintenance", "service": service_name, "hours": hours, "agent_tokens": _atk3}))
            except Exception:
                pass

        if hours > 0: append_telemetry_log(f"Admin -> {node.get('hostname')}", service_name, "AUDIT", f"Muted alerts (Maintenance) for {hours} hr(s).")
        else: append_telemetry_log(f"Admin -> {node.get('hostname')}", service_name, "AUDIT", f"Resumed Watchdog monitoring.")

        if node_id in SERVICE_CACHE:
            del SERVICE_CACHE[node_id]

        return {"status": "success"}
    except: return {"status": "error"}

@router.get("/history")
async def get_recovery_history():
    try:
        conn = get_db()
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM incident_logs ORDER BY timestamp DESC LIMIT 200")
        logs = [dict(row) for row in cursor.fetchall()]
        conn.close()
        return logs
    except: return []

@router.post("/resource-rule")
async def create_resource_rule(payload: dict, _auth = Depends(require_permission("servers_control"))):
    auto_migrate_rules()
    try:
        conn = get_db()
        conn.execute("INSERT INTO resource_rules (node_id, metric, threshold, channel, duration, warning_threshold) VALUES (?, ?, ?, ?, ?, ?)",
                     (payload.get("node_id"), payload.get("metric"), payload.get("threshold"), payload.get("channel"), payload.get("duration", 1), payload.get("warning_threshold", 0)))
        conn.commit()
        conn.close()
        append_telemetry_log("Admin", "SYSTEM", "INFO", f"Set {payload.get('metric')} threshold to {payload.get('threshold')}% for {payload.get('node_id')}")
        return {"status": "success"}
    except Exception as e: return {"status": "error"}

@router.get("/resource-rules")
async def get_resource_rules(_auth = Depends(require_permission("servers"))):
    auto_migrate_rules()
    try:
        conn = get_db()
        conn.row_factory = sqlite3.Row
        rules = [dict(row) for row in conn.execute("SELECT * FROM resource_rules").fetchall()]
        conn.close()
        return rules
    except: return []
