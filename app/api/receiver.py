from fastapi import APIRouter, Request
from app.core.state import REALTIME_NODES, BANNED_NODES, LICENSE_LIMIT, LIVE_GRAPHS_CACHE, FLEET_LIVE_CACHE
from app.core.db import save_metric
from app.api.settings import get_db, get_async_db
import datetime
import requests
import json
import threading
import time
import os
import collections
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.application import MIMEApplication
import asyncio

router = APIRouter(prefix="/api/v1/agent", tags=["Agent Receiver"])

ALERT_TRACKER = {}
ALERT_QUEUE = []
QUEUE_LOCK = threading.Lock()

def fleet_metrics_worker():
    while True:
        time.sleep(5)
        nodes = list(REALTIME_NODES.values())
        active = [n for n in nodes if n.get("is_online")]
        if active:
            cpu = round(sum(n.get("cpu_usage", 0) for n in active) / len(active), 1)
            ram = round(sum(n.get("ram_usage", 0) for n in active) / len(active), 1)
            disk = round(sum(n.get("disk_usage", 0) for n in active) / len(active), 1)
            t_str = datetime.datetime.now().strftime('%H:%M:%S')
            FLEET_LIVE_CACHE.append({"time": t_str, "cpu": cpu, "ram": ram, "disk": disk})

threading.Thread(target=fleet_metrics_worker, daemon=True).start()

async def async_log_lifecycle_event(node_id, event_type, message, status="INFO"):
    try:
        conn = await get_async_db()
        await conn.execute("INSERT INTO incident_logs (timestamp, node_id, service, type, message, status) VALUES (datetime('now', 'localtime'), ?, 'SYSTEM', ?, ?, ?)", (node_id, event_type, message, status))
        await conn.commit()
        await conn.close()
    except: pass
    try:
        log_file = "/root/server-doctor/telemetry.log"
        # 🟢 TITANIUM FIX: Date Format synced with watchdog.py for perfect UI Grid
        now = datetime.datetime.now().strftime("%b %d %H:%M:%S")
        clean_msg = f"{now} | [{status}] | @{node_id} | SYSTEM | {message.replace(chr(10), ' ➜ ')}\n"
        
        # 🟢 FIX: Server keep max 200 logs to prevent disk bloat, UI keeps 100
        lines = []
        if os.path.exists(log_file):
            with open(log_file, "r") as f: lines = list(collections.deque(f, maxlen=199))
        lines.append(clean_msg)
        with open(log_file, "w") as f: f.writelines(lines)
    except: pass

def send_direct_telegram(hostname, metric, status_header, action_text, message):
    try:
        conn = get_db()
        cur = conn.execute("SELECT config FROM system_settings WHERE channel='telegram' AND config LIKE '%\"is_active\": true%'")
        row = cur.fetchone()
        conn.close()
        if row:
            tg_conf = json.loads(row[0])
            text = f"{status_header}\n\n*Node:* `{hostname}`\n*Metric:* `{metric}`\n*Action:* {action_text}\n\n📝 *Details:* {message}"
            requests.post(f"https://api.telegram.org/bot{tg_conf.get('bot_token')}/sendMessage", json={"chat_id": tg_conf.get("chat_id"), "text": text, "parse_mode": "Markdown"}, timeout=5)
    except: pass

def send_direct_email(hostname, metric, status_header, action_text, message):
    try:
        conn = get_db()
        cur = conn.execute("SELECT config FROM system_settings WHERE channel='email' AND config LIKE '%\"is_active\": true%'")
        row = cur.fetchone()
        conn.close()
        if row:
            conf = json.loads(row[0])
            clean_header = status_header.replace("*", "")
            subject = f"Server Doctor Alert: {clean_header} on {hostname}"
            parts = message.split('| 🕵️')
            clean_body = parts[0].strip()
            deep_logs = parts[1].strip() if len(parts) > 1 else ""
            body = f"STATUS: {clean_header}\nNODE: {hostname}\nMETRIC: {metric}\nACTION: {action_text}\n\nSUMMARY:\n{clean_body}"

            msg = MIMEMultipart()
            msg['Subject'] = subject
            msg['From'] = f"Server Doctor <{conf.get('from_email', conf.get('username'))}>"
            msg['To'] = conf.get('to_email')
            msg.attach(MIMEText(body))

            if deep_logs:
                clean_deep_logs = deep_logs.replace('```', '').replace('*', '')
                attachment = MIMEApplication(clean_deep_logs.encode('utf-8'))
                filename = f"crash_logs_{hostname}_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
                attachment.add_header('Content-Disposition', 'attachment', filename=filename)
                msg.attach(attachment)

            smtp_host = conf.get('smtp_host')
            smtp_port = int(conf.get('smtp_port', 587))
            server = smtplib.SMTP(smtp_host, smtp_port)
            server.starttls()
            server.login(conf.get('username'), conf.get('password'))
            server.send_message(msg)
            server.quit()
    except: pass

def send_direct_whatsapp(hostname, metric, status_header, action_text, message):
    try:
        conn = get_db()
        cur = conn.execute("SELECT config FROM system_settings WHERE channel='whatsapp' AND config LIKE '%\"is_active\": true%'")
        row = cur.fetchone()
        conn.close()
        if row:
            conf = json.loads(row[0])
            sid, auth, from_no, to_no = conf.get('twilio_sid'), conf.get('twilio_auth'), conf.get('from_number'), conf.get('to_number')
            url = f"[https://api.twilio.com/2010-04-01/Accounts/](https://api.twilio.com/2010-04-01/Accounts/){sid}/Messages.json"
            text = f"{status_header}\n\n*Node:* {hostname}\n*Metric:* {metric}\n*Action:* {action_text}\n\n*Details:* {message}"
            requests.post(url, data={"From": f"whatsapp:{from_no}", "To": f"whatsapp:{to_no}", "Body": text}, auth=(sid, auth), timeout=5)
    except: pass

def queue_alert(hostname, metric, status_header, action_text, message, channel):
    safe_channel = str(channel).upper().strip() if channel else "TELEGRAM"
    with QUEUE_LOCK:
        ALERT_QUEUE.append({"hostname": hostname, "metric": metric, "status_header": status_header, "action_text": action_text, "message": message, "channel": safe_channel})

def alert_aggregator_worker():
    while True:
        time.sleep(30)
        with QUEUE_LOCK:
            if not ALERT_QUEUE: continue
            queue_snapshot = list(ALERT_QUEUE)
            ALERT_QUEUE.clear()
        grouped_alerts = {}
        for alert in queue_snapshot:
            key = (alert["metric"], alert["status_header"], alert["action_text"], alert["channel"])
            if key not in grouped_alerts: grouped_alerts[key] = []
            grouped_alerts[key].append(alert)
        for key, alerts in grouped_alerts.items():
            metric, status_header, action_text, target_channel = key
            unique_nodes = list(set([a["hostname"] for a in alerts]))
            count = len(unique_nodes)
            send_func = send_direct_telegram
            if target_channel == "EMAIL": send_func = send_direct_email
            elif target_channel == "WHATSAPP": send_func = send_direct_whatsapp
            if count == 1:
                a = alerts[-1]
                send_func(a["hostname"], a["metric"], a["status_header"], a["action_text"], a["message"])
            else:
                display_hosts = ", ".join(unique_nodes[:5]) + (f" (+{count - 5} more)" if count > 5 else "")
                fleet_hostname = f"FLEET ({count} Nodes)"
                clean_header = str(status_header).replace("*", "")
                fleet_header = f"🚨 *FLEET INCIDENT: {clean_header}*" if "CRITICAL" in status_header else f"🌐 *FLEET UPDATE: {clean_header}*"
                sample_snap = alerts[-1]['message'].split(' | 🕵️')[0]
                fleet_msg = f"Aggregated alert for {count} nodes: `{display_hosts}`\n\n_Sample Detail:_\n{sample_snap}"
                send_func(fleet_hostname, metric, fleet_header, "Fleet-Wide Action", fleet_msg)

threading.Thread(target=alert_aggregator_worker, daemon=True).start()

@router.post("/command_result")
async def receive_command_result(request: Request):
    try:
        data = await request.json()
        conn = await get_async_db()
        await conn.execute("UPDATE command_queue SET status='COMPLETED', result=? WHERE cmd_id=?", (data.get("result", ""), data.get("cmd_id")))
        await conn.commit()
        await conn.close()
        return {"status": "success"}
    except: return {"status": "error"}

@router.post("/heartbeat")
async def receive_heartbeat(request: Request):
    data = await request.json()
    node_id = data.get("node_id", "Unknown-Node")
    hostname = data.get("hostname", node_id)
    now = datetime.datetime.now()

    forwarded = request.headers.get("x-forwarded-for")
    client_ip = forwarded.split(",")[0].strip() if forwarded else request.client.host

    if node_id in BANNED_NODES:
        try:
            conn = await get_async_db()
            try: await conn.execute("ALTER TABLE banned_nodes ADD COLUMN ban_time DATETIME")
            except: pass
            async with conn.execute("SELECT ban_time FROM banned_nodes WHERE node_id = ?", (node_id,)) as cursor:
                row = await cursor.fetchone()
            if row and row[0]:
                ban_time = datetime.datetime.fromisoformat(row[0])
                if (now - ban_time).total_seconds() > 30:
                    BANNED_NODES.discard(node_id)
                    await conn.execute("DELETE FROM banned_nodes WHERE node_id = ?", (node_id,))
                    await conn.commit()
                else:
                    await conn.close()
                    return {"status": "terminate"}
            else: BANNED_NODES.discard(node_id)
            await conn.close()
        except Exception as e:
            BANNED_NODES.discard(node_id)
            return {"status": "terminate"}

    # 🟢 TITANIUM FIX: Node Online Signal!
    is_new_connection = False
    if node_id not in REALTIME_NODES or not REALTIME_NODES[node_id].get("is_online"):
        is_new_connection = True

    REALTIME_NODES[node_id] = { **data, "id": node_id, "ip_address": client_ip, "last_heartbeat": now.isoformat(), "is_online": True }

    # Send the online signal if it just woke up
    if is_new_connection:
        asyncio.create_task(async_log_lifecycle_event(hostname, "NODE_ONLINE", "Agent handshake verified. Connection established.", status="SUCCESS"))

    time_str = now.strftime('%H:%M:%S')
    LIVE_GRAPHS_CACHE[node_id].append({
        "time": time_str,
        "cpu": data.get("cpu_usage", 0),
        "ram": data.get("ram_usage", 0),
        "disk": data.get("disk_usage", 0)
    })

    asyncio.create_task(asyncio.to_thread(save_metric, node_id, data.get("cpu_usage", 0), data.get("ram_usage", 0), data.get("disk_usage", 0)))

    top_processes = data.get("top_processes", "")
    try:
        conn = await get_async_db()
        async with conn.execute("SELECT node_id, metric, threshold, channel, duration, warning_threshold FROM resource_rules WHERE is_active = 1") as cursor:
            rules = await cursor.fetchall()
        for rule in rules:
            r_node_id, metric_name, crit_limit, channel, duration_mins, warn_limit = rule
            if "GLOBAL" in r_node_id.upper() or r_node_id == node_id or r_node_id == hostname:
                current_val = 0
                if "CPU" in metric_name.upper(): current_val = data.get("cpu_usage", 0)
                elif "RAM" in metric_name.upper(): current_val = data.get("ram_usage", 0)
                elif "DISK" in metric_name.upper(): current_val = data.get("disk_usage", 0)

                tracker_key = f"{node_id}_{metric_name}_{rule[0]}"
                target_duration_sec = duration_mins * 60

                if float(current_val) >= float(crit_limit):
                    if tracker_key not in ALERT_TRACKER: ALERT_TRACKER[tracker_key] = {"start_time": now, "severity": "CRITICAL", "alert_sent": False}
                    duration_passed = (now - ALERT_TRACKER[tracker_key]["start_time"]).total_seconds()
                    if duration_passed >= target_duration_sec and not ALERT_TRACKER[tracker_key]["alert_sent"]:
                        msg = f"Critical Load: {metric_name} is {current_val}% (Threshold: {crit_limit}%) for >{duration_mins}m"
                        if top_processes and "CPU" in metric_name.upper(): msg += f" | 🕵️ DIAGNOSTIC SNAPSHOT:\n{top_processes}"
                        asyncio.create_task(async_log_lifecycle_event(hostname, "RESOURCE_CRITICAL", msg, status="CRITICAL"))
                        queue_alert(hostname, metric_name, "🔴 *HARDWARE CRITICAL*", "Limit Exceeded", msg, channel)
                        ALERT_TRACKER[tracker_key]["alert_sent"] = True
                        ALERT_TRACKER[tracker_key]["severity"] = "CRITICAL"

                elif warn_limit > 0 and float(current_val) >= float(warn_limit):
                    if tracker_key not in ALERT_TRACKER: ALERT_TRACKER[tracker_key] = {"start_time": now, "severity": "WARNING", "alert_sent": False}
                    duration_passed = (now - ALERT_TRACKER[tracker_key]["start_time"]).total_seconds()
                    if duration_passed >= target_duration_sec and not ALERT_TRACKER[tracker_key]["alert_sent"]:
                        msg = f"Warning: {metric_name} is elevated at {current_val}% (Threshold: {warn_limit}%)"
                        if top_processes and "CPU" in metric_name.upper(): msg += f" | 🕵️ DIAGNOSTIC SNAPSHOT:\n{top_processes}"
                        asyncio.create_task(async_log_lifecycle_event(hostname, "RESOURCE_WARNING", msg, status="WARNING"))
                        ALERT_TRACKER[tracker_key]["alert_sent"] = True
                        ALERT_TRACKER[tracker_key]["severity"] = "WARNING"

                elif float(current_val) < float(warn_limit if warn_limit > 0 else crit_limit):
                    if tracker_key in ALERT_TRACKER:
                        if ALERT_TRACKER[tracker_key]["alert_sent"]:
                            prev_sev = ALERT_TRACKER[tracker_key]["severity"]
                            msg = f"{metric_name} load stabilized back to {current_val}%."
                            asyncio.create_task(async_log_lifecycle_event(hostname, "RECOVERY_SUCCESS", msg, status="SUCCESS"))
                            if prev_sev == "CRITICAL": queue_alert(hostname, metric_name, "✅ *SYSTEM RECOVERED*", "Resolved", msg, channel)
                        del ALERT_TRACKER[tracker_key]
        await conn.close()
    except: pass

    pending_cmds = []
    try:
        conn = await get_async_db()
        await conn.execute("CREATE TABLE IF NOT EXISTS command_queue (cmd_id TEXT PRIMARY KEY, node_id TEXT, action TEXT, payload TEXT, status TEXT, result TEXT, timestamp DATETIME DEFAULT CURRENT_TIMESTAMP)")
        async with conn.execute("SELECT cmd_id, action, payload FROM command_queue WHERE node_id = ? AND status = 'PENDING'", (node_id,)) as cursor:
            rows = await cursor.fetchall()
            for r in rows:
                pending_cmds.append({"cmd_id": r[0], "action": r[1], "payload": json.loads(r[2])})
        if pending_cmds:
            for cmd in pending_cmds:
                await conn.execute("UPDATE command_queue SET status='PROCESSING' WHERE cmd_id=?", (cmd["cmd_id"],))
            await conn.commit()
        await conn.close()
    except: pass

    return {"status": "success", "commands": pending_cmds}
