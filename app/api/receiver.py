from fastapi import APIRouter, Request
from app.core.state import REALTIME_NODES, BANNED_NODES, LICENSE_LIMIT, LIVE_GRAPHS_CACHE, FLEET_LIVE_CACHE
from app.core.db import save_metric, get_license_data, maintenance_active
from app.api.settings import get_db, get_async_db
from app.api.installers import get_agent_token, get_valid_agent_tokens
import datetime
import requests
import json
import threading
import time
import asyncio

# Durable node state: heartbeat -> RAM -> dirty set -> async flush to SQLite every 5s.
# Single uvicorn worker assumed (no --workers flag); per-process globals are safe.
_DIRTY_NODES = set()
_flush_task = None
_FLUSH_INTERVAL_SEC = 5

async def load_node_state():
    """Load persisted node state at startup. Nodes marked offline until a fresh heartbeat arrives."""
    try:
        _conn = await get_async_db()
        if _conn is None:
            return
        await _conn.execute("CREATE TABLE IF NOT EXISTS node_state (node_id TEXT PRIMARY KEY, data TEXT, updated_at TEXT)")
        await _conn.commit()
        async with _conn.execute("SELECT node_id, data FROM node_state") as _cur:
            async for _row in _cur:
                try:
                    _nd = json.loads(_row[1])
                    _nd["is_online"] = False
                    if _row[0] not in REALTIME_NODES:
                        REALTIME_NODES[_row[0]] = _nd
                except Exception:
                    pass
        await _conn.close()
    except Exception as e:
        print(f"[node_state] startup load failed: {e}")

async def flush_node_state_once():
    """Persist dirty nodes in a single transaction. Dirty IDs cleared only after successful commit."""
    if not _DIRTY_NODES:
        return
    _batch = list(_DIRTY_NODES)
    try:
        _conn = await get_async_db()
        if _conn is None:
            return
        for _nid in _batch:
            _nd = REALTIME_NODES.get(_nid)
            if _nd:
                await _conn.execute(
                    "INSERT OR REPLACE INTO node_state (node_id, data, updated_at) VALUES (?, ?, ?)",
                    (_nid, json.dumps(_nd), _nd.get("last_heartbeat", "")))
        await _conn.commit()
        await _conn.close()
        for _nid in _batch:
            _DIRTY_NODES.discard(_nid)
    except Exception as e:
        print(f"[node_state] flush failed, {len(_batch)} node(s) will retry: {e}")

async def _node_state_flusher():
    _cycles = 0
    while True:
        await asyncio.sleep(_FLUSH_INTERVAL_SEC)
        await flush_node_state_once()
        _cycles += 1
        if _cycles >= 60:
            _cycles = 0
            try:
                _ck_conn = await get_async_db()
                if _ck_conn is not None:
                    await _ck_conn.execute("PRAGMA wal_checkpoint(PASSIVE);")
                    await _ck_conn.close()
            except Exception:
                pass

def ensure_flush_worker():
    """Start the background flush worker (idempotent). Called at app startup via lifespan."""
    global _flush_task
    try:
        if _flush_task is None or _flush_task.done():
            _flush_task = asyncio.create_task(_node_state_flusher())
    except Exception as e:
        print(f"[node_state] worker start failed: {e}")
import os
import collections
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.application import MIMEApplication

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

async def async_log_lifecycle_event(node_id, hostname, event_type, message, status="INFO"):
    try:
        conn = await get_async_db()
        _supp = 1 if maintenance_active(node_id) else 0
        await conn.execute(
            "INSERT INTO incident_logs (timestamp, node_id, hostname, service, incident_type, message, status, suppressed) VALUES (datetime('now', 'localtime'), ?, ?, 'SYSTEM', ?, ?, ?, ?)",
            (node_id, hostname, event_type, message, status, _supp)
        )
        await conn.commit()
        await conn.close()
    except: pass
    try:
        log_file = "/root/server-doctor/telemetry.log"
        now = datetime.datetime.now().strftime("%b %d %H:%M:%S")
        clean_msg = f"{now} | [{status}] | @{hostname} | SYSTEM | {message.replace(chr(10), ' ➜ ')}\n"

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
        try:
            await conn.execute("CREATE TABLE IF NOT EXISTS pending_uninstalls (node_id TEXT PRIMARY KEY, hostname TEXT, requested_at TEXT)")
            _c_action, _c_node, _c_iid = None, None, None
            async with conn.execute("SELECT action, node_id, install_id FROM command_queue WHERE cmd_id=?", (data.get("cmd_id"),)) as _cur:
                _crow = await _cur.fetchone()
                if _crow:
                    _c_action, _c_node, _c_iid = _crow[0], _crow[1], _crow[2]
        except Exception:
            _c_action, _c_node, _c_iid = None, None, None

        # DUAL AGENT AUTHENTICATION: per-agent secret OR constant-time fleet token
        import hmac as _hm_cr
        from app.api.enrollment import verify_agent_secret_hash as _verify_sec_cr
        _auth_ok = False
        _req_node = data.get("node_id") or _c_node or ""
        _req_secret = data.get("agent_secret", "")
        if _req_secret and _req_node:
            try:
                async with conn.execute("SELECT secret_hash, revoked_at FROM agent_credentials WHERE node_id=?", (_req_node,)) as _acur:
                    _arow = await _acur.fetchone()
                if _arow and not _arow[1] and _arow[0]:
                    if await asyncio.to_thread(_verify_sec_cr, _req_secret, _arow[0]):
                        _auth_ok = True
            except Exception:
                pass
        if not _auth_ok:
            try:
                _valid_tokens = await asyncio.to_thread(get_valid_agent_tokens)
            except Exception:
                _valid_tokens = []
            _tok = data.get("agent_token", "")
            if _tok:
                for _vt in _valid_tokens:
                    if _hm_cr.compare_digest(str(_vt), str(_tok)):
                        _auth_ok = True
                        break
        if not _auth_ok:
            await conn.close()
            return {"status": "error", "reason": "invalid_agent_token"}

        _res_str = str(data.get("result", "") or "")
        _cmd_st = "FAILED" if _res_str.startswith(("FAILED:", "DENIED:", "ERROR:")) else "COMPLETED"
        await conn.execute("UPDATE command_queue SET status=?, result=? WHERE cmd_id=?", (_cmd_st, _res_str, data.get("cmd_id")))
        
        if _c_action == "uninstall" and _c_node:
            # Ensure deleted node cannot remain as a ghost in RAM or node_state
            REALTIME_NODES.pop(_c_node, None)
            _DIRTY_NODES.discard(_c_node)
            try:
                await conn.execute("DELETE FROM node_state WHERE node_id=?", (_c_node,))
            except Exception:
                pass
            if _c_iid:
                # Unified lifecycle: revoke THIS install only (idempotent UPDATE).
                await conn.execute("CREATE TABLE IF NOT EXISTS installs (install_id TEXT PRIMARY KEY, node_id TEXT, status TEXT, created_at TEXT)")
                await conn.execute("UPDATE installs SET status='revoked' WHERE install_id=?", (_c_iid,))
            else:
                # Legacy path (command without install_id): keep old pending/ban behavior.
                await conn.execute("DELETE FROM pending_uninstalls WHERE node_id=?", (_c_node,))
                await conn.execute("CREATE TABLE IF NOT EXISTS banned_agents (node_id TEXT, token TEXT, PRIMARY KEY(node_id, token))")
                await conn.execute("INSERT OR REPLACE INTO banned_agents (node_id, token) VALUES (?, ?)", (_c_node, data.get("agent_token")))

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

    # Old Dynamic Banned Nodes Logic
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

    # Unified install lifecycle (single source of truth): each heartbeat upserts its
    # install as active; revoked installs terminate pre-auth. A pending_uninstall
    # install proceeds ONLY while its uninstall command is still PENDING (graceful path).
    _iid2 = data.get("install_id")
    try:
        if _iid2:
            _rc2 = await get_async_db()
            await _rc2.execute("CREATE TABLE IF NOT EXISTS installs (install_id TEXT PRIMARY KEY, node_id TEXT, status TEXT, created_at TEXT)")
            # Q3 (Claude): pre-auth = READ-ONLY. Never create active install from unauthenticated input.
            _istatus = None
            async with _rc2.execute("SELECT status FROM installs WHERE install_id=?", (_iid2,)) as _cur2:
                _irow = await _cur2.fetchone()
                if _irow:
                    _istatus = _irow[0]
            _terminate = (_istatus == "revoked")
            if not _terminate and _istatus == "pending_uninstall":
                _up = None
                async with _rc2.execute("SELECT 1 FROM command_queue WHERE install_id=? AND action='uninstall' AND status='PENDING'", (_iid2,)) as _cur3:
                    _up = await _cur3.fetchone()
                _terminate = not _up
            await _rc2.close()
            if _terminate:
                return {"status": "terminate"}
    except Exception as _e:
        import logging as _lg
        _lg.getLogger(__name__).warning("pre-auth installs check failed, failing closed: %r", _e)
        return {"status": "rejected", "reason": "revocation_check_failed"}
    # Pre-auth banned-token check (same chicken-egg fix as above).
    try:
        _bac = await get_async_db()
        await _bac.execute("CREATE TABLE IF NOT EXISTS banned_agents (node_id TEXT, token TEXT, PRIMARY KEY(node_id, token))")
        _banned = None
        async with _bac.execute("SELECT 1 FROM banned_agents WHERE node_id=? AND token=?", (node_id, data.get("agent_token"))) as _bacur:
            _banned = await _bacur.fetchone()
        await _bac.close()
        if _banned:
            return {"status": "terminate"}
    except Exception as _e:
        import logging as _lg2
        _lg2.getLogger(__name__).warning("pre-auth banned_agents check failed, failing closed: %r", _e)
        return {"status": "rejected", "reason": "revocation_check_failed"}
    # Agent authentication: per-agent secret (PBKDF2, legacy SHA-256 fallback) or fleet token (legacy)
    import hmac as _hm
    from app.api.enrollment import verify_agent_secret_hash as _verify_secret
    _auth_ok = False
    _agent_secret = data.get("agent_secret", "")
    if _agent_secret:
        try:
            _ac = await get_async_db()
            _arow = None
            async with _ac.execute("SELECT secret_hash, revoked_at FROM agent_credentials WHERE node_id=?", (node_id,)) as _acur:
                _arow = await _acur.fetchone()
            await _ac.close()
            if _arow and not _arow[1] and _arow[0]:
                if await asyncio.to_thread(_verify_secret, _agent_secret, _arow[0]):
                    _auth_ok = True
        except Exception:
            pass
    if not _auth_ok:
        try:
            _valid_tokens = await asyncio.to_thread(get_valid_agent_tokens)
        except Exception:
            _valid_tokens = []
        _tok = data.get("agent_token", "")
        for _vt in _valid_tokens:
            if _hm.compare_digest(str(_vt), str(_tok)):
                _auth_ok = True
                break
    if not _auth_ok:
        return {"status": "rejected", "reason": "invalid_agent_token"}

    # Q3 (Claude): post-auth registration + immediate pending_uninstall short-circuit.
    # CRITICAL FIX: If this install (or node) is marked 'pending_uninstall', deliver
    # the uninstall command and return IMMEDIATELY BEFORE re-adding to REALTIME_NODES!
    if _iid2:
        try:
            _rc3 = await get_async_db()
            _cur_st = None
            async with _rc3.execute("SELECT status FROM installs WHERE install_id=?", (_iid2,)) as _c3:
                _r3 = await _c3.fetchone()
                if _r3:
                    _cur_st = _r3[0]
            if _cur_st == "pending_uninstall":
                REALTIME_NODES.pop(node_id, None)
                _DIRTY_NODES.discard(node_id)
                await _rc3.execute("DELETE FROM node_state WHERE node_id=?", (node_id,))
                _u_cmds = []
                async with _rc3.execute(
                    "SELECT cmd_id, action, payload FROM command_queue WHERE install_id=? AND action='uninstall' AND status='PENDING'",
                    (_iid2,)
                ) as _ucur:
                    for _ur in await _ucur.fetchall():
                        _u_cmds.append({"cmd_id": _ur[0], "action": _ur[1], "payload": json.loads(_ur[2])})
                for _uc in _u_cmds:
                    await _rc3.execute("UPDATE command_queue SET status='PROCESSING' WHERE cmd_id=?", (_uc["cmd_id"],))
                await _rc3.execute("UPDATE installs SET status='revoked' WHERE install_id=?", (_iid2,))
                await _rc3.commit()
                await _rc3.close()
                if _u_cmds:
                    return {"status": "success", "commands": _u_cmds}
                return {"status": "terminate"}

            await _rc3.execute(
                "INSERT OR IGNORE INTO installs(install_id, node_id, status, created_at) VALUES (?, ?, 'active', ?)",
                (_iid2, node_id, now.isoformat()))
            await _rc3.execute(
                "UPDATE installs SET status='revoked' WHERE node_id=? AND install_id != ? AND status='active'",
                (node_id, _iid2))
            await _rc3.commit()
            await _rc3.close()
        except Exception:
            pass

    # 🗑️ PENDING UNINSTALL
    try:
        _pu_conn = await get_async_db()
        _pu_hit = None
        _pu_cmds = []
        try:
            await _pu_conn.execute("CREATE TABLE IF NOT EXISTS pending_uninstalls (node_id TEXT PRIMARY KEY, hostname TEXT, requested_at TEXT)")
            await _pu_conn.execute("CREATE TABLE IF NOT EXISTS command_queue (cmd_id TEXT PRIMARY KEY, node_id TEXT, action TEXT, payload TEXT, status TEXT, result TEXT, timestamp DATETIME DEFAULT CURRENT_TIMESTAMP, install_id TEXT)")
            async with _pu_conn.execute("SELECT 1 FROM pending_uninstalls WHERE node_id=?", (node_id,)) as _pu_cur:
                _pu_hit = await _pu_cur.fetchone()
            if _iid2 and _pu_hit:
                # Unified lifecycle governs install_id agents; ignore stale node_id-keyed legacy rows.
                _pu_hit = None
            if _pu_hit:
                async with _pu_conn.execute("SELECT cmd_id, action, payload FROM command_queue WHERE node_id=? AND action='uninstall' AND status='PENDING'", (node_id,)) as _pu_cur2:
                    _pu_rows = await _pu_cur2.fetchall()
                    for _r in _pu_rows:
                        _pu_cmds.append({"cmd_id": _r[0], "action": _r[1], "payload": json.loads(_r[2])})
                for _c in _pu_cmds:
                    await _pu_conn.execute("UPDATE command_queue SET status='PROCESSING' WHERE cmd_id=?", (_c["cmd_id"],))
                await _pu_conn.commit()
        finally:
            await _pu_conn.close()
        if _pu_hit:
            if not _pu_cmds:
                return {"status": "terminate"}
            return {"status": "success", "commands": _pu_cmds}
    except Exception:
        pass

    # 🛡️ LICENSE NODE-LIMIT
    if node_id not in REALTIME_NODES:
        try:
            _lic = await asyncio.to_thread(get_license_data)
            _max_nodes = int(str(_lic.get("max_nodes", "1")).strip() or 1)
        except Exception:
            _max_nodes = 1
        if len(REALTIME_NODES) >= _max_nodes:
            return {"status": "license_limit", "reason": f"License allows {_max_nodes} node(s)."}

    is_new_connection = False
    if node_id not in REALTIME_NODES or not REALTIME_NODES[node_id].get("is_online"):
        is_new_connection = True

    data.pop("agent_token", None)
    REALTIME_NODES[node_id] = { **data, "id": node_id, "ip_address": client_ip, "last_heartbeat": now.isoformat(), "is_online": True }
    _DIRTY_NODES.add(node_id)
    ensure_flush_worker()  # safety net; worker also starts at app lifespan

    if is_new_connection:
        asyncio.create_task(async_log_lifecycle_event(node_id, hostname, "NODE_ONLINE", "Agent handshake verified. Connection established.", status="SUCCESS"))

    time_str = now.strftime('%H:%M:%S')
    LIVE_GRAPHS_CACHE[node_id].append({
        "time": time_str,
        "cpu": data.get("cpu_usage", 0),
        "ram": data.get("ram_usage", 0),
        "disk": data.get("disk_usage", 0)
    })

    asyncio.create_task(asyncio.to_thread(save_metric, node_id, hostname, data.get("cpu_usage", 0), data.get("ram_usage", 0), data.get("disk_usage", 0)))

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
                        asyncio.create_task(async_log_lifecycle_event(node_id, hostname, "RESOURCE_CRITICAL", msg, status="CRITICAL"))
                        queue_alert(hostname, metric_name, "🔴 *HARDWARE CRITICAL*", "Limit Exceeded", msg, channel)
                        ALERT_TRACKER[tracker_key]["alert_sent"] = True
                        ALERT_TRACKER[tracker_key]["severity"] = "CRITICAL"

                elif warn_limit > 0 and float(current_val) >= float(warn_limit):
                    if tracker_key not in ALERT_TRACKER: ALERT_TRACKER[tracker_key] = {"start_time": now, "severity": "WARNING", "alert_sent": False}
                    duration_passed = (now - ALERT_TRACKER[tracker_key]["start_time"]).total_seconds()
                    if duration_passed >= target_duration_sec and not ALERT_TRACKER[tracker_key]["alert_sent"]:
                        msg = f"Warning: {metric_name} is elevated at {current_val}% (Threshold: {warn_limit}%)"
                        if top_processes and "CPU" in metric_name.upper(): msg += f" | 🕵️ DIAGNOSTIC SNAPSHOT:\n{top_processes}"
                        asyncio.create_task(async_log_lifecycle_event(node_id, hostname, "RESOURCE_WARNING", msg, status="WARNING"))
                        ALERT_TRACKER[tracker_key]["alert_sent"] = True
                        ALERT_TRACKER[tracker_key]["severity"] = "WARNING"

                elif float(current_val) <= max(0.0, float(warn_limit if warn_limit > 0 else crit_limit) - 5.0):
                    if tracker_key in ALERT_TRACKER:
                        if ALERT_TRACKER[tracker_key]["alert_sent"]:
                            prev_sev = ALERT_TRACKER[tracker_key]["severity"]
                            msg = f"{metric_name} load stabilized back to {current_val}%."
                            asyncio.create_task(async_log_lifecycle_event(node_id, hostname, "RECOVERY_SUCCESS", msg, status="SUCCESS"))
                            if prev_sev == "CRITICAL": queue_alert(hostname, metric_name, "✅ *SYSTEM RECOVERED*", "Resolved", msg, channel)
                        del ALERT_TRACKER[tracker_key]
        await conn.close()
    except: pass

    pending_cmds = []
    try:
        conn = await get_async_db()
        await conn.execute("CREATE TABLE IF NOT EXISTS command_queue (cmd_id TEXT PRIMARY KEY, node_id TEXT, action TEXT, payload TEXT, status TEXT, result TEXT, timestamp DATETIME DEFAULT CURRENT_TIMESTAMP, install_id TEXT)")
        # Install-scoped delivery: install_id agents get their own commands plus
        # machine-scoped (NULL) non-uninstall commands. Legacy NULL uninstalls
        # never reach install_id agents.
        if _iid2:
            _dq = "SELECT cmd_id, action, payload FROM command_queue WHERE node_id = ? AND status = 'PENDING' AND (install_id = ? OR (install_id IS NULL AND action != 'uninstall'))"
            _dparams = (node_id, _iid2)
        else:
            _dq = "SELECT cmd_id, action, payload FROM command_queue WHERE node_id = ? AND status = 'PENDING' AND install_id IS NULL"
            _dparams = (node_id,)
        async with conn.execute(_dq, _dparams) as cursor:
            rows = await cursor.fetchall()
            for r in rows:
                pending_cmds.append({"cmd_id": r[0], "action": r[1], "payload": json.loads(r[2])})
        if pending_cmds:
            for cmd in pending_cmds:
                await conn.execute("UPDATE command_queue SET status='PROCESSING' WHERE cmd_id=?", (cmd["cmd_id"],))
            await conn.commit()
        await conn.close()
    except: pass

    # ── Service-rules version sync (zero-cost heartbeat piggybacking) ──────────
    # Agent sends its local rules_version + svc_snapshot ({svc: status} for watched
    # services only). Master updates service_catalog ONLY when a status changes
    # (dirty detection = zero unnecessary DB writes). If master version > agent's,
    # the full rules payload is embedded in the response so the agent resyncs
    # without an extra round-trip, keeping agent CPU < 0.1%.
    _rules_payload = None
    try:
        import time as _rt
        _agent_rules_ver = int(data.get("rules_version", 0) or 0)
        _svc_snapshot = data.get("svc_snapshot")  # {service_name: status}

        # ── Dirty-detection: update service_catalog only on state change ──────
        if _svc_snapshot and isinstance(_svc_snapshot, dict):
            _snap_conn = await get_async_db()
            try:
                _now_ts = int(_rt.time())
                _status_map = {
                    "running": "running", "up": "running", "active": "running",
                    "stopped": "stopped", "inactive": "stopped", "dead": "stopped",
                    "down": "stopped", "failed": "failed", "error": "failed",
                }
                for _svc_name, _svc_status in list(_svc_snapshot.items())[:50]:  # guard
                    if not isinstance(_svc_name, str) or len(_svc_name) > 64:
                        continue
                    _norm = _status_map.get(str(_svc_status or "").lower(), "unknown")
                    # Only write on actual state change
                    _existing = None
                    async with _snap_conn.execute(
                        "SELECT status FROM service_catalog WHERE node_id=? AND service_name=?",
                        (node_id, _svc_name)
                    ) as _sc:
                        _existing = await _sc.fetchone()
                    if not _existing or _existing[0] != _norm:
                        await _snap_conn.execute(
                            "INSERT INTO service_catalog"
                            " (node_id, service_name, last_seen, status, display_name, start_type)"
                            " VALUES (?,?,?,?,?,?)"
                            " ON CONFLICT(node_id, service_name) DO UPDATE SET"
                            " status=excluded.status, last_seen=excluded.last_seen",
                            (node_id, _svc_name, _now_ts, _norm, _svc_name, "auto")
                        )
                await _snap_conn.commit()
            except Exception:
                pass
            finally:
                try:
                    await _snap_conn.close()
                except Exception:
                    pass

        # ── Rules version check: embed rules in response if agent is stale ────
        _rv_conn = await get_async_db()
        try:
            _master_ver = 0
            async with _rv_conn.execute(
                "SELECT MAX(version) FROM service_rules WHERE node_id=?", (node_id,)
            ) as _rvc:
                _rr = await _rvc.fetchone()
                if _rr and _rr[0]:
                    _master_ver = int(_rr[0])
            if _master_ver > _agent_rules_ver:
                _rules_rows = []
                async with _rv_conn.execute(
                    "SELECT service_name, version, desired_state, auto_heal_on, retry_limit,"
                    " window_min, backoff_json, alert_channel, custom_message, maintenance_until"
                    " FROM service_rules WHERE node_id=?",
                    (node_id,)
                ) as _rrc:
                    async for _rrr in _rrc:
                        _rules_rows.append({
                            "service_name": _rrr[0], "version": _rrr[1],
                            "desired_state": _rrr[2], "auto_heal_on": bool(_rrr[3]),
                            "retry_limit": _rrr[4], "window_min": _rrr[5],
                            "backoff_json": _rrr[6], "alert_channel": _rrr[7],
                            "custom_message": _rrr[8], "maintenance_until": _rrr[9],
                        })
                if _rules_rows:
                    _rules_payload = {"version": _master_ver, "rules": _rules_rows}
        except Exception:
            pass
        finally:
            try:
                await _rv_conn.close()
            except Exception:
                pass
    except Exception:
        pass
    # ── End service sync ────────────────────────────────────────────────────────

    resp = {"status": "success", "commands": pending_cmds}
    if _rules_payload:
        resp["rules_sync"] = _rules_payload
    return resp
