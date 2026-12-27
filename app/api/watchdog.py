import os
import time
import uuid
import asyncio
from fastapi import APIRouter, WebSocket, WebSocketDisconnect, Depends
from datetime import datetime
from app.core.state import REALTIME_NODES
from app.api.settings import get_db
from app.core.db import save_incident, maintenance_active
from app.core import db as _dbmod
from app.core.validation import validate_rule_payload
from app.core import watchdog_v2 as _watchdog_v2
from app.core.auth import get_current_user, require_permission
from app.core.sealing import seal_payload_for_node as _seal
import sqlite3
import json
import threading
from app.api.nodes import SERVICE_CACHE

router = APIRouter(prefix="/api/v1/watchdog", tags=["Auto-Healing Watchdog"])

def _telemetry_log_file():
    """Path of the telemetry log.

    Integration (2026-11-16): the log lives next to the database file, so a
    fresh install on its own data directory (SERVER_DOCTOR_DB_PATH) never
    writes into the old /root/server-doctor path. Read lazily so test
    harnesses that repoint DB_PATH get the matching log path. Default
    (no env override) is the historical /root/server-doctor/telemetry.log.
    """
    try:
        return os.path.join(os.path.dirname(os.path.abspath(_dbmod.DB_PATH)), "telemetry.log")
    except Exception:
        return "/root/server-doctor/telemetry.log"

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
        with open(_telemetry_log_file(), "a") as f:
            f.write(log_line)
    except: pass

@router.delete("/resource-rule/{node_id}/{metric}")
async def delete_resource_rule(node_id: str, metric: str, _auth = Depends(require_permission("servers_control"))):
    # resource_rules has no id column; its primary key is (node_id, metric).
    # The old WHERE id = ? form never matched a row, yet still returned
    # success. Delete by the real key and report honestly when nothing matches.
    try:
        conn = get_db()
        cur = conn.execute("DELETE FROM resource_rules WHERE node_id = ? AND metric = ?", (node_id, metric))
        conn.commit()
        deleted = cur.rowcount
        conn.close()
        if deleted == 0:
            return {"status": "error", "message": f"No resource rule found for node '{node_id}' metric '{metric}'."}
        append_telemetry_log("Admin", "SYSTEM", "INFO", f"Deleted Resource Rule: {node_id}/{metric}")
        return {"status": "success", "deleted": deleted}
    except Exception as e:
        return {"status": "error", "message": str(e)}

@router.put("/resource-rule/{node_id}/{metric}")
async def update_resource_rule(node_id: str, metric: str, payload: dict, _auth = Depends(require_permission("servers_control"))):
    auto_migrate_rules()
    # Key is the (node_id, metric) pair from the URL; the payload carries the
    # new values (payload node_id/metric, when present, allow a rename).
    # NB-B4 (Phase 5): thresholds are validated server-side before the
    # write — an inverted pair or an out-of-range value is rejected
    # with an honest error, never silently clamped or stored broken.
    merged = dict(payload or {})
    merged["node_id"] = payload.get("node_id") or node_id
    merged["metric"] = payload.get("metric") or metric
    clean, err = validate_rule_payload(merged)
    if err:
        return {"status": "error", "message": err}
    try:
        new_node_id = clean["node_id"]
        new_metric = clean["metric"]
        conn = get_db()
        cur = conn.execute("UPDATE resource_rules SET node_id=?, metric=?, threshold=?, channel=?, duration=?, warning_threshold=? WHERE node_id=? AND metric=?",
                     (new_node_id, new_metric, clean["threshold"], clean["channel"], clean["duration"], clean["warning_threshold"], node_id, metric))
        conn.commit()
        updated = cur.rowcount
        conn.close()
        if updated == 0:
            return {"status": "error", "message": f"No resource rule found for node '{node_id}' metric '{metric}'."}
        append_telemetry_log("Admin", "SYSTEM", "INFO", f"Updated Resource Rule: {node_id}/{metric}")
        return {"status": "success", "updated": updated}
    except Exception as e:
        return {"status": "error", "message": str(e)}

@router.websocket("/telemetry/stream")
async def telemetry_stream(websocket: WebSocket):
    await websocket.accept()
    _log_file = _telemetry_log_file()
    try:
        os.makedirs(os.path.dirname(_log_file) or ".", exist_ok=True)
        if not os.path.exists(_log_file):
            with open(_log_file, 'w') as f:
                f.write("--- TELEMETRY STREAM INITIALIZED ---\n")
    except Exception:
        pass
    try:
        last_mtime = 0
        last_sent_lines = []
        ping_counter = 0
        while True:
            try:
                if os.path.exists(_log_file):
                    current_mtime = os.path.getmtime(_log_file)
                    if current_mtime != last_mtime:
                        with open(_log_file, "r") as f:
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
    # Roadmap Phase 1 (1d): a service name outside the allowlist is
    # refused before anything is written or queued — it reaches the
    # agent, which hands it to systemctl / the Service Control
    # Manager, so a hostile string must never get that far.
    from app.core import service_rules as _srules
    if not _srules.is_valid_service_name(service_name):
        return {"status": "error", "message": "Invalid service name."}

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

    # Roadmap Phase 1 (1a): the fleet policy is also written into
    # service_rules — the single source of truth — for every known
    # node, online now or offline (offline nodes learn it from the
    # heartbeat version sync when they return). global_policies
    # stays as the fleet-wide policy record the remediation page
    # reads; service_rules is the per-node enforcement truth. A
    # service an admin stopped manually keeps its intentionally_
    # stopped intent: deploying auto-heal fleet-wide must not
    # silently re-enable a service someone stopped on purpose.
    _rule_versions = {}
    try:
        _sr_conn = get_db()
        _known = set(target_nodes)
        if is_global:
            try:
                for _r in _sr_conn.execute("SELECT node_id FROM node_state"):
                    if _r[0]:
                        _known.add(_r[0])
            except Exception:
                pass
        for _nid in sorted(_known):
            try:
                _existing = _srules.get_rule(_sr_conn, _nid, service_name)
                _desired = None
                if not (_existing and _existing.get("desired_state")
                        == "intentionally_stopped"):
                    _desired = "keep_running"
                _row, _ver = _srules.upsert_rule(
                    _sr_conn, _nid, service_name, int(time.time()),
                    actor="admin", desired_state=_desired,
                    auto_heal_on=is_auto_start,
                    retry_limit=max_retries if is_auto_start else 0)
                _rule_versions[_nid] = int(_ver)
            except Exception:
                continue
        _sr_conn.commit()
        _sr_conn.close()
    except Exception:
        pass

    def broadcast_to_fleet():
        import uuid as _w_uuid
        for n_id in target_nodes:
            node = REALTIME_NODES.get(n_id)
            if node and node.get("is_online"):
                rule_payload = {
                    "service": service_name, "auto_start": is_auto_start,
                    "max_retries": max_retries if is_auto_start else -1, "cpu_alert_threshold": payload.get("cpu_alert_threshold", 0),
                    "fallback": "HALT_ALERT", "alert_channel": alert_channel, "custom_message": payload.get("custom_message", ""),
                    "desired_state": "keep_running", "rule_version": _rule_versions.get(n_id, 0), "rule_action": "upsert"
                }
                try:
                    _qconn = get_db()
                    _qconn.execute(
                        "INSERT INTO command_queue (cmd_id, node_id, action, payload, sealed, status, install_id, expires_at) VALUES (?, ?, 'set_rule', ?, ?, 'PENDING', ?, ?)",
                        (str(_w_uuid.uuid4()), n_id, *_seal(n_id, rule_payload), node.get("install_id"), int(time.time()) + 300)
                    )
                    _qconn.commit()
                    _qconn.close()
                except Exception:
                    pass
                # Roadmap Phase 0: no direct push to the agent local port any more — the port is closed; the queued command above reaches the agent on its next heartbeat instead.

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
    # Roadmap Phase 0 (NB-P0-1): this endpoint was unauthenticated —
    # anyone on the LAN could inject fake CRASH_RESTART /
    # WATCHDOG_HALTED alerts for any node, writing incidents and
    # driving Watchdog v2 flap/halt logic. Agents authenticate here
    # exactly like on the heartbeat (per-agent secret first, fleet
    # token otherwise, sunset and migrated-node rules apply). Nothing
    # is written before this check passes.
    from app.core.agent_auth import authenticate_agent_sync as _auth_alert
    _ok, _method, _reason = await asyncio.to_thread(
        _auth_alert, node_id,
        payload.get("agent_secret", ""), payload.get("agent_token", ""))
    if not _ok:
        return {"status": "error", "reason": _reason or "invalid_agent_token"}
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

    # Watchdog v2 (Phase 5, blueprint section 10.5): master-side flap
    # detection, disk-free check and maintenance integration for crash
    # restarts. The agent still does the restart itself; the master
    # decides whether the auto-heal loop is allowed to continue.
    # Roadmap Phase 1 (1c) guard: a crash report for a service whose
    # desired state is intentionally_stopped (or maintenance) must
    # never drive flap/halt logic. The agent honours the intent and
    # should not send the alert at all — but a stale agent, a
    # hand-sent alert, or a race between a manual stop and a crash
    # must not let the master restart a service an admin stopped.
    # The event is recorded (so the crash is not hidden) and the
    # alert below still goes out; only the heal machinery is skipped.
    v2_action = "none"
    _manual_stop = False
    if alert_type == "CRASH_RESTART":
        try:
            from app.core import service_rules as _srules
            _sc = get_db()
            _rule = _srules.get_rule(_sc, node_id, service)
            _sc.close()
            if _rule and _rule.get("desired_state") in (
                    "intentionally_stopped", "maintenance"):
                _manual_stop = True
        except Exception:
            _manual_stop = False
    if _manual_stop:
        try:
            _wconn = get_db()
            _watchdog_v2.ensure_watchdog_tables(_wconn)
            _watchdog_v2.record_restart_event(
                _wconn, node_id, service, "restart_suppressed_manual_stop",
                "Service is intentionally stopped; crash report ignored"
                " by auto-heal.")
            _wconn.close()
        except Exception:
            pass
        save_incident(node_id, hostname, service, "WATCHDOG_RESTART_SKIPPED",
                      "Restart skipped: %s was stopped manually by an"
                      " administrator. Auto-heal will not restart it."
                      % service, "INFO")
        v2_action = "manual_stop_suppressed"
    elif alert_type == "CRASH_RESTART":
        try:
            _wconn = get_db()
            _watchdog_v2.ensure_watchdog_tables(_wconn)
            # Roadmap Phase 1 (1c, live-soak finding): a crash report
            # for a service whose auto-heal is ALREADY halted must not
            # record a 'crash' event at all — only the suppression.
            # The old order recorded the crash first and the
            # suppression second, so a halted service that kept
            # crashing polluted the flap history with crash events for
            # a failure that was already halted. The manual-stop guard
            # above records only the suppression, and the halt path
            # must match it. The flap check below still sees the
            # current crash, because it is recorded before the check
            # runs.
            if _watchdog_v2.halt_active(_wconn, node_id, service):
                _watchdog_v2.record_restart_event(
                    _wconn, node_id, service, "restart_suppressed_halted",
                    "Auto-heal is halted for this service.")
                v2_action = "halted_suppressed"
            else:
                _watchdog_v2.record_restart_event(
                    _wconn, node_id, service, "crash", initial_message[:200])
                if maintenance_active(node_id):
                    _watchdog_v2.record_restart_event(
                        _wconn, node_id, service, "restart_skipped_maintenance",
                        "Node is inside a maintenance window.")
                    save_incident(node_id, hostname, service, "WATCHDOG_RESTART_SKIPPED",
                                  "Restart skipped: node is inside a maintenance window.", "INFO")
                    v2_action = "maintenance_skipped"
                else:
                    disk_pct = _watchdog_v2.last_disk_pct(_wconn, node_id)
                    if _watchdog_v2.is_disk_full(disk_pct):
                        _watchdog_v2.record_restart_event(
                            _wconn, node_id, service, "restart_skipped_disk_full",
                            "Disk at %s%%." % disk_pct)
                        save_incident(node_id, hostname, service, "WATCHDOG_RESTART_SKIPPED",
                                      "Restart skipped: disk is %.1f%% full. Free disk space before restarting %s." % (disk_pct, service), "WARNING")
                        v2_action = "disk_full_skipped"
                    elif _watchdog_v2.is_flapping(_wconn, node_id, service):
                        reason = ("%d restarts of %s in 10 minutes — flapping, auto-heal halted."
                                  % (_watchdog_v2.FLAP_THRESHOLD, service))
                        _watchdog_v2.create_halt(_wconn, node_id, service, reason)
                        _watchdog_v2.record_restart_event(
                            _wconn, node_id, service, "halt", reason)
                        save_incident(node_id, hostname, service, "WATCHDOG_HALTED",
                                      reason, "FAILED")
                        _halt_rule = {"service": service, "auto_start": False,
                                      "max_retries": -1, "cpu_alert_threshold": 0,
                                      "fallback": "HALT_ALERT", "alert_channel": alert_channel,
                                      "custom_message": ""}
                        try:
                            _qconn = get_db()
                            _qconn.execute(
                                "INSERT INTO command_queue (cmd_id, node_id, action, payload, sealed, status, install_id, expires_at) VALUES (?, ?, 'set_rule', ?, ?, 'PENDING', ?, ?)",
                                (uuid.uuid4().hex, node_id, *_seal(node_id, _halt_rule),
                                 (REALTIME_NODES.get(node_id) or {}).get("install_id"), int(time.time()) + 300))
                            _qconn.commit()
                            _qconn.close()
                        except Exception:
                            pass
                        # Roadmap Phase 0: no direct push to the agent local port any more — the port is closed; the queued command above reaches the agent on its next heartbeat instead.
                        v2_action = "halt_created"
            _wconn.close()
        except Exception as _w2e:
            print(f"Watchdog v2 evaluation failed: {_w2e}")
    elif alert_type == "RECOVERY_SUCCESS":
        try:
            _wconn = get_db()
            _watchdog_v2.ensure_watchdog_tables(_wconn)
            _watchdog_v2.record_restart_event(
                _wconn, node_id, service, "recovery", initial_message[:200])
            _wconn.close()
        except Exception:
            pass
    # A halt created by this very alert replaces the crash header: the
    # operator is told the loop was stopped, not that a restart is
    # under way. A halted-suppressed crash is still reported (the
    # service keeps crashing while halted), and a disk-full skip keeps
    # the crash header with the reason in the body below.
    if alert_channel == "NONE": return {"status": "logged_silently"}

    from app.api.receiver import queue_alert

    if v2_action == "halt_created": header, status, action_text = "⛔ *WATCHDOG HALTED*", "🔴 CRASH LOOP DETECTED", "Auto-heal halted — flap detected"
    elif alert_type == "CRASH_RESTART": header, status, action_text = "🔄 *RECOVERY INITIATED*", "🔴 CRASHED", "Auto-Restarting"
    elif alert_type == "RECOVERY_SUCCESS": header, status, action_text = "✅ *AUTO-HEAL SUCCESSFUL*", "🟢 RUNNING STABLY", "Issue Resolved"
    elif alert_type == "WATCHDOG_HALTED": header, status, action_text = "⛔ *WATCHDOG HALTED*", "🔴 CRASH LOOP DETECTED", "Max retries reached."
    else: header, status, action_text = "⚠️ *HIGH LOAD DETECTED*", "🟡 WARNING", "System Warning"

    msg_body = f"Status: {status}\n"
    if v2_action == "disk_full_skipped":
        msg_body += "\nWatchdog v2: no restart was issued — the disk is full. Free disk space before restarting.\n"
    if v2_action == "maintenance_skipped":
        msg_body += "\nWatchdog v2: no restart was issued — the node is inside a maintenance window.\n"
    if v2_action == "manual_stop_suppressed":
        msg_body += "\nWatchdog v2: no restart was issued — the service was stopped manually by an administrator. Auto-heal will not restart it.\n"
    if v2_action == "halt_created":
        msg_body += "\nWatchdog v2: this service restarted 5 times in 10 minutes, so auto-heal is now halted. Resume it from the Watchdog page once the cause is fixed.\n"
    if custom_message and alert_type != "RECOVERY_SUCCESS": msg_body += f"\n📝 Admin Note: {custom_message}\n"
    if alert_type != "RECOVERY_SUCCESS":
        log_lines = str(deep_logs).strip().split('\n')
        short_logs = '\n'.join(log_lines[-8:])
        if len(short_logs) > 1000: short_logs = short_logs[-1000:]
        msg_body += f"\nCrash Logs:\n{short_logs.replace('`', '')}"

    queue_alert(hostname, service, header, action_text, msg_body, alert_channel, node_id=node_id,
                event_type="recovery" if alert_type == "RECOVERY_SUCCESS" else "alert")
    return {"status": "alert_sent"}

@router.post("/toggle")
async def toggle_rule(payload: dict, _auth = Depends(require_permission("servers_control"))):
    node_id = payload.get("node_id")
    service_name = payload.get("service_name")
    auto_start = payload.get("auto_start", False)
    # Roadmap Phase 1 (1d/1a): refuse a hostile service name, and
    # write the toggle into service_rules (the single source of
    # truth) so the heartbeat version sync — not just this one queued
    # command — carries it to the agent.
    from app.core import service_rules as _srules
    if not isinstance(service_name, str) or not _srules.is_valid_service_name(service_name):
        return {"status": "error", "message": "Invalid service name."}
    _toggle_ver = 0
    try:
        _tc = get_db()
        _existing = _srules.get_rule(_tc, node_id, service_name)
        _desired = None
        if not (_existing and _existing.get("desired_state")
                == "intentionally_stopped"):
            _desired = "keep_running"
        _row, _toggle_ver = _srules.upsert_rule(
            _tc, node_id, service_name, int(time.time()), actor="admin",
            desired_state=_desired, auto_heal_on=bool(auto_start),
            retry_limit=3 if auto_start else 0)
        _tc.commit()
        _tc.close()
    except Exception:
        pass
    node = REALTIME_NODES.get(node_id)
    if not node or not node.get("is_online"): return {"status": "error"}
    try:
        import uuid as _w_uuid2
        _rule_p = {"service": service_name, "auto_start": auto_start, "max_retries": 3 if auto_start else -1, "cpu_alert_threshold": 0, "desired_state": "keep_running", "rule_version": int(_toggle_ver), "rule_action": "upsert"}
        try:
            _qc2 = get_db()
            _qc2.execute(
                "INSERT INTO command_queue (cmd_id, node_id, action, payload, sealed, status, install_id, expires_at) VALUES (?, ?, 'set_rule', ?, ?, 'PENDING', ?, ?)",
                (str(_w_uuid2.uuid4()), node_id, *_seal(node_id, _rule_p), node.get("install_id"), int(time.time()) + 300)
            )
            _qc2.commit()
            _qc2.close()
        except Exception:
            pass
        # Roadmap Phase 0: no direct push to the agent local port any more — the port is closed; the queued command above reaches the agent on its next heartbeat instead.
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
    # Roadmap Phase 1 (1d/1a): refuse a hostile service name, and
    # write the maintenance window into service_rules through the
    # shared helper (node-monotonic version, manual-stop intent
    # preserved when the window is cleared).
    from app.core import service_rules as _srules
    if not isinstance(service_name, str) or not _srules.is_valid_service_name(service_name):
        return {"status": "error", "message": "Invalid service name."}
    _maint_ver = 0
    try:
        _mc = get_db()
        _row, _maint_ver = _srules.set_maintenance(
            _mc, node_id, service_name, int(hours or 0), "", int(time.time()),
            actor="admin")
        _mc.commit()
        _mc.close()
    except Exception:
        pass
    node = REALTIME_NODES.get(node_id)
    if not node or not node.get("is_online"): return {"status": "error"}
    try:
        import uuid as _w_uuid3
        _maint_p = {"service": service_name, "hours": hours, "rule_version": int(_maint_ver)}
        try:
            _qc3 = get_db()
            _qc3.execute(
                "INSERT INTO command_queue (cmd_id, node_id, action, payload, sealed, status, install_id, expires_at) VALUES (?, ?, 'maintenance', ?, ?, 'PENDING', ?, ?)",
                (str(_w_uuid3.uuid4()), node_id, *_seal(node_id, _maint_p), node.get("install_id"), int(time.time()) + 300)
            )
            _qc3.commit()
            _qc3.close()
        except Exception:
            pass
        # Roadmap Phase 0: no direct push to the agent local port any more — the port is closed; the queued command above reaches the agent on its next heartbeat instead.

        if hours > 0: append_telemetry_log(f"Admin -> {node.get('hostname')}", service_name, "AUDIT", f"Muted alerts (Maintenance) for {hours} hr(s).")
        else: append_telemetry_log(f"Admin -> {node.get('hostname')}", service_name, "AUDIT", f"Resumed Watchdog monitoring.")

        if node_id in SERVICE_CACHE:
            del SERVICE_CACHE[node_id]

        return {"status": "success"}
    except: return {"status": "error"}

@router.get("/history")
async def get_recovery_history(_auth: dict = Depends(get_current_user)):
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
    # NB-B4 (Phase 5): same server-side validation as the update path.
    clean, err = validate_rule_payload(payload)
    if err:
        return {"status": "error", "message": err}
    try:
        conn = get_db()
        conn.execute("INSERT INTO resource_rules (node_id, metric, threshold, channel, duration, warning_threshold) VALUES (?, ?, ?, ?, ?, ?)",
                     (clean["node_id"], clean["metric"], clean["threshold"], clean["channel"], clean["duration"], clean["warning_threshold"]))
        conn.commit()
        conn.close()
        append_telemetry_log("Admin", "SYSTEM", "INFO", f"Set {clean['metric']} threshold to {clean['threshold']}% for {clean['node_id']}")
        return {"status": "success"}
    except Exception as e: return {"status": "error", "message": str(e)}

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

# ===== Watchdog v2 status / resume / guarded restart (Phase 5) =====

@router.get("/v2/status")
async def watchdog_v2_status(_auth=Depends(require_permission("servers"))):
    """Active halts, recent restart events and the backoff schedule."""
    try:
        conn = get_db()
        _watchdog_v2.ensure_watchdog_tables(conn)
        conn.row_factory = sqlite3.Row
        halts = [dict(r) for r in conn.execute(
            "SELECT node_id, service, halted_at, expires_at, reason,"
            " resumed_at, resumed_by FROM watchdog_halts"
            " WHERE resumed_at IS NULL ORDER BY halted_at DESC").fetchall()]
        events = [dict(r) for r in conn.execute(
            "SELECT node_id, service, event, detail, created_at"
            " FROM watchdog_restarts ORDER BY created_at DESC LIMIT 50").fetchall()]
        # Roadmap Phase 1 (1b): one retry-budget line per service with
        # recent activity, so the operator can see whether a new
        # failure would start from a fresh budget (stably recovered)
        # or from a partly spent one.
        _budgets = []
        try:
            _seen = set()
            for _ev in events:
                _key = (_ev["node_id"], _ev["service"])
                if _key in _seen:
                    continue
                _seen.add(_key)
                _budgets.append(_watchdog_v2.retry_budget_state(
                    conn, _ev["node_id"], _ev["service"]))
        except Exception:
            _budgets = []
        conn.close()
    except Exception as e:
        return {"status": "error", "message": str(e)}
    return {"status": "success", "halts": halts, "recent_events": events,
            "retry_budgets": _budgets,
            "flap_threshold": _watchdog_v2.FLAP_THRESHOLD,
            "flap_window_seconds": _watchdog_v2.FLAP_WINDOW_SEC,
            "backoff_seconds": list(_watchdog_v2.BACKOFF_SECONDS),
            "disk_full_percent": _watchdog_v2.DISK_FULL_PCT,
            "halt_ttl_seconds": _watchdog_v2.HALT_TTL_SEC,
            "stable_period_seconds": _watchdog_v2.STABLE_PERIOD_SEC}


@router.post("/v2/halts/{node_id}/{service}/resume")
async def watchdog_v2_resume(node_id: str, service: str,
                             current_user: dict = Depends(get_current_user),
                             _auth=Depends(require_permission("servers_control"))):
    """Break-glass resume: end a halt early and re-enable auto-heal.

    The resume is audit-logged (who, when) in the halt row and in the
    incident log. Re-enabling queues a set_rule (auto_start on) to the
    agent through the normal command channel; if the node is offline
    the rule still lands in the queue for its next heartbeat.
    """
    actor = str(current_user.get("username") or "admin")
    try:
        conn = get_db()
        _watchdog_v2.ensure_watchdog_tables(conn)
        resumed = _watchdog_v2.resume_halt(conn, node_id, service, actor)
        _watchdog_v2.record_restart_event(
            conn, node_id, service, "resume",
            "Halt ended early by %s." % actor)
        conn.close()
    except Exception as e:
        return {"status": "error", "message": str(e)}
    if not resumed:
        return {"status": "error",
                "message": "No active halt for %s on node %s." % (service, node_id)}
    rule_payload = {"service": service, "auto_start": True, "max_retries": 3,
                    "cpu_alert_threshold": 0, "fallback": "HALT_ALERT",
                    "alert_channel": "TELEGRAM", "custom_message": ""}
    try:
        _qconn = get_db()
        _qconn.execute(
            "INSERT INTO command_queue (cmd_id, node_id, action, payload, sealed, status, install_id, expires_at) VALUES (?, ?, 'set_rule', ?, ?, 'PENDING', ?, ?)",
            (uuid.uuid4().hex, node_id, *_seal(node_id, rule_payload),
             (REALTIME_NODES.get(node_id) or {}).get("install_id"), int(time.time()) + 300))
        _qconn.commit()
        _qconn.close()
    except Exception:
        pass
    save_incident(node_id, "Admin", service, "WATCHDOG_RESUMED",
                  "Auto-heal resumed early by %s." % actor, "INFO")
    return {"status": "success",
            "message": "Auto-heal resumed for %s on node %s." % (service, node_id)}


@router.post("/v2/service-restart")
async def watchdog_v2_service_restart(payload: dict,
                                      current_user: dict = Depends(get_current_user),
                                      _auth=Depends(require_permission("servers_control"))):
    """Master-issued service restart, guarded by Watchdog v2.

    Refuses honestly when: the node is offline, the node is inside a
    maintenance window, the disk is full (>= 95%% reported), or the
    last attempt is still inside its backoff delay (the stored
    per-service schedule, 30/60/120/300s by default).
    A refused restart returns the reason and, for backoff, the seconds
    to wait — it never queues a restart it should not have queued.
    """
    node_id = str(payload.get("node_id") or "").strip()
    service = str(payload.get("service") or "").strip()
    if not node_id or not service:
        return {"status": "error", "message": "node_id and service are required."}
    node = REALTIME_NODES.get(node_id)
    if not node or not node.get("is_online"):
        return {"status": "error", "message": "Node %s is offline." % node_id}
    if maintenance_active(node_id):
        return {"status": "error",
                "message": "Node %s is inside a maintenance window. Restarts are paused until it ends." % node_id}
    try:
        conn = get_db()
        _watchdog_v2.ensure_watchdog_tables(conn)
        disk_pct = _watchdog_v2.last_disk_pct(conn, node_id)
        if _watchdog_v2.is_disk_full(disk_pct):
            conn.close()
            return {"status": "error",
                    "message": "Disk on node %s is %.1f%% full. Free disk space before restarting %s." % (node_id, disk_pct, service)}
        attempts = _watchdog_v2.restart_attempt_count(conn, node_id, service)
        last_at = _watchdog_v2.last_restart_attempt_at(conn, node_id, service)
        # 2026-11-18: honour the stored per-service backoff
        # schedule (backoff_json on the service rule) instead of
        # the fixed 30/60/120/300 — the agent evaluator already
        # does this, and the manual restart must not restart
        # faster than the schedule the owner set for that
        # service. Bad or missing stored data falls back to the
        # fixed schedule, never breaks the guard.
        schedule = _watchdog_v2.BACKOFF_SECONDS
        try:
            from app.core import service_rules as _srules
            rule = _srules.get_rule(conn, node_id, service)
            raw = (rule or {}).get("backoff_json")
            if raw:
                parsed = json.loads(raw)
                if (isinstance(parsed, list) and 1 <= len(parsed) <= 8
                        and all(isinstance(x, int) and 1 <= x <= 3600
                            for x in parsed)):
                    schedule = tuple(parsed)
        except Exception:
            pass
        delay = _watchdog_v2.backoff_delay_for_schedule(schedule, attempts + 1)
        if last_at is not None:
            waited = (datetime.now() - last_at).total_seconds()
            if waited < delay:
                conn.close()
                return {"status": "error",
                        "message": "Backoff: wait %d more seconds before restarting %s again." % (int(delay - waited), service),
                        "retry_after_seconds": int(delay - waited),
                        "backoff_seconds": delay}
        _watchdog_v2.record_restart_event(
            conn, node_id, service, "restart_attempt",
            "Master-issued restart by %s (attempt %d, backoff %ds)."
            % (str(current_user.get("username") or "admin"), attempts + 1, delay))
        conn.close()
    except Exception as e:
        return {"status": "error", "message": str(e)}
    try:
        _qconn = get_db()
        _qconn.execute(
            "INSERT INTO command_queue (cmd_id, node_id, action, payload, sealed, status, install_id, expires_at) VALUES (?, ?, 'service_action', ?, ?, 'PENDING', ?, ?)",
            (uuid.uuid4().hex, node_id,
             *_seal(node_id, {"service": service, "command": "restart"}),
             node.get("install_id"), int(time.time()) + 300))
        _qconn.commit()
        _qconn.close()
    except Exception as e:
        return {"status": "error", "message": "Could not queue the restart: %s" % e}
    # Roadmap Phase 0: no direct push to the agent local port any more — the port is closed; the queued command above reaches the agent on its next heartbeat instead.
    return {"status": "success",
            "message": "Restart of %s queued on node %s (backoff %d seconds applied to the next attempt)."
                       % (service, node_id, delay),
            "backoff_seconds": delay}
