from fastapi import APIRouter, Depends
from app.core.state import REALTIME_NODES, BANNED_NODES, LIVE_GRAPHS_CACHE
from app.core.db import get_node_graph_data, get_node_uptime, maintenance_active
from app.core.auth import require_permission
from app.api.settings import get_async_db
import datetime
import time
import uuid
import json
import asyncio

SERVICE_CACHE = {}
LOGS_CACHE = {}
UPTIME_CACHE = {}
UPTIME_CACHE_TTL = 300  # seconds; uptime is slow-moving, no need to recompute every poll

router = APIRouter(prefix="/api/v1/nodes", tags=["Node Management"])

async def log_lifecycle_event(node_id, hostname, event_type, message, status="INFO"):
    safe_message = f"{message} | No deep logs required for this system event."
    # Resolve node IP from realtime state for incident context
    node_ip = ""
    try:
        _nd = REALTIME_NODES.get(node_id, {})
        node_ip = str(_nd.get("ip") or _nd.get("ip_address") or "")
    except Exception:
        pass
    try:
        conn = await get_async_db()
        if conn is None:
            return
        # Deduplication: same node + same event type within 5 minutes = increment count
        cursor = await conn.execute(
            """SELECT rowid, occurrence_count FROM incident_logs
               WHERE node_id=? AND incident_type=?
               AND datetime(timestamp) > datetime('now', 'localtime', '-5 minutes')
       AND (acknowledged_by IS NULL OR acknowledged_by = '')
               ORDER BY datetime(timestamp) DESC LIMIT 1""",
            (node_id, event_type)
        )
        row = await cursor.fetchone()
        if row:
            new_count = (row[1] or 1) + 1
            await conn.execute(
                "UPDATE incident_logs SET occurrence_count=?, timestamp=datetime('now', 'localtime'), node_ip=? WHERE rowid=?",
                (new_count, node_ip, row[0])
            )
        else:
            _supp = 1 if maintenance_active(node_id) else 0
            await conn.execute(
                "INSERT INTO incident_logs (timestamp, node_id, hostname, node_ip, service, incident_type, message, status, occurrence_count, suppressed) VALUES (datetime('now', 'localtime'), ?, ?, ?, 'SYSTEM', ?, ?, ?, 1, ?)",
                (node_id, hostname, node_ip, event_type, safe_message, status, _supp)
            )
        await conn.commit()
        await conn.close()
    except Exception:
        pass

async def _dispatch_to_agent(node_id, action, payload, timeout=15):
    cmd_id = str(uuid.uuid4())
    # Binding check (Risk #1, Page 3 prerequisite): scope command to the node's
    # current active install_id. A forged heartbeat with a valid shared token can
    # no longer pull commands meant for another install/node.
    _bind_iid = None
    try:
        _n = REALTIME_NODES.get(node_id)
        if _n:
            _bind_iid = _n.get("install_id")
    except Exception:
        pass
    conn = None
    try:
        conn = await get_async_db()
        # Roadmap Phase 0: every dispatched command carries a 300 s TTL
        # (same as agent upgrades), enforced at heartbeat delivery, so a
        # command queued while a node is offline expires instead of
        # firing whenever the node returns. Reboot/poweroff additionally
        # supersede any older PENDING reboot/poweroff for the node: a
        # double-click (or a retry) must never queue two reboots. The
        # supersede UPDATE plus the partial unique index in init_db
        # (one live reboot/poweroff per node) close the race where two
        # concurrent dispatches both queue a reboot.
        if action in ("reboot", "poweroff"):
            try:
                await conn.execute(
                    "UPDATE command_queue SET status='SUPERSEDED' "
                    "WHERE node_id=? AND action IN ('reboot','poweroff') "
                    "AND status='PENDING'", (node_id,))
            except Exception:
                pass
        try:
            # Security Round (2026-11-18): seal the payload for the
            # node when it has a registered public key. The sealed
            # flag is stored with the row so delivery and the UI can
            # tell sealed from unsealed; a node without a key gets the
            # existing unsealed channel, labelled as such.
            from app.core.sealing import seal_payload_for_node as _seal
            _payload_str, _sealed = _seal(node_id, payload)
            await conn.execute(
                "INSERT INTO command_queue (cmd_id, node_id, action, payload, status, install_id, expires_at, sealed) "
                "VALUES (?, ?, ?, ?, 'PENDING', ?, ?, ?)",
                (cmd_id, node_id, action, _payload_str, _bind_iid,
                 int(time.time()) + 300, _sealed))
        except Exception:
            # The partial unique index refused a duplicate live
            # reboot/poweroff: the earlier command is the one that will
            # run. Returning None reports "no result yet", exactly like
            # a dispatch that timed out waiting — the caller never
            # reports a duplicate as a second reboot.
            try:
                await conn.rollback()
            except Exception:
                pass
            return None
        await conn.commit()

        start = time.time()
        result = None
        while time.time() - start < timeout:
            async with conn.execute("SELECT status, result FROM command_queue WHERE cmd_id=?", (cmd_id,)) as cursor:
                row = await cursor.fetchone()
                if row and row[0] in ('COMPLETED', 'FAILED'):
                    result = row[1]
                    break
            await asyncio.sleep(1.5)
        return result
    except Exception:
        return None
    finally:
        if conn:
            try:
                await conn.close()
            except Exception:
                pass

# 🔐 View-level access: requires "servers" permission
_INSTALL_COUNT_CACHE = {"ts": 0.0, "data": {}}

@router.get("")
async def get_all_nodes(_auth = Depends(require_permission("servers"))):
    # Phase 4: every node carries its derived liveness state
    # (online / stale / unknown, from last-seen timestamps), so the
    # Servers page, the Dashboard and the alert engine all show the
    # same state. Copies are returned — the stored realtime dicts
    # are never mutated, so derived fields are not persisted into
    # node_state by the flush worker.
    from app.core import alerts as _alerts_nodes
    nodes_list = [_alerts_nodes.with_derived_state(n)
                  for n in REALTIME_NODES.values()]
    now_t = time.time()
    if now_t - _INSTALL_COUNT_CACHE["ts"] > 30:
        try:
            _ic = await get_async_db()
            _counts = {}
            # Count only DISTINCT active install_ids per node.
            # Historical pending_uninstall/revoked rows are excluded so we never
            # show false "7 AGENTS" / "25 AGENTS" badges from old installs.
            async with _ic.execute(
                "SELECT node_id, COUNT(DISTINCT install_id) FROM installs WHERE status='active' GROUP BY node_id"
            ) as _cur:
                async for _r in _cur:
                    if _r[0]:
                        _counts[_r[0]] = _r[1]
            await _ic.close()
            _INSTALL_COUNT_CACHE["data"] = _counts
            _INSTALL_COUNT_CACHE["ts"] = now_t
        except Exception:
            pass
    _c_map = _INSTALL_COUNT_CACHE["data"]
    for _n in nodes_list:
        _nid = _n.get("node_id") or _n.get("id")
        # Only flag as duplicate when 2+ *distinct* install_ids are simultaneously active.
        _db_count = _c_map.get(_nid, 0)
        _n["active_installs"] = _db_count if _db_count > 0 else 1
        _n.pop("uptime_30d", None)
    # Update-available + last upgrade status (Infrastructure Assets).
    # The target is the live agent version, or a newer staged
    # version when one has been staged from the Assets update flow.
    _latest_ver, _staged_rec = _update_target()
    _upd = {}
    try:
        _uc = await get_async_db()
        async with _uc.execute(
            "SELECT node_id, status, result, timestamp, payload FROM command_queue "
            "WHERE action='upgrade_agent' ORDER BY timestamp DESC LIMIT 500") as _cur:
            async for _r in _cur:
                if _r[0] and _r[0] not in _upd:
                    _upd[_r[0]] = _r
        await _uc.close()
    except Exception:
        _upd = {}
    for _n in nodes_list:
        _nid2 = _n.get("node_id") or _n.get("id")
        _cur_ver = str(_n.get("agent_version") or "")
        _n["latest_agent_version"] = _latest_ver
        _n["update_available"] = bool(_cur_ver) and _ver_tuple(_cur_ver) < _ver_tuple(_latest_ver)
        _row = _upd.get(_nid2)
        if _row:
            _st = str(_row[1] or "").upper()
            _state = ("queued" if _st in ("PENDING", "PROCESSING", "SENT", "ACKNOWLEDGED")
                      else "done" if _st in ("COMPLETED", "DONE")
                      else "failed")
            _n["update_status"] = {"state": _state, "at": str(_row[3] or ""),
                                   "message": str(_row[2] or "")[:200],
                                   "target_version": _latest_ver}
        else:
            _n["update_status"] = None
    from app.core.dashboard_guard import scrub
    return sorted(scrub(nodes_list), key=lambda x: x.get("hostname", ""))

# 🔐 Destructive action: requires "servers_control" permission (separate from view)
@router.delete("/{node_id}")
async def delete_node(node_id: str, uninstall: bool = True, _auth = Depends(require_permission("servers_control"))):
    hostname = node_id
    agent_ver = ""
    _iid = None
    if node_id in REALTIME_NODES:
        hostname = REALTIME_NODES[node_id].get("hostname", node_id)
        agent_ver = str(REALTIME_NODES[node_id].get("agent_version", "") or "")
        _iid = REALTIME_NODES[node_id].get("install_id")
        del REALTIME_NODES[node_id]
        # Bug B: dirty-set se bhi nikalo, warna flush resurrect karega
        try:
            from app.api.receiver import _DIRTY_NODES
            _DIRTY_NODES.discard(node_id)
        except Exception:
            pass
        if node_id in LIVE_GRAPHS_CACHE: del LIVE_GRAPHS_CACHE[node_id]

    # Durable install_id & metadata resolution: query node_state BEFORE deleting from disk
    if not _iid or hostname == node_id:
        try:
            _ns = await get_async_db()
            async with _ns.execute("SELECT data FROM node_state WHERE node_id=?", (node_id,)) as _nscur:
                _nsrow = await _nscur.fetchone()
            await _ns.close()
            if _nsrow and _nsrow[0]:
                import json as _js2
                _parsed = _js2.loads(_nsrow[0])
                if not _iid: _iid = _parsed.get("install_id")
                if hostname == node_id: hostname = _parsed.get("hostname", node_id)
                if not agent_ver: agent_ver = str(_parsed.get("agent_version", "") or "")
        except Exception:
            pass

    # Purge node_state and credentials unconditionally (prevents offline node resurrection)
    # NB-B5: the table is created defensively here as well as in init_db(),
    # so a missing agent_credentials table can never roll back the DELETE;
    # try/finally guarantees the connection always closes (a leaked
    # connection held a write lock and broke the next writer).
    _dc = None
    try:
        _dc = await get_async_db()
        await _dc.execute("CREATE TABLE IF NOT EXISTS agent_credentials (node_id TEXT PRIMARY KEY, secret_hash TEXT, created_at TEXT, revoked_at TEXT)")
        await _dc.execute("DELETE FROM node_state WHERE node_id=?", (node_id,))
        await _dc.execute("UPDATE agent_credentials SET revoked_at=? WHERE node_id=?",
                           (datetime.datetime.now().isoformat(), node_id))
        await _dc.commit()
    except Exception:
        pass
    finally:
        if _dc is not None:
            try:
                await _dc.close()
            except Exception:
                pass

    # node ka group tag bhi bhool jao
    try:
        _fx_ensure_tags_table()
        _tconn = _fx_get_db()
        _tconn.execute("DELETE FROM node_tags WHERE node_id=?", (node_id,))
        _tconn.commit()
        _tconn.close()
    except Exception:
        pass

    # Phase 5 (maintenance windows phases 2+): deleting a node cancels
    # its maintenance windows. A window for a deleted node must never
    # keep suppressing alerts for a node that no longer exists — and a
    # re-enrolled node with the same id must not inherit a stale
    # window. Fleet/tag windows are untouched: they belong to the fleet,
    # not to this node.
    try:
        _mconn = _fx_get_db()
        _mconn.execute(
            "DELETE FROM maintenance_windows WHERE scope_type = 'node' AND scope_value = ?",
            (node_id,))
        _mconn.commit()
        _mconn.close()
    except Exception:
        pass

    # Roadmap Phase 5 L1 (Backup Manager monitoring): deleting a node
    # deletes its backup jobs, their observations, their alert state
    # and its scorecard declarations. A re-enrolled node with the same
    # id must not inherit a stale job or a stale RPO breach.
    try:
        from app.core import backup_monitor as _bk_del
        _bk_del.delete_node_data(node_id)
    except Exception:
        pass

    try:
        _vnum = float(agent_ver.strip())
    except Exception:
        _vnum = 0.0

    if uninstall:
        # Full decommission: unified install lifecycle (install_id-keyed).
        # Only THIS install is marked pending_uninstall; a fresh reinstall is unaffected.
        try:
            conn = await get_async_db()
            await conn.execute("CREATE TABLE IF NOT EXISTS installs (install_id TEXT PRIMARY KEY, node_id TEXT, status TEXT, created_at TEXT)")
            await conn.execute("CREATE TABLE IF NOT EXISTS command_queue (cmd_id TEXT PRIMARY KEY, node_id TEXT, action TEXT, payload TEXT, status TEXT, result TEXT, timestamp DATETIME DEFAULT CURRENT_TIMESTAMP, install_id TEXT)")
            now_str = datetime.datetime.now().isoformat()
            if _iid:
                await conn.execute("INSERT OR IGNORE INTO installs(install_id, node_id, status, created_at) VALUES (?, ?, 'pending_uninstall', ?)", (_iid, node_id, now_str))
                await conn.execute("UPDATE installs SET status='pending_uninstall', node_id=? WHERE install_id=?", (node_id, _iid))
                # Q1 (Claude): also mark other non-revoked installs for this node -
                # user deletes the MACHINE, not one instance. Kills duplicates/ghosts.
                await conn.execute("UPDATE installs SET status='pending_uninstall' WHERE node_id=? AND install_id != ? AND status != 'revoked'", (node_id, _iid))
            else:
                # install_id unknown: mark all installs of this node; legacy node_id path still applies below
                await conn.execute("UPDATE installs SET status='pending_uninstall' WHERE node_id=?", (node_id,))
                await conn.execute("CREATE TABLE IF NOT EXISTS pending_uninstalls (node_id TEXT PRIMARY KEY, hostname TEXT, requested_at TEXT)")
                await conn.execute("INSERT OR REPLACE INTO pending_uninstalls (node_id, hostname, requested_at) VALUES (?, ?, ?)", (node_id, hostname, now_str))
            if _vnum >= 1.0 and _iid:
                # Install-scoped: queue only with known install_id. Legacy agents
                # (unknown install_id) terminate via pending_uninstalls instead.
                await conn.execute("INSERT INTO command_queue (cmd_id, node_id, action, payload, status, install_id) VALUES (?, ?, 'uninstall', '{}', 'PENDING', ?)", (str(uuid.uuid4()), node_id, _iid))
            await conn.commit()
            await conn.close()
        except Exception as e: print(f"Error queueing uninstall: {e}")
        # (revoked_installs superseded by installs.status='revoked', set on uninstall confirmation)
        BANNED_NODES.discard(node_id)
        asyncio.create_task(log_lifecycle_event(node_id, hostname, "NODE_DELETED", "Node decommissioned. Uninstall dispatched; re-registration blocked.", "WARNING"))
    else:
        # Legacy path: 30s ban (online agents ko terminate milta hai)
        asyncio.create_task(log_lifecycle_event(node_id, hostname, "NODE_DELETED", "Node decommissioned. Kill signal dispatched to Agent.", "WARNING"))
        BANNED_NODES.add(node_id)
        try:
            conn = await get_async_db()
            now_str = datetime.datetime.now().isoformat()
            await conn.execute("INSERT OR REPLACE INTO banned_nodes (node_id, ban_time) VALUES (?, ?)", (node_id, now_str))
            await conn.commit()
            await conn.close()
        except Exception as e: print(f"Error banning node: {e}")
    return {"status": "success", "uninstall_queued": uninstall}

# 🔐 Destructive action: requires "servers_control" permission
@router.post("/{node_id}/action")
async def perform_action(node_id: str, payload: dict, _auth = Depends(require_permission("servers_control"))):
    # Honest dispatch: validate before queueing. Unknown node -> 404,
    # offline/stale node -> 409 (command would expire unheard), bad
    # action -> 400. Success means "queued for the agent", never
    # "agent confirmed" — a rebooting node cannot confirm.
    from fastapi import HTTPException
    action = str(payload.get("action", "")).lower()
    if action not in ('reboot', 'poweroff'):
        raise HTTPException(status_code=400, detail="Unsupported action")
    node = REALTIME_NODES.get(node_id)
    if node is None:
        raise HTTPException(status_code=404, detail="Node not found")
    from app.core import alerts as _alerts_action
    if _alerts_action.derive_node_state(node.get("last_heartbeat"))["state"] != "online":
        raise HTTPException(status_code=409, detail="Node is offline")
    asyncio.create_task(_dispatch_to_agent(node_id, action, {}, timeout=5))
    return {"status": "queued", "action": action}

# 🔐 View-level access: requires "servers" permission
@router.get("/{node_id}/stats")
async def get_node_stats(node_id: str, range: str = "live", _auth = Depends(require_permission("servers"))):
    if range == "live":
        ram_data = list(LIVE_GRAPHS_CACHE.get(node_id, []))
        if ram_data: return ram_data
    return get_node_graph_data(node_id, range)

# 🔐 View-level access: requires "servers" permission
@router.get("/{node_id}/uptime")
async def get_node_uptime_endpoint(node_id: str, range: str = "30d", _auth = Depends(require_permission("servers"))):
    """Uptime % derived from node_metrics continuity. Cached 5 min - uptime is a
    slow-moving number; no need to hit the DB on every list/analytics poll."""
    cache_key = (node_id, range)
    cached = UPTIME_CACHE.get(cache_key)
    if cached and (time.time() - cached[1]) < UPTIME_CACHE_TTL:
        return {"uptime_pct": cached[0], "range": range}
    pct = get_node_uptime(node_id, range)
    UPTIME_CACHE[cache_key] = (pct, time.time())
    return {"uptime_pct": pct, "range": range}

SERVICE_ALIASES = {
    "sshd": "ssh",
    "httpd": "apache2",
    "mariadb": "mysql",
    "mysqld": "mysql",
}

def _dedup_services(services):
    seen = {}
    for svc in services:
        if not isinstance(svc, dict):
            continue
        raw_name = str(svc.get("name", "")).strip()
        if not raw_name:
            continue
        norm = SERVICE_ALIASES.get(raw_name.lower(), raw_name)
        existing = seen.get(norm)
        if existing is None:
            svc = dict(svc)
            svc["name"] = norm
            seen[norm] = svc
        else:
            prev_active = str(existing.get("status", "")).lower() == "active"
            cur_active = str(svc.get("status", "")).lower() == "active"
            if cur_active and not prev_active:
                svc = dict(svc)
                svc["name"] = norm
                seen[norm] = svc
    return list(seen.values())


# ⚠️ NOTE: Service Manager endpoints below are NOT YET AUDITED for permission enforcement.
# They belong to the "service_manager" feature and will be secured when that page is reviewed.
@router.get("/{node_id}/services")
async def scan_services(node_id: str, _auth = Depends(require_permission("servers"))):
    node = REALTIME_NODES.get(node_id)
    if not node or not node.get("is_online"): return []

    if node_id in SERVICE_CACHE:
        cached_data, timestamp = SERVICE_CACHE[node_id]
        if time.time() - timestamp < 300:
            return cached_data

    # Roadmap Phase 1: the agent heartbeat is up to 15 s away and a
    # bounded Windows discovery takes up to ~15 s, so a 20 s wait timed
    # out on healthy Windows nodes and discovery looked "stuck". 45 s
    # covers one heartbeat interval plus a full bounded scan; the
    # /svc/discover path (TTL 90 s, UI polls 90 s) is the primary
    # discovery route and is unchanged.
    res = await _dispatch_to_agent(node_id, "scan_services", {}, timeout=45)
    if res:
        try:
            data = json.loads(res)
            data = _dedup_services(data)
            SERVICE_CACHE[node_id] = (data, time.time())
            return data
        except: pass

    if node_id in SERVICE_CACHE:
        return SERVICE_CACHE[node_id][0]
    return []

@router.get("/{node_id}/services/{service_name}/logs")
async def get_service_logs(node_id: str, service_name: str, type: str = "systemd", _auth = Depends(require_permission("servers"))):
    # Roadmap Phase 1 (1d): the service name reaches the agent, which
    # hands it to journalctl / the Windows event log. A name outside
    # the allowlist is refused here — before anything is queued — so a
    # hostile string can never reach a shell.
    if not _svc_valid_name(service_name):
        return {"logs": "Invalid service name."}
    cache_key = f"{node_id}_{service_name}"
    if cache_key in LOGS_CACHE:
        cached_logs, timestamp = LOGS_CACHE[cache_key]
        if time.time() - timestamp < 30: return {"logs": cached_logs}

    res = await _dispatch_to_agent(node_id, "fetch_logs", {"service": service_name}, timeout=20)

    if res:
        LOGS_CACHE[cache_key] = (res, time.time())
        return {"logs": res}
    return {"logs": "Failed to fetch logs. Queue timeout or node offline."}

@router.post("/{node_id}/services/action")
async def service_action(node_id: str, payload: dict, _auth = Depends(require_permission("servers_control"))):
    # Roadmap Phase 1 (1d): refuse a hostile service name before it is
    # queued, and (1c) record the manual-stop intent durably: a stop
    # here writes desired_state=intentionally_stopped in service_rules
    # (the agent is told via set_rule and via the heartbeat sync), so
    # the watchdog does not restart a service an admin stopped — not
    # after an agent restart, not after a master restart.
    _svc_name = str((payload or {}).get("service_name", ""))
    _svc_cmd = str((payload or {}).get("action", "")).lower()
    if not _svc_valid_name(_svc_name):
        return {"status": "error", "message": "Invalid service name."}
    if _svc_cmd in ("start", "stop", "restart"):
        try:
            _conn = _svc_get_db()
            try:
                _svc_ensure_tables()
                _row, _ver = _svc_apply_intent(
                    _conn, node_id, _svc_name, _svc_cmd, _svc_actor(_auth))
                if _row is not None:
                    _node = REALTIME_NODES.get(node_id) or {}
                    _svc_queue_set_rule(
                        _conn, node_id, _svc_name, _row, _ver,
                        _node.get("install_id"))
                _conn.commit()
            finally:
                try:
                    _conn.close()
                except Exception:
                    pass
        except Exception:
            pass
    asyncio.create_task(_dispatch_to_agent(node_id, "service_action", {"command": payload.get("action"), "service": payload.get("service_name")}, timeout=10))
    if node_id in SERVICE_CACHE: del SERVICE_CACHE[node_id]
    return {"status": "success"}

@router.post("/{node_id}/services/watchdog")
async def set_watchdog_rule(node_id: str, payload: dict, _auth = Depends(require_permission("servers_control"))):
    # Roadmap Phase 1 (1d): refuse a hostile service name before it is
    # queued. (1a): a watchdog rule set here is also written into
    # service_rules — the single source of truth — so the heartbeat
    # version sync carries it to the agent and a later delete or
    # supersede reaches every agent.
    _rule_svc = str((payload or {}).get("service_name", ""))
    if not _svc_valid_name(_rule_svc):
        return {"status": "error", "message": "Invalid service name."}
    _rule_auto = bool(payload.get("auto_start", True))
    _rule_retries = _svc_int(payload.get("max_retries", 3), 3, 0, 20)
    _ver = 0
    try:
        _conn = _svc_get_db()
        try:
            _svc_ensure_tables()
            _row, _ver = _svc_rules.upsert_rule(
                _conn, node_id, _rule_svc, int(_svc_time.time()),
                actor=_svc_actor(_auth),
                desired_state="keep_running",
                auto_heal_on=_rule_auto,
                retry_limit=_rule_retries)
            _conn.commit()
        finally:
            try:
                _conn.close()
            except Exception:
                pass
    except Exception:
        pass
    action_payload = {
        "service": payload.get("service_name"),
        "auto_start": payload.get("auto_start", True),
        "max_retries": payload.get("max_retries", 3),
        "cpu_alert_threshold": payload.get("cpu_alert_threshold", 0),
        "maintenance_until": payload.get("maintenance_until", 0),
        "desired_state": "keep_running",
        "rule_version": int(_ver),
        "rule_action": "upsert",
    }
    asyncio.create_task(_dispatch_to_agent(node_id, "set_rule", action_payload, timeout=10))
    if node_id in SERVICE_CACHE: del SERVICE_CACHE[node_id]
    return {"status": "success", "message": f"Watchdog rule deployed to {node_id}"}

# ===== APPENDED BY BRIO: Service Manager Phase 1 backend (2026-10-10) =====
# Non-blocking service commands, policy tiers, audit trail, catalog, rules.
# Purane service endpoints upar untouched hain (legacy). Nayi UI /svc/* use karegi.

import re as _svc_re
import time as _svc_time
import json as _svc_json
import uuid as _svc_uuid
from app.api.settings import get_db as _svc_get_db


def _svc_seal(node_id, payload_json_str):
    """Seal a JSON payload string for a node (Security Round).
    Returns (payload_str, sealed_flag); unsealed (0) when the
    node has no registered public key."""
    try:
        import json as _sj
        from app.core.sealing import seal_payload_for_node as _s
        return _s(node_id, _sj.loads(payload_json_str))
    except Exception:
        return payload_json_str, 0


def _live_upgrade_payload():
    """1-click upgrade payload (Phase 6): the live templates'
    version + per-platform hashes, so the agent verifies the
    download it is about to install. No record_id — a 1-click
    upgrade downloads the standard installer (live templates),
    unlike a rollout which downloads a version-pinned package.
    If the hashes cannot be computed, the empty payload is
    returned and the agent proceeds as before (checksum step
    skipped, never a refusal of a legitimate upgrade).
    """
    try:
        from app.api.installers import AGENT_VERSION as _ver
        from app.core.agent_updates import template_hashes as _th
        import os as _os
        _tdir = _os.path.join(
            _os.path.dirname(_os.path.dirname(
                _os.path.abspath(__file__))), "templates")
        _hashes, _err = _th(_tdir)
        if _err or not _hashes:
            return "{}"
        return _svc_json.dumps({
            "version": _ver, "linux_sha256": _hashes[0],
            "windows_sha256": _hashes[1]})
    except Exception:
        return "{}"
from app.core import service_rules as _svc_rules

_SVC_TTL_DEFAULT = 120
_SVC_NAME_RE = _svc_re.compile(r"^[A-Za-z0-9_.@:-]{1,64}$")
_SVC_ACTIONS = ("start", "stop", "restart")
_SVC_TIERS = ("SAFE", "RESTRICTED", "BLOCKED")
_SVC_DESIRED = ("keep_running", "intentionally_stopped", "maintenance")
_SVC_TERMINAL = ("COMPLETED", "FAILED", "TIMEOUT", "EXPIRED", "NOOP", "DENIED")
_SVC_TRANSITIONS = {
    ("PENDING", "send"): "SENT",
    ("PENDING", "expire"): "EXPIRED",
    ("PENDING", "deny"): "DENIED",
    ("PENDING", "noop"): "NOOP",
    ("SENT", "ack"): "ACKNOWLEDGED",
    ("SENT", "timeout"): "TIMEOUT",
    ("SENT", "fail"): "FAILED",
    ("SENT", "noop"): "NOOP",
    ("ACKNOWLEDGED", "complete"): "COMPLETED",
    ("ACKNOWLEDGED", "fail"): "FAILED",
    ("ACKNOWLEDGED", "timeout"): "TIMEOUT",
}
_SVC_TABLES_OK = False


def _svc_ensure_tables():
    global _SVC_TABLES_OK
    if _SVC_TABLES_OK:
        return
    conn = _svc_get_db()
    try:
        conn.executescript(
            "CREATE TABLE IF NOT EXISTS service_catalog ("
            " node_id TEXT NOT NULL, service_name TEXT NOT NULL, last_seen INTEGER NOT NULL,"
            " status TEXT NOT NULL DEFAULT 'unknown', display_name TEXT,"
            " PRIMARY KEY (node_id, service_name));"
            "CREATE TABLE IF NOT EXISTS service_rules ("
            " node_id TEXT NOT NULL, service_name TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1,"
            " desired_state TEXT NOT NULL DEFAULT 'keep_running',"
            " auto_heal_on INTEGER NOT NULL DEFAULT 0, retry_limit INTEGER NOT NULL DEFAULT 3,"
            " window_min INTEGER NOT NULL DEFAULT 30, backoff_json TEXT NOT NULL DEFAULT '[30,60,120,300]',"
            " alert_channel TEXT NOT NULL DEFAULT 'NONE', custom_message TEXT NOT NULL DEFAULT '',"
            " maintenance_until INTEGER, maintenance_reason TEXT,"
            " created_by TEXT, updated_at INTEGER NOT NULL,"
            " PRIMARY KEY (node_id, service_name));"
            "CREATE TABLE IF NOT EXISTS service_policy ("
            " service_name TEXT NOT NULL, node_id TEXT, tier TEXT NOT NULL DEFAULT 'SAFE',"
            " updated_by TEXT, updated_at INTEGER NOT NULL,"
            " PRIMARY KEY (service_name, node_id));"
            "CREATE TABLE IF NOT EXISTS service_commands ("
            " cmd_id TEXT PRIMARY KEY, node_id TEXT NOT NULL, install_id TEXT,"
            " service TEXT NOT NULL, action TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'PENDING',"
            " requested_by TEXT, reason TEXT, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,"
            " sent_at INTEGER, acked_at INTEGER, completed_at INTEGER, result TEXT, error TEXT);"
            "CREATE TABLE IF NOT EXISTS service_audit_log ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL,"
            " node_id TEXT NOT NULL, install_id TEXT, service TEXT NOT NULL, action TEXT NOT NULL,"
            " before_state TEXT, after_state TEXT, result TEXT NOT NULL, reason TEXT);"
            "CREATE TABLE IF NOT EXISTS service_events ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, node_id TEXT NOT NULL,"
            " service TEXT NOT NULL, type TEXT NOT NULL, cause TEXT, actor TEXT,"
            " duration_s INTEGER, details TEXT);"
            "CREATE TABLE IF NOT EXISTS service_rules_meta ("
            " node_id TEXT PRIMARY KEY, version INTEGER NOT NULL DEFAULT 0,"
            " updated_at INTEGER NOT NULL DEFAULT 0);"
        )
        cols = [r[1] for r in conn.execute("PRAGMA table_info(command_queue)").fetchall()]
        if "expires_at" not in cols:
            conn.execute("ALTER TABLE command_queue ADD COLUMN expires_at INTEGER")
        sc_cols = [r[1] for r in conn.execute("PRAGMA table_info(service_catalog)").fetchall()]
        if "start_type" not in sc_cols:
            conn.execute("ALTER TABLE service_catalog ADD COLUMN start_type TEXT DEFAULT 'auto'")
        now = int(_svc_time.time())
        _default_policies = [
            ("server-doctor-agent", "BLOCKED"),
            ("ServerDoctorAgent", "BLOCKED"),
            ("RpcSs", "BLOCKED"),
            ("DcomLaunch", "BLOCKED"),
            ("LSM", "BLOCKED"),
            ("systemd-journald", "BLOCKED"),
            ("systemd-udevd", "BLOCKED"),
            ("ssh", "RESTRICTED"),
            ("sshd", "RESTRICTED"),
            ("TermService", "RESTRICTED"),
            ("Networking", "RESTRICTED"),
            ("NetworkManager", "RESTRICTED"),
            ("docker", "RESTRICTED"),
            ("mysql", "RESTRICTED"),
            ("mariadb", "RESTRICTED"),
            ("postgresql", "RESTRICTED"),
            ("MSSQLSERVER", "RESTRICTED"),
        ]
        for _p_svc, _p_tier in _default_policies:
            _ex = conn.execute(
                "SELECT 1 FROM service_policy WHERE service_name=? AND node_id IS NULL", (_p_svc,)
            ).fetchone()
            if not _ex:
                conn.execute(
                    "INSERT INTO service_policy (service_name, node_id, tier, updated_by, updated_at) VALUES (?, NULL, ?, 'system', ?)",
                    (_p_svc, _p_tier, now),
                )
        conn.commit()
    finally:
        try:
            conn.close()
        except Exception:
            pass
    _SVC_TABLES_OK = True


def _svc_rows(conn, q, args=()):
    cur = conn.execute(q, args)
    cols = [c[0] for c in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def _svc_int(v, default, lo, hi):
    try:
        n = int(v)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, n))


def _svc_valid_name(name):
    if not isinstance(name, str):
        return False
    if not _SVC_NAME_RE.match(name):
        return False
    if ".." in name or name.startswith((".", "-")):
        return False
    return True


def _svc_norm_status(s):
    s = str(s or "").lower()
    if s in ("running", "up", "active"):
        return "running"
    if s in ("stopped", "inactive", "dead", "down", "stop"):
        return "stopped"
    if s in ("failed", "error"):
        return "failed"
    return "unknown"


def _svc_actor(auth):
    try:
        if isinstance(auth, dict):
            return str(auth.get("username") or auth.get("sub") or "unknown")
        if auth:
            return str(auth)
    except Exception:
        pass
    return "unknown"


def _svc_transition(state, event):
    nxt = _SVC_TRANSITIONS.get((state, event))
    if nxt is None:
        raise ValueError("illegal: %s+%s" % (state, event))
    return nxt


def _svc_policy_tier(conn, service, node_id):
    row = conn.execute(
        "SELECT tier FROM service_policy WHERE LOWER(service_name)=LOWER(?) AND (node_id=? OR node_id IS NULL)"
        " ORDER BY CASE WHEN node_id IS NULL THEN 1 ELSE 0 END LIMIT 1",
        (service, node_id),
    ).fetchone()
    tier = row[0] if row else "SAFE"
    return tier if tier in _SVC_TIERS else "SAFE"


def _svc_audit(conn, actor, node_id, install_id, service, action, before, after, result, reason):
    conn.execute(
        "INSERT INTO service_audit_log (ts, actor, node_id, install_id, service, action,"
        " before_state, after_state, result, reason) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (int(_svc_time.time()), actor, node_id, install_id, service, action,
         before, after, result, str(reason or "")[:500]),
    )


def _svc_apply_intent(conn, node_id, service, action, actor):
    """Record a manual start/stop/restart as durable desired-state intent.

    Roadmap Phase 1 (M4): a manual stop must be respected by the
    watchdog — including across agent and master restarts, so the
    intent lives in ``service_rules`` on the master (not in agent
    memory) and is re-asserted to the agent on every heartbeat sync.

    - ``stop`` writes desired_state ``intentionally_stopped`` and
      keeps the stored ``auto_heal_on`` untouched: the setting is
      configuration, the intent is what the admin wants right now, and
      the agent honours the intent even when auto-heal is on.
    - ``start`` / ``restart`` write ``keep_running`` (an explicit
      admin start means the service should be running again, and the
      watchdog may heal it from then on).
    - A service with no rule yet gets a monitor-only row, so the
      intent exists even for a service nobody had watchlisted.

    Returns ``(row, new_version)`` or ``(None, None)`` when the action
    carries no intent (anything other than start/stop/restart). The
    caller commits. Failures here must never block the command itself:
    callers wrap this in try/except and queue the action regardless.
    """
    if action == "stop":
        desired = "intentionally_stopped"
    elif action in ("start", "restart"):
        desired = "keep_running"
    else:
        return None, None
    try:
        return _svc_rules.upsert_rule(
            conn, node_id, service, int(_svc_time.time()), actor=actor,
            desired_state=desired)
    except Exception:
        return None, None


def _svc_queue_set_rule(conn, node_id, service, row, version, install_id):
    """Queue one ``set_rule`` command carrying the rule's current
    desired state and version, so the agent learns the intent on its
    next heartbeat instead of waiting for the version-sync pass. The
    payload is JSON built from validated values only — the service
    name passed the allowlist before this point, and the agent
    re-validates it. TTL 300 s, same as every other dispatch.
    """
    try:
        payload = _svc_json.dumps({
            "service": service,
            "auto_start": bool(row.get("auto_heal_on")) if row else False,
            "max_retries": int(row.get("retry_limit", 3)) if row else -1,
            "cpu_alert_threshold": 0,
            "maintenance_until": int(row.get("maintenance_until") or 0)
            if row else 0,
            "alert_channel": (row or {}).get("alert_channel", "TELEGRAM"),
            "custom_message": (row or {}).get("custom_message", ""),
            "desired_state": (row or {}).get("desired_state", "keep_running"),
            "backoff_json": (row or {}).get("backoff_json", "[30,60,120,300]"),
            "rule_version": int(version),
            "rule_action": "upsert",
        })
        now = int(_svc_time.time())
        conn.execute(
            "INSERT INTO command_queue (cmd_id, node_id, action, payload, sealed, status, install_id, expires_at)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (_svc_uuid.uuid4().hex, node_id, "set_rule", *_svc_seal(node_id, payload),
             "PENDING", install_id, now + 300),
        )
    except Exception:
        pass


def _svc_sweep(conn):
    now = int(_svc_time.time())
    try:
        pending = conn.execute(
            "SELECT cmd_id, node_id, service, action, state FROM service_commands"
            " WHERE state IN ('PENDING','SENT','ACKNOWLEDGED')"
        ).fetchall()
        for row in pending:
            d = {"cmd_id": row[0], "node_id": row[1], "service": row[2], "action": row[3], "state": row[4]}
            try:
                d = _svc_sync_from_queue(conn, d)
            except Exception:
                continue
            if d.get("state") == "COMPLETED" and d.get("action") in ("start", "stop", "restart") and d.get("service"):
                try:
                    _svc_sync_catalog_on_complete(conn, d["node_id"], d["service"], d["action"], d["cmd_id"])
                except Exception:
                    pass
    except Exception:
        pass
    cur = conn.execute(
        "UPDATE service_commands SET state='EXPIRED', completed_at=?"
        " WHERE state IN ('PENDING','SENT') AND expires_at < ?",
        (now, now),
    )
    conn.execute(
        "UPDATE command_queue SET status='EXPIRED'"
        " WHERE status='PENDING' AND expires_at IS NOT NULL AND expires_at < ?",
        (now,),
    )
    return cur.rowcount


def _svc_sync_from_queue(conn, d):
    q = conn.execute(
        "SELECT status, result FROM command_queue WHERE cmd_id=?", (d["cmd_id"],)
    ).fetchone()
    if not q:
        return d
    qs = str(q[0]).upper()
    res_text = str(q[1] or "")
    now = int(_svc_time.time())
    if (qs == "FAILED" or res_text.startswith(("FAILED:", "DENIED:", "ERROR:"))) and d["state"] not in _SVC_TERMINAL:
        conn.execute(
            "UPDATE service_commands SET state='FAILED', completed_at=?, error=?, result=? WHERE cmd_id=?",
            (now, res_text[:500], res_text, d["cmd_id"]),
        )
        d["state"] = "FAILED"
        d["completed_at"] = now
        d["error"] = res_text[:500]
        d["result"] = res_text
        if d.get("service") and d.get("action") in ("start", "stop", "restart"):
            _svc_audit(conn, d.get("requested_by") or "system", d["node_id"], d.get("install_id"), d["service"], d["action"], None, None, "FAILED", res_text[:300])
            conn.execute(
                "INSERT INTO service_events (ts, node_id, service, type, actor, details) VALUES (?,?,?,?,?,?)",
                (now, d["node_id"], d["service"], "action_failed", d.get("requested_by") or "system", _svc_json.dumps({"action": d["action"], "error": res_text[:300], "cmd_id": d["cmd_id"]})),
            )
    elif qs == "COMPLETED" and d["state"] not in _SVC_TERMINAL:
        conn.execute(
            "UPDATE service_commands SET state='COMPLETED', completed_at=?, result=? WHERE cmd_id=?",
            (now, res_text, d["cmd_id"]),
        )
        d["state"] = "COMPLETED"
        d["completed_at"] = now
        d["result"] = res_text
    return d


def _svc_queue_command(node_id, action, service, actor, reason, confirmed=False, ttl=_SVC_TTL_DEFAULT):
    _svc_ensure_tables()
    if action not in _SVC_ACTIONS:
        return {"denied": "bad_action"}
    if not _svc_valid_name(service):
        return {"denied": "bad_name"}
    node = REALTIME_NODES.get(node_id)
    if not node or not node.get("is_online"):
        return {"denied": "node_offline"}
    install_id = None
    try:
        install_id = node.get("install_id")
    except Exception:
        pass
    conn = _svc_get_db()
    try:
        try:
            dup = conn.execute(
                "SELECT COUNT(DISTINCT install_id) FROM installs WHERE node_id=? AND status='active'", (node_id,)
            ).fetchone()
            is_dup = dup and dup[0] > 1
        except Exception:
            is_dup = False
        if is_dup:
            _svc_audit(conn, actor, node_id, install_id, service, action,
                       None, None, "DENIED", "duplicate_install")
            conn.commit()
            return {"denied": "duplicate_install"}
        tier = _svc_policy_tier(conn, service, node_id)
        if tier == "BLOCKED":
            _svc_audit(conn, actor, node_id, install_id, service, action,
                       None, None, "DENIED", "policy_blocked")
            conn.commit()
            return {"denied": "policy_blocked"}
        if tier == "RESTRICTED" and action in ("stop", "restart") and not confirmed:
            return {"needs_confirm": True, "tier": tier}
        # Roadmap Phase 1 (1c): the manual-stop/start intent is
        # recorded BEFORE the catalog-based NOOP check below. The
        # catalog is last-known state and can be stale (a stop the
        # agent never confirmed leaves it saying "running"; a service
        # that died on its own leaves it saying "stopped"). A NOOP
        # must never swallow the intent: a stop on a service the
        # catalog thinks is already stopped must still write
        # intentionally_stopped (otherwise the watchdog restarts it),
        # and a start on a service the catalog thinks is running must
        # still clear a stale stop intent. The intent is idempotent
        # (one version bump) and is committed with the NOOP audit
        # below, or with the command insert that follows.
        try:
            _intent_row, _intent_ver = _svc_apply_intent(
                conn, node_id, service, action, actor)
            if _intent_row is not None:
                _svc_queue_set_rule(
                    conn, node_id, service, _intent_row, _intent_ver,
                    install_id)
        except Exception:
            pass
        cat = conn.execute(
            "SELECT status FROM service_catalog WHERE node_id=? AND service_name=?",
            (node_id, service),
        ).fetchone()
        before = cat[0] if cat else "unknown"
        if action == "start" and before == "running":
            _svc_audit(conn, actor, node_id, install_id, service, action,
                       before, before, "NOOP", reason)
            conn.commit()
            return {"cmd_id": None, "state": "NOOP"}
        if action == "stop" and before == "stopped":
            _svc_audit(conn, actor, node_id, install_id, service, action,
                       before, before, "NOOP", reason)
            conn.commit()
            return {"cmd_id": None, "state": "NOOP"}
        cmd_id = _svc_uuid.uuid4().hex
        now = int(_svc_time.time())
        payload = _svc_json.dumps({"command": action, "service": service})
        conn.execute(
            "INSERT INTO command_queue (cmd_id, node_id, action, payload, sealed, status, install_id, expires_at)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (cmd_id, node_id, "service_action", *_svc_seal(node_id, payload), "PENDING", install_id, now + ttl),
        )
        conn.execute(
            "INSERT INTO service_commands (cmd_id, node_id, install_id, service, action, state,"
            " requested_by, reason, created_at, expires_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (cmd_id, node_id, install_id, service, action, "PENDING", actor, reason, now, now + ttl),
        )
        _svc_audit(conn, actor, node_id, install_id, service, action, before, None, "QUEUED", reason)
        conn.execute(
            "INSERT INTO service_events (ts, node_id, service, type, actor, details)"
            " VALUES (?,?,?,?,?,?)",
            (now, node_id, service, "manual", actor, _svc_json.dumps({"action": action, "cmd_id": cmd_id})),
        )
        conn.commit()
        return {"cmd_id": cmd_id, "state": "PENDING"}
    finally:
        try:
            conn.close()
        except Exception:
            pass


@router.post("/{node_id}/svc/action")
async def svc_action(node_id: str, payload: dict, _auth=Depends(require_permission("servers_control"))):
    payload = payload if isinstance(payload, dict) else {}
    return _svc_queue_command(
        node_id,
        str(payload.get("action", "")).lower(),
        str(payload.get("service", "")),
        _svc_actor(_auth),
        str(payload.get("reason", "") or ""),
        confirmed=bool(payload.get("confirmed", False)),
    )


def _svc_fetch_commands_sync(node_id: str, service: str, state: str, limit: int):
    _svc_ensure_tables()
    conn = _svc_get_db()
    try:
        _svc_sweep(conn)
        q = "SELECT * FROM service_commands WHERE node_id=? "
        args = [node_id]
        if service:
            q += "AND service=? "
            args.append(service)
        if state:
            q += "AND state=? "
            args.append(str(state).upper())
        q += "ORDER BY created_at DESC LIMIT ?"
        args.append(_svc_int(limit, 50, 1, 200))
        out = []
        for d in _svc_rows(conn, q, args):
            if d["state"] not in _SVC_TERMINAL:
                d = _svc_sync_from_queue(conn, d)
            out.append(d)
        conn.commit()
        return out
    finally:
        try:
            conn.close()
        except Exception:
            pass


@router.get("/{node_id}/svc/commands")
async def svc_commands(node_id: str, service: str = "", state: str = "", limit: int = 50,
                       _auth=Depends(require_permission("servers"))):
    return await asyncio.to_thread(_svc_fetch_commands_sync, node_id, service, state, limit)


@router.get("/{node_id}/svc/commands/{cmd_id}")
async def svc_command_one(node_id: str, cmd_id: str, _auth=Depends(require_permission("servers"))):
    _svc_ensure_tables()
    conn = _svc_get_db()
    try:
        _svc_sweep(conn)
        rows = _svc_rows(conn, "SELECT * FROM service_commands WHERE cmd_id=? AND node_id=?", (cmd_id, node_id))
        if not rows:
            return {"error": "not_found"}
        d = rows[0]
        if d["state"] not in _SVC_TERMINAL:
            d = _svc_sync_from_queue(conn, d)
        if d["state"] == "COMPLETED" and d.get("action") in ("start", "stop", "restart") and d.get("service"):
            _svc_sync_catalog_on_complete(conn, node_id, d["service"], d["action"], cmd_id)
        conn.commit()
        return d
    finally:
        try:
            conn.close()
        except Exception:
            pass


@router.post("/{node_id}/svc/commands/{cmd_id}/retry")
async def svc_command_retry(node_id: str, cmd_id: str, payload: dict,
                            _auth=Depends(require_permission("servers_control"))):
    _svc_ensure_tables()
    conn = _svc_get_db()
    try:
        _svc_sweep(conn)
        rows = _svc_rows(conn, "SELECT * FROM service_commands WHERE cmd_id=? AND node_id=?", (cmd_id, node_id))
        if not rows:
            return {"error": "not_found"}
        d = _svc_sync_from_queue(conn, rows[0])
        conn.commit()
        if d["state"] not in ("FAILED", "TIMEOUT", "EXPIRED"):
            return {"error": "not_retryable", "state": d["state"]}
        return _svc_queue_command(
            node_id, d["action"], d["service"], _svc_actor(_auth),
            "retry of " + cmd_id, confirmed=True,
        )
    finally:
        try:
            conn.close()
        except Exception:
            pass


@router.post("/{node_id}/svc/discover")
async def svc_discover(node_id: str, _auth=Depends(require_permission("servers_control"))):
    _svc_ensure_tables()
    node = REALTIME_NODES.get(node_id)
    if not node or not node.get("is_online"):
        return {"denied": "node_offline"}
    install_id = None
    try:
        install_id = node.get("install_id")
    except Exception:
        pass
    conn = _svc_get_db()
    try:
        # Roadmap Phase 1 (2): never stack scans. A Discover click
        # while a scan is already in flight returns the in-flight
        # command id — the UI keeps polling the same command instead
        # of queueing a second scan that competes for the same agent
        # (and, on Windows, for the same WMI enumeration). Expired or
        # terminal rows do not count: a genuinely finished scan may be
        # re-run.
        _now = int(_svc_time.time())
        _inflight = conn.execute(
            "SELECT cmd_id FROM command_queue WHERE node_id=? AND action='scan_services'"
            " AND status IN ('PENDING','PROCESSING') AND expires_at > ?"
            " ORDER BY timestamp DESC LIMIT 1",
            (node_id, _now)).fetchone()
        if _inflight:
            return {"cmd_id": _inflight[0], "state": "PENDING"}
        cmd_id = _svc_uuid.uuid4().hex
        now = int(_svc_time.time())
        conn.execute(
            "INSERT INTO command_queue (cmd_id, node_id, action, payload, sealed, status, install_id, expires_at)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (cmd_id, node_id, "scan_services", *_svc_seal(node_id, _svc_json.dumps({})), "PENDING", install_id, now + 90),
        )
        conn.commit()
        return {"cmd_id": cmd_id, "state": "PENDING"}
    finally:
        try:
            conn.close()
        except Exception:
            pass


@router.get("/{node_id}/svc/discover/{cmd_id}")
async def svc_discover_result(node_id: str, cmd_id: str, _auth=Depends(require_permission("servers"))):
    _svc_ensure_tables()
    conn = _svc_get_db()
    try:
        q = conn.execute(
            "SELECT status, result FROM command_queue WHERE cmd_id=? AND node_id=?", (cmd_id, node_id)
        ).fetchone()
        if not q:
            return {"state": "NOT_FOUND"}
        st = str(q[0]).upper()
        if st != "COMPLETED":
            return {"state": st}
        try:
            data = _svc_json.loads(q[1]) if isinstance(q[1], str) else []
        except Exception:
            data = []
        data = _dedup_services(data) if isinstance(data, list) else []
        now = int(_svc_time.time())
        conn.execute("DELETE FROM service_catalog WHERE node_id=?", (node_id,))
        out_list = []
        for svc in data:
            if not isinstance(svc, dict):
                continue
            name = str(svc.get("name", "")).strip()
            if not name:
                continue
            disp = str(svc.get("display_name") or name).strip()
            raw_st = str(svc.get("start_type") or "auto").strip().lower()
            if "disable" in raw_st or "mask" in raw_st:
                stype = "disabled"
            elif "manual" in raw_st or "demand" in raw_st or "static" in raw_st or "indirect" in raw_st:
                stype = "manual"
            else:
                stype = "auto"
            norm_s = _svc_norm_status(svc.get("status"))
            conn.execute(
                "INSERT OR REPLACE INTO service_catalog (node_id, service_name, last_seen, status, display_name, start_type)"
                " VALUES (?,?,?,?,?,?)",
                (node_id, name, now, norm_s, disp, stype),
            )
            out_list.append({
                "name": name,
                "display_name": disp,
                "status": norm_s,
                "start_type": stype,
                "last_seen": now,
            })
        conn.commit()
        return {"state": "COMPLETED", "services": out_list}
    finally:
        try:
            conn.close()
        except Exception:
            pass


@router.get("/{node_id}/svc/catalog")
async def svc_catalog(node_id: str, _auth=Depends(require_permission("servers"))):
    _svc_ensure_tables()
    conn = _svc_get_db()
    try:
        return _svc_rows(conn, "SELECT * FROM service_catalog WHERE node_id=? ORDER BY service_name", (node_id,))
    finally:
        try:
            conn.close()
        except Exception:
            pass


@router.get("/{node_id}/svc/rules")
async def svc_rules_get(node_id: str, _auth=Depends(require_permission("servers"))):
    _svc_ensure_tables()
    conn = _svc_get_db()
    try:
        return _svc_rows(conn, "SELECT * FROM service_rules WHERE node_id=? ORDER BY service_name", (node_id,))
    finally:
        try:
            conn.close()
        except Exception:
            pass


@router.put("/{node_id}/svc/rules")
async def svc_rule_put(node_id: str, payload: dict, _auth=Depends(require_permission("servers_control"))):
    _svc_ensure_tables()
    payload = payload if isinstance(payload, dict) else {}
    service = str(payload.get("service", ""))
    if not _svc_valid_name(service):
        return {"error": "bad_name"}
    desired = str(payload.get("desired_state", "keep_running"))
    if desired not in _SVC_DESIRED:
        return {"error": "bad_desired_state"}
    auto_heal = 1 if (payload.get("auto_heal_on") and desired == "keep_running") else 0
    retry_lim = _svc_int(payload.get("retry_limit", 3), 3, 0, 20)
    win_min = _svc_int(payload.get("window_min", 30), 30, 1, 1440)
    alert_ch = str(payload.get("alert_channel", "NONE"))[:32]
    cust_msg = str(payload.get("custom_message", ""))[:500]
    conn = _svc_get_db()
    try:
        now = int(_svc_time.time())
        # Roadmap Phase 1 (1a): the version is per-NODE and monotonic
        # (app/core/service_rules.py) — not per-row — so a delete or a
        # supersede always moves the version every agent compares
        # against, and a deleted highest-version rule can never make
        # the version drop below what an agent already holds.
        _backoff = payload.get("backoff", [30, 60, 120, 300])
        try:
            _backoff_json = _svc_json.dumps([int(x) for x in _backoff][:8])
        except Exception:
            _backoff_json = "[30,60,120,300]"
        _row, ver = _svc_rules.upsert_rule(
            conn, node_id, service, now, actor=_svc_actor(_auth),
            desired_state=desired, auto_heal_on=bool(auto_heal),
            retry_limit=retry_lim, window_min=win_min,
            backoff_json=_backoff_json, alert_channel=alert_ch,
            custom_message=cust_msg)
        maint_until = _row.get("maintenance_until")
        conn.execute(
            "INSERT INTO service_events (ts, node_id, service, type, actor, details)"
            " VALUES (?,?,?,?,?,?)",
            (now, node_id, service, "rule_change", _svc_actor(_auth),
             _svc_json.dumps({"version": ver, "desired_state": desired, "auto_heal_on": bool(auto_heal), "retry_limit": retry_lim})),
        )
        # An admin explicitly re-enabling auto-heal clears a Watchdog
        # v2 halt for the same service: the halt was the master
        # refusing to heal; the admin has now decided otherwise. The
        # resume is recorded by resume_halt's caller event below (the
        # halt row keeps resumed_by/resumed_at as the audit trail).
        if auto_heal:
            try:
                from app.core import watchdog_v2 as _w2
                _w2.ensure_watchdog_tables(conn)
                if _w2.halt_active(conn, node_id, service) is not None:
                    _w2.resume_halt(conn, node_id, service, _svc_actor(_auth))
                    _w2.record_restart_event(
                        conn, node_id, service, "resume",
                        "Halt cleared by rule save (auto-heal re-enabled).")
            except Exception:
                pass
        node = REALTIME_NODES.get(node_id)
        applied_state = "stored_offline"
        if node and node.get("is_online"):
            cmd_id = _svc_uuid.uuid4().hex
            rule_cmd_payload = _svc_json.dumps({
                "service": service,
                "auto_start": bool(auto_heal),
                "max_retries": retry_lim if auto_heal else -1,
                "cpu_alert_threshold": _svc_int(payload.get("cpu_alert_threshold", 0), 0, 0, 100),
                "maintenance_until": int(maint_until or 0),
                "alert_channel": alert_ch if alert_ch != "NONE" else "TELEGRAM",
                "custom_message": cust_msg,
                "desired_state": desired,
                "backoff_json": _backoff_json,
                "rule_version": int(ver),
                "rule_action": "upsert",
            })
            conn.execute(
                "INSERT INTO command_queue (cmd_id, node_id, action, payload, sealed, status, install_id, expires_at)"
                " VALUES (?,?,?,?,?,?,?,?)",
                (cmd_id, node_id, "set_rule", *_svc_seal(node_id, rule_cmd_payload), "PENDING", node.get("install_id"), now + 300),
            )
            applied_state = "queued"
        conn.commit()
        return {"status": "ok", "version": ver, "applied": applied_state}
    finally:
        try:
            conn.close()
        except Exception:
            pass


@router.delete("/{node_id}/svc/rules/{service}")
async def svc_rule_delete(node_id: str, service: str, _auth=Depends(require_permission("servers_control"))):
    """Delete one service rule. Roadmap Phase 1 (1a): before this
    endpoint existed there was no way to delete a rule at all, so a
    rule removed from the master's intent kept being enforced by every
    agent that had cached it.

    The delete bumps the node rule version and queues a versioned
    ``set_rule`` with ``rule_action: "delete"`` when the node is
    online. If the node is offline (or the queued command expires)
    the heartbeat version sync still delivers the truth: the master
    version is higher and the snapshot no longer contains the service,
    so the agent drops it from its cache on the next heartbeat. The
    rule row is gone from the master either way — deletion is
    authoritative here, not on the agent.
    """
    _svc_ensure_tables()
    if not _svc_valid_name(service):
        return {"error": "bad_name"}
    conn = _svc_get_db()
    try:
        now = int(_svc_time.time())
        new_version = _svc_rules.delete_rule(conn, node_id, service, now)
        if new_version is None:
            return {"error": "not_found"}
        conn.execute(
            "INSERT INTO service_events (ts, node_id, service, type, actor, details)"
            " VALUES (?,?,?,?,?,?)",
            (now, node_id, service, "rule_change", _svc_actor(_auth),
             _svc_json.dumps({"version": new_version, "deleted": True})),
        )
        node = REALTIME_NODES.get(node_id)
        applied_state = "stored_offline"
        if node and node.get("is_online"):
            cmd_id = _svc_uuid.uuid4().hex
            conn.execute(
                "INSERT INTO command_queue (cmd_id, node_id, action, payload, sealed, status, install_id, expires_at)"
                " VALUES (?,?,?,?,?,?,?,?)",
                (cmd_id, node_id, "set_rule", *_svc_seal(node_id, _svc_json.dumps({
                    "service": service, "auto_start": False,
                    "max_retries": -1, "cpu_alert_threshold": 0,
                    "maintenance_until": 0, "alert_channel": "TELEGRAM",
                    "custom_message": "", "desired_state": "keep_running",
                    "rule_version": int(new_version),
                    "rule_action": "delete",
                })), "PENDING", node.get("install_id"), now + 300),
            )
            applied_state = "queued"
        conn.commit()
        return {"status": "ok", "version": new_version, "applied": applied_state}
    finally:
        try:
            conn.close()
        except Exception:
            pass


@router.get("/{node_id}/svc/policy")
async def svc_policy_get(node_id: str, _auth=Depends(require_permission("servers"))):
    _svc_ensure_tables()
    conn = _svc_get_db()
    try:
        return _svc_rows(conn, "SELECT * FROM service_policy WHERE node_id=? OR node_id IS NULL", (node_id,))
    finally:
        try:
            conn.close()
        except Exception:
            pass


@router.put("/{node_id}/svc/policy")
async def svc_policy_put(node_id: str, payload: dict, _auth=Depends(require_permission("servers_control"))):
    _svc_ensure_tables()
    payload = payload if isinstance(payload, dict) else {}
    service = str(payload.get("service", ""))
    tier = str(payload.get("tier", ""))
    if not _svc_valid_name(service):
        return {"error": "bad_name"}
    if tier not in _SVC_TIERS:
        return {"error": "bad_tier"}
    conn = _svc_get_db()
    try:
        conn.execute(
            "INSERT OR REPLACE INTO service_policy (service_name, node_id, tier, updated_by, updated_at)"
            " VALUES (?,?,?,?,?)",
            (service, node_id, tier, _svc_actor(_auth), int(_svc_time.time())),
        )
        conn.commit()
        return {"status": "ok", "service": service, "tier": tier}
    finally:
        try:
            conn.close()
        except Exception:
            pass


@router.post("/{node_id}/svc/logs/{service}")
async def svc_logs_queue(node_id: str, service: str, _auth=Depends(require_permission("servers"))):
    _svc_ensure_tables()
    if not _svc_valid_name(service):
        return {"denied": "bad_name"}
    node = REALTIME_NODES.get(node_id)
    if not node or not node.get("is_online"):
        return {"denied": "node_offline"}
    install_id = None
    try:
        install_id = node.get("install_id")
    except Exception:
        pass
    conn = _svc_get_db()
    try:
        cmd_id = _svc_uuid.uuid4().hex
        now = int(_svc_time.time())
        conn.execute(
            "INSERT INTO command_queue (cmd_id, node_id, action, payload, sealed, status, install_id, expires_at)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (cmd_id, node_id, "fetch_logs", *_svc_seal(node_id, _svc_json.dumps({"service": service})),
             "PENDING", install_id, now + 60),
        )
        conn.execute(
            "INSERT INTO service_commands (cmd_id, node_id, install_id, service, action, state,"
            " requested_by, reason, created_at, expires_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (cmd_id, node_id, install_id, service, "logs", "PENDING", _svc_actor(_auth), "", now, now + 60),
        )
        conn.commit()
        return {"cmd_id": cmd_id, "state": "PENDING"}
    finally:
        try:
            conn.close()
        except Exception:
            pass


@router.get("/{node_id}/svc/timeline/{service}")
async def svc_timeline(node_id: str, service: str, limit: int = 100,
                      _auth=Depends(require_permission("servers"))):
    _svc_ensure_tables()
    if not _svc_valid_name(service):
        return {"error": "bad_name"}
    conn = _svc_get_db()
    try:
        return _svc_rows(
            conn,
            "SELECT * FROM service_events WHERE node_id=? AND service=? "
            "ORDER BY ts DESC LIMIT ?",
            (node_id, service, _svc_int(limit, 100, 1, 500)),
        )
    finally:
        try:
            conn.close()
        except Exception:
            pass


@router.get("/{node_id}/svc/audit")
async def svc_audit_get(node_id: str, service: str = "", limit: int = 100,
                       _auth=Depends(require_permission("servers"))):
    _svc_ensure_tables()
    conn = _svc_get_db()
    try:
        q = "SELECT * FROM service_audit_log WHERE node_id=? "
        args = [node_id]
        if service:
            q += "AND service=? "
            args.append(service)
        q += "ORDER BY ts DESC LIMIT ?"
        args.append(_svc_int(limit, 100, 1, 500))
        return _svc_rows(conn, q, args)
    finally:
        try:
            conn.close()
        except Exception:
            pass


@router.post("/{node_id}/svc/maintenance")
async def svc_maintenance(node_id: str, payload: dict, _auth=Depends(require_permission("servers_control"))):
    _svc_ensure_tables()
    payload = payload if isinstance(payload, dict) else {}
    service = str(payload.get("service", ""))
    if not _svc_valid_name(service):
        return {"error": "bad_name"}
    hours = _svc_int(payload.get("hours", 1), 1, 0, 72)
    reason = str(payload.get("reason", ""))[:300]
    conn = _svc_get_db()
    try:
        now = int(_svc_time.time())
        until = now + hours * 3600 if hours > 0 else 0
        # Roadmap Phase 1 (1a/1c): maintenance is a rule change, so it
        # goes through the shared helper (node-monotonic version, and
        # a cleared window never silently drops a manual-stop intent).
        _row, ver = _svc_rules.set_maintenance(
            conn, node_id, service, hours, reason, now,
            actor=_svc_actor(_auth))
        conn.execute(
            "INSERT INTO service_events (ts, node_id, service, type, actor, details)"
            " VALUES (?,?,?,?,?,?)",
            (now, node_id, service, "maintenance", _svc_actor(_auth),
             _svc_json.dumps({"maintenance_hours": hours, "reason": reason})),
        )
        node = REALTIME_NODES.get(node_id)
        if node and node.get("is_online"):
            cmd_id = _svc_uuid.uuid4().hex
            conn.execute(
                "INSERT INTO command_queue (cmd_id, node_id, action, payload, sealed, status, install_id, expires_at)"
                " VALUES (?,?,?,?,?,?,?,?)",
                (cmd_id, node_id, "maintenance", *_svc_seal(node_id, _svc_json.dumps({"service": service, "hours": hours, "rule_version": int(ver)})), "PENDING", node.get("install_id"), now + 300),
            )
        conn.commit()
        return {"status": "ok", "maintenance_until": until}
    finally:
        try:
            conn.close()
        except Exception:
            pass

def _svc_sync_catalog_on_complete(conn, node_id, service, action, cmd_id):
    # Agent confirmed start/stop/restart -> reflect in catalog. COMPLETED-only (agent-confirmed), idempotent.
    want = "running" if action in ("start", "restart") else "stopped"
    c = conn.cursor()
    cur = c.execute("SELECT status FROM service_catalog WHERE node_id=? AND service_name=?", (node_id, service)).fetchone()
    now = time.time()
    if not cur or cur[0] != want:
        c.execute("INSERT INTO service_catalog(node_id, service_name, status, last_seen) VALUES(?,?,?,?) ON CONFLICT(node_id, service_name) DO UPDATE SET status=excluded.status, last_seen=excluded.last_seen", (node_id, service, want, now))
    like_pat = '%"cmd_id": "' + cmd_id + '"%'
    dup = c.execute("SELECT 1 FROM service_events WHERE node_id=? AND service=? AND type='action' AND details LIKE ? AND ts > ? LIMIT 1", (node_id, service, like_pat, now - 120)).fetchone()
    if not dup:
        c.execute("INSERT INTO service_events(node_id, service, type, details, ts) VALUES(?,?,?,?,?)", (node_id, service, "action", json.dumps({"action": action, "state": "COMPLETED", "cmd_id": cmd_id}), now))
    conn.commit()

# ===== APPENDED BY BRIO: fleet extras (node tags + license usage) =====
from fastapi import Depends as _fx_Depends
from fastapi import HTTPException as _fx_HTTPException
from app.core.auth import require_permission as _fx_rp
from app.core.state import REALTIME_NODES as _fx_NODES
from app.api.settings import get_db as _fx_get_db

def _fx_ensure_tags_table():
    conn = _fx_get_db()
    try:
        conn.execute("CREATE TABLE IF NOT EXISTS node_tags (node_id TEXT PRIMARY KEY, tag TEXT NOT NULL DEFAULT '')")
        conn.commit()
    finally:
        try: conn.close()
        except Exception: pass

@router.get("/fleet/tags")
async def _fx_get_tags(_: dict = _fx_Depends(_fx_rp("servers"))):
    _fx_ensure_tags_table()
    conn = _fx_get_db()
    try:
        rows = conn.execute("SELECT node_id, tag FROM node_tags").fetchall()
        return {"tags": {r[0]: r[1] for r in rows if r[1]}}
    finally:
        try: conn.close()
        except Exception: pass

def _fx_set_tag_sync(node_id: str, tag: str):
    # NB-INT-FINAL-1 (2026-11-17): this runs in a worker thread, never on
    # the event loop. The old code ran the same blocking sqlite3 calls
    # directly in this async endpoint, so one slow write (a WAL
    # checkpoint / flush holding the lock on a slow disk) stalled the
    # whole server: a faulthandler dump caught the event loop parked in
    # the DELETE below while health checks timed out. The write itself
    # still waits up to the 60 s busy timeout from settings.get_db().
    _fx_ensure_tags_table()
    conn = _fx_get_db()
    try:
        conn.execute("DELETE FROM node_tags WHERE node_id=?", (node_id,))
        if tag:
            conn.execute("INSERT INTO node_tags (node_id, tag) VALUES (?, ?)", (node_id, tag))
        conn.commit()
        return {"status": "success", "node_id": node_id, "tag": tag}
    finally:
        try: conn.close()
        except Exception: pass


@router.put("/fleet/tags/{node_id}")
async def _fx_set_tag(node_id: str, payload: dict, _: dict = _fx_Depends(_fx_rp("servers_control"))):
    if node_id not in _fx_NODES:
        raise _fx_HTTPException(status_code=404, detail="Node not found")
    tag = str((payload or {}).get("tag", "")).strip()[:64]
    return await asyncio.to_thread(_fx_set_tag_sync, node_id, tag)

@router.get("/fleet/license-usage")
async def _fx_license_usage(_: dict = _fx_Depends(_fx_rp("servers"))):
    """Honest licence usage (Phase 3, blueprint section 10.8).

    Reports the operative enrolment cap, the 80%/95% warnings and exactly
    what is restricted (only new-node enrolment, and only when the cap is
    already reached). Monitoring is never restricted, in any licence
    state. The old keys (used/total_nodes/online_nodes/max_nodes/status/
    limit_reached) are kept so existing pages keep working.
    """
    from app.core import license as _lic_core
    status = _lic_core.get_license_status()
    try:
        _lic_core.record_usage_warning(status)
    except Exception:
        pass
    used = status["nodes_used"]
    from app.core import alerts as _alerts_lic
    online = sum(1 for n in _fx_NODES.values()
                 if _alerts_lic.derive_node_state(n.get("last_heartbeat"))["state"] == "online")
    return {
        "used": used,
        "total_nodes": used,
        "online_nodes": online,
        "max_nodes": status["node_limit"],
        "status": status["status"],
        "limit_reached": status["limit_reached"],
        "enrollment_limit": status["enrollment_limit"],
        "usage_percent": status["usage_percent"],
        "free_tier_limit": status["free_tier_limit"],
        "tier": status["tier"],
        "warnings": status["warnings"],
        "restricted_features": status["restricted_features"],
        "monitoring_blocked": False,
        "days_to_expiry": status["days_to_expiry"],
    }
# ===== END fleet extras =====


# ===== APPENDED BY BRIO: pending uninstalls (delete = agent self-uninstall) =====
def _fx_ensure_pu_table():
    conn = _fx_get_db()
    try:
        conn.execute("CREATE TABLE IF NOT EXISTS pending_uninstalls (node_id TEXT PRIMARY KEY, hostname TEXT, requested_at TEXT)")
        conn.commit()
    finally:
        try: conn.close()
        except Exception: pass

@router.get("/fleet/pending-uninstalls")
async def _fx_pending_uninstalls(_: dict = _fx_Depends(_fx_rp("servers"))):
    _fx_ensure_pu_table()
    conn = _fx_get_db()
    try:
        rows = conn.execute("SELECT node_id, hostname, requested_at FROM pending_uninstalls ORDER BY requested_at DESC").fetchall()
        return {"pending": [{"node_id": r[0], "hostname": r[1], "requested_at": r[2]} for r in rows]}
    finally:
        try: conn.close()
        except Exception: pass

@router.post("/fleet/pending-uninstalls/{node_id}/purge")
async def _fx_purge_pending_uninstall(node_id: str, _: dict = _fx_Depends(_fx_rp("servers_control"))):
    _fx_ensure_pu_table()
    conn = _fx_get_db()
    try:
        conn.execute("DELETE FROM pending_uninstalls WHERE node_id=?", (node_id,))
        conn.commit()
    finally:
        try: conn.close()
        except Exception: pass
    try:
        BANNED_NODES.discard(node_id)
    except Exception:
        pass
    try:
        aconn = await get_async_db()
        await aconn.execute("UPDATE command_queue SET status='CANCELLED' WHERE node_id=? AND action='uninstall' AND status IN ('PENDING','PROCESSING')", (node_id,))
        await aconn.commit()
        await aconn.close()
    except Exception:
        pass
    return {"status": "success", "node_id": node_id}
# ===== END pending uninstalls =====



def _ver_tuple(v):
    try:
        return tuple(int(x) for x in str(v).strip().split(".") if x.isdigit())
    except Exception:
        return (0,)

def _update_target():
    """(target_version, staged_record_or_None) for agent updates.

    The target is the live agent version, unless a newer version
    has been staged from the Infrastructure Assets update flow —
    then the staged record is the target and its pinned snapshot
    is what nodes download. Staging an older or equal version
    never lowers the target. Any failure reading the staged
    record falls back to the live version (the pre-existing
    behaviour), never to a guessed target.
    """
    try:
        from app.api.installers import AGENT_VERSION as _live
    except Exception:
        _live = "1.1"
    try:
        from app.core.agent_updates import latest_staged_record
        _rec = latest_staged_record()
    except Exception:
        _rec = None
    if _rec and _ver_tuple(_rec.get("version")) > _ver_tuple(_live):
        return str(_rec["version"]), _rec
    return _live, None


def _queue_upgrade(conn, node_id, node):
    """Queue one upgrade truthfully: version compare, dedup, offline
    pending (7d TTL, runs on reconnect), checksum fail-safe.

    The admin selecting the node and pressing update is the
    explicit action — there is no separate opt-in step on this
    path. A staged newer version is delivered as its pinned
    snapshot package (record_id + per-platform hashes, verified
    by the agent before install, rollback on mismatch); otherwise
    the live templates are delivered, as before.
    """
    _latest, _rec = _update_target()
    cur = str((node or {}).get("agent_version") or "")
    if cur and _ver_tuple(cur) >= _ver_tuple(_latest):
        return {"node_id": node_id, "state": "up_to_date",
                "message": f"Already on v{_latest}"}
    row = conn.execute(
        "SELECT cmd_id FROM command_queue WHERE node_id=? AND action='upgrade_agent' "
        "AND status IN ('PENDING','PROCESSING','SENT','ACKNOWLEDGED') LIMIT 1",
        (node_id,)).fetchone()
    if row:
        return {"node_id": node_id, "state": "already_queued", "cmd_id": row[0],
                "message": "Update already queued"}
    if _rec is not None:
        if not (_rec.get("linux_sha256") and _rec.get("windows_sha256")):
            return {"node_id": node_id, "state": "failed",
                    "message": "Checksum unavailable; update refused (fail-safe)"}
        payload = _svc_json.dumps({
            "version": _rec["version"], "record_id": _rec["id"],
            "linux_sha256": _rec["linux_sha256"],
            "windows_sha256": _rec["windows_sha256"]})
    else:
        payload = _live_upgrade_payload()
    if not payload or payload == "{}":
        return {"node_id": node_id, "state": "failed",
                "message": "Checksum unavailable; update refused (fail-safe)"}
    online = bool((node or {}).get("is_online"))
    cmd_id = _svc_uuid.uuid4().hex
    now = int(_svc_time.time())
    ttl = 300 if online else 7 * 24 * 3600
    conn.execute(
        "INSERT INTO command_queue (cmd_id, node_id, action, payload, sealed, status, install_id, expires_at)"
        " VALUES (?,?,?,?,?,?,?,?)",
        (cmd_id, node_id, "upgrade_agent", *_svc_seal(node_id, payload),
         "PENDING", (node or {}).get("install_id"), now + ttl))
    return {"node_id": node_id,
            "state": "queued" if online else "pending_offline",
            "cmd_id": cmd_id,
            "message": "Update queued" if online else "Offline — update will run when the node reconnects"}

def _upgrade_counts(results):
    c = {}
    for r in results:
        c[r["state"]] = c.get(r["state"], 0) + 1
    return c

@router.post("/{node_id}/upgrade-agent")
async def upgrade_node_agent(node_id: str, _auth=Depends(require_permission("servers_control"))):
    """1-Click LAN OTA upgrade: version-checked, deduped, offline-pending."""
    node = REALTIME_NODES.get(node_id)
    if node is None:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="Node not found")
    conn = _svc_get_db()
    try:
        result = _queue_upgrade(conn, node_id, node)
        conn.commit()
        return {"status": "success" if result["state"] != "failed" else "error",
                "result": result, "results": [result],
                "counts": _upgrade_counts([result]), "cmd_id": result.get("cmd_id")}
    finally:
        try: conn.close()
        except Exception: pass


@router.post("/fleet/upgrade-agents")
async def upgrade_fleet_agents(payload: dict = None, _auth=Depends(require_permission("servers_control"))):
    """Fleet/selected upgrade. Optional {"node_ids":[...]} for selected."""
    ids = None
    if isinstance(payload, dict) and payload.get("node_ids"):
        ids = [str(x) for x in payload["node_ids"]]
    conn = _svc_get_db()
    try:
        results = []
        items = [(i, REALTIME_NODES.get(i)) for i in ids] if ids else list(REALTIME_NODES.items())
        for n_id, node in items:
            if node is None:
                results.append({"node_id": n_id, "state": "failed", "message": "Node not found"})
            else:
                results.append(_queue_upgrade(conn, n_id, node))
        conn.commit()
        counts = _upgrade_counts(results)
        return {"status": "success", "results": results, "counts": counts,
                "queued": counts.get("queued", 0) + counts.get("pending_offline", 0)}
    finally:
        try: conn.close()
        except Exception: pass


@router.get("/fleet/uptimes")
async def get_fleet_uptimes(_auth=Depends(require_permission("servers"))):
    now_u = time.time()
    out = {}
    for n_id in list(REALTIME_NODES.keys()):
        cached = UPTIME_CACHE.get(n_id)
        if cached and (now_u - cached[0] < UPTIME_CACHE_TTL):
            out[n_id] = cached[1]
        else:
            try:
                val = await get_node_uptime(n_id)
                out[n_id] = val
                UPTIME_CACHE[n_id] = (now_u, val)
            except Exception:
                out[n_id] = 100.0
    return {"uptimes": out}
