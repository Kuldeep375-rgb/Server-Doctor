"""Maintenance windows — writer API + UI backend (Phase 5, NB-B1).

Phase 1 created the ``maintenance_windows`` table and
``maintenance_active()`` (app/core/db.py), but no code anywhere could
create a window: the only way to get one was a hand-written sqlite3
INSERT. This router is the writer. Windows suppress alerts through the
central ``queue_alert()`` mute (Phase 4), pause Watchdog v2 restarts
(app/core/watchdog_v2.py), and are cancelled automatically when their
node is deleted (app/api/nodes.py delete_node).

Scopes: ``fleet`` (every node), ``node`` (one node_id) or ``tag``
(one node tag, as stored by the fleet-tags endpoint). Times are local
server time, ``YYYY-MM-DD HH:MM:SS`` (an ISO ``T`` separator is also
accepted). ``starts_at`` must be before ``ends_at``; a window that
already ended is rejected, never stored as a dead row.

Break-glass (Phase 5 scope item 8): an administrator can end a window
early with POST /{id}/end. The end is audit-logged — the row keeps
``ended_early=1``, ``ended_by`` and ``ended_at`` — so an early end is
distinguishable from a natural expiry in the audit log.
"""

import datetime
import sqlite3

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse

from app.core.auth import get_current_user, require_permission
from app.core.db import get_safe_conn, maintenance_active, save_incident

router = APIRouter(prefix="/api/v1/maintenance", tags=["Maintenance Windows"])

SCOPES = ("fleet", "node", "tag")


def _conn():
    conn = get_safe_conn()
    conn.row_factory = sqlite3.Row
    return conn


def _row_to_dict(row):
    d = dict(row)
    d["active"] = False
    try:
        now = datetime.datetime.now()
        start = datetime.datetime.strptime(d["starts_at"], "%Y-%m-%d %H:%M:%S")
        end = datetime.datetime.strptime(d["ends_at"], "%Y-%m-%d %H:%M:%S")
        d["active"] = start <= now <= end
    except Exception:
        pass
    return d


def _parse_time(value, name):
    """Parse a local datetime string. Returns (datetime, error)."""
    if not value or not str(value).strip():
        return None, "%s is required." % name
    text = str(value).strip().replace("T", " ")
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return datetime.datetime.strptime(text, fmt), None
        except ValueError:
            continue
    return None, ("%s must be a date and time like 2026-11-16 14:00:00, "
                  "got %r." % (name, value))


def _audit(actor, message):
    try:
        save_incident("SYSTEM", "Admin", "maintenance", "MAINTENANCE_WINDOW",
                      message, "INFO")
    except Exception:
        pass


@router.get("")
async def list_windows(active_only: bool = False,
                       _auth=Depends(require_permission("servers"))):
    """List maintenance windows, newest first."""
    try:
        conn = _conn()
        rows = conn.execute(
            "SELECT * FROM maintenance_windows ORDER BY starts_at DESC"
        ).fetchall()
        conn.close()
    except Exception as e:
        return JSONResponse(status_code=500, content={
            "status": "error",
            "message": "Could not list maintenance windows: %s" % e})
    windows = [_row_to_dict(r) for r in rows]
    if active_only:
        windows = [w for w in windows if w["active"]]
    return {"status": "success", "windows": windows}


@router.post("")
async def create_window(payload: dict,
                        current_user: dict = Depends(get_current_user),
                        _auth=Depends(require_permission("servers_control"))):
    """Create one maintenance window. Returns the created row."""
    scope_type = str(payload.get("scope_type") or "").strip().lower()
    if scope_type not in SCOPES:
        return JSONResponse(status_code=400, content={
            "status": "error",
            "message": "scope_type must be one of fleet, node or tag."})
    scope_value = str(payload.get("scope_value") or "").strip()
    if scope_type in ("node", "tag") and not scope_value:
        return JSONResponse(status_code=400, content={
            "status": "error",
            "message": "scope_value is required for node and tag windows."})
    if scope_type == "fleet":
        scope_value = ""
    starts_at, err = _parse_time(payload.get("starts_at"), "starts_at")
    if err:
        return JSONResponse(status_code=400, content={
            "status": "error", "message": err})
    ends_at, err = _parse_time(payload.get("ends_at"), "ends_at")
    if err:
        return JSONResponse(status_code=400, content={
            "status": "error", "message": err})
    if not starts_at < ends_at:
        return JSONResponse(status_code=400, content={
            "status": "error",
            "message": "starts_at must be before ends_at."})
    if ends_at <= datetime.datetime.now():
        return JSONResponse(status_code=400, content={
            "status": "error",
            "message": "ends_at is already in the past. A window that has "
                       "already ended is not stored."})
    reason = str(payload.get("reason") or "").strip()
    actor = str(current_user.get("username") or "admin")
    try:
        conn = _conn()
        cur = conn.execute(
            "INSERT INTO maintenance_windows"
            " (scope_type, scope_value, starts_at, ends_at, reason, created_by)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (scope_type, scope_value,
             starts_at.strftime("%Y-%m-%d %H:%M:%S"),
             ends_at.strftime("%Y-%m-%d %H:%M:%S"), reason, actor))
        window_id = cur.lastrowid
        conn.commit()
        row = conn.execute(
            "SELECT * FROM maintenance_windows WHERE id = ?",
            (window_id,)).fetchone()
        conn.close()
    except Exception as e:
        return JSONResponse(status_code=500, content={
            "status": "error",
            "message": "Could not create the maintenance window: %s" % e})
    _audit(actor, "Maintenance window %s created: %s %s from %s to %s (%s)."
           % (window_id, scope_type, scope_value or "all nodes",
              starts_at.strftime("%Y-%m-%d %H:%M:%S"),
              ends_at.strftime("%Y-%m-%d %H:%M:%S"), reason or "no reason given"))
    return {"status": "success", "window": _row_to_dict(row)}


@router.delete("/{window_id}")
async def delete_window(window_id: int,
                        current_user: dict = Depends(get_current_user),
                        _auth=Depends(require_permission("servers_control"))):
    """Delete a maintenance window (by id)."""
    try:
        conn = _conn()
        cur = conn.execute(
            "DELETE FROM maintenance_windows WHERE id = ?", (window_id,))
        conn.commit()
        deleted = cur.rowcount
        conn.close()
    except Exception as e:
        return JSONResponse(status_code=500, content={
            "status": "error",
            "message": "Could not delete the maintenance window: %s" % e})
    if deleted == 0:
        return JSONResponse(status_code=404, content={
            "status": "error",
            "message": "No maintenance window with id %s." % window_id})
    actor = str(current_user.get("username") or "admin")
    _audit(actor, "Maintenance window %s deleted." % window_id)
    return {"status": "success", "deleted": deleted}


@router.post("/{window_id}/end")
async def end_window_early(window_id: int,
                           current_user: dict = Depends(get_current_user),
                           _auth=Depends(require_permission("servers_control"))):
    """Break-glass: end a window early. The early end is audit-logged.

    The row is kept (not deleted) with ended_early=1, ended_by and
    ended_at, so the audit log can tell an early end from a natural
    expiry. ``maintenance_active()`` reads ends_at, which is moved to
    now, so suppression stops immediately.
    """
    actor = str(current_user.get("username") or "admin")
    now = datetime.datetime.now()
    # ends_at is moved one second into the past, not to "now":
    # maintenance_active() treats ends_at == now as still active
    # (second granularity), so ending at now would keep suppressing
    # alerts for up to another second. ended_at records the true time.
    ended_at = now
    ends_at = now - datetime.timedelta(seconds=1)
    try:
        conn = _conn()
        row = conn.execute(
            "SELECT * FROM maintenance_windows WHERE id = ?",
            (window_id,)).fetchone()
        if not row:
            conn.close()
            return JSONResponse(status_code=404, content={
                "status": "error",
                "message": "No maintenance window with id %s." % window_id})
        if row["ended_early"]:
            conn.close()
            return JSONResponse(status_code=400, content={
                "status": "error",
                "message": "Window %s was already ended early by %s."
                           % (window_id, row["ended_by"] or "an administrator")})
        cur = conn.execute(
            "UPDATE maintenance_windows SET ends_at = ?, ended_early = 1,"
            " ended_by = ?, ended_at = ? WHERE id = ?",
            (ends_at.strftime("%Y-%m-%d %H:%M:%S"), actor,
             ended_at.strftime("%Y-%m-%d %H:%M:%S"), window_id))
        conn.commit()
        updated = cur.rowcount
        row = conn.execute(
            "SELECT * FROM maintenance_windows WHERE id = ?",
            (window_id,)).fetchone()
        conn.close()
    except Exception as e:
        return JSONResponse(status_code=500, content={
            "status": "error",
            "message": "Could not end the maintenance window: %s" % e})
    if updated == 0:
        return JSONResponse(status_code=404, content={
            "status": "error",
            "message": "No maintenance window with id %s." % window_id})
    _audit(actor, "Maintenance window %s ended early (break-glass)."
           % window_id)
    return {"status": "success", "window": _row_to_dict(row)}


@router.get("/check/{node_id}")
async def check_node(node_id: str,
                     _auth=Depends(require_permission("servers"))):
    """Whether a node is inside an active maintenance window right now."""
    return {"status": "success", "node_id": node_id,
            "maintenance_active": bool(maintenance_active(node_id))}
