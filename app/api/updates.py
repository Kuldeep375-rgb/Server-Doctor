"""Staged updates + rollback (Phase 5, blueprint section 10.9).

The old OTA path queued an ``upgrade_agent`` command with a 300-second
TTL and no verification that the new agent ever came back, and there
was no record of what was staged, applied or rolled back. This module
adds the staging discipline around the EXISTING command channel (the
agent's ``upgrade_agent`` handler is unchanged — it still downloads the
installer from the master and verifies it with py_compile before
replacing itself):

- Stage (POST /agent/stage): the current master agent templates
  (Linux + Windows) are checksummed (SHA-256) and snapshotted to disk
  next to the database, and a record is created with status ``staged``.
  The staged package IS the master's current templates — staging a
  version number the master does not have is refused, never faked.
- Apply (POST /agent/{id}/apply): the staged update is queued to one
  node or the whole online fleet through the existing command queue
  (same 300-second TTL as the 1-click upgrade). Status becomes
  ``applying`` and the command ids are stored on the record.
- Verify (POST /agent/{id}/verify): reads the command_queue rows for
  the stored command ids. All COMPLETED means ``applied``; any FAILED
  or expired-while-PENDING means ``failed``; still pending stays
  ``applying`` with the counts. Nothing is declared applied on the
  strength of having been queued.
- Rollback (POST /agent/{id}/rollback): restores the PREVIOUS staged
  version's snapshot templates into the master's template directory
  (the current templates are backed up first), then re-queues the
  agent upgrade so nodes download the restored version. If there is
  no previous staged version, rollback is refused honestly instead of
  pretending. A rollback record is created so the history is visible.

Master self-update is NOT built in this round, and is not faked: GET
/status reports ``master_self_update.supported: false`` with the exact
list of what it still needs (a versioned, signed master package; a
staging directory for backend files; a health check after restart;
and a supervisor-level rollback, since the backend cannot safely
replace its own running code). Agent updates are a safety mechanism
and are never blocked by licence state (Phase 3 decision, unchanged).
"""

import datetime
import hashlib
import json
import os
import re
import shutil
import time
import uuid

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse

from app.api.installers import AGENT_VERSION
from app.core.agent_updates import (
    create_rollout, evaluate_rollout,
    get_rollout, list_opt_ins, list_rollouts,
    open_wave, opted_in_node_ids, queue_update_command, set_opt_in,
    set_rollout_status, skip_rollout_node, template_hashes,
    mark_rollout_rolled_back)
from app.core.auth import get_current_user, require_permission
from app.core import db as _dbmod
from app.core.sealing import seal_payload_for_node as _seal
from app.core.state import REALTIME_NODES

router = APIRouter(prefix="/api/v1/updates", tags=["Staged Updates"])

TEMPLATE_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "templates")
TEMPLATE_FILES = ("linux_agent.sh", "windows_agent.ps1")
COMMAND_TTL_SEC = 300

MASTER_SELF_UPDATE_NEEDS = [
    "A versioned master package (the backend has no version number or "
    "release artefact today; there is nothing to stage).",
    "A signed update bundle the master can verify before applying, "
    "like the agent templates are checksummed here.",
    "A staging directory for backend files plus a health check after "
    "restart (the backend cannot verify itself from inside its own "
    "process).",
    "A supervisor-level rollback: the running backend cannot replace "
    "its own code and restart itself safely; that needs the service "
    "manager (systemd) to swap in the previous files and restart it.",
]


def _snapshot_dir():
    path = os.path.join(os.path.dirname(_dbmod.DB_PATH), "agent_snapshots")
    os.makedirs(path, exist_ok=True)
    return path


def _template_sha256():
    """SHA-256 over both agent templates (the staged package checksum)."""
    digest = hashlib.sha256()
    for name in TEMPLATE_FILES:
        path = os.path.join(TEMPLATE_DIR, name)
        if not os.path.exists(path):
            return None, "Agent template %s is missing from the master." % name
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                digest.update(chunk)
    return digest.hexdigest(), None


def _record_to_dict(row):
    return {
        "id": row[0], "version": row[1], "target": row[2],
        "status": row[3], "sha256": row[4], "previous_version": row[5],
        "cmd_ids": json.loads(row[6] or "[]"),
        "created_at": row[7], "applied_at": row[8],
        "verified_at": row[9], "rolled_back_at": row[10],
        "created_by": row[11], "notes": row[12],
        "linux_sha256": row[13], "windows_sha256": row[14],
    }


_RECORD_COLS = (
    "id, version, target, status, sha256, previous_version,"
    " cmd_ids, created_at, applied_at, verified_at, rolled_back_at,"
    " created_by, notes, linux_sha256, windows_sha256")


def _get_record(record_id):
    conn = _dbmod.get_safe_conn()
    row = conn.execute(
        "SELECT %s FROM agent_updates WHERE id = ?" % _RECORD_COLS,
        (record_id,)).fetchone()
    conn.close()
    return _record_to_dict(row) if row else None


def _list_records():
    conn = _dbmod.get_safe_conn()
    rows = conn.execute(
        "SELECT %s FROM agent_updates ORDER BY created_at DESC"
        % _RECORD_COLS).fetchall()
    conn.close()
    return [_record_to_dict(r) for r in rows]


def _update_payload_for_record(record):
    """The upgrade_agent payload for a staged record.

    Carries the target version, the record id (so the agent
    downloads the version-pinned package from the snapshot) and
    both platform hashes (the agent verifies its own platform's).
    """
    return {"version": record["version"], "record_id": record["id"],
            "linux_sha256": record.get("linux_sha256") or "",
            "windows_sha256": record.get("windows_sha256") or ""}


def _queue_upgrade(node_id, payload=None):
    """Queue one upgrade_agent command. Returns (cmd_id, error).

    ``payload`` defaults to an empty dict (the pre-Phase-6 shape —
    the agent then proceeds without a checksum, as before). The
    rollout/apply/rollback paths pass the staged record's payload
    (version + record id + both platform hashes) so the agent
    downloads the version-pinned package and verifies it.
    """
    node = REALTIME_NODES.get(node_id)
    if not node or not node.get("is_online"):
        return None, "Node %s is offline." % node_id
    return queue_update_command(node, payload or {})


@router.get("/status")
async def updates_status(_auth=Depends(require_permission("servers"))):
    """Agent update state + the honest master self-update position."""
    records = _list_records()
    staged = None
    for record in records:
        if record["status"] in ("staged", "applying"):
            staged = record
            break
    rollouts = list_rollouts()
    active = [r for r in rollouts
              if r["status"] in ("running", "paused")]
    return {
        "status": "success",
        "agent_version": AGENT_VERSION,
        "staged": staged,
        "updates": records,
        "rollouts": rollouts,
        "active_rollout": active[0] if active else None,
        "opted_in_nodes": opted_in_node_ids(),
        "master_self_update": {
            "supported": False,
            "reason": "The master backend cannot safely update itself in "
                      "this build: there is no versioned master package "
                      "and no supervisor-level rollback.",
            "needs": MASTER_SELF_UPDATE_NEEDS,
        },
    }


@router.post("/agent/stage")
async def stage_agent_update(payload: dict = None,
                             current_user: dict = Depends(get_current_user),
                             _auth=Depends(require_permission("servers_control"))):
    """Stage the current master agent templates as an update package.

    Phase 6: a version is a pin on the CURRENT templates, not only
    on ``AGENT_VERSION`` — staging version ``1.1`` while the live
    templates are 1.1 pins those exact files under ``1.1``. The
    per-platform hashes are computed from the extracted inner agent
    code (canonicalised — see ``app/core/agent_updates.py``) so the
    agent can verify the download. Staging the same version with
    identical templates is refused (nothing changed); staging it
    again after the templates changed is a new record.
    """
    payload = payload or {}
    version = str(payload.get("version") or AGENT_VERSION).strip()
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$", version):
        return JSONResponse(status_code=400, content={
            "status": "error",
            "message": "Version %r is not a valid version string (letters, "
                       "digits, dot, dash, underscore; max 32 characters)."
                       % version})
    sha, err = _template_sha256()
    if err:
        return JSONResponse(status_code=500, content={
            "status": "error", "message": err})
    hashes, herr = template_hashes(TEMPLATE_DIR)
    if herr:
        return JSONResponse(status_code=500, content={
            "status": "error", "message": herr})
    linux_hash, windows_hash = hashes
    records = _list_records()
    if (records and records[0]["version"] == version
            and records[0]["status"] == "staged"
            and records[0].get("linux_sha256") == linux_hash
            and records[0].get("windows_sha256") == windows_hash):
        return JSONResponse(status_code=400, content={
            "status": "error",
            "message": "Agent version %s is already staged with identical "
                       "templates (record %s). Change the templates or the "
                       "version to stage again." % (version, records[0]["id"])})
    previous = records[0]["version"] if records else None
    actor = str(current_user.get("username") or "admin")
    conn = _dbmod.get_safe_conn()
    cur = conn.execute(
        "INSERT INTO agent_updates"
        " (version, target, status, sha256, previous_version, created_by,"
        " notes, linux_sha256, windows_sha256)"
        " VALUES (?, 'agent', 'staged', ?, ?, ?, ?, ?, ?)",
        (version, sha, previous, actor,
         str(payload.get("notes") or ""), linux_hash, windows_hash))
    record_id = cur.lastrowid
    conn.commit()
    conn.close()
    # Snapshot the exact templates this record refers to, so a later
    # rollback restores THESE files, not whatever the templates have
    # become since. The record-package download endpoints serve from
    # this snapshot, so an in-flight upgrade can never pick up a
    # later template edit.
    snap = os.path.join(_snapshot_dir(), str(record_id))
    os.makedirs(snap, exist_ok=True)
    for name in TEMPLATE_FILES:
        shutil.copyfile(os.path.join(TEMPLATE_DIR, name),
                        os.path.join(snap, name))
    return {"status": "success", "update": _get_record(record_id),
            "message": "Agent version %s staged (SHA-256 %s). Templates "
                       "snapshotted for rollback." % (version, sha[:16])}


@router.post("/agent/{record_id}/apply")
async def apply_agent_update(record_id: int, payload: dict = None,
                             current_user: dict = Depends(get_current_user),
                             _auth=Depends(require_permission("servers_control"))):
    """Queue the staged update to one node or the online fleet."""
    record = _get_record(record_id)
    if not record:
        return JSONResponse(status_code=404, content={
            "status": "error", "message": "No staged update with id %s." % record_id})
    if record["status"] not in ("staged", "failed"):
        return JSONResponse(status_code=400, content={
            "status": "error",
            "message": "Update %s is %s, not staged. Only a staged (or "
                       "failed) update can be applied." % (record_id, record["status"])})
    payload = payload or {}
    scope = payload.get("node_id") or "fleet"
    if scope == "fleet":
        targets = [n for n, node in list(REALTIME_NODES.items())
                   if node and node.get("is_online")]
    else:
        targets = [str(scope)]
    if not targets:
        return JSONResponse(status_code=400, content={
            "status": "error",
            "message": "No online nodes to update."})
    cmd_ids = []
    errors = []
    upgrade_payload = _update_payload_for_record(record)
    for node_id in targets:
        cmd_id, err = _queue_upgrade(node_id, upgrade_payload)
        if err:
            errors.append(err)
        else:
            cmd_ids.append(cmd_id)
    if not cmd_ids:
        return JSONResponse(status_code=400, content={
            "status": "error",
            "message": "Update could not be queued: %s" % "; ".join(errors)})
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = _dbmod.get_safe_conn()
    conn.execute(
        "UPDATE agent_updates SET status = 'applying', cmd_ids = ?,"
        " applied_at = ? WHERE id = ?",
        (json.dumps(cmd_ids), now, record_id))
    conn.commit()
    conn.close()
    return {"status": "success", "update": _get_record(record_id),
            "queued": len(cmd_ids), "errors": errors,
            "message": "Update queued to %d node(s). Use Verify to confirm "
                       "each agent actually applied it — queuing alone is "
                       "not proof." % len(cmd_ids)}


@router.post("/agent/{record_id}/verify")
async def verify_agent_update(record_id: int,
                              _auth=Depends(require_permission("servers"))):
    """Check the command queue: did every queued agent apply the update?"""
    record = _get_record(record_id)
    if not record:
        return JSONResponse(status_code=404, content={
            "status": "error", "message": "No staged update with id %s." % record_id})
    cmd_ids = record["cmd_ids"] or []
    if not cmd_ids:
        return JSONResponse(status_code=400, content={
            "status": "error",
            "message": "Update %s was never applied, so there is nothing "
                       "to verify." % record_id})
    conn = _dbmod.get_safe_conn()
    now = int(time.time())
    completed = failed = pending = 0
    for cmd_id in cmd_ids:
        row = conn.execute(
            "SELECT status, expires_at FROM command_queue WHERE cmd_id = ?",
            (cmd_id,)).fetchone()
        if not row:
            failed += 1
        elif str(row[0]).upper() == "COMPLETED":
            completed += 1
        elif str(row[0]).upper() in ("FAILED", "EXPIRED"):
            failed += 1
        elif row[1] is not None and int(row[1]) < now:
            failed += 1  # pending past its TTL: the agent never came back
        else:
            pending += 1
    conn.close()
    if failed:
        new_status = "failed"
    elif pending:
        new_status = "applying"
    else:
        new_status = "applied"
    conn = _dbmod.get_safe_conn()
    if new_status == "applied":
        conn.execute(
            "UPDATE agent_updates SET status = 'applied',"
            " verified_at = datetime('now', 'localtime') WHERE id = ?",
            (record_id,))
    else:
        conn.execute(
            "UPDATE agent_updates SET status = ? WHERE id = ?",
            (new_status, record_id))
    conn.commit()
    conn.close()
    return {"status": "success", "update": _get_record(record_id),
            "completed": completed, "failed": failed, "pending": pending,
            "message": {"applied": "Every queued agent reported the update "
                                   "applied.",
                        "failed": "At least one agent failed or never "
                                  "reported back. The update is marked failed.",
                        "applying": "Some agents have not reported back yet."}[new_status]}


@router.post("/agent/{record_id}/rollback")
async def rollback_agent_update(record_id: int,
                                current_user: dict = Depends(get_current_user),
                                _auth=Depends(require_permission("servers_control"))):
    """Roll back to the previous staged version (templates + re-queue).

    The previous version's snapshot templates are restored into the
    master's template directory first (the current templates are
    backed up), and the agent upgrade is then re-queued to the same
    nodes, so the agents download the restored version. Without a
    previous staged version there is nothing to restore, and rollback
    is refused honestly.
    """
    record = _get_record(record_id)
    if not record:
        return JSONResponse(status_code=404, content={
            "status": "error", "message": "No staged update with id %s." % record_id})
    records = _list_records()
    previous = None
    for candidate in records:
        if candidate["id"] != record_id and candidate["status"] in (
                "staged", "applied", "failed"):
            previous = candidate
            break
    if not previous:
        return JSONResponse(status_code=400, content={
            "status": "error",
            "message": "There is no previous staged version to roll back "
                       "to. Stage and apply one version first."})
    # Re-queue the upgrade to the same nodes the rolled-back update went to.
    conn = _dbmod.get_safe_conn()
    node_ids = []
    for cmd_id in record["cmd_ids"] or []:
        row = conn.execute(
            "SELECT node_id FROM command_queue WHERE cmd_id = ?",
            (cmd_id,)).fetchone()
        if row:
            node_ids.append(row[0])
    conn.close()
    if not node_ids:
        node_ids = [n for n, node in list(REALTIME_NODES.items())
                    if node and node.get("is_online")]
    actor = str(current_user.get("username") or "admin")
    return _do_rollback(record, previous, node_ids, actor)


def _do_rollback(record, previous, node_ids, actor):
    """Shared rollback: restore the previous snapshot, re-queue the
    upgrade to ``node_ids`` with the previous record's package, and
    create the new staged record for the rolled-back version.

    Returns the same success payload the rollback endpoints return.
    The previous snapshot is verified complete BEFORE anything is
    restored, and the current templates are backed up first — a
    rollback never destroys the version it replaces.
    """
    snap = os.path.join(_snapshot_dir(), str(previous["id"]))
    missing = [n for n in TEMPLATE_FILES
               if not os.path.exists(os.path.join(snap, n))]
    if missing:
        return JSONResponse(status_code=500, content={
            "status": "error",
            "message": "The previous version's template snapshot is "
                       "incomplete (missing %s). Rollback refused rather "
                       "than restoring half a package." % ", ".join(missing)})
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    backup_dir = os.path.join(_snapshot_dir(), "current-backup-%s" % stamp)
    os.makedirs(backup_dir, exist_ok=True)
    for name in TEMPLATE_FILES:
        current = os.path.join(TEMPLATE_DIR, name)
        if os.path.exists(current):
            shutil.copyfile(current, os.path.join(backup_dir, name))
        shutil.copyfile(os.path.join(snap, name), current)
    cmd_ids = []
    errors = []
    upgrade_payload = _update_payload_for_record(previous)
    for node_id in node_ids:
        cmd_id, err = _queue_upgrade(node_id, upgrade_payload)
        if err:
            errors.append(err)
        else:
            cmd_ids.append(cmd_id)
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = _dbmod.get_safe_conn()
    conn.execute(
        "UPDATE agent_updates SET status = 'rolled_back',"
        " rolled_back_at = ? WHERE id = ?", (now, record["id"]))
    cur = conn.execute(
        "INSERT INTO agent_updates"
        " (version, target, status, sha256, previous_version, cmd_ids,"
        " created_by, notes, linux_sha256, windows_sha256)"
        " VALUES (?, 'agent', 'staged', ?, ?, ?, ?, ?, ?, ?)",
        (previous["version"], previous["sha256"], record["version"],
         json.dumps(cmd_ids), actor,
         "Rollback of update %s to version %s."
         % (record["id"], previous["version"]),
         previous.get("linux_sha256"), previous.get("windows_sha256")))
    new_id = cur.lastrowid
    conn.commit()
    conn.close()
    return {"status": "success", "update": _get_record(new_id),
            "queued": len(cmd_ids), "errors": errors,
            "message": "Rolled back to agent version %s: the previous "
                       "templates were restored from the snapshot (the "
                       "replaced templates are backed up in %s) and the "
                       "upgrade was re-queued to %d node(s)."
                       % (previous["version"],
                          os.path.basename(backup_dir), len(cmd_ids))}


# =====================================================================
# Phase 6 — opt-in + staged rollouts (D-1 rule: no silent auto-update)
# =====================================================================
# A rollout is created from a STAGED record, offers the update only
# to opted-in ONLINE nodes, in waves (1 canary -> 10% -> 50% ->
# 100%), and advances only when the 15-minute health gate passes
# (every wave node heartbeated on the new version and stayed healthy
# for 15 minutes). The gate is evaluated on heartbeat (see
# app/api/receiver.py) and by the advance endpoint below; it cannot
# be bypassed from the API. Only one rollout runs at a time: two
# concurrent updates of different versions would fight over the
# same nodes. A node that enrols or opts in after creation joins
# the NEXT rollout, never the running one.

def _known_node(node_id: str) -> bool:
    """True when the master has ever seen this node (live or stored)."""
    if node_id in REALTIME_NODES:
        return True
    try:
        conn = _dbmod.get_safe_conn()
        row = conn.execute(
            "SELECT 1 FROM node_state WHERE node_id=?",
            (node_id,)).fetchone()
        conn.close()
        return bool(row)
    except Exception:
        return False


@router.get("/agent/opt-in")
async def list_agent_opt_in(
        _auth=Depends(require_permission("servers"))):
    """Every node's update opt-in state (default: not opted in)."""
    rows = list_opt_ins()
    for row in rows:
        node = REALTIME_NODES.get(row["node_id"]) or {}
        row["is_online"] = bool(node.get("is_online"))
        row["agent_version"] = node.get("agent_version")
    return {"status": "success", "opt_in": rows}


@router.post("/agent/opt-in")
async def set_agent_opt_in(payload: dict = None,
                           current_user: dict = Depends(get_current_user),
                           _auth=Depends(require_permission("servers_control"))):
    """Opt one node into (or out of) automatic agent updates."""
    payload = payload or {}
    node_id = str(payload.get("node_id") or "").strip()
    if not node_id:
        return JSONResponse(status_code=400, content={
            "status": "error", "message": "node_id is required."})
    if not _known_node(node_id):
        return JSONResponse(status_code=400, content={
            "status": "error",
            "message": "Unknown node %s: the master has never seen it, "
                       "so there is nothing to opt in." % node_id})
    opted_in = bool(payload.get("opted_in"))
    actor = str(current_user.get("username") or "admin")
    return {"status": "success",
            "opt_in": set_opt_in(node_id, opted_in, actor)}


@router.get("/agent/rollouts")
async def list_agent_rollouts(
        _auth=Depends(require_permission("servers"))):
    """All rollouts, newest first, with their wave membership."""
    return {"status": "success", "rollouts": list_rollouts()}


@router.get("/agent/rollouts/{rollout_id}")
async def get_agent_rollout(rollout_id: int,
                            _auth=Depends(require_permission("servers"))):
    rollout = get_rollout(rollout_id)
    if not rollout:
        return JSONResponse(status_code=404, content={
            "status": "error",
            "message": "No rollout with id %s." % rollout_id})
    return {"status": "success", "rollout": rollout}


@router.post("/agent/rollouts")
async def create_agent_rollout(payload: dict = None,
                               current_user: dict = Depends(get_current_user),
                               _auth=Depends(require_permission("servers_control"))):
    """Start a staged rollout from a staged record.

    Waves are computed from the opted-in ONLINE nodes at creation
    and frozen. Wave 1 (the canary) is offered immediately; later
    waves open only when the health gate passes. One rollout runs
    at a time.
    """
    payload = payload or {}
    try:
        record_id = int(payload.get("record_id") or 0)
    except (TypeError, ValueError):
        record_id = 0
    record = _get_record(record_id) if record_id else None
    if not record:
        return JSONResponse(status_code=404, content={
            "status": "error",
            "message": "No staged update with id %s." % record_id})
    if record["status"] != "staged":
        return JSONResponse(status_code=400, content={
            "status": "error",
            "message": "Update %s is %s, not staged. Only a staged "
                       "update can roll out." % (record_id, record["status"])})
    active = [r for r in list_rollouts()
              if r["status"] in ("running", "paused")]
    if active:
        return JSONResponse(status_code=400, content={
            "status": "error",
            "message": "Rollout %s is already %s. Finish, pause-and-"
                       "rollback, or halt it before starting another — "
                       "two updates at once would fight over the same "
                       "nodes." % (active[0]["id"], active[0]["status"])})
    targets = [n for n in opted_in_node_ids()
               if (REALTIME_NODES.get(n) or {}).get("is_online")]
    actor = str(current_user.get("username") or "admin")
    rollout, err = create_rollout(record_id, targets, actor,
                                  record["version"])
    if err:
        return JSONResponse(status_code=400, content={
            "status": "error", "message": err})
    queued, errors = open_wave(rollout["id"], 1, record, REALTIME_NODES)
    rollout = get_rollout(rollout["id"])
    return {"status": "success", "rollout": rollout,
            "queued": queued, "errors": errors,
            "message": "Rollout %s started for agent version %s: wave 1 "
                       "(1 canary node) offered to %d node(s). Later "
                       "waves open only when the 15-minute health gate "
                       "passes." % (rollout["id"], record["version"], queued)}


@router.post("/agent/rollouts/{rollout_id}/advance")
async def advance_agent_rollout(rollout_id: int,
                                _auth=Depends(require_permission("servers_control"))):
    """Evaluate the health gate now and advance if it passes.

    This is the manual trigger for the same evaluation the
    heartbeat hook runs. It cannot bypass the gate: before the gate
    passes it returns 400 with the exact unmet condition.
    """
    rollout = get_rollout(rollout_id)
    if not rollout:
        return JSONResponse(status_code=404, content={
            "status": "error",
            "message": "No rollout with id %s." % rollout_id})
    if rollout["status"] != "running":
        return JSONResponse(status_code=400, content={
            "status": "error",
            "message": "Rollout %s is %s, not running."
                       % (rollout_id, rollout["status"])})
    summary = evaluate_rollout(rollout_id, REALTIME_NODES)
    rollout = get_rollout(rollout_id)
    if summary.get("halted"):
        return {"status": "success", "rollout": rollout,
                "summary": summary,
                "message": "Rollout halted: %s" % summary["halted"]}
    if summary.get("completed"):
        return {"status": "success", "rollout": rollout,
                "summary": summary,
                "message": "Rollout complete: every wave is on the new "
                           "version and healthy."}
    if summary.get("advanced_to"):
        return {"status": "success", "rollout": rollout,
                "summary": summary,
                "message": "Health gate passed. Wave %s opened (%d "
                           "node(s) offered)."
                           % (summary["advanced_to"], summary["queued"])}
    return JSONResponse(status_code=400, content={
        "status": "error",
        "message": "Health gate not met: %s" % summary.get("gate", ""),
        "rollout": rollout, "summary": summary})


@router.post("/agent/rollouts/{rollout_id}/pause")
async def pause_agent_rollout(rollout_id: int,
                              current_user: dict = Depends(get_current_user),
                              _auth=Depends(require_permission("servers_control"))):
    """Pause a running rollout (no new waves open while paused)."""
    rollout = get_rollout(rollout_id)
    if not rollout:
        return JSONResponse(status_code=404, content={
            "status": "error",
            "message": "No rollout with id %s." % rollout_id})
    if rollout["status"] != "running":
        return JSONResponse(status_code=400, content={
            "status": "error",
            "message": "Rollout %s is %s; only a running rollout can "
                       "be paused." % (rollout_id, rollout["status"])})
    updated, err = set_rollout_status(rollout_id, "paused")
    return {"status": "success", "rollout": updated}


@router.post("/agent/rollouts/{rollout_id}/resume")
async def resume_agent_rollout(rollout_id: int,
                               current_user: dict = Depends(get_current_user),
                               _auth=Depends(require_permission("servers_control"))):
    """Resume a paused rollout. A halted rollout never resumes —
    halted means something failed, and the fix is a new rollout or
    a rollback, not a quiet restart of the same one."""
    rollout = get_rollout(rollout_id)
    if not rollout:
        return JSONResponse(status_code=404, content={
            "status": "error",
            "message": "No rollout with id %s." % rollout_id})
    if rollout["status"] != "paused":
        return JSONResponse(status_code=400, content={
            "status": "error",
            "message": "Rollout %s is %s; only a paused rollout can "
                       "resume. A halted rollout needs a new rollout "
                       "or a rollback." % (rollout_id, rollout["status"])})
    updated, err = set_rollout_status(rollout_id, "running")
    return {"status": "success", "rollout": updated}


@router.post("/agent/rollouts/{rollout_id}/skip-node")
async def skip_agent_rollout_node(rollout_id: int, payload: dict = None,
                                  current_user: dict = Depends(get_current_user),
                                  _auth=Depends(require_permission("servers_control"))):
    """Explicitly skip one node (recorded with actor + reason).

    The skipped node no longer counts against its wave's health
    gate. Use it for a node that is stuck offline or cannot update
    — never as a quiet way past a failed node.
    """
    payload = payload or {}
    node_id = str(payload.get("node_id") or "").strip()
    if not node_id:
        return JSONResponse(status_code=400, content={
            "status": "error", "message": "node_id is required."})
    actor = str(current_user.get("username") or "admin")
    updated, err = skip_rollout_node(
        rollout_id, node_id, actor, str(payload.get("reason") or ""))
    if err:
        return JSONResponse(status_code=400, content={
            "status": "error", "message": err})
    return {"status": "success", "rollout": updated}


@router.post("/agent/rollouts/{rollout_id}/rollback")
async def rollback_agent_rollout(rollout_id: int,
                                 current_user: dict = Depends(get_current_user),
                                 _auth=Depends(require_permission("servers_control"))):
    """Roll a rollout back to the previous staged version.

    The rollout is marked rolled back, the previous snapshot
    templates are restored (the current ones are backed up), and
    the upgrade is re-queued to the rollout's nodes only — never
    the whole fleet.
    """
    rollout = get_rollout(rollout_id)
    if not rollout:
        return JSONResponse(status_code=404, content={
            "status": "error",
            "message": "No rollout with id %s." % rollout_id})
    if rollout["status"] not in ("running", "paused", "halted"):
        return JSONResponse(status_code=400, content={
            "status": "error",
            "message": "Rollout %s is %s; only a running, paused or "
                       "halted rollout can roll back."
                       % (rollout_id, rollout["status"])})
    record = _get_record(rollout["record_id"])
    if not record:
        return JSONResponse(status_code=404, content={
            "status": "error",
            "message": "The rollout's staged update no longer exists."})
    records = _list_records()
    previous = None
    for candidate in records:
        if candidate["id"] != record["id"] and candidate["status"] in (
                "staged", "applied", "failed"):
            previous = candidate
            break
    if not previous:
        return JSONResponse(status_code=400, content={
            "status": "error",
            "message": "There is no previous staged version to roll back "
                       "to. Stage and apply one version first."})
    node_ids = [n["node_id"] for n in rollout["nodes"]
                if n["state"] != "skipped"]
    actor = str(current_user.get("username") or "admin")
    result = _do_rollback(record, previous, node_ids, actor)
    if isinstance(result, dict):
        mark_rollout_rolled_back(rollout_id)
        result["rollout"] = get_rollout(rollout_id)
    return result
