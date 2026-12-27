# Phase 7 API — patching, runbook/script libraries, compliance reports.
#
# Design: PHASE7-DESIGN-2026-11-18.md.
#
# Patching is approval-gated and staged: a job is created in
# `awaiting_approval`, approval dispatches the FIRST node only, and
# the health gate (see app/core/phase7.py advance_patch_job) moves
# the job forward only after the previous node heartbeats again.
# There is no other dispatch path. A failed install becomes a Phase 4
# incident in the receiver hook (app/api/receiver.py), never here.
#
# Library scripts run through the existing sealed command channel
# (action `runbook_run`); this module never executes anything itself.

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import HTMLResponse

from app.core import phase7 as _p7
from app.core.auth import get_current_user, require_admin, require_permission
from app.core.db import get_safe_conn
from app.core.state import REALTIME_NODES

router = APIRouter(prefix="/api/v1/phase7", tags=["Phase 7"])


def _known_nodes():
    """Nodes the master knows about, for OS matching and compliance.

    REALTIME_NODES first (live agent_version / os_type), then the
    nodes table for servers that have reported before but are offline
    right now. A node in neither place is unknown, and a script run
    to it is refused rather than guessed.
    """
    nodes = {}
    conn = get_safe_conn()
    try:
        for row in conn.execute("SELECT id, hostname FROM nodes").fetchall():
            nodes[row[0]] = {"node_id": row[0], "hostname": row[1] or row[0],
                             "os_type": "", "agent_version": "",
                             "is_online": False}
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass
    for node_id, data in REALTIME_NODES.items():
        nodes[node_id] = {
            "node_id": node_id,
            "hostname": data.get("hostname") or node_id,
            "os_type": str(data.get("os_type") or "").lower(),
            "agent_version": str(data.get("agent_version") or ""),
            "is_online": bool(data.get("is_online")),
        }
    return sorted(nodes.values(), key=lambda n: n["hostname"].lower())


def _audit_run(run, started_by):
    """One row in command_audit_logs per dispatched script run, so a
    run is visible in the same audit trail as terminal commands."""
    try:
        conn = get_safe_conn()
        try:
            conn.execute(
                "INSERT INTO command_audit_logs (admin, target, command, status) "
                "VALUES (?,?,?,?)",
                (started_by, run["node_id"],
                 "runbook script #%d v%d" % (run["script_id"], run["version"]),
                 "DISPATCHED"))
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass


# ---------------------------------------------------------------- patching

@router.get("/patch/status")
async def patch_status(_auth=Depends(require_permission("servers"))):
    conn = get_safe_conn()
    try:
        return {"nodes": _p7.get_patch_status(conn),
                "known_nodes": _known_nodes()}
    finally:
        conn.close()


@router.get("/patch/jobs")
async def list_patch_jobs(_auth=Depends(require_permission("servers"))):
    conn = get_safe_conn()
    try:
        return {"jobs": _p7.list_jobs(conn)}
    finally:
        conn.close()


@router.get("/patch/jobs/{job_id}")
async def get_patch_job(job_id: int,
                        _auth=Depends(require_permission("servers"))):
    conn = get_safe_conn()
    try:
        job = _p7.job_to_dict(conn, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Unknown patch job.")
        return job
    finally:
        conn.close()


@router.post("/patch/jobs")
async def create_patch_job(payload: dict,
                           admin: dict = Depends(require_admin)):
    node_ids = payload.get("node_ids") or []
    tag = (payload.get("tag") or "").strip()
    if tag and not node_ids:
        # One group at a time: a tag selects the nodes carrying it.
        conn = get_safe_conn()
        try:
            rows = conn.execute(
                "SELECT node_id FROM node_tags WHERE tag=?", (tag,)).fetchall()
            node_ids = [r[0] for r in rows]
        finally:
            conn.close()
        if not node_ids:
            raise HTTPException(
                status_code=400,
                detail="No servers carry the tag '%s'." % tag)
    conn = get_safe_conn()
    try:
        try:
            job = _p7.create_patch_job(
                conn, node_ids, payload.get("mode") or "security",
                admin.get("username", "admin"),
                bool(payload.get("snapshot_confirmed")),
                note=str(payload.get("note") or ""))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return job
    finally:
        conn.close()


@router.post("/patch/jobs/{job_id}/approve")
async def approve_patch_job(job_id: int,
                            admin: dict = Depends(require_admin)):
    """Approval dispatches the first server only. The health gate
    moves the job to the next server; there is no fleet-wide start."""
    conn = get_safe_conn()
    try:
        try:
            job, _cmd_id = _p7.approve_patch_job(conn, job_id,
                                                 admin.get("username", "admin"))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return job
    finally:
        conn.close()


@router.post("/patch/jobs/{job_id}/cancel")
async def cancel_patch_job(job_id: int,
                           admin: dict = Depends(require_admin)):
    conn = get_safe_conn()
    try:
        try:
            return _p7.cancel_patch_job(conn, job_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    finally:
        conn.close()


# ---------------------------------------------------------------- scripts

@router.get("/scripts")
async def list_scripts(_auth=Depends(require_permission("servers"))):
    conn = get_safe_conn()
    try:
        return {"scripts": _p7.list_scripts(conn)}
    finally:
        conn.close()


@router.post("/scripts")
async def create_script(payload: dict,
                        admin: dict = Depends(require_admin)):
    conn = get_safe_conn()
    try:
        try:
            return _p7.create_script(
                conn, payload.get("name") or "",
                payload.get("os_type") or "",
                payload.get("body") or "",
                admin.get("username", "admin"),
                description=payload.get("description") or "",
                expected_output=payload.get("expected_output") or "",
                requires_approval=bool(payload.get("requires_approval")))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    finally:
        conn.close()


@router.get("/scripts/{script_id}")
async def get_script(script_id: int,
                     _auth=Depends(require_permission("servers"))):
    conn = get_safe_conn()
    try:
        script = _p7.get_script(conn, script_id)
        if not script:
            raise HTTPException(status_code=404, detail="Unknown script.")
        return script
    finally:
        conn.close()


@router.put("/scripts/{script_id}")
async def update_script(script_id: int, payload: dict,
                        admin: dict = Depends(require_admin)):
    conn = get_safe_conn()
    try:
        try:
            return _p7.update_script(
                conn, script_id, admin.get("username", "admin"),
                name=payload.get("name"),
                os_type=payload.get("os_type"),
                body=payload.get("body"),
                description=payload.get("description"),
                expected_output=payload.get("expected_output"),
                requires_approval=payload.get("requires_approval"))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    finally:
        conn.close()


@router.delete("/scripts/{script_id}")
async def delete_script(script_id: int,
                        admin: dict = Depends(require_admin)):
    conn = get_safe_conn()
    try:
        try:
            _p7.delete_script(conn, script_id)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        return {"deleted": True}
    finally:
        conn.close()


@router.post("/scripts/{script_id}/run")
async def run_script(script_id: int, payload: dict,
                     admin: dict = Depends(require_admin)):
    conn = get_safe_conn()
    try:
        try:
            runs = _p7.run_script(
                conn, script_id, payload.get("node_ids") or [],
                admin.get("username", "admin"), _known_nodes(),
                confirmed=bool(payload.get("confirmed")))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        for run in runs:
            _audit_run(run, admin.get("username", "admin"))
        return {"runs": runs}
    finally:
        conn.close()


@router.get("/scripts/{script_id}/runs")
async def script_runs(script_id: int,
                      _auth=Depends(require_permission("servers"))):
    conn = get_safe_conn()
    try:
        if not _p7.get_script(conn, script_id):
            raise HTTPException(status_code=404, detail="Unknown script.")
        return {"runs": _p7.list_runs(conn, script_id=script_id)}
    finally:
        conn.close()


@router.get("/runs/{run_id}")
async def get_run(run_id: int,
                  _auth=Depends(require_permission("servers"))):
    conn = get_safe_conn()
    try:
        run = _p7.get_run(conn, run_id)
        if not run:
            raise HTTPException(status_code=404, detail="Unknown run.")
        return run
    finally:
        conn.close()


# ---------------------------------------------------------------- compliance

@router.get("/compliance")
async def compliance_report(
        _auth=Depends(require_permission("report_dashboard"))):
    conn = get_safe_conn()
    try:
        return _p7.compute_compliance(conn, _known_nodes())
    finally:
        conn.close()


@router.get("/compliance/print", response_class=HTMLResponse)
async def compliance_report_print(
        _auth=Depends(require_permission("report_dashboard"))):
    conn = get_safe_conn()
    try:
        report = _p7.compute_compliance(conn, _known_nodes())
    finally:
        conn.close()
    return HTMLResponse(content=_p7.render_compliance_html(report))
