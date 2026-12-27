"""Backup Manager Level 1 API (Roadmap Phase 5 L1, roadmap section 7).

Endpoints (all under ``/api/v1/backup-monitor``):

- ``GET /templates`` — the built-in job templates (data only).
- ``GET /jobs`` / ``POST /jobs`` — list / create backup jobs. A
  create may name a ``template_id``: the template pre-fills the job
  definition and the administrator-supplied path / RPO target win.
- ``PUT /jobs/{id}`` / ``DELETE /jobs/{id}`` — edit / delete a job.
  Deleting a job deletes its samples and its alert state too.
- ``GET /nodes`` — every node with jobs: job statuses + scorecard.
- ``GET /nodes/{node_id}`` — one node's jobs + scorecard + declaration.
- ``GET /nodes/{node_id}/scorecard`` — the 3-2-1-1-0 scorecard alone.
- ``POST /nodes/{node_id}/declaration`` — the administrator's
  declarations for the lines observation cannot prove (declared copy
  count, offline / immutable copy + method).
- ``GET /jobs/{id}/samples`` — recent agent observations for a job.

Agent ingestion: ``process_agent_backup(node_id, hostname, payload)``
is called from the heartbeat receiver (see app/api/receiver.py).
It stores each job report, evaluates the RPO transition, and fires
the alert through the Phase 4 engine only (``queue_alert``):
maintenance muting, delivery logging, retry and the dead-letter
queue apply exactly as for every other alert. There is no second
alert system here. A size anomaly is logged as an incident only —
it does not queue an alert of its own.

Job definitions travel back to the agent in the heartbeat response
(``backup_jobs``): the receiver includes them only when the node's
job fingerprint differs from the version the agent reports, so an
unchanged fleet costs nothing extra per heartbeat. The agent caches
the definitions on disk and checks the targets at most once a
minute.
"""

import datetime

from fastapi import APIRouter, Depends, HTTPException

from app.core.auth import get_current_user, require_permission
from app.core import backup_monitor as _bm
from app.core.db import get_node_hostname, save_incident
from app.core.state import REALTIME_NODES

router = APIRouter(prefix="/api/v1/backup-monitor", tags=["Backup Monitoring"])


def _actor(auth):
    try:
        return str(auth.get("username") or auth.get("sub") or "admin")
    except Exception:
        return "admin"


def _hostname(node_id):
    node = REALTIME_NODES.get(node_id) or {}
    return node.get("hostname") or get_node_hostname(node_id)


# ---------------------------------------------------------------------------
# Agent ingestion (called from the heartbeat receiver)
# ---------------------------------------------------------------------------

def process_agent_backup(node_id, hostname, payload, now=None):
    """Handle one agent backup report from a heartbeat.

    payload: {"jobs": [{"job_id", "last_good_at", "size_bytes",
    "status", "error"}]}. Reports for jobs that do not exist (or do
    not belong to this node) are ignored — an agent report never
    creates a job, and a node with no jobs configured pays nothing
    here. Never raises: a failure must never break a heartbeat.
    Returns the list of stored samples.
    """
    now = now or datetime.datetime.now()
    try:
        if not isinstance(payload, dict):
            return []
        reports = payload.get("jobs")
        if not isinstance(reports, list):
            return []
        stored = []
        for report in reports:
            if not isinstance(report, dict):
                continue
            try:
                job_id = int(report.get("job_id"))
            except (TypeError, ValueError):
                continue
            job = _bm.get_job(job_id)
            if not job or job["node_id"] != node_id:
                continue
            result = _bm.record_agent_report(job_id, report, now=now)
            if not result:
                continue
            stored.append(result)
            _handle_events(node_id, hostname, job, result, now=now)
        return stored
    except Exception:
        return []


def _handle_events(node_id, hostname, job, result, now=None):
    """Record the L1 observation through the checks producer
    (app.core.check_producers): deadline warning, grace critical,
    recovery resolves, maintenance muted, one dispatched event per
    transition. Replaces the legacy RPO queue_alert + save_incident
    path (no double-write). A size anomaly stays incident-log only."""
    now = now or datetime.datetime.now()
    try:
        from app.core import check_producers
        sample = {"status": result.get("status"),
                  "last_good_at": result.get("last_good_at"),
                  "size_bytes": result.get("size_bytes")}
        check_producers.evaluate_backup_l1(
            job, sample, hostname, now=int(now.timestamp()))
    except Exception as exc:
        print("[checks] backup L1 producer failed job=%s: %r"
              % (job.get("id"), exc))
    for event in result.get("events") or []:
        if event.get("event") == "anomaly":
            try:
                message = ("Backup job '%s' on %s: %s"
                           % (job["name"], hostname,
                              _bm.describe_anomaly(event.get("anomaly") or "")))
                save_incident(node_id, hostname, "Backup",
                              _bm.INCIDENT_SIZE_ANOMALY, message,
                              status="WARNING")
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Templates
# ---------------------------------------------------------------------------

@router.get("/templates")
async def list_templates(_auth=Depends(require_permission("servers"))):
    """The built-in job templates. A template pre-fills a job; the
    administrator still confirms the path and schedule."""
    return {"templates": _bm.list_templates()}


# ---------------------------------------------------------------------------
# Jobs
# ---------------------------------------------------------------------------

@router.get("/jobs")
async def list_jobs(node_id: str = "",
                    _auth=Depends(require_permission("servers"))):
    """All backup jobs, optionally for one node."""
    jobs = _bm.list_jobs(node_id=node_id or None, active_only=False)
    return {"jobs": jobs}


@router.post("/jobs")
async def create_job(payload: dict,
                     current_user: dict = Depends(get_current_user),
                     _auth=Depends(require_permission("servers"))):
    """Create a backup job. ``template_id`` pre-fills the definition;
    every field the administrator supplies wins over the template.
    The target path and RPO target are always the administrator's
    choice — a template never creates a job on its own."""
    data = dict(payload or {})
    template = None
    template_id = str(data.pop("template_id", "") or "").strip()
    if template_id:
        template = _bm.get_template(template_id)
        if template is None:
            raise HTTPException(status_code=400,
                                detail="Unknown template: %s." % template_id)
        prefill = {
            "type": template["type"],
            "observation_mode": template["observation_mode"],
            "target_path": template["suggested_target"],
            "status_file_path": template.get("suggested_status_file", ""),
            "rpo_hours": template["rpo_hours"],
            "media": template["media"],
            "offsite": template["offsite"],
            "notes": template["notes"],
        }
        for key, value in prefill.items():
            data.setdefault(key, value)
    clean, error = _bm.validate_job(data)
    if error:
        raise HTTPException(status_code=400, detail=error)
    if clean["observation_mode"] == "status_file" and not clean.get("status_file_path"):
        raise HTTPException(status_code=400,
                            detail="A status-file job needs a status file path.")
    job_id = _bm.create_job(clean, created_by=_actor(current_user))
    job = _bm.get_job(job_id)
    return {"status": "success", "job": job,
            "message": ("Backup job '%s' created. The agent picks up the job "
                        "on its next heartbeat and reports its first "
                        "observation within a minute." % clean["name"])}


@router.put("/jobs/{job_id}")
async def update_job(job_id: int, payload: dict,
                     current_user: dict = Depends(get_current_user),
                     _auth=Depends(require_permission("servers"))):
    """Edit a backup job. Only the fields present are changed; a
    status-file job keeps its stored status file unless a new one is
    supplied."""
    existing = _bm.get_job(job_id)
    if not existing:
        raise HTTPException(status_code=404,
                            detail="No backup job with id %d." % job_id)
    data = dict(payload or {})
    clean, error = _bm.validate_job(data, partial=True)
    if error:
        raise HTTPException(status_code=400, detail=error)
    merged_mode = clean.get("observation_mode", existing["observation_mode"])
    merged_status_file = clean.get("status_file_path",
                                   existing["status_file_path"])
    if merged_mode == "status_file" and not merged_status_file:
        raise HTTPException(status_code=400,
                            detail="A status-file job needs a status file path.")
    if "node_id" in clean and clean["node_id"] != existing["node_id"]:
        # Moving a job to another node orphans its history; the
        # samples stay with the old node, so refuse instead of
        # silently re-homing them. Delete and recreate the job.
        raise HTTPException(status_code=400,
                            detail="A job cannot be moved to another node. "
                                   "Delete it and create a new job on that node.")
    ok = _bm.update_job(job_id, clean)
    if not ok:
        raise HTTPException(status_code=500,
                            detail="Backup job could not be updated.")
    return {"status": "success", "job": _bm.get_job(job_id)}


@router.delete("/jobs/{job_id}")
async def delete_job(job_id: int,
                     current_user: dict = Depends(get_current_user),
                     _auth=Depends(require_permission("servers"))):
    """Delete a backup job, its observations and its alert state."""
    existing = _bm.get_job(job_id)
    if not existing:
        raise HTTPException(status_code=404,
                            detail="No backup job with id %d." % job_id)
    _bm.delete_job(job_id)
    return {"status": "success", "deleted": job_id}


@router.get("/jobs/{job_id}/samples")
async def job_samples(job_id: int, limit: int = 50,
                      _auth=Depends(require_permission("servers"))):
    """Recent agent observations for one job, newest first."""
    existing = _bm.get_job(job_id)
    if not existing:
        raise HTTPException(status_code=404,
                            detail="No backup job with id %d." % job_id)
    limit = max(1, min(int(limit), 200))
    return {"job": _bm.job_status(existing),
            "samples": _bm.list_samples(job_id, limit=limit)}


# ---------------------------------------------------------------------------
# Nodes + scorecard
# ---------------------------------------------------------------------------

@router.get("/nodes")
async def list_nodes(_auth=Depends(require_permission("servers"))):
    """Every node with backup jobs: job statuses + scorecard each."""
    nodes = {}
    for job in _bm.list_jobs(active_only=True):
        nodes.setdefault(job["node_id"], None)
    out = []
    for node_id in sorted(nodes):
        out.append(_bm.node_status(node_id))
    return {"nodes": out}


@router.get("/nodes/{node_id}")
async def node_detail(node_id: str,
                      _auth=Depends(require_permission("servers"))):
    """One node's backup jobs, scorecard and declarations."""
    return _bm.node_status(node_id)


@router.get("/nodes/{node_id}/scorecard")
async def node_scorecard(node_id: str,
                         _auth=Depends(require_permission("servers"))):
    """The 3-2-1-1-0 scorecard for one node alone."""
    status = _bm.node_status(node_id)
    return {"node_id": node_id, "scorecard": status["scorecard"],
            "declaration": status["declaration"],
            "jobs": status["jobs"]}


@router.post("/nodes/{node_id}/declaration")
async def set_node_declaration(node_id: str, payload: dict,
                               current_user: dict = Depends(get_current_user),
                               _auth=Depends(require_permission("servers"))):
    """Save the administrator's declarations for one node: how many
    copies exist in total, and whether an offline / immutable copy
    exists (and how). These are the administrator's word — the
    scorecard labels them declared, never verified."""
    clean, error = _bm.validate_declaration(payload or {})
    if error:
        raise HTTPException(status_code=400, detail=error)
    _bm.set_declaration(node_id, clean, updated_by=_actor(current_user))
    return {"status": "success",
            "declaration": _bm.get_declaration(node_id),
            "message": ("Declaration saved. Declared lines are shown as "
                        "declared on the scorecard, not as verified facts.")}
