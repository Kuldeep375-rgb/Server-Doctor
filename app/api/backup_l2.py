"""Backup Manager Level 2 API (roadmap section 7 Level 2).

Endpoints (all under ``/api/v1/backup-l2``):

- ``GET /jobs/{id}/policy`` / ``PUT /jobs/{id}/policy`` /
  ``DELETE /jobs/{id}/policy`` — the Master-owned central policy
  for one L1 job. A policy with no ``repo_path`` is stored but
  does nothing: orchestration is opt-in per job and never starts
  without a repository.
- ``GET /jobs/{id}/runs`` — recorded backup runs (newest first).
- ``GET /jobs/{id}/restore-tests`` — recorded restore tests.
- ``GET /jobs/{id}/snapshots`` — snapshots the Master recorded
  from completed runs; this is the list the restore wizard offers.
- ``POST /jobs/{id}/restores`` — request a restore (wizard):
  requires explicit confirmation, a recorded snapshot, relative
  file paths, and a destination that is not the filesystem root,
  not a system directory and not the job's live source. Queues a
  ``backup_restore`` command for the agent.
- ``GET /jobs/{id}/restores`` / ``GET /restores/{id}`` — restore
  records and their status (the wizard polls these).
- ``GET /nodes/{node_id}`` — one node's jobs with their L2 state
  (policy, last run, last restore test, snapshots, pending
  restores).

Agent ingestion: ``process_agent_backup_l2`` is called from the
heartbeat receiver (see app/api/receiver.py) for the ``backup_l2``
payload. It stores run / restore-test / restore reports, fires
Phase 4 alerts on failure transitions, and feeds a successful run
into the L1 observation path so the RPO clock and the scorecard
see orchestrated backups exactly like external jobs.
"""

import datetime

from fastapi import APIRouter, Depends, HTTPException

from app.core.auth import get_current_user, require_permission
from app.core import backup_monitor as _bm
from app.core import backup_l2 as _l2

router = APIRouter(prefix="/api/v1/backup-l2", tags=["Backup Level 2"])


def _actor(auth):
    try:
        return str(auth.get("username") or auth.get("sub") or "admin")
    except Exception:
        return "admin"


def _job_or_404(job_id):
    job = _bm.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404,
                            detail="No backup job with id %d." % job_id)
    return job


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------

@router.get("/jobs/{job_id}/policy")
async def get_policy(job_id: int,
                     _auth=Depends(require_permission("servers"))):
    """The stored orchestration policy for one job, or null when
    orchestration was never enabled for it."""
    _job_or_404(job_id)
    return {"job_id": job_id, "policy": _l2.get_policy(job_id),
            "defaults": _l2.DEFAULT_POLICY}


@router.put("/jobs/{job_id}/policy")
async def set_policy(job_id: int, payload: dict,
                     current_user: dict = Depends(get_current_user),
                     _auth=Depends(require_permission("servers"))):
    """Create or update the orchestration policy for one job. Only
    the fields present are changed; a new policy starts from the
    documented defaults. A policy with no repository path is
    stored but does nothing — the agent never runs an engine
    without a repository."""
    job = _job_or_404(job_id)
    clean, error = _l2.validate_policy(payload or {}, partial=True)
    if error:
        raise HTTPException(status_code=400, detail=error)
    policy = _l2.upsert_policy(job_id, clean, updated_by=_actor(current_user))
    return {"status": "success", "job_id": job_id, "policy": policy,
            "message": ("Backup policy saved for job '%s'. The agent picks "
                        "it up on its next heartbeat."
                        % job["name"])}


@router.delete("/jobs/{job_id}/policy")
async def delete_policy(job_id: int,
                        current_user: dict = Depends(get_current_user),
                        _auth=Depends(require_permission("servers"))):
    """Remove the orchestration policy for one job. The L1 job and
    its observations stay — the job goes back to monitoring only,
    and the agent stops running the engine for it."""
    _job_or_404(job_id)
    _l2.delete_policy(job_id)
    return {"status": "success", "job_id": job_id}


# ---------------------------------------------------------------------------
# Runs / restore tests / snapshots
# ---------------------------------------------------------------------------

@router.get("/jobs/{job_id}/runs")
async def list_runs(job_id: int, limit: int = 50,
                    _auth=Depends(require_permission("servers"))):
    """Recorded backup runs for one job, newest first."""
    _job_or_404(job_id)
    limit = max(1, min(int(limit), 200))
    return {"job_id": job_id, "runs": _l2.list_runs(job_id, limit=limit)}


@router.get("/jobs/{job_id}/restore-tests")
async def list_restore_tests(job_id: int, limit: int = 50,
                             _auth=Depends(require_permission("servers"))):
    """Recorded restore tests for one job, newest first."""
    _job_or_404(job_id)
    limit = max(1, min(int(limit), 200))
    return {"job_id": job_id,
            "restore_tests": _l2.list_restore_tests(job_id, limit=limit)}


@router.get("/jobs/{job_id}/snapshots")
async def list_snapshots(job_id: int, limit: int = 50,
                         _auth=Depends(require_permission("servers"))):
    """Snapshots the Master recorded from completed runs. Only these
    snapshots can be restored through the wizard."""
    _job_or_404(job_id)
    limit = max(1, min(int(limit), 200))
    return {"job_id": job_id,
            "snapshots": _l2.list_snapshots(job_id, limit=limit)}


# ---------------------------------------------------------------------------
# Restores (wizard)
# ---------------------------------------------------------------------------

@router.post("/jobs/{job_id}/restores")
async def request_restore(job_id: int, payload: dict,
                          current_user: dict = Depends(get_current_user),
                          _auth=Depends(require_permission("servers"))):
    """Request a restore. The request is validated, recorded, and
    queued as a ``backup_restore`` command for the agent; the agent
    runs it in a background thread and reports the outcome. The
    wizard polls ``GET /restores/{id}`` for the result.

    Refused (400) when: no explicit confirmation, an unknown
    snapshot, a non-relative file path, a destination that is the
    filesystem root or a system directory, a destination that is
    the job's live source, or no policy with a repository (the
    agent would have nothing to restore from)."""
    job = _job_or_404(job_id)
    clean, error = _l2.validate_restore_request(payload or {})
    if error:
        raise HTTPException(status_code=400, detail=error)
    if _l2.destination_is_live_source(clean["destination"], job["target_path"]):
        raise HTTPException(
            status_code=400,
            detail=("Destination path must not be the job's live source (%s). "
                    "Restore to a different directory and move the files "
                    "by hand." % job["target_path"]))
    snapshots = {s["snapshot_id"] for s in _l2.list_snapshots(job_id, limit=200)}
    if clean["snapshot_id"] not in snapshots:
        raise HTTPException(
            status_code=400,
            detail=("Unknown snapshot for this job. Only snapshots the "
                    "Master recorded from completed runs can be restored."))
    policy = _l2.get_policy(job_id)
    if not policy or not (policy.get("repo_path") or "").strip():
        raise HTTPException(
            status_code=400,
            detail=("This job has no backup policy with a repository, so "
                    "there is nothing to restore from. Save a policy with "
                    "a repository path first."))
    restore_id = _l2.create_restore(job_id, clean, requested_by=_actor(current_user))
    cmd_id = _l2.queue_restore_command(restore_id, job["node_id"], job_id,
                                       clean, policy)
    if not cmd_id:
        _l2.set_restore_status(restore_id, "failed",
                               "Restore could not be queued.")
        raise HTTPException(status_code=500,
                            detail="Restore could not be queued.")
    return {"status": "success", "restore_id": restore_id,
            "cmd_id": cmd_id,
            "message": ("Restore requested. The agent restores snapshot %s "
                        "to %s and reports the result here."
                        % (clean["snapshot_id"][:12], clean["destination"]))}


@router.get("/jobs/{job_id}/restores")
async def list_restores(job_id: int, limit: int = 50,
                        _auth=Depends(require_permission("servers"))):
    """Restore records for one job, newest first."""
    _job_or_404(job_id)
    limit = max(1, min(int(limit), 200))
    return {"job_id": job_id,
            "restores": _l2.list_restores(job_id, limit=limit)}


@router.get("/restores/{restore_id}")
async def get_restore(restore_id: int,
                      _auth=Depends(require_permission("servers"))):
    """One restore record (the wizard polls this)."""
    restore = _l2.get_restore(restore_id)
    if not restore:
        raise HTTPException(status_code=404,
                            detail="No restore with id %d." % restore_id)
    return {"restore": restore}


# ---------------------------------------------------------------------------
# Node L2 state
# ---------------------------------------------------------------------------

@router.get("/nodes/{node_id}")
async def node_l2(node_id: str,
                  _auth=Depends(require_permission("servers"))):
    """One node's jobs with their Level 2 state: policy, last run,
    last restore test, recorded snapshots, pending restores."""
    jobs = _bm.list_jobs(node_id=node_id, active_only=True)
    out = []
    for job in jobs:
        status = _l2.job_l2_status(job)
        status["name"] = job["name"]
        status["node_id"] = job["node_id"]
        status["target_path"] = job["target_path"]
        out.append(status)
    return {"node_id": node_id, "jobs": out}
