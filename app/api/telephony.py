"""Telephony Pack v1 API (Roadmap Phase 3, roadmap section 8).

Endpoints (all under ``/api/v1/telephony``):

- ``GET /profiles`` — the built-in stack profiles (data, no secrets).
- ``POST /profiles/apply`` — apply one profile to a tag: every node
  carrying that tag is enrolled (profile row + monitor-only service
  rules; see ``app/core/telephony.py::apply_profile_to_tag``).
- ``GET /nodes`` — telephony-enabled nodes with their latest status.
- ``GET /nodes/{node_id}`` — full status: profile, agent view,
  external view, evaluated checks, trunk verdicts with both views
  as evidence, recent samples, active heal jobs.
- ``POST /nodes/{node_id}/probe`` — run the external AMI probe now
  (bounded, 5 s timeout) and store the sample.
- ``POST /nodes/{node_id}/heal`` — start the reload-before-restart
  ladder for a telephony service. The ladder runs as a job driven
  by the heal worker below; it never restarts for a trunk-down
  verdict and never drops live calls (see the module docstring of
  ``app/core/telephony.py``).
- ``GET /nodes/{node_id}/samples`` — recent agent + external samples.
- ``GET /nodes/{node_id}/heal-jobs`` — heal job history for a node.

Two background workers (daemon threads, started from the app
lifespan via ``ensure_telephony_workers``):

- The external probe worker: once a minute, for each telephony
  node that is online and due (60 s + a per-node jitter offset),
  it collects a full AMI snapshot from the master's side of the
  network and stores it as the external view. Bounded: one node
  at a time, 5 s socket timeout, never for non-telephony nodes.
- The heal worker: every 15 s it advances open heal jobs through
  their states (reload queued -> verifying -> restart queued ->
  done/failed/aborted), reading command results and fresh agent
  samples. It never issues a restart while active calls exist and
  aborts the job (with an incident + alert) once the call-aware
  timeout expires.

Alerting goes through the Phase 4 engine only (``queue_alert``):
maintenance muting, delivery logging, retry and the dead-letter
queue apply exactly as for every other alert. There is no second
alert system here.

AMI credentials for the external probe are stored in
``telephony_node_profiles`` when the operator supplies them on
apply. They are stored in the clear in the local database, like
the other integration secrets today — the Phase 2 "secrets at
rest" item covers encrypting stored secrets as a later change.
The agent never reads credentials from here: it reads its own
local ``/etc/server-doctor/ami.json`` (0600) on the PBX node.
"""

import asyncio
import json
import sqlite3
import threading
import time
import uuid

from fastapi import APIRouter, Depends, HTTPException

from app.api.settings import get_db
from app.core.auth import require_permission
from app.core.state import REALTIME_NODES
from app.core import telephony as _tel
from app.core.sealing import seal_payload_for_node as _seal

router = APIRouter(prefix="/api/v1/telephony", tags=["Telephony Pack"])

# The heal worker re-checks a reload's effect for this long before
# deciding the reload did not fix the problem. One heartbeat is 15 s,
# so 90 s covers several fresh agent samples.
RELOAD_VERIFY_WAIT_SEC = 90


def _conn():
    conn = get_db()
    _tel.ensure_telephony_tables(conn)
    return conn


def _actor(auth):
    try:
        return str(auth.get("username") or auth.get("sub") or "admin")
    except Exception:
        return "admin"


def _hostname(node_id):
    node = REALTIME_NODES.get(node_id) or {}
    return node.get("hostname") or node_id


def _node_ip(node_id):
    node = REALTIME_NODES.get(node_id) or {}
    return node.get("ip_address") or ""


def _queue_command(conn, node_id, action, payload, ttl=300):
    """Queue one command for the agent (install-scoped when known)."""
    node = REALTIME_NODES.get(node_id) or {}
    install_id = node.get("install_id")
    cmd_id = uuid.uuid4().hex
    now = int(time.time())
    conn.execute(
        "INSERT INTO command_queue (cmd_id, node_id, action, payload,"
        " sealed, status, install_id, expires_at) VALUES (?, ?, ?, ?, ?, 'PENDING',"
        " ?, ?)",
        (cmd_id, node_id, action, *_seal(node_id, payload), install_id,
         now + ttl))
    conn.commit()
    return cmd_id


def _command_state(conn, cmd_id):
    try:
        row = conn.execute(
            "SELECT status, result FROM command_queue WHERE cmd_id = ?",
            (cmd_id,)).fetchone()
    except sqlite3.Error:
        return ("UNKNOWN", "")
    if not row:
        return ("UNKNOWN", "")
    return (row[0] or "UNKNOWN", row[1] or "")


def process_agent_telephony(node_id, hostname, snapshot, now=None):
    """Handle one agent telephony sample from a heartbeat.

    Sync helper (called via ``asyncio.to_thread`` from the heartbeat
    path, or directly from tests): records the sample as the agent
    view and evaluates it, firing/recovering alerts on transitions.
    Only runs for nodes enrolled in a telephony profile — a payload
    from any other node is ignored, so non-telephony nodes pay
    nothing. Never raises: a failure here must never break a
    heartbeat.
    """
    now = int(now or time.time())
    try:
        conn = _conn()
        try:
            profile = _tel.node_telephony_profile(conn, node_id)
            if profile is None:
                return []
            # Package 05: sd05 is the only alert writer for PBX
            # conditions (legacy evaluate_and_alert / ESL transition
            # writers removed). Non-AMI, non-FreeSWITCH profiles
            # (MySQL/Apache/CRM) never become ESL incidents: the
            # sample is still recorded, coverage flags the profile
            # as unsupported until a dedicated monitor owns it.
            if not profile.get("ami") and profile.get("key") != "freeswitch":
                _tel.record_sample(conn, node_id, "agent", snapshot, now)
                return []
            from app.core import sd05
            try:
                rev = sd05.reserve(conn)
            except Exception:
                import logging
                logging.getLogger(__name__).exception(
                    "PBX observation reserve failed node=%s", node_id)
                rev = None
            stored = _tel.record_sample(conn, node_id, "agent",
                                        snapshot, now)
            results = []
            if profile.get("ami"):
                prev = _tel.previous_sample(conn, node_id, "agent", now)
                results = _tel.evaluate_snapshot(
                    stored, profile.get("thresholds"), prev)
            if rev is not None:
                try:
                    sd05.emit(conn, "telephony", node_id, "agent",
                              hostname, rev, now,
                              sd05.pbx(stored, profile, results),
                              now=max(now, int(time.time())))
                except Exception:
                    import logging
                    logging.getLogger(__name__).exception(
                        "PBX observation publish failed node=%s", node_id)
            return results
        finally:
            conn.close()
    except Exception:
        import logging
        logging.getLogger(__name__).exception(
            "PBX agent observation failed node=%s", node_id)
        return []


# ---------------------------------------------------------------- profiles

@router.get("/profiles")
async def list_telephony_profiles(
        _auth=Depends(require_permission("servers"))):
    return {"profiles": _tel.list_profiles()}


def _apply_telephony_profile_sync(payload, auth):
    """Blocking half of POST /profiles/apply: all sqlite3 work.

    Runs in a worker thread, never on the event loop
    (NB-INT-FINAL-1 class: a 60 s busy-timeout wait on the loop
    once stalled the whole server — health included — when a
    background write held the lock; the apply hit exactly that
    on 2026-11-18 and returned 500 'database is locked' while
    no request at all was served). HTTPException raised here
    propagates through asyncio.to_thread to the caller.
    """
    profile_key = str(payload.get("profile") or "").strip()
    tag = str(payload.get("tag") or "").strip()
    ami_user = str(payload.get("ami_user") or "").strip()
    ami_secret = str(payload.get("ami_secret") or "")
    if not profile_key or not tag:
        raise HTTPException(
            status_code=400,
            detail="Both 'profile' and 'tag' are required.")
    conn = _conn()
    try:
        try:
            result = _tel.apply_profile_to_tag(
                conn, profile_key, tag, int(time.time()),
                actor=_actor(auth), ami_user=ami_user,
                ami_secret=ami_secret)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        if not result["nodes"]:
            return {"status": "ok", "profile": profile_key, "tag": tag,
                    "nodes": [],
                    "message": "No nodes carry the tag '%s' yet. Nodes "
                               "tagged later are not enrolled "
                               "automatically — apply the profile again "
                               "after tagging them." % tag}
        return {"status": "ok", "profile": profile_key, "tag": tag,
                "nodes": result["nodes"],
                "rules_version": result["rules_version"],
                "message": "%d node(s) enrolled in the %s profile."
                           % (len(result["nodes"]), profile_key)}
    finally:
        conn.close()


@router.post("/profiles/apply")
async def apply_telephony_profile(
        payload: dict, _auth=Depends(require_permission("servers_control"))):
    return await asyncio.to_thread(
        _apply_telephony_profile_sync, payload, _auth)


# ---------------------------------------------------------------- node status

def _node_status(conn, node_id):
    profile = _tel.node_telephony_profile(conn, node_id)
    if profile is None:
        return None
    agent = _tel.latest_sample(conn, node_id, "agent")
    external = _tel.latest_sample(conn, node_id, "external")
    thresholds = profile.get("thresholds") or {}
    agent_results = []
    external_results = []
    if profile.get("ami"):
        if agent is not None:
            prev = _tel.previous_sample(conn, node_id, "agent",
                                        agent.get("ts", 0))
            agent_results = _tel.evaluate_snapshot(agent, thresholds, prev)
        if external is not None:
            prev = _tel.previous_sample(conn, node_id, "external",
                                        external.get("ts", 0))
            external_results = _tel.evaluate_snapshot(external, thresholds,
                                                      prev)
    else:
        # Non-AMI profile (FreeSWITCH v1): only ESL reachability is
        # judged; AMI checks are not applicable and are never shown
        # as failed.
        for view, target in ((agent, "agent"), (external, "external")):
            if view is None:
                continue
            esl = view.get("esl_reachable")
            if esl is False:
                target_list = agent_results if target == "agent" \
                    else external_results
                target_list.append(
                    {"check": "esl", "level": "warning",
                     "detail": "FreeSWITCH ESL port is not reachable.",
                     "evidence": {}})
            elif esl is True:
                target_list = agent_results if target == "agent" \
                    else external_results
                target_list.append(
                    {"check": "esl", "level": "ok",
                     "detail": "FreeSWITCH ESL port is reachable.",
                     "evidence": {}})
    verdicts = _tel.classify_trunk_down(agent, external,
                                        _tel.previous_sample(
                                            conn, node_id, "agent",
                                            (agent or {}).get("ts", 0)))
    node = REALTIME_NODES.get(node_id) or {}
    return {
        "node_id": node_id,
        "hostname": node.get("hostname") or node_id,
        "is_online": bool(node.get("is_online")),
        "ip_address": node.get("ip_address") or "",
        "profile": profile.get("key"),
        "profile_name": profile.get("name"),
        "tag": profile.get("_tag") or "",
        "ami_configured": bool(profile.get("_ami_secret_set")),
        "windows_limited": profile.get("platform") in (
            "windows_or_linux",) and profile.get("key") == "freeswitch",
        "agent_view": agent,
        "agent_checks": agent_results,
        "external_view": external,
        "external_checks": external_results,
        "trunk_verdicts": verdicts,
    }


@router.get("/nodes")
async def list_telephony_nodes(
        _auth=Depends(require_permission("servers"))):
    conn = _conn()
    try:
        try:
            rows = conn.execute(
                "SELECT node_id FROM telephony_node_profiles "
                "WHERE enabled = 1 ORDER BY node_id").fetchall()
        except sqlite3.Error:
            rows = []
        nodes = []
        for (node_id,) in rows:
            status = _node_status(conn, node_id)
            if status is not None:
                nodes.append(status)
        return {"nodes": nodes}
    finally:
        conn.close()


@router.get("/nodes/{node_id}")
async def get_telephony_node(
        node_id: str, _auth=Depends(require_permission("servers"))):
    conn = _conn()
    try:
        status = _node_status(conn, node_id)
        if status is None:
            raise HTTPException(
                status_code=404,
                detail="Node %s is not enrolled in the Telephony Pack. "
                       "Apply a stack profile to its tag first." % node_id)
        status["samples"] = _tel.list_samples(conn, node_id, limit=10)
        status["heal_jobs"] = _list_heal_jobs(conn, node_id, limit=10)
        return status
    finally:
        conn.close()


@router.get("/nodes/{node_id}/samples")
async def get_telephony_samples(
        node_id: str, source: str = "",
        _auth=Depends(require_permission("servers"))):
    conn = _conn()
    try:
        if _tel.node_telephony_profile(conn, node_id) is None:
            raise HTTPException(
                status_code=404,
                detail="Node %s is not enrolled in the Telephony Pack."
                       % node_id)
        return {"node_id": node_id,
                "samples": _tel.list_samples(
                    conn, node_id,
                    source=source or None, limit=20)}
    finally:
        conn.close()


# ---------------------------------------------------------------- probe

def run_external_probe(node_id, now=None):
    """Run one external probe for a node, store it, alert on change.

    Returns the probe dict (reachable/logged_in/error) plus the
    stored snapshot, or None when the node is not enrolled or is
    offline. Never raises: an unreachable node is a result.
    """
    now = int(now or time.time())
    try:
        conn = _conn()
        try:
            profile = _tel.node_telephony_profile(conn, node_id)
            if profile is None:
                return None
            node = REALTIME_NODES.get(node_id) or {}
            if not node.get("is_online"):
                return None
            host = node.get("ip_address") or ""
            if not host:
                return None
            # Package 05: unsupported (non-AMI, non-FreeSWITCH)
            # profiles get no ESL probe and no ESL incident.
            if not profile.get("ami") and profile.get("key") != "freeswitch":
                return None
            from app.core import sd05
            try:
                rev = sd05.reserve(conn)
            except Exception:
                import logging
                logging.getLogger(__name__).exception(
                    "PBX probe reserve failed node=%s", node_id)
                rev = None
            def _emit(snapshot, results):
                if rev is None:
                    return
                try:
                    sd05.emit(conn, "telephony", node_id, "external",
                              _hostname(node_id), rev, now,
                              sd05.pbx(snapshot, profile, results),
                              now=max(now, int(time.time())))
                except Exception:
                    import logging
                    logging.getLogger(__name__).exception(
                        "PBX probe publish failed node=%s", node_id)
            if not profile.get("ami"):
                # Non-AMI profile (FreeSWITCH v1): the external probe
                # is a bounded TCP connect to the ESL port, not an
                # AMI login. The result is stored as the external
                # view so the UI can show both views for ESL too.
                import socket as _socket
                esl_port = int(profile.get("esl_port") or _tel.ESL_PORT)
                reachable = False
                error = ""
                try:
                    _sock = _socket.create_connection(
                        (host, esl_port),
                        timeout=_tel.PROBE_TIMEOUT_SEC)
                    _sock.close()
                    reachable = True
                except (OSError, _socket.timeout) as exc:
                    error = "Could not reach ESL port %d: %s" % (
                        esl_port, exc)
                snapshot = {"ami_reachable": False,
                            "ami_logged_in": False,
                            "esl_reachable": reachable,
                            "esl_port": esl_port, "error": error,
                            "ts": now}
                _tel.record_sample(conn, node_id, "external", snapshot,
                                   now)
                _emit(snapshot, [])
                return {"node_id": node_id, "probe": snapshot}
            username, secret = _tel.node_ami_credentials(conn, node_id)
            port = int(profile.get("ami_port") or _tel.AMI_PORT)
            snapshot = _tel.collect_via_ami(
                host, port, username, secret,
                timeout=_tel.PROBE_TIMEOUT_SEC)
            snapshot["ts"] = now
            _tel.record_sample(conn, node_id, "external", snapshot, now)
            prev = _tel.previous_sample(conn, node_id, "external", now)
            results = _tel.evaluate_snapshot(
                snapshot, profile.get("thresholds"), prev)
            _emit(snapshot, results)
            return {"node_id": node_id, "probe": snapshot}
        finally:
            conn.close()
    except Exception:
        import logging
        logging.getLogger(__name__).exception(
            "PBX external probe failed node=%s", node_id)
        return None


@router.post("/nodes/{node_id}/probe")
async def probe_telephony_node(
        node_id: str, _auth=Depends(require_permission("servers_control"))):
    # run_external_probe does blocking AMI network I/O (5 s
    # timeout) plus sqlite3 writes — same off-the-loop rule as
    # the apply above, so a slow probe never parks the loop.
    result = await asyncio.to_thread(run_external_probe, node_id)
    if result is None:
        raise HTTPException(
            status_code=404,
            detail="Node %s is not enrolled in the Telephony Pack or is "
                   "offline. The external probe needs an online, "
                   "enrolled node." % node_id)
    snapshot = result["probe"]
    return {"status": "ok", "node_id": node_id,
            "ami_reachable": bool(snapshot.get("ami_reachable")),
            "ami_logged_in": bool(snapshot.get("ami_logged_in")),
            "esl_reachable": snapshot.get("esl_reachable"),
            "error": snapshot.get("error") or "",
            "trunks": snapshot.get("trunks") or [],
            "endpoints": snapshot.get("endpoints") or {},
            "channels": snapshot.get("channels") or {},
            "rtp": snapshot.get("rtp") or {}}


# ---------------------------------------------------------------- heal ladder

def _list_heal_jobs(conn, node_id, limit=10):
    try:
        rows = conn.execute(
            "SELECT job_id, node_id, service, state, step, started_at,"
            " updated_at, detail, requested_by FROM telephony_heal_jobs "
            "WHERE node_id = ? ORDER BY started_at DESC LIMIT ?",
            (node_id, int(limit))).fetchall()
    except sqlite3.Error:
        return []
    jobs = []
    for row in rows:
        jobs.append({"job_id": row[0], "node_id": row[1],
                     "service": row[2], "state": row[3], "step": row[4],
                     "started_at": row[5], "updated_at": row[6],
                     "detail": row[7], "requested_by": row[8]})
    return jobs


def _get_heal_job(conn, job_id):
    try:
        row = conn.execute(
            "SELECT job_id, node_id, service, state, step, reload_index,"
            " reload_cmd_id, restart_cmd_id, started_at, updated_at,"
            " detail, requested_by FROM telephony_heal_jobs "
            "WHERE job_id = ?", (job_id,)).fetchone()
    except sqlite3.Error:
        return None
    if not row:
        return None
    keys = ("job_id", "node_id", "service", "state", "step",
            "reload_index", "reload_cmd_id", "restart_cmd_id",
            "started_at", "updated_at", "detail", "requested_by")
    return dict(zip(keys, row))


def _set_heal_job(conn, job, state, step="", detail=""):
    conn.execute(
        "UPDATE telephony_heal_jobs SET state=?, step=?, detail=?,"
        " updated_at=? WHERE job_id=?",
        (state, step, detail or job.get("detail") or "",
         int(time.time()), job["job_id"]))
    conn.commit()
    job["state"] = state
    job["step"] = step
    if detail:
        job["detail"] = detail
    return job


def _queue_reload(conn, job, profile):
    """Queue the next reload command for a job (or None if none left)."""
    commands = profile.get("reload_commands") or []
    index = int(job.get("reload_index") or 0)
    if index >= len(commands):
        return None
    cmd_id = _queue_command(
        conn, job["node_id"], "telephony_reload",
        {"service": job["service"],
         "reload_command": commands[index],
         "job_id": job["job_id"]})
    conn.execute(
        "UPDATE telephony_heal_jobs SET reload_cmd_id=?, reload_index=?,"
        " updated_at=? WHERE job_id=?",
        (cmd_id, index + 1, int(time.time()), job["job_id"]))
    conn.commit()
    job["reload_cmd_id"] = cmd_id
    job["reload_index"] = index + 1
    return cmd_id


def _queue_restart(conn, job, timeout_sec):
    cmd_id = _queue_command(
        conn, job["node_id"], "telephony_restart",
        {"service": job["service"], "job_id": job["job_id"],
         "timeout_sec": int(timeout_sec)})
    conn.execute(
        "UPDATE telephony_heal_jobs SET restart_cmd_id=?, updated_at=?"
        " WHERE job_id=?",
        (cmd_id, int(time.time()), job["job_id"]))
    conn.commit()
    job["restart_cmd_id"] = cmd_id
    return cmd_id


def _telephony_checks_ok(conn, node_id, since_ts):
    """True when the newest agent sample after a time is all-ok/warning-free.

    "Fixed" means no critical AMI/trunk/endpoint/channel check in the
    latest agent sample. Warnings alone do not keep a heal job open:
    a reload that clears the critical failure has done its job, and
    the remaining warnings keep their own alerts.
    """
    sample = _tel.latest_sample(conn, node_id, "agent")
    if sample is None or int(sample.get("ts", 0)) <= int(since_ts):
        return None  # no fresh sample yet
    profile = _tel.node_telephony_profile(conn, node_id)
    thresholds = (profile or {}).get("thresholds") or {}
    prev = _tel.previous_sample(conn, node_id, "agent",
                                sample.get("ts", 0))
    results = _tel.evaluate_snapshot(sample, thresholds, prev)
    for result in results:
        if result["check"] in ("ami",) or \
                result["check"].startswith(("trunk:", "endpoints",
                                           "channels")):
            if result["level"] == "critical":
                return False
    return True


def heal_job_tick(conn, job, now=None):
    """Advance one heal job one step. Returns the job dict.

    Pure-ish over the DB connection (the command queue and the
    sample tables are its inputs): safe to drive from the worker
    thread and from tests with a scripted command queue. The trunk
    guard lives here too: a job whose latest agent sample shows a
    trunk down is failed at once with the carrier reason — the
    ladder never heals a trunk problem.
    """
    now = int(now or time.time())
    job = dict(job)
    node_id = job["node_id"]
    service = job["service"]
    profile = _tel.node_telephony_profile(conn, node_id)
    if profile is None:
        return _set_heal_job(conn, job, "failed", "no_profile",
                             "Node is no longer enrolled in the "
                             "Telephony Pack.")
    thresholds = profile.get("thresholds") or {}
    timeout_sec = int(thresholds.get("call_aware_timeout_sec")
                      or _tel.CALL_AWARE_TIMEOUT_SEC)
    state = job["state"]

    if state == "created":
        if not profile.get("ami"):
            return _set_heal_job(
                conn, job, "failed", "no_ami",
                "The call-aware heal ladder is Linux/Asterisk only "
                "in v1; this profile has no AMI checks.")
        # Trunk guard: never heal a carrier problem.
        sample = _tel.latest_sample(conn, node_id, "agent")
        if sample is not None:
            for result in _tel.evaluate_snapshot(sample, thresholds):
                if result["check"].startswith("trunk:") and \
                        result["level"] == "critical":
                    return _set_heal_job(
                        conn, job, "failed", "trunk_down",
                        "Trunk %s is down. This is a carrier problem; "
                        "Asterisk will not be restarted for it."
                        % result["check"][len("trunk:"):])
        node = REALTIME_NODES.get(node_id) or {}
        if not node.get("is_online"):
            return _set_heal_job(conn, job, "failed", "node_offline",
                                 "Node is offline; the reload cannot be "
                                 "delivered.")
        if not (profile.get("reload_commands") or []):
            return _set_heal_job(conn, job, "failed", "no_reload",
                                 "Profile %s has no reload command, so "
                                 "there is no reload step to try."
                                 % profile.get("key"))
        cmd_id = _queue_reload(conn, job, profile)
        if cmd_id is None:
            return _set_heal_job(conn, job, "failed", "no_reload",
                                 "No reload command is available.")
        return _set_heal_job(conn, job, "reload_queued",
                             "reload:%d" % (job["reload_index"] - 1),
                             "Reload command queued for %s." % service)

    if state == "reload_queued":
        cmd_status, result = _command_state(conn, job["reload_cmd_id"])
        if cmd_status in ("PENDING", "PROCESSING"):
            return job  # still running on the agent
        if cmd_status == "COMPLETED":
            return _set_heal_job(
                conn, job, "reload_verifying", "verifying",
                "Reload finished (%s). Waiting for the next agent "
                "sample to judge whether the checks recovered."
                % (result[:120] or "ok"))
        # FAILED / EXPIRED / TIMEOUT / UNKNOWN: the reload did not
        # run. Move on to the restart decision — the ladder does not
        # stall forever on a reload that never lands.
        return _restart_or_wait(conn, job, profile, timeout_sec, now,
                                "Reload did not complete (%s); moving to "
                                "the restart step." % (result[:120] or
                                                      cmd_status))

    if state == "reload_verifying":
        fixed = _telephony_checks_ok(conn, node_id, job["started_at"])
        if fixed is True:
            return _set_heal_job(conn, job, "done", "fixed_by_reload",
                                 "The module reload fixed the telephony "
                                 "checks; no restart was needed.")
        if now - int(job["updated_at"]) < RELOAD_VERIFY_WAIT_SEC:
            return job  # still waiting for a fresh sample
        if fixed is False:
            return _restart_or_wait(
                conn, job, profile, timeout_sec, now,
                "The reload did not fix the telephony checks.")
        return _restart_or_wait(
            conn, job, profile, timeout_sec, now,
            "No fresh agent sample arrived after the reload; moving "
            "to the restart step.")

    if state == "waiting_calls":
        sample = _tel.latest_sample(conn, node_id, "agent")
        active = 0
        if sample is not None:
            active = int((sample.get("channels") or {}).get(
                "active_calls") or 0)
        decision, reason = _tel.call_aware_decision(
            active, now - int(job["started_at"]), timeout_sec)
        if decision == "proceed":
            cmd_id = _queue_restart(conn, job, timeout_sec)
            return _set_heal_job(
                conn, job, "restart_queued", "restart",
                "Calls finished; restart queued. " + reason)
        if decision == "wait":
            return job
        # abort: record it, alert it, close the job.
        _tel.log_telephony_incident(
            conn, node_id, _hostname(node_id),
            _tel.INCIDENT_RESTART_ABORTED,
            "Planned restart of %s on %s was aborted: %s"
            % (service, _hostname(node_id), reason), "WARNING")
        try:
            from app.api.receiver import queue_alert as _qa
            _qa(_hostname(node_id), "TELEPHONY RESTART",
                "🟡 *TELEPHONY RESTART ABORTED*", "Aborted",
                "Planned restart of %s on %s was aborted: %s"
                % (service, _hostname(node_id), reason),
                "TELEGRAM", node_id=node_id)
        except Exception:
            pass
        return _set_heal_job(conn, job, "aborted", "calls_active", reason)

    if state == "restart_queued":
        cmd_status, result = _command_state(conn, job["restart_cmd_id"])
        if cmd_status in ("PENDING", "PROCESSING"):
            return job
        if cmd_status == "COMPLETED":
            return _set_heal_job(conn, job, "done", "restarted",
                                 "Restart completed: %s"
                                 % (result[:200] or "ok"))
        if "aborted" in (result or "").lower():
            _tel.log_telephony_incident(
                conn, node_id, _hostname(node_id),
                _tel.INCIDENT_RESTART_ABORTED,
                "Planned restart of %s on %s was aborted by the agent: "
                "%s" % (service, _hostname(node_id), result[:200]),
                "WARNING")
            return _set_heal_job(conn, job, "aborted", "agent_aborted",
                                 result[:200] or "Restart aborted by the "
                                                "agent.")
        return _set_heal_job(conn, job, "failed", "restart_failed",
                             "Restart did not complete (%s)."
                             % (result[:200] or cmd_status))
    return job


def _restart_or_wait(conn, job, profile, timeout_sec, now, reason):
    """After a failed reload: restart now, or wait for calls first."""
    sample = _tel.latest_sample(conn, job["node_id"], "agent")
    active = 0
    service_running = True
    if sample is not None:
        active = int((sample.get("channels") or {}).get(
            "active_calls") or 0)
    # The service is running unless the latest agent snapshot says
    # otherwise (the snapshot carries no service state, so the
    # catalog is the source: a stopped service has no calls to
    # protect, and the restart proceeds at once).
    try:
        row = conn.execute(
            "SELECT status FROM service_catalog WHERE node_id = ? "
            "AND service_name = ?", (job["node_id"], job["service"])
            ).fetchone()
        if row and row[0] == "stopped":
            service_running = False
            active = 0
    except sqlite3.Error:
        pass
    decision = _tel.heal_ladder_decision(
        job["service"], service_running, False, active, True, False,
        0, timeout_sec)
    if decision["action"] == "restart":
        _queue_restart(conn, job, timeout_sec)
        return _set_heal_job(conn, job, "restart_queued", "restart",
                             reason + " " + decision["reason"])
    if decision["action"] == "wait":
        return _set_heal_job(conn, job, "waiting_calls", "waiting_calls",
                             reason + " " + decision["reason"])
    return _set_heal_job(conn, job, "aborted", "calls_active",
                         reason + " " + decision["reason"])


@router.post("/nodes/{node_id}/heal")
async def start_telephony_heal(
        node_id: str, payload: dict,
        _auth=Depends(require_permission("servers_control"))):
    service = str(payload.get("service") or "asterisk").strip()
    conn = _conn()
    try:
        profile = _tel.node_telephony_profile(conn, node_id)
        if profile is None:
            raise HTTPException(
                status_code=404,
                detail="Node %s is not enrolled in the Telephony Pack."
                       % node_id)
        if not profile.get("ami"):
            # The reload-before-restart ladder and the call-aware
            # restart need AMI (active-call counts) and the
            # "asterisk -rx" reload path. Neither exists for
            # FreeSWITCH in v1, so a heal here is refused honestly
            # instead of queueing commands no agent can honour.
            raise HTTPException(
                status_code=400,
                detail="The call-aware heal ladder is Linux/Asterisk "
                       "only in v1. The %s profile has no AMI checks, "
                       "so there is no reload step and no active-call "
                       "count to wait on." % profile.get("key"))
        if service not in (profile.get("services") or []):
            raise HTTPException(
                status_code=400,
                detail="Service %s is not part of the %s profile."
                       % (service, profile.get("key")))
        # One open job per node+service: a second request reuses the
        # open job instead of queueing a second reload/restart.
        try:
            row = conn.execute(
                "SELECT job_id FROM telephony_heal_jobs WHERE node_id = ?"
                " AND service = ? AND state IN ('created',"
                " 'reload_queued', 'reload_verifying', 'waiting_calls',"
                " 'restart_queued') ORDER BY started_at DESC LIMIT 1",
                (node_id, service)).fetchone()
        except sqlite3.Error:
            row = None
        if row:
            job = _get_heal_job(conn, row[0])
            return {"status": "ok", "job_id": job["job_id"],
                    "state": job["state"], "detail": job["detail"],
                    "message": "A heal job is already open for this "
                               "service; the existing job continues."}
        job_id = uuid.uuid4().hex
        now = int(time.time())
        conn.execute(
            "INSERT INTO telephony_heal_jobs (job_id, node_id, service,"
            " state, step, reload_index, started_at, updated_at, detail,"
            " requested_by) VALUES (?, ?, ?, 'created', '', 0, ?, ?, '', ?)",
            (job_id, node_id, service, now, now, _actor(_auth)))
        conn.commit()
        job = _get_heal_job(conn, job_id)
        job = heal_job_tick(conn, job, now)
        return {"status": "ok", "job_id": job["job_id"],
                "state": job["state"], "detail": job["detail"],
                "message": "Heal started: module reload first, restart "
                           "only if the reload does not fix the problem, "
                           "and never while calls are active."}
    finally:
        conn.close()


@router.get("/nodes/{node_id}/heal-jobs")
async def get_telephony_heal_jobs(
        node_id: str, _auth=Depends(require_permission("servers"))):
    conn = _conn()
    try:
        if _tel.node_telephony_profile(conn, node_id) is None:
            raise HTTPException(
                status_code=404,
                detail="Node %s is not enrolled in the Telephony Pack."
                       % node_id)
        return {"node_id": node_id,
                "jobs": _list_heal_jobs(conn, node_id, limit=20)}
    finally:
        conn.close()


# ---------------------------------------------------------------- workers

_PROBE_LAST = {}
_WORKERS_STARTED = False


def _heal_worker_once(now=None):
    """Advance every open heal job once (one worker tick)."""
    now = int(now or time.time())
    try:
        conn = _conn()
        try:
            rows = conn.execute(
                "SELECT job_id FROM telephony_heal_jobs WHERE state IN "
                "('created', 'reload_queued', 'reload_verifying',"
                " 'waiting_calls', 'restart_queued')").fetchall()
            for (job_id,) in rows:
                try:
                    job = _get_heal_job(conn, job_id)
                    if job is not None:
                        heal_job_tick(conn, job, now)
                except Exception:
                    pass
        finally:
            conn.close()
    except Exception:
        pass


def _probe_worker_once(now=None):
    """Probe every due telephony node once (one worker tick)."""
    now = int(now or time.time())
    try:
        conn = _conn()
        try:
            rows = conn.execute(
                "SELECT node_id FROM telephony_node_profiles "
                "WHERE enabled = 1").fetchall()
            node_ids = [r[0] for r in rows]
        finally:
            conn.close()
    except Exception:
        return
    for node_id in node_ids:
        node = REALTIME_NODES.get(node_id) or {}
        if not node.get("is_online"):
            continue
        due_after = _PROBE_LAST.get(node_id, 0) + _tel.PROBE_INTERVAL_SEC \
            + _tel.probe_jitter_seconds(node_id)
        if now < due_after and _PROBE_LAST.get(node_id, 0) != 0:
            continue
        _PROBE_LAST[node_id] = now
        try:
            run_external_probe(node_id, now)
        except Exception:
            pass


def _probe_loop():
    while True:
        time.sleep(15)
        _probe_worker_once()
        _heal_worker_once()


def ensure_telephony_workers():
    """Start the probe + heal worker threads (idempotent)."""
    global _WORKERS_STARTED
    if _WORKERS_STARTED:
        return
    _WORKERS_STARTED = True
    threading.Thread(target=_probe_loop, daemon=True,
                     name="telephony-probe").start()
