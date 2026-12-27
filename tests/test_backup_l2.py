#!/usr/bin/env python3
"""Server Doctor - Backup Manager Level 2 (orchestration) verification suite.

Covers, on a throwaway temp DB only (never the live DB):
 A. Policy validation (engine, repo, schedule/window, retention,
    throttle, restore-test cadence, restore size cap, canary path).
 B. Policy CRUD + version sync (a policy edit bumps the heartbeat
    fingerprint exactly like a job edit; jobs_for_agent carries the
    policy; deleting the policy drops orchestration, L1 stays).
 C. Restore-request validation (confirmation, relative files,
    '..' refused, root / system / live-source destinations refused).
 D. Agent report ingestion (run pass feeds the L1 observation; run
    fail fires ONE incident + alert per transition; a repeated
    failure does not re-alert; a pass after a failure recovers;
    restore-test pass/fail transitions; duplicate report_id stored once).
 E. Restore wizard API end-to-end (unknown snapshot refused,
    no-policy refused, happy path queues a backup_restore command
    and a pending restore record; the record is pollable).
 F. Linux agent, REAL engines on temp repos (restic 0.16.4 and borg
    1.2.8 are installed on this VM): a real restic backup end to
    end, a real borg backup with append-only enforced, a native
    backup, restore tests that pass on good snapshots, a restore
    test that FAILS on a corrupted repo, wizard restores (including
    refusals), throttle flags passed to the engine, canary pick,
    window / due logic, engine resolution.
 G. Windows template static checks (same job model, temp-dir-only
    restore tests, system-directory refusals, background jobs,
    BelowNormal priority, owner-only repo password).
 H. Scorecard Level 2 (a failed run / failed restore test in the
    last 24 h counts against 0 errors; borg append-only upgrades
    the offline/immutable line to engine-enforced).
 I. Heartbeat integration: a backup_l2 payload flows into runs +
    incidents; unknown jobs / other nodes ignored; the policy rides
    the backup_jobs heartbeat payload only when the version differs.
 J. API permission gating + 404s.

Run: ~/workspace/.sd-test-venv/bin/python tests/test_backup_l2.py
"""
import sys
import os
import ast
import datetime
import hashlib
import json
import shutil
import sqlite3
import subprocess
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))

_TEMP_DIR = tempfile.mkdtemp(prefix="sd-phase5l2-tests-")
_TEMP_DB = os.path.join(_TEMP_DIR, "test.db")
import app.core.db as _db
_db.DB_PATH = _TEMP_DB
_db.init_db()
import app.api.settings as _settings
_settings.DB_PATH = _TEMP_DIR and _TEMP_DB

from app.core.state import REALTIME_NODES
from app.core import backup_monitor as bm
from app.core import backup_l2 as l2
import app.api.backup_l2 as l2_api
import app.main as _main
from fastapi.testclient import TestClient

PASSED = []
FAILED = []


def check(name, cond, extra=""):
    if cond:
        PASSED.append(name)
        print("PASS: %s" % name)
    else:
        FAILED.append(name)
        print("FAIL: %s %s" % (name, extra))


def _db_conn():
    conn = sqlite3.connect(_TEMP_DB)
    conn.row_factory = sqlite3.Row
    return conn


def _seed_online_node(node_id, install_id="inst-1"):
    REALTIME_NODES[node_id] = {
        "node_id": node_id, "id": node_id, "hostname": node_id.lower(),
        "os_type": "Linux", "is_online": True, "install_id": install_id,
        "ip_address": "127.0.0.1",
        "last_heartbeat": datetime.datetime.now().isoformat()}


def _login(client, username="admin", password=None):
    if password is None:
        password = "admin" + "@" + "123"
    r = client.post("/api/v1/auth/login",
                    json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _auth(token):
    return {"Authorization": "Bearer %s" % token}


def _base_job(node_id="NODE-L2-01", **overrides):
    job = {"node_id": node_id, "name": "Nightly dump",
           "type": "mysql_mariadb_dump", "observation_mode": "newest_file",
           "target_path": "/var/backups/mysql", "status_file_path": "",
           "success_marker": "", "failure_marker": "", "rpo_hours": 24,
           "offsite": 0, "media": "disk", "notes": ""}
    job.update(overrides)
    return job


def _make_job(node_id="NODE-L2-01", **overrides):
    clean, error = bm.validate_job(_base_job(node_id, **overrides))
    assert error is None, error
    return bm.create_job(clean, created_by="test")


def _base_policy(**overrides):
    policy = {"engine": "restic", "repo_path": "/srv/backups/mysql",
              "schedule_hours": 24, "window_start": "01:00",
              "window_end": "05:00", "keep_last": 7, "keep_daily": 7,
              "keep_weekly": 4, "keep_monthly": 6, "upload_kbps": 0,
              "download_kbps": 0, "append_only": 0,
              "restore_test_hours": 168, "restore_test_enabled": 1,
              "max_restore_bytes": 10737418240, "max_backup_bytes": 0,
              "canary_rel_path": ""}
    policy.update(overrides)
    return policy


# ---------------------------------------------------------------- A. validation
def test_policy_validation():
    clean, error = l2.validate_policy(_base_policy())
    check("A policy: a full valid policy validates",
          error is None and clean["engine"] == "restic", str(error))
    _, error = l2.validate_policy(_base_policy(engine="tar"))
    check("A policy: an unknown engine is refused",
          error is not None and "Engine" in error, str(error))
    _, error = l2.validate_policy(_base_policy(repo_path="/srv/../etc"))
    check("A policy: '..' in the repository path is refused",
          error is not None, str(error))
    _, error = l2.validate_policy(_base_policy(schedule_hours=0))
    check("A policy: a zero-hour schedule is refused",
          error is not None, str(error))
    _, error = l2.validate_policy(_base_policy(schedule_hours=721))
    check("A policy: a schedule over 720 hours is refused",
          error is not None, str(error))
    _, error = l2.validate_policy(_base_policy(window_start="25:00"))
    check("A policy: a bad window time is refused",
          error is not None, str(error))
    _, error = l2.validate_policy(_base_policy(keep_last=366))
    check("A policy: retention over 365 is refused",
          error is not None, str(error))
    _, error = l2.validate_policy(_base_policy(upload_kbps=-5))
    check("A policy: a negative throttle is refused",
          error is not None, str(error))
    _, error = l2.validate_policy(_base_policy(restore_test_hours=12))
    check("A policy: a restore test more often than daily is refused",
          error is not None, str(error))
    _, error = l2.validate_policy(_base_policy(max_restore_bytes=100))
    check("A policy: a maximum restore size under 1 MiB is refused",
          error is not None, str(error))
    _, error = l2.validate_policy(_base_policy(canary_rel_path="/etc/passwd"))
    check("A policy: an absolute canary path is refused",
          error is not None, str(error))
    clean, error = l2.validate_policy(_base_policy(canary_rel_path="dump.sql.gz"))
    check("A policy: a relative canary path validates",
          error is None and clean["canary_rel_path"] == "dump.sql.gz", str(error))
    clean, error = l2.validate_policy({"engine": "borg"}, partial=True)
    check("A policy: a partial update validates only what it carries",
          error is None and clean == {"engine": "borg"}, str(clean))


def test_restore_validation():
    clean, error = l2.validate_restore_request(
        {"confirm": True, "snapshot_id": "abc123",
         "files": ["dump.sql.gz"], "destination": "/srv/restored/mysql"})
    check("C restore: a confirmed, well-formed request validates",
          error is None and clean["files"] == ["dump.sql.gz"], str(error))
    _, error = l2.validate_restore_request(
        {"snapshot_id": "abc123", "files": [], "destination": "/srv/restored"})
    check("C restore: no confirmation means no restore",
          error is not None and "confirmation" in error.lower(), str(error))
    _, error = l2.validate_restore_request(
        {"confirm": True, "snapshot_id": "abc123", "files": ["../etc/passwd"],
         "destination": "/srv/restored"})
    check("C restore: '..' in a file path is refused",
          error is not None, str(error))
    _, error = l2.validate_restore_request(
        {"confirm": True, "snapshot_id": "abc123", "files": ["/etc/passwd"],
         "destination": "/srv/restored"})
    check("C restore: an absolute file path is refused",
          error is not None, str(error))
    _, error = l2.validate_restore_request(
        {"confirm": True, "snapshot_id": "abc123", "files": [],
         "destination": "/"})
    check("C restore: the filesystem root as destination is refused",
          error is not None, str(error))
    _, error = l2.validate_restore_request(
        {"confirm": True, "snapshot_id": "abc123", "files": [],
         "destination": "/etc"})
    check("C restore: a system directory as destination is refused",
          error is not None, str(error))
    _, error = l2.validate_restore_request(
        {"confirm": True, "snapshot_id": "abc123", "files": [],
         "destination": "C:\\Windows\\Temp"})
    check("C restore: a Windows system directory is refused",
          error is not None, str(error))
    check("C restore: the live source as destination is detected",
          l2.destination_is_live_source("/var/backups/mysql", "/var/backups/mysql")
          and l2.destination_is_live_source("/var/backups/mysql/sub", "/var/backups/mysql")
          and not l2.destination_is_live_source("/srv/restored", "/var/backups/mysql"))


# ---------------------------------------------------------------- B. policy CRUD
def test_policy_crud_and_sync():
    job_id = _make_job("NODE-L2-B")
    check("B policy: no policy means orchestration is off",
          l2.get_policy(job_id) is None)
    v0 = bm.jobs_version("NODE-L2-B")
    policy = l2.upsert_policy(job_id, _base_policy(), updated_by="test")
    check("B policy: a policy is stored with its fields",
          policy is not None and policy["engine"] == "restic"
          and policy["repo_path"] == "/srv/backups/mysql", str(policy))
    check("B policy: a policy edit bumps the heartbeat fingerprint",
          bm.jobs_version("NODE-L2-B") != v0)
    check("B policy: fingerprint covers policies across nodes",
          l2.policy_fingerprint("NODE-L2-B") != l2.policy_fingerprint("NODE-L2-NONE"))
    agent_jobs = bm.jobs_for_agent("NODE-L2-B")
    check("B policy: the agent job list carries the policy",
          len(agent_jobs) == 1 and agent_jobs[0].get("policy") is not None
          and agent_jobs[0]["policy"]["engine"] == "restic", str(agent_jobs))
    l2.upsert_policy(job_id, {"engine": "borg"}, updated_by="test")
    check("B policy: a partial update keeps the other fields",
          l2.get_policy(job_id)["engine"] == "borg"
          and l2.get_policy(job_id)["repo_path"] == "/srv/backups/mysql")
    check("B policy: deleting the policy drops orchestration, L1 stays",
          l2.delete_policy(job_id) and l2.get_policy(job_id) is None
          and bm.get_job(job_id) is not None
          and bm.jobs_for_agent("NODE-L2-B")[0].get("policy") is None)
    check("B policy: after the delete the fingerprint is back to the empty value",
          l2.policy_fingerprint("NODE-L2-B") == l2.policy_fingerprint("NODE-L2-NONE"))


# ---------------------------------------------------------------- D. ingestion
def test_agent_ingestion():
    job_id = _make_job("NODE-L2-D", name="ingest dump")
    _seed_online_node("NODE-L2-D")
    now = time.time()
    stored = l2.process_agent_backup_l2("NODE-L2-D", "node-l2-d", {
        "engines": {"restic": True, "borg": True},
        "runs": [{"job_id": job_id, "report_id": "rep-1",
                  "started_at": now - 60, "finished_at": now,
                  "snapshot_at": now, "status": "pass", "engine": "restic",
                  "engine_requested": "restic", "snapshot_id": "snap-001",
                  "size_bytes": 4096, "duration_seconds": 12.5,
                  "error": "", "append_only_enforced": False}]})
    check("D ingest: a passing run is stored",
          stored["runs"] == 1 and l2.last_run(job_id) is not None
          and l2.last_run(job_id)["snapshot_id"] == "snap-001", str(stored))
    conn = _db_conn()
    sample = conn.execute(
        "SELECT last_good_at FROM backup_job_samples WHERE job_id=?",
        (job_id,)).fetchone()
    conn.close()
    check("D ingest: a passing run feeds the L1 observation (RPO clock)",
          sample is not None and sample[0] is not None, str(sample))
    stored = l2.process_agent_backup_l2("NODE-L2-D", "node-l2-d", {
        "runs": [{"job_id": job_id, "report_id": "rep-1",
                  "started_at": now - 60, "finished_at": now,
                  "status": "pass", "engine": "restic",
                  "engine_requested": "restic", "snapshot_id": "snap-001",
                  "size_bytes": 4096, "error": ""}]})
    check("D ingest: a re-sent report (same report_id) is stored once",
          stored["runs"] == 1 and len(l2.list_runs(job_id)) == 1,
          "runs=%d" % len(l2.list_runs(job_id)))
    l2.process_agent_backup_l2("NODE-L2-D", "node-l2-d", {
        "runs": [{"job_id": job_id, "report_id": "rep-2",
                  "started_at": now, "finished_at": now + 5,
                  "status": "fail", "engine": "restic",
                  "engine_requested": "restic", "snapshot_id": "",
                  "error": "repository lock failed"}]})
    conn = _db_conn()
    fails = conn.execute(
        "SELECT COUNT(*) FROM incident_logs WHERE node_id='NODE-L2-D'"
        " AND incident_type='BACKUP_L2_RUN_FAILED'").fetchone()[0]
    conn.close()
    check("D ingest: a failed run writes one run-failed incident",
          fails == 1, "fails=%d" % fails)
    l2.process_agent_backup_l2("NODE-L2-D", "node-l2-d", {
        "runs": [{"job_id": job_id, "report_id": "rep-3",
                  "started_at": now, "finished_at": now + 5,
                  "status": "fail", "engine": "restic",
                  "engine_requested": "restic", "snapshot_id": "",
                  "error": "repository lock failed"}]})
    conn = _db_conn()
    fails2 = conn.execute(
        "SELECT COUNT(*) FROM incident_logs WHERE node_id='NODE-L2-D'"
        " AND incident_type='BACKUP_L2_RUN_FAILED'").fetchone()[0]
    conn.close()
    check("D ingest: a repeated failure does not re-alert (transition discipline)",
          fails2 == 1, "fails=%d" % fails2)
    l2.process_agent_backup_l2("NODE-L2-D", "node-l2-d", {
        "runs": [{"job_id": job_id, "report_id": "rep-4",
                  "started_at": now, "finished_at": now + 5,
                  "snapshot_at": now + 5, "status": "pass", "engine": "restic",
                  "engine_requested": "restic", "snapshot_id": "snap-002",
                  "size_bytes": 4096, "error": ""}]})
    conn = _db_conn()
    recovered = conn.execute(
        "SELECT COUNT(*) FROM incident_logs WHERE node_id='NODE-L2-D'"
        " AND incident_type='BACKUP_L2_RUN_RECOVERED'").fetchone()[0]
    conn.close()
    check("D ingest: a pass after a failure writes a recovery incident",
          recovered == 1, "recovered=%d" % recovered)
    l2.process_agent_backup_l2("NODE-L2-D", "node-l2-d", {
        "restore_tests": [{"job_id": job_id, "report_id": "test-1",
                           "run_at": now, "status": "fail",
                           "snapshot_id": "snap-002", "canary_rel_path": "dump.sql.gz",
                           "expected_hash": "a" * 64, "actual_hash": "b" * 64,
                           "error": "hash mismatch"}]})
    conn = _db_conn()
    test_fail = conn.execute(
        "SELECT COUNT(*) FROM incident_logs WHERE node_id='NODE-L2-D'"
        " AND incident_type='BACKUP_L2_RESTORE_TEST_FAILED'").fetchone()[0]
    conn.close()
    check("D ingest: a failed restore test writes one incident",
          test_fail == 1 and l2.last_restore_test(job_id)["status"] == "fail",
          "test_fail=%d" % test_fail)
    l2.process_agent_backup_l2("NODE-L2-D", "node-l2-d", {
        "restore_tests": [{"job_id": job_id, "report_id": "test-2",
                           "run_at": now + 10, "status": "pass",
                           "snapshot_id": "snap-002", "canary_rel_path": "dump.sql.gz",
                           "expected_hash": "a" * 64, "actual_hash": "match",
                           "error": ""}]})
    conn = _db_conn()
    test_rec = conn.execute(
        "SELECT COUNT(*) FROM incident_logs WHERE node_id='NODE-L2-D'"
        " AND incident_type='BACKUP_L2_RESTORE_TEST_RECOVERED'").fetchone()[0]
    conn.close()
    check("D ingest: a passing restore test after a failure recovers",
          test_rec == 1, "test_rec=%d" % test_rec)
    stored = l2.process_agent_backup_l2("NODE-L2-D", "node-l2-d", {
        "runs": [{"job_id": 999999, "report_id": "rep-x",
                  "started_at": now, "finished_at": now, "status": "pass",
                  "engine": "restic", "snapshot_id": "snap-999"}]})
    check("D ingest: a report for an unknown job is ignored",
          stored["runs"] == 0, str(stored))
    other_job = _make_job("NODE-L2-OTHER", name="other")
    stored = l2.process_agent_backup_l2("NODE-L2-D", "node-l2-d", {
        "runs": [{"job_id": other_job, "report_id": "rep-y",
                  "started_at": now, "finished_at": now, "status": "pass",
                  "engine": "restic", "snapshot_id": "snap-003"}]})
    check("D ingest: a report for another node's job is ignored",
          stored["runs"] == 0, str(stored))


# ---------------------------------------------------------------- E+J. API
def test_api():
    client = TestClient(_main.app, raise_server_exceptions=False)
    token = _login(client)
    job_id = _make_job("NODE-L2-E", name="api dump")
    _seed_online_node("NODE-L2-E")
    r = client.get("/api/v1/backup-l2/jobs/999999/policy", headers=_auth(token))
    check("J API: an unknown job gets 404", r.status_code == 404, str(r.status_code))
    r = client.put("/api/v1/backup-l2/jobs/%d/policy" % job_id,
                   headers=_auth(token), json=_base_policy(engine="nope"))
    check("E API: an invalid policy is refused with 400",
          r.status_code == 400, str(r.status_code))
    r = client.put("/api/v1/backup-l2/jobs/%d/policy" % job_id,
                   headers=_auth(token), json=_base_policy())
    check("E API: a policy saves through the API",
          r.status_code == 200 and r.json()["policy"]["engine"] == "restic",
          r.text[:200])
    r = client.get("/api/v1/backup-l2/jobs/%d/policy" % job_id, headers=_auth(token))
    check("E API: the policy reads back",
          r.status_code == 200 and r.json()["policy"]["repo_path"] == "/srv/backups/mysql",
          r.text[:200])
    r = client.post("/api/v1/backup-l2/jobs/%d/restores" % job_id,
                    headers=_auth(token),
                    json={"snapshot_id": "snap-nope", "files": [],
                          "destination": "/srv/restored", "confirm": True})
    check("E API: an unknown snapshot is refused",
          r.status_code == 400 and "snapshot" in r.text.lower(), r.text[:200])
    r = client.post("/api/v1/backup-l2/jobs/%d/restores" % job_id,
                    headers=_auth(token),
                    json={"snapshot_id": "snap-001", "files": [],
                          "destination": "/srv/restored"})
    check("E API: a restore without confirmation is refused",
          r.status_code == 400 and "confirm" in r.text.lower(), r.text[:200])
    r = client.post("/api/v1/backup-l2/jobs/%d/restores" % job_id,
                    headers=_auth(token),
                    json={"snapshot_id": "snap-001", "files": ["../x"],
                          "destination": "/srv/restored", "confirm": True})
    check("E API: '..' in a restore file is refused",
          r.status_code == 400, r.text[:200])
    r = client.post("/api/v1/backup-l2/jobs/%d/restores" % job_id,
                    headers=_auth(token),
                    json={"snapshot_id": "snap-001", "files": [],
                          "destination": "/var/backups/mysql", "confirm": True})
    check("E API: restoring over the live source is refused",
          r.status_code == 400 and "live source" in r.text, r.text[:200])
    # Record a snapshot through the run path, then restore it.
    now = time.time()
    l2.process_agent_backup_l2("NODE-L2-E", "node-l2-e", {
        "runs": [{"job_id": job_id, "report_id": "api-run-1",
                  "started_at": now - 60, "finished_at": now,
                  "snapshot_at": now, "status": "pass", "engine": "restic",
                  "engine_requested": "restic", "snapshot_id": "snap-api-1",
                  "size_bytes": 2048, "error": ""}]})
    r = client.get("/api/v1/backup-l2/jobs/%d/snapshots" % job_id, headers=_auth(token))
    check("E API: the recorded snapshot is offered to the wizard",
          r.status_code == 200 and len(r.json()["snapshots"]) == 1
          and r.json()["snapshots"][0]["snapshot_id"] == "snap-api-1",
          r.text[:200])
    r = client.post("/api/v1/backup-l2/jobs/%d/restores" % job_id,
                    headers=_auth(token),
                    json={"snapshot_id": "snap-api-1", "files": ["dump.sql.gz"],
                          "destination": "/srv/restored/mysql", "confirm": True})
    check("E API: a confirmed restore for a recorded snapshot is queued",
          r.status_code == 200 and r.json().get("restore_id"), r.text[:200])
    restore_id = r.json()["restore_id"]
    conn = _db_conn()
    cmd = conn.execute(
        "SELECT action, status FROM command_queue WHERE cmd_id=?",
        (r.json()["cmd_id"],)).fetchone()
    conn.close()
    check("E API: the restore is a backup_restore command in the queue",
          cmd is not None and cmd[0] == "backup_restore" and cmd[1] == "PENDING",
          str(cmd))
    r = client.get("/api/v1/backup-l2/restores/%d" % restore_id, headers=_auth(token))
    check("E API: the restore record is pollable",
          r.status_code == 200 and r.json()["restore"]["status"] == "pending",
          r.text[:200])
    r = client.get("/api/v1/backup-l2/nodes/NODE-L2-E", headers=_auth(token))
    check("E API: the node L2 view carries policy + run + snapshot",
          r.status_code == 200 and len(r.json()["jobs"]) == 1
          and r.json()["jobs"][0]["policy"] is not None
          and r.json()["jobs"][0]["last_run"] is not None, r.text[:200])
    # A job with no policy cannot be restored from.
    bare_job = _make_job("NODE-L2-E", name="bare")
    l2.process_agent_backup_l2("NODE-L2-E", "node-l2-e", {
        "runs": [{"job_id": bare_job, "report_id": "api-run-2",
                  "started_at": now - 60, "finished_at": now,
                  "snapshot_at": now, "status": "pass", "engine": "restic",
                  "engine_requested": "restic", "snapshot_id": "snap-bare-1",
                  "size_bytes": 100, "error": ""}]})
    r = client.post("/api/v1/backup-l2/jobs/%d/restores" % bare_job,
                    headers=_auth(token),
                    json={"snapshot_id": "snap-bare-1", "files": [],
                          "destination": "/srv/restored", "confirm": True})
    check("E API: a job with no policy and no repository cannot restore",
          r.status_code == 400 and "repository" in r.text.lower(), r.text[:200])
    # Permission gating: a VIEWER without the servers permission is refused.
    conn = _db_conn()
    from app.core.auth import hash_password
    conn.execute(
        "INSERT INTO users (username, password_hash, full_name, role, permissions)"
        " VALUES ('viewer2', ?, 'Viewer Two', 'VIEWER', '[]')",
        (hash_password("viewerpass123"),))
    conn.commit()
    conn.close()
    viewer_token = _login(client, username="viewer2", password="viewerpass123")
    r = client.get("/api/v1/backup-l2/jobs/%d/policy" % job_id,
                   headers=_auth(viewer_token))
    check("J API: a user without the servers permission gets 403",
          r.status_code == 403, str(r.status_code))


# ---------------------------------------------------------------- F. Linux agent
def _load_agent_l2_functions():
    """Extract the shipped Linux agent's L1 + L2 backup functions via
    AST and execute them in an isolated namespace (the Phase 5 L1
    pattern). The L2 block needs the L1 helpers (_backup_newest)."""
    import importlib
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "app", "templates", "linux_agent.sh")
    src = open(path).read()
    ns = {"__name__": "agent_backup_l2"}
    for mod in ("os", "json", "time", "subprocess", "hashlib", "tempfile",
                "shutil", "uuid", "secrets", "threading"):
        ns[mod] = importlib.import_module(mod)
    ns["datetime"] = importlib.import_module("datetime").datetime
    ns["MASTER_RESULT_URL"] = "http://127.0.0.1:1/result"
    ns["MASTER_HEARTBEAT_URL"] = "http://127.0.0.1:1/heartbeat"
    ns["AGENT_TOKEN"] = "tok"
    ns["AGENT_SECRET"] = "sec"
    ns["NODE_ID"] = "NODE-AGENT-L2"
    start = src.index("# --- Backup Manager Level 1")
    end = src.index("def _telephony_active_calls():")
    exec(compile(ast.parse(src[start:end]), path, "exec"), ns)
    start2 = src.index("# --- Backup Manager Level 2")
    end2 = src.index("# --- SSL Manager (Phase A) helpers ---")
    exec(compile(ast.parse(src[start2:end2]), path, "exec"), ns)
    return ns


def _agent_job(ns, source_dir, job_id=11, policy_overrides=None):
    policy = {"engine": "restic", "repo_path": "",
              "schedule_hours": 24, "window_start": "00:00",
              "window_end": "23:59", "keep_last": 7, "keep_daily": 7,
              "keep_weekly": 4, "keep_monthly": 6, "upload_kbps": 0,
              "download_kbps": 0, "append_only": 0,
              "restore_test_hours": 168, "restore_test_enabled": 1,
              "max_restore_bytes": 10737418240, "max_backup_bytes": 0,
              "canary_rel_path": ""}
    if policy_overrides:
        policy.update(policy_overrides)
    return {"job_id": job_id, "name": "agent dump",
            "target_path": source_dir, "policy": policy}


def test_linux_agent():
    ns = _load_agent_l2_functions()
    engines = ns["_backup_l2_detect_engines"]()
    check("F agent: restic and borg are detected on this VM",
          engines.get("restic") is True and engines.get("borg") is True,
          str(engines))
    _l2_src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "app", "templates", "linux_agent.sh")).read()
    _l2_block = _l2_src[_l2_src.index("# --- Backup Manager Level 2"):
                        _l2_src.index("# --- SSL Manager (Phase A) helpers ---")]
    check("F agent: borg uses BORG_REPO + BORG_PASSCOMMAND, never --repo / BORG_PASSPHRASE_FILE",
          '"--repo"' not in _l2_block and '"BORG_PASSPHRASE_FILE"' not in _l2_block
          and "BORG_REPO" in _l2_block and "BORG_PASSCOMMAND" in _l2_block)
    check("F agent: auto resolves to restic when present",
          ns["_backup_l2_resolve_engine"]("auto", {"restic": True, "borg": True}) == "restic")
    check("F agent: auto falls back to borg, then native",
          ns["_backup_l2_resolve_engine"]("auto", {"restic": False, "borg": True}) == "borg"
          and ns["_backup_l2_resolve_engine"]("auto", {"restic": False, "borg": False}) == "native")
    check("F agent: a requested engine that is missing resolves to nothing (never a silent downgrade)",
          ns["_backup_l2_resolve_engine"]("restic", {"restic": False, "borg": True}) is None)
    check("F agent: the off-peak window handles midnight wrap",
          ns["_backup_l2_in_window"]({"window_start": "22:00", "window_end": "04:00"},
                                     now=datetime.datetime(2026, 11, 18, 23, 30)) is True
          and ns["_backup_l2_in_window"]({"window_start": "22:00", "window_end": "04:00"},
                                         now=datetime.datetime(2026, 11, 18, 12, 0)) is False)
    check("F agent: a run is due when the last run is older than the schedule",
          ns["_backup_l2_is_due"]({"last_run_at": time.time() - 25 * 3600},
                                  {"schedule_hours": 24, "window_start": "00:00", "window_end": "23:59"}) is True
          and ns["_backup_l2_is_due"]({"last_run_at": time.time() - 60},
                                      {"schedule_hours": 24, "window_start": "00:00", "window_end": "23:59"}) is False)

    tmp = tempfile.mkdtemp(prefix="sd-bk-l2-agent-")
    source = os.path.join(tmp, "source")
    os.makedirs(source)
    canary = os.path.join(source, "dump.sql.gz")
    with open(canary, "wb") as f:
        f.write(b"SELECT 1;\n" * 100)
    big = os.path.join(source, "data.bin")
    with open(big, "wb") as f:
        f.write(os.urandom(5000))
    expected_hash = hashlib.sha256(open(canary, "rb").read()).hexdigest()
    # Point the agent's state + password files at temp paths.
    ns["BACKUP_L2_STATE_PATH"] = os.path.join(tmp, "state.json")
    ns["BACKUP_L2_REPO_PASS_PATH"] = os.path.join(tmp, "repo.pass")
    ns["_BACKUP_L2_STATE"] = {}
    ns["_BACKUP_L2_OUTBOX"] = []

    rel, got_hash, size = ns["_backup_l2_pick_canary"](
        {"target_path": source}, {"canary_rel_path": ""})
    check("F agent: the canary pick finds the smallest file and its hash",
          rel == "dump.sql.gz" and got_hash == expected_hash, "%s %s" % (rel, got_hash))

    # --- restic, real end to end -------------------------------------
    repo = os.path.join(tmp, "repo-restic")
    job = _agent_job(ns, source, job_id=11,
                     policy_overrides={"repo_path": repo})
    report = ns["_backup_l2_backup_job"](job)
    check("F agent: a real restic backup completes (pass + snapshot id)",
          report is not None and report.get("status") == "pass"
          and report.get("snapshot_id"), str(report))
    snap = report.get("snapshot_id") if report else ""
    out = subprocess.run(["restic", "-r", repo, "--password-file",
                          os.path.join(tmp, "repo.pass"), "snapshots", "--json"],
                         capture_output=True, text=True, timeout=60)
    check("F agent: the snapshot really exists in the restic repo",
          out.returncode == 0 and snap in out.stdout, out.stderr[:200])
    test = ns["_backup_l2_restore_test"](job)
    check("F agent: a restore test passes on a good restic snapshot",
          test.get("status") == "pass", str(test))
    dest = os.path.join(tmp, "restored")
    status, result = ns["_backup_l2_restore"](
        job, {"snapshot_id": snap, "files": ["dump.sql.gz"],
              "destination": dest, "max_restore_bytes": 10737418240})
    restored_file = None
    for root, _dirs, names in os.walk(dest):
        if "dump.sql.gz" in names:
            restored_file = os.path.join(root, "dump.sql.gz")
    check("F agent: a wizard restore completes and the bytes match",
          status == "completed" and restored_file is not None
          and hashlib.sha256(open(restored_file, "rb").read()).hexdigest() == expected_hash,
          "%s %s" % (status, result))
    status, result = ns["_backup_l2_restore"](
        job, {"snapshot_id": snap, "files": [], "destination": source,
              "max_restore_bytes": 10737418240})
    check("F agent: a restore over the live source is refused",
          status == "refused", "%s %s" % (status, result))
    status, result = ns["_backup_l2_restore"](
        job, {"snapshot_id": snap, "files": [], "destination": "/etc",
              "max_restore_bytes": 10737418240})
    check("F agent: a restore to a system directory is refused",
          status == "refused", "%s %s" % (status, result))
    status, result = ns["_backup_l2_restore"](
        job, {"snapshot_id": snap, "files": [], "destination": os.path.join(tmp, "big"),
              "max_restore_bytes": 1})
    check("F agent: an oversize restore is refused before anything is written",
          status == "refused" and not os.path.exists(os.path.join(tmp, "big", "dump.sql.gz")),
          "%s %s" % (status, result))
    # Throttle flags are passed to the engine (captured, not run).
    captured = {"calls": []}
    real_cmd = ns["_backup_l2_restic_cmd"]
    def _fake_cmd(policy, args, timeout):
        captured["calls"].append(list(args))
        return (0, '{"snapshot_id": "x", "summary": {}}', "")
    ns["_backup_l2_restic_cmd"] = _fake_cmd
    job_throttled = _agent_job(ns, source, job_id=12,
                               policy_overrides={"repo_path": repo, "upload_kbps": 512,
                                                 "download_kbps": 256})
    ns["_backup_l2_backup_job"](job_throttled)
    ns["_backup_l2_restic_cmd"] = real_cmd
    backup_args = []
    for _call in captured["calls"]:
        if "backup" in _call:
            backup_args = _call
    check("F agent: the throttle is passed to restic as --limit-upload/--limit-download",
          "--limit-upload" in backup_args and "512" in backup_args
          and "--limit-download" in backup_args and "256" in backup_args, str(backup_args))

    # --- borg, real end to end, append-only ---------------------------
    repo_borg = os.path.join(tmp, "repo-borg")
    job_borg = _agent_job(ns, source, job_id=13,
                          policy_overrides={"engine": "borg", "repo_path": repo_borg,
                                            "append_only": 1})
    report_b = ns["_backup_l2_backup_job"](job_borg)
    check("F agent: a real borg backup completes with append-only enforced",
          report_b is not None and report_b.get("status") == "pass"
          and report_b.get("append_only_enforced") is True, str(report_b))
    test_b = ns["_backup_l2_restore_test"](job_borg)
    check("F agent: a restore test passes on a good borg snapshot",
          test_b.get("status") == "pass", str(test_b))
    dest_b = os.path.join(tmp, "restored-borg")
    status, result = ns["_backup_l2_restore"](
        job_borg, {"snapshot_id": report_b.get("snapshot_id"), "files": ["dump.sql.gz"],
                   "destination": dest_b, "max_restore_bytes": 10737418240})
    check("F agent: a borg wizard restore completes",
          status == "completed", "%s %s" % (status, result))

    # --- restic append-only honesty ------------------------------------
    job_ra = _agent_job(ns, source, job_id=14,
                        policy_overrides={"repo_path": os.path.join(tmp, "repo-restic2"),
                                          "append_only": 1})
    report_ra = ns["_backup_l2_backup_job"](job_ra)
    check("F agent: restic + append-only records enforced=False with the reason (not faked)",
          report_ra is not None and report_ra.get("status") == "pass"
          and report_ra.get("append_only_enforced") is False
          and "restic" in (report_ra.get("append_only_note") or ""), str(report_ra))

    # --- native fallback -------------------------------------------------
    repo_native = os.path.join(tmp, "repo-native")
    job_nat = _agent_job(ns, source, job_id=15,
                         policy_overrides={"engine": "native", "repo_path": repo_native})
    report_n = ns["_backup_l2_backup_job"](job_nat)
    check("F agent: a native backup completes with a manifest",
          report_n is not None and report_n.get("status") == "pass"
          and os.path.exists(os.path.join(repo_native, "manifest.json")), str(report_n))
    test_n = ns["_backup_l2_restore_test"](job_nat)
    check("F agent: a restore test passes on a native snapshot",
          test_n.get("status") == "pass", str(test_n))

    # --- corrupted repo: the restore test must FAIL ---------------------
    repo_bad = os.path.join(tmp, "repo-bad")
    job_bad = _agent_job(ns, source, job_id=16,
                         policy_overrides={"repo_path": repo_bad})
    report_bad = ns["_backup_l2_backup_job"](job_bad)
    assert report_bad and report_bad.get("status") == "pass", str(report_bad)
    data_dir = os.path.join(repo_bad, "data")
    corrupted = 0
    for root, _dirs, names in os.walk(data_dir):
        for name in names:
            path = os.path.join(root, name)
            with open(path, "wb") as f:
                f.write(b"corrupted" * 64)
            corrupted += 1
    check("F agent: test setup corrupted the pack files in the repo",
          corrupted >= 1, "corrupted=%d" % corrupted)
    test_bad = ns["_backup_l2_restore_test"](job_bad)
    check("F agent: a restore test FAILS on a corrupted snapshot",
          test_bad.get("status") == "fail", str(test_bad))
    # And the failure reaches the Master as an incident.
    bad_job_id = _make_job("NODE-L2-F", name="corrupt dump")
    _seed_online_node("NODE-L2-F")
    l2.process_agent_backup_l2("NODE-L2-F", "node-l2-f", {
        "restore_tests": [{"job_id": bad_job_id, "report_id": "bad-test-1",
                           "run_at": time.time(), "status": "fail",
                           "snapshot_id": report_bad.get("snapshot_id"),
                           "canary_rel_path": "dump.sql.gz",
                           "expected_hash": expected_hash,
                           "actual_hash": "deadbeef",
                           "error": test_bad.get("error") or "restore failed"}]})
    conn = _db_conn()
    bad_incident = conn.execute(
        "SELECT COUNT(*) FROM incident_logs WHERE node_id='NODE-L2-F'"
        " AND incident_type='BACKUP_L2_RESTORE_TEST_FAILED'").fetchone()[0]
    conn.close()
    check("F agent: a failed restore test alerts through the Phase 4 engine",
          bad_incident == 1, "bad_incident=%d" % bad_incident)


# ---------------------------------------------------------------- G. Windows
def test_windows_template():
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "app", "templates", "windows_agent.ps1")
    src = open(path).read()
    start = src.index("# --- Backup Manager Level 2")
    block = src[start:]
    checks = [
        ("Get-BackupL2Engines", "engine detection"),
        ("Get-BackupL2ResolvedEngine", "engine resolution (auto / requested / missing)"),
        ("Get-BackupL2RepoPasswordPath", "node-local repo password"),
        ("Test-BackupL2InWindow", "off-peak window"),
        ("Test-BackupL2IsDue", "due check"),
        ("Get-BackupL2Canary", "canary pick"),
        ("Invoke-BackupL2Tick", "scheduled tick"),
        ("Get-BackupL2Collect", "heartbeat payload"),
        ("Confirm-BackupL2Ack", "outbox acknowledgement"),
        ("Start-Job", "background jobs (heartbeat never blocks)"),
        ("BelowNormal", "low-priority engine process"),
        ("sd-restore-test-", "restore tests use a fresh temp dir"),
        ("c:\\windows", "system-directory refusal"),
        ("max_restore_bytes", "restore size cap"),
        ("--append-only", "borg append-only"),
        ("--upload-ratelimit", "borg throttle"),
        ("--limit-upload", "restic throttle"),
        ("BORG_PASSCOMMAND", "borg passphrase via passcommand (borg 1.2 has no BORG_PASSPHRASE_FILE)"),
        ("BORG_REPO", "borg repository via BORG_REPO (borg 1.2 has no --repo global option)"),
        ("backup_restore", "restore command handler"),
    ]
    for token, label in checks:
        check("G Windows: %s is present" % label, token in block, token)
    check("G Windows: the L2 block sits outside the L1 extraction range",
          src.index("# --- Backup Manager Level 2") > src.index("# --- SSL Manager (Phase A) helpers ---"))
    check("G Windows: no borg --repo / BORG_PASSPHRASE_FILE (both are borg 1.4+ only)",
          "'--repo'" not in block and "BORG_PASSPHRASE_FILE" not in block)
    check("G Windows: braces / parens / brackets balance",
          block.count("{") == block.count("}")
          and block.count("(") == block.count(")")
          and block.count("[") == block.count("]"),
          "braces %d/%d parens %d/%d brackets %d/%d" % (
              block.count("{"), block.count("}"), block.count("("),
              block.count(")"), block.count("["), block.count("]")))


# ---------------------------------------------------------------- H. scorecard
def test_scorecard_l2():
    def _status(name, status, **extra):
        d = {"job_id": 1, "name": name, "target_path": "/var/backups/a",
             "media": "disk", "status": status, "offsite": False,
             "size_anomaly": "", "fail_24h": False,
             "last_observed_at": "2026-11-18 10:00:00"}
        d.update(extra)
        return d

    card = bm.compute_scorecard(
        [_status("db", "ok", l2_failed_24h=True,
                 l2_failure_reason="a restore test failed")], {})
    zero = [line for line in card["lines"] if line["rule"] == "0 errors"][0]
    check("H scorecard: a failed restore test in 24 h counts against 0 errors",
          zero["state"] == "not_met" and "restore test" in zero["detail"],
          str(zero))
    card = bm.compute_scorecard(
        [_status("db", "ok", append_only_enforced=True)],
        {"copies_declared": 3, "offline_immutable": 0, "offline_method": ""})
    offline = [line for line in card["lines"] if line["rule"] == "1 offline / immutable"][0]
    check("H scorecard: borg append-only upgrades the line to engine-enforced",
          offline["state"] == "met" and offline["source"] == "enforced by engine"
          and offline["observed"] is True, str(offline))
    card = bm.compute_scorecard([_status("db", "ok")], {})
    offline = [line for line in card["lines"] if line["rule"] == "1 offline / immutable"][0]
    check("H scorecard: without enforcement the line stays declared-only",
          offline["source"] == "declared" and offline["observed"] is False,
          str(offline))


# ---------------------------------------------------------------- I. heartbeat
def test_heartbeat_integration():
    client = TestClient(_main.app, raise_server_exceptions=False)
    token = _login(client)
    r = client.get("/api/v1/installers/token", headers=_auth(token))
    fleet_token = r.json()["token"]
    assert fleet_token, r.text
    _seed_online_node("NODE-L2-HB")
    job_id = _make_job("NODE-L2-HB", name="hb dump")
    l2.upsert_policy(job_id, _base_policy(), updated_by="test")

    def _hb(node_id, l2_payload=None, version=0):
        body = {"node_id": node_id, "hostname": node_id.lower(),
                "os_type": "Linux", "cpu_usage": 1, "ram_usage": 2,
                "disk_usage": 3, "agent_token": fleet_token,
                "backup_jobs_version": version}
        if l2_payload is not None:
            body["backup_l2"] = l2_payload
        return client.post("/api/v1/agent/heartbeat", json=body)

    r = _hb("NODE-L2-HB")
    check("I heartbeat: a heartbeat is accepted and carries the job list with its policy",
          r.status_code == 200 and isinstance(r.json().get("backup_jobs"), dict)
          and r.json()["backup_jobs"]["jobs"][0].get("policy") is not None
          and r.json()["backup_jobs"]["jobs"][0]["policy"]["engine"] == "restic",
          r.text[:300])
    version = r.json()["backup_jobs"]["version"]
    r = _hb("NODE-L2-HB", version=version)
    check("I heartbeat: with a matching version the job list is not re-sent",
          r.status_code == 200 and "backup_jobs" not in r.json(), r.text[:200])
    now = time.time()
    r = _hb("NODE-L2-HB", {"runs": [{"job_id": job_id, "report_id": "hb-1",
                                     "started_at": now - 60, "finished_at": now,
                                     "snapshot_at": now, "status": "pass",
                                     "engine": "restic", "engine_requested": "restic",
                                     "snapshot_id": "snap-hb-1", "size_bytes": 100,
                                     "error": ""}]}, version=version)
    check("I heartbeat: a backup_l2 run payload is accepted and stored",
          r.status_code == 200 and l2.last_run(job_id) is not None
          and l2.last_run(job_id)["snapshot_id"] == "snap-hb-1", r.text[:200])
    r = _hb("NODE-L2-HB", {"runs": [{"job_id": 999999, "report_id": "hb-x",
                                     "started_at": now, "finished_at": now,
                                     "status": "pass", "engine": "restic",
                                     "snapshot_id": "snap-x"}]}, version=version)
    check("I heartbeat: an L2 report for an unknown job is ignored",
          r.status_code == 200 and len(l2.list_runs(999999)) == 0, r.text[:200])
    r = _hb("NODE-L2-HB", version=version)
    check("I heartbeat: a heartbeat with no backup_l2 field still works",
          r.status_code == 200, r.text[:200])


# ---------------------------------------------------------------- K. monthly report
def test_monthly_report_l2():
    conn = _db_conn()
    conn.execute("INSERT INTO nodes (id, hostname) VALUES (?, ?)",
                 ("NODE-L2-R", "report-node"))
    conn.commit()
    conn.close()
    job_id = _make_job("NODE-L2-R")
    l2.upsert_policy(job_id, _base_policy(), updated_by="test")
    l2.record_restore_test(job_id, {
        "report_id": "rpt-report-1",
        "run_at": datetime.datetime.now().isoformat(), "status": "fail",
        "snapshot_id": "snap-1",
        "canary_rel_path": "dump.sql.gz", "expected_hash": "abc",
        "actual_hash": "deadbeef", "error": "hash mismatch",
        "duration_seconds": 1.2})
    client = TestClient(_main.app, raise_server_exceptions=False)
    token = _login(client)
    month = datetime.datetime.now().strftime("%Y-%m")
    r = client.get("/api/v1/reports/monthly?month=%s" % month, headers=_auth(token))
    check("K report: the fleet report counts servers with a failed restore test",
          r.status_code == 200
          and r.json()["backup"]["nodes_with_failed_restore_test"] >= 1,
          r.text[:300])
    r = client.get("/api/v1/reports/monthly/node?month=%s&node_id=NODE-L2-R" % month,
                   headers=_auth(token))
    body = r.json() if r.status_code == 200 else {}
    _l2 = (body.get("backup", {}).get("node_l2") or [])
    check("K report: the node report carries the last restore test for the job",
          r.status_code == 200 and len(_l2) == 1
          and _l2[0]["last_restore_test"]["status"] == "fail",
          r.text[:300])
    r = client.get("/api/v1/reports/monthly/node/print?month=%s&node_id=NODE-L2-R" % month,
                   headers=_auth(token))
    check("K report: the printed node report names the failed restore test",
          r.status_code == 200 and "Last restore test: fail" in r.text,
          r.text[:300])


def main():
    test_policy_validation()
    test_restore_validation()
    test_policy_crud_and_sync()
    test_agent_ingestion()
    test_api()
    test_linux_agent()
    test_windows_template()
    test_scorecard_l2()
    test_heartbeat_integration()
    test_monthly_report_l2()
    print("\n%d passed, %d failed" % (len(PASSED), len(FAILED)))
    if FAILED:
        print("FAILED:")
        for name in FAILED:
            print(" - %s" % name)
    shutil.rmtree(_TEMP_DIR, ignore_errors=True)
    sys.exit(1 if FAILED else 0)


if __name__ == "__main__":
    main()
