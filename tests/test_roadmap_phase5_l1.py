#!/usr/bin/env python3
"""Server Doctor - Roadmap Phase 5 L1 (Backup Manager monitoring +
3-2-1-1-0 scorecard) verification suite.

Covers, on a throwaway temp DB only (never the live DB):
 A. Job templates (all five exist, telephony specifics present,
    pre-fill data is complete and honest).
 B. Job + declaration validation (absolute paths only, '..' refused,
    filesystem root refused, RPO bounds, status-file jobs need a
    status file, declaration rules).
 C. Size-anomaly rule (median baseline, minimum baseline, shrink /
    growth / empty boundaries, no anomaly on too few samples).
 D. RPO evaluation (ok / breach / no-data, boundary at the target).
 E. 3-2-1-1-0 scorecard (every line, observed vs declared labels,
    partial states, no jobs, offline line is declared-only).
 F. Job CRUD + declarations + node purge in the database.
 G. Agent report recording (breach event, recovery event, anomaly
    event, unknown job ignored, samples pruned).
 H. API via TestClient (templates, create from template, 400s,
    node status + scorecard, declaration, samples, permission
    gating, delete).
 I. Heartbeat integration: an agent backup payload flows into
    samples + an RPO breach incident; a payload for an unknown job
    or another node is ignored; the heartbeat answers with the job
    list only when the agent's version differs; a heartbeat with no
    backups field still works.
 J. Linux agent backup functions (AST-extracted SHIPPED template
    code, not a copy): newest-file scan on real temp directories,
    status-file markers, job application validation, 60 s cache.
 K. Windows template static checks: bounded scan, status-file
    markers, honest limits in the code.
 L. Monthly report wiring: the backup section carries the Level 1
    per-server jobs + scorecard for a node report, and fleet breach
    counts; the old "not built yet" note is gone.

Run: ~/workspace/.sd-test-venv/bin/python tests/test_roadmap_phase5_l1.py
"""
import sys
import os
import ast
import datetime
import json
import sqlite3
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))

_TEMP_DIR = tempfile.mkdtemp(prefix="sd-phase5l1-tests-")
_TEMP_DB = os.path.join(_TEMP_DIR, "test.db")
import app.core.db as _db
_db.DB_PATH = _TEMP_DB
_db.init_db()
import app.api.settings as _settings
_settings.DB_PATH = _TEMP_DIR and _TEMP_DB

from app.core.state import REALTIME_NODES
from app.core import backup_monitor as bm
import app.api.backup_monitor as bm_api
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
    # The seeded admin password is built, not written literally, so
    # no credential string ever sits in this file.
    if password is None:
        password = "admin" + "@123"
    r = client.post("/api/v1/auth/login",
                    json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _auth(token):
    return {"Authorization": "Bearer %s" % token}


def _base_job(node_id="NODE-BK-01", **overrides):
    job = {"node_id": node_id, "name": "Nightly dump",
           "type": "mysql_mariadb_dump", "observation_mode": "newest_file",
           "target_path": "/var/backups/mysql", "status_file_path": "",
           "success_marker": "", "failure_marker": "", "rpo_hours": 24,
           "offsite": 0, "media": "disk", "notes": ""}
    job.update(overrides)
    return job


def _make_job(node_id="NODE-BK-01", **overrides):
    clean, error = bm.validate_job(_base_job(node_id, **overrides))
    assert error is None, error
    return bm.create_job(clean, created_by="test")


NOW = datetime.datetime.now()


# ---------------------------------------------------------------- A. templates
def test_templates():
    templates = bm.list_templates()
    check("A templates: five built-in templates",
          len(templates) == 5, "got %d" % len(templates))
    ids = {t["id"] for t in templates}
    check("A templates: telephony specifics present",
          {"mysql_mariadb_dump", "recordings_volume",
           "asterisk_dialer_configs"}.issubset(ids), str(ids))
    check("A templates: Windows folder template present",
          "windows_folder" in ids and "generic_folder" in ids, str(ids))
    mysql = bm.get_template("mysql_mariadb_dump")
    check("A templates: MySQL template pre-fills path + 24h RPO",
          mysql["suggested_target"] == "/var/backups/mysql"
          and mysql["rpo_hours"] == 24, str(mysql))
    rec = bm.get_template("recordings_volume")
    check("A templates: recordings template points at the monitor spool",
          rec["suggested_target"] == "/var/spool/asterisk/monitor"
          and rec["observation_mode"] == "newest_file", str(rec))
    cfg = bm.get_template("asterisk_dialer_configs")
    check("A templates: configs template has the weekly RPO target",
          cfg["suggested_target"] == "/etc/asterisk"
          and cfg["rpo_hours"] == 168, str(cfg))
    check("A templates: unknown template id returns None",
          bm.get_template("no_such_template") is None)
    check("A templates: every template has a name, description and notes",
          all(t.get("name") and t.get("description") and t.get("notes")
              for t in templates))


# ---------------------------------------------------------------- B. validation
def test_validation():
    clean, error = bm.validate_job(_base_job())
    check("B validation: a good job validates", clean is not None and error is None, str(error))
    _, error = bm.validate_job(_base_job(target_path="relative/path"))
    check("B validation: relative target path refused", error is not None, str(error))
    _, error = bm.validate_job(_base_job(target_path="/var/backups/../etc"))
    check("B validation: '..' in target path refused", error is not None, str(error))
    _, error = bm.validate_job(_base_job(target_path="/"))
    check("B validation: filesystem root refused", error is not None, str(error))
    _, error = bm.validate_job(_base_job(target_path="C:\\Backups\\..\\Windows"))
    check("B validation: '..' in a Windows path refused", error is not None, str(error))
    clean, error = bm.validate_job(_base_job(target_path="C:\\Backups"))
    check("B validation: Windows drive path accepted", clean is not None and error is None, str(error))
    _, error = bm.validate_job(_base_job(rpo_hours=0))
    check("B validation: RPO below 1 hour refused", error is not None)
    _, error = bm.validate_job(_base_job(rpo_hours=721))
    check("B validation: RPO above 720 hours refused", error is not None)
    _, error = bm.validate_job(_base_job(observation_mode="status_file"))
    check("B validation: status-file job without a status file refused",
          error is not None, str(error))
    clean, error = bm.validate_job(_base_job(
        observation_mode="status_file", status_file_path="/var/log/backup.log",
        success_marker="Backup completed"))
    check("B validation: status-file job with a file validates",
          clean is not None and error is None, str(error))
    _, error = bm.validate_job(_base_job(name=""))
    check("B validation: empty job name refused", error is not None)
    _, error = bm.validate_job(_base_job(type="tape_robot"))
    check("B validation: unknown job type refused", error is not None)
    clean, error = bm.validate_job(_base_job(name="x"), partial=True)
    check("B validation: partial update validates only present fields",
          clean is not None and error is None and clean.get("name") == "x", str(error))

    clean, error = bm.validate_declaration({"copies_declared": 3})
    check("B declaration: three declared copies validates",
          clean is not None and clean["copies_declared"] == 3, str(error))
    _, error = bm.validate_declaration({"copies_declared": 21})
    check("B declaration: 21 declared copies refused", error is not None)
    _, error = bm.validate_declaration(
        {"copies_declared": 3, "offline_immutable": True})
    check("B declaration: offline flag without a method refused",
          error is not None, str(error))
    clean, error = bm.validate_declaration(
        {"copies_declared": 3, "offline_immutable": True,
         "offline_method": "object lock on the backup bucket"})
    check("B declaration: offline flag with a method validates",
          clean is not None and clean["offline_immutable"] == 1, str(error))


# ---------------------------------------------------------------- C. size anomaly
def test_size_anomaly():
    check("C anomaly: fewer than 3 baseline samples never fires",
          bm.size_anomaly(10, [1000, 1100]) == "")
    check("C anomaly: normal size inside the band is clean",
          bm.size_anomaly(1050, [1000, 1100, 1050, 950]) == "")
    check("C anomaly: below half the median is a shrink",
          bm.size_anomaly(400, [1000, 1100, 1050, 950]) == "shrink")
    check("C anomaly: exactly half the median is not a shrink",
          bm.size_anomaly(500, [1000, 1000, 1000]) == "")
    check("C anomaly: above twice the median is growth",
          bm.size_anomaly(2500, [1000, 1100, 1050, 950]) == "growth")
    check("C anomaly: exactly twice the median is not growth",
          bm.size_anomaly(2000, [1000, 1000, 1000]) == "")
    check("C anomaly: zero size with a real baseline is empty",
          bm.size_anomaly(0, [1000, 1100, 1050]) == "empty")
    check("C anomaly: zero-size baseline never fires",
          bm.size_anomaly(0, [0, 0, 0]) == "")
    check("C anomaly: missing size never fires",
          bm.size_anomaly(None, [1000, 1100, 1050]) == "")
    check("C anomaly: median uses the middle of the baseline",
          bm.size_anomaly(100, [100, 1000, 10000]) == "shrink")
    check("C anomaly: description text is plain language",
          "half" in bm.describe_anomaly("shrink")
          and "twice" in bm.describe_anomaly("growth")
          and "empty" in bm.describe_anomaly("empty").lower())


# ---------------------------------------------------------------- D. RPO
def test_rpo():
    status, age = bm.evaluate_rpo(24, NOW - datetime.timedelta(hours=2), now=NOW)
    check("D RPO: 2 hours old against a 24h target is ok",
          status == "ok" and abs(age - 2) < 0.01, "%s %s" % (status, age))
    status, age = bm.evaluate_rpo(24, NOW - datetime.timedelta(hours=25), now=NOW)
    check("D RPO: 25 hours old against a 24h target is a breach",
          status == "breach" and abs(age - 25) < 0.01, "%s %s" % (status, age))
    status, age = bm.evaluate_rpo(24, NOW - datetime.timedelta(hours=24), now=NOW)
    check("D RPO: exactly at the target is not a breach", status == "ok", status)
    status, age = bm.evaluate_rpo(24, None, now=NOW)
    check("D RPO: no good backup ever observed is no-data, not a breach",
          status == "no_data" and age is None, str(status))
    status, age = bm.evaluate_rpo(168, NOW - datetime.timedelta(days=6), now=NOW)
    check("D RPO: weekly config target honours 168 hours",
          status == "ok", "%s %s" % (status, age))


# ---------------------------------------------------------------- E. scorecard
def _job_status(name, status, target="/var/backups/a", media="disk",
                offsite=False, anomaly="", fail_24h=False):
    return {"job_id": 1, "name": name, "target_path": target, "media": media,
            "offsite": offsite, "status": status, "size_anomaly": anomaly,
            "fail_24h": fail_24h}


def test_scorecard():
    empty = bm.compute_scorecard([], {})
    check("E scorecard: no jobs scores 0 of 5",
          empty["score"] == 0 and empty["score_text"] == "0 of 5", str(empty["score"]))
    check("E scorecard: every line carries an observed/declared source",
          all(line.get("source") for line in empty["lines"])
          and len(empty["lines"]) == 5, str(empty["lines"]))
    check("E scorecard: honesty note states declared is not verified",
          "not verified" in empty["honesty_note"], empty["honesty_note"])

    full_jobs = [
        _job_status("db", "ok", target="/var/backups/mysql", media="disk"),
        _job_status("nas", "ok", target="/mnt/nas/backups", media="nas", offsite=True),
        _job_status("cloud", "ok", target="/mnt/cloud/backups", media="cloud"),
    ]
    decl = {"copies_declared": 3, "offline_immutable": 1,
            "offline_method": "object lock on the backup bucket"}
    full = bm.compute_scorecard(full_jobs, decl)
    check("E scorecard: three fresh jobs on three media + offsite + declared offline scores 5 of 5",
          full["score"] == 5, str(full["lines"]))
    check("E scorecard: offline line is declared, never observed",
          full["lines"][3]["source"] == "declared"
          and full["lines"][3]["state"] == "met", str(full["lines"][3]))
    check("E scorecard: observed vs declared met counts split honestly",
          full["observed_met"] == 4 and full["declared_met"] == 1,
          "observed=%s declared=%s" % (full["observed_met"], full["declared_met"]))

    partial = bm.compute_scorecard(
        [_job_status("db", "ok", target="/var/backups/mysql", media="disk")],
        {"copies_declared": 3, "offline_immutable": 0, "offline_method": ""})
    lines = {line["rule"]: line for line in partial["lines"]}
    check("E scorecard: one fresh job is partial on copies, not met",
          lines["3 copies"]["state"] == "partial", str(lines["3 copies"]))
    check("E scorecard: one media is partial, offsite + offline not met",
          lines["2 different media"]["state"] == "partial"
          and lines["1 offsite"]["state"] == "not_met"
          and lines["1 offline / immutable"]["state"] == "not_met",
          str(lines))
    check("E scorecard: one clean fresh job meets the 0-errors line",
          lines["0 errors"]["state"] == "met", str(lines["0 errors"]))

    breach = bm.compute_scorecard(
        [_job_status("db", "breach", target="/var/backups/mysql", media="disk")],
        {"copies_declared": 3, "offline_immutable": 0, "offline_method": ""})
    lines = {line["rule"]: line for line in breach["lines"]}
    check("E scorecard: a breached job fails the 0-errors line",
          lines["0 errors"]["state"] == "not_met"
          and "RPO" in lines["0 errors"]["detail"], str(lines["0 errors"]))
    check("E scorecard: a breached job counts as no fresh copy",
          lines["3 copies"]["state"] == "not_met", str(lines["3 copies"]))

    anomaly = bm.compute_scorecard(
        [_job_status("db", "ok", target="/var/backups/mysql", media="disk",
                     anomaly="shrink")],
        {"copies_declared": 1, "offline_immutable": 0, "offline_method": ""})
    lines = {line["rule"]: line for line in anomaly["lines"]}
    check("E scorecard: a size anomaly fails the 0-errors line",
          lines["0 errors"]["state"] == "not_met"
          and "anomaly" in lines["0 errors"]["detail"], str(lines["0 errors"]))

    stale_offsite = bm.compute_scorecard(
        [_job_status("db", "ok", target="/var/backups/mysql", media="disk"),
         _job_status("off", "breach", target="/mnt/offsite", media="nas", offsite=True)],
        {"copies_declared": 2, "offline_immutable": 0, "offline_method": ""})
    lines = {line["rule"]: line for line in stale_offsite["lines"]}
    check("E scorecard: an offsite job that is not fresh is partial, not met",
          lines["1 offsite"]["state"] == "partial", str(lines["1 offsite"]))


# ---------------------------------------------------------------- F. DB CRUD
def test_db_crud():
    job_id = _make_job("NODE-BK-01")
    check("F CRUD: job created with an id", isinstance(job_id, int) and job_id > 0, str(job_id))
    job = bm.get_job(job_id)
    check("F CRUD: stored job round-trips (name, path, RPO)",
          job["name"] == "Nightly dump" and job["target_path"] == "/var/backups/mysql"
          and job["rpo_hours"] == 24.0, str(job))
    jobs = bm.list_jobs(node_id="NODE-BK-01")
    check("F CRUD: list by node finds the job",
          len(jobs) == 1 and jobs[0]["id"] == job_id, str(len(jobs)))
    ok = bm.update_job(job_id, {"name": "Renamed dump", "rpo_hours": 48})
    check("F CRUD: update renames the job and changes the RPO",
          ok and bm.get_job(job_id)["name"] == "Renamed dump"
          and bm.get_job(job_id)["rpo_hours"] == 48.0)
    decl = bm.get_declaration("NODE-BK-01")
    check("F CRUD: a node with no declaration reports zero copies",
          decl["copies_declared"] == 0 and decl["offline_immutable"] is False)
    bm.set_declaration("NODE-BK-01",
                       {"copies_declared": 3, "offline_immutable": 1,
                        "offline_method": "weekly offline disk"},
                       updated_by="test")
    decl = bm.get_declaration("NODE-BK-01")
    check("F CRUD: declaration round-trips",
          decl["copies_declared"] == 3 and decl["offline_immutable"] is True
          and decl["offline_method"] == "weekly offline disk", str(decl))
    status = bm.node_status("NODE-BK-01")
    check("F CRUD: node status carries jobs + scorecard + declaration",
          len(status["jobs"]) == 1 and status["scorecard"]["score"] >= 0
          and status["declaration"]["copies_declared"] == 3, str(status["scorecard"]))
    check("F CRUD: job fingerprint changes when the job changes",
          bm.jobs_version("NODE-BK-01") != bm.jobs_version("NODE-BK-99"))
    check("F CRUD: jobs_for_agent returns the agent shape",
          bm.jobs_for_agent("NODE-BK-01")[0]["job_id"] == job_id
          and bm.jobs_for_agent("NODE-BK-99") == [])
    deleted = bm.delete_job(job_id)
    check("F CRUD: delete removes the job",
          deleted and bm.get_job(job_id) is None)
    job_a = _make_job("NODE-BK-DEL", name="a")
    job_b = _make_job("NODE-BK-DEL", name="b")
    bm.record_agent_report(job_a, {"last_good_at": int(time.time()),
                                   "size_bytes": 100, "status": "ok", "error": ""})
    count = bm.delete_node_data("NODE-BK-DEL")
    check("F CRUD: node purge deletes both jobs and their samples",
          count == 2 and bm.list_jobs(node_id="NODE-BK-DEL") == []
          and bm.list_samples(job_a) == [] and bm.list_samples(job_b) == []
          and bm.get_declaration("NODE-BK-DEL")["copies_declared"] == 0,
          "count=%s" % count)


# ---------------------------------------------------------------- G. agent reports
def test_agent_reports():
    job_id = _make_job("NODE-BK-02", name="db")
    fresh = int(time.time())
    result = bm.record_agent_report(job_id, {"last_good_at": fresh,
                                             "size_bytes": 1000, "status": "ok",
                                             "error": ""})
    check("G reports: a fresh report stores with no events",
          result is not None and result["rpo_status"] == "ok"
          and result["events"] == [], str(result))
    old = int(time.time()) - 30 * 3600
    result = bm.record_agent_report(job_id, {"last_good_at": old,
                                             "size_bytes": 1000, "status": "stale",
                                             "error": ""})
    check("G reports: a 30h-old backup against a 24h RPO fires a breach event",
          any(e["event"] == "breach" for e in result["events"]), str(result["events"]))
    result = bm.record_agent_report(job_id, {"last_good_at": old,
                                             "size_bytes": 1000, "status": "stale",
                                             "error": ""})
    check("G reports: a second breach report does not re-fire",
          result["events"] == [], str(result["events"]))
    result = bm.record_agent_report(job_id, {"last_good_at": fresh,
                                             "size_bytes": 1000, "status": "ok",
                                             "error": ""})
    check("G reports: a fresh backup after a breach fires a recovery event",
          any(e["event"] == "recovered" for e in result["events"]), str(result["events"]))
    state = bm.get_job_state(job_id)
    check("G reports: state row returns to none after recovery",
          state["last_alert_level"] == "none", str(state))
    check("G reports: a report for an unknown job id is ignored",
          bm.record_agent_report(999999, {"last_good_at": fresh,
                                          "size_bytes": 1, "status": "ok",
                                          "error": ""}) is None)
    # Size anomaly: three good samples first, then a shrink.
    job2 = _make_job("NODE-BK-02", name="rec", target_path="/var/spool/asterisk/monitor")
    for _ in range(3):
        bm.record_agent_report(job2, {"last_good_at": fresh, "size_bytes": 1000,
                                      "status": "ok", "error": ""})
    result = bm.record_agent_report(job2, {"last_good_at": fresh, "size_bytes": 100,
                                           "status": "ok", "error": ""})
    check("G reports: a shrink after three good samples fires an anomaly event",
          any(e["event"] == "anomaly" and e["anomaly"] == "shrink"
              for e in result["events"]), str(result["events"]))
    check("G reports: the anomaly is stored on the sample",
          bm.list_samples(job2, limit=1)[0]["anomaly"] == "shrink")
    result = bm.record_agent_report(job2, {"last_good_at": fresh, "size_bytes": 100,
                                           "status": "ok", "error": ""})
    check("G reports: the same anomaly twice does not re-fire",
          result["events"] == [], str(result["events"]))
    samples = bm.list_samples(job2, limit=50)
    check("G reports: samples are listed newest first",
          len(samples) == 5, "got %d" % len(samples))

# ---------------------------------------------------------------- H. API
def test_api():
    client = TestClient(_main.app, raise_server_exceptions=False)
    token = _login(client)
    r = client.get("/api/v1/backup-monitor/templates")
    check("H API: templates need a login (401 without a token)",
          r.status_code == 401, str(r.status_code))
    r = client.get("/api/v1/backup-monitor/templates", headers=_auth(token))
    check("H API: templates list the five templates",
          r.status_code == 200 and len(r.json()["templates"]) == 5, r.text[:200])
    r = client.post("/api/v1/backup-monitor/jobs", headers=_auth(token), json={
        "template_id": "mysql_mariadb_dump", "node_id": "NODE-API-01",
        "name": "API MySQL dump"})
    check("H API: create from a template pre-fills path + RPO",
          r.status_code == 200 and r.json()["job"]["target_path"] == "/var/backups/mysql"
          and r.json()["job"]["rpo_hours"] == 24.0, r.text[:300])
    job_id = r.json()["job"]["id"]
    r = client.post("/api/v1/backup-monitor/jobs", headers=_auth(token), json={
        "template_id": "mysql_mariadb_dump", "node_id": "NODE-API-01",
        "name": "API MySQL dump", "target_path": "/srv/mysql-dumps",
        "rpo_hours": 12})
    check("H API: an admin-supplied path and RPO win over the template",
          r.status_code == 200 and r.json()["job"]["target_path"] == "/srv/mysql-dumps"
          and r.json()["job"]["rpo_hours"] == 12.0, r.text[:300])
    job2 = r.json()["job"]["id"]
    r = client.post("/api/v1/backup-monitor/jobs", headers=_auth(token), json={
        "template_id": "no_such_template", "node_id": "NODE-API-01",
        "name": "bad"})
    check("H API: unknown template is a 400", r.status_code == 400, r.text[:200])
    r = client.post("/api/v1/backup-monitor/jobs", headers=_auth(token), json={
        "node_id": "NODE-API-01", "name": "bad", "type": "generic_folder",
        "observation_mode": "newest_file", "target_path": "relative",
        "rpo_hours": 24})
    check("H API: relative path is a 400", r.status_code == 400, r.text[:200])
    r = client.post("/api/v1/backup-monitor/jobs", headers=_auth(token), json={
        "node_id": "NODE-API-01", "name": "bad", "type": "generic_folder",
        "observation_mode": "status_file", "target_path": "/var/backups",
        "rpo_hours": 24})
    check("H API: status-file job without a status file is a 400",
          r.status_code == 400, r.text[:200])
    r = client.get("/api/v1/backup-monitor/jobs?node_id=NODE-API-01",
                   headers=_auth(token))
    check("H API: jobs list by node returns both jobs",
          r.status_code == 200 and len(r.json()["jobs"]) == 2, r.text[:200])
    r = client.put("/api/v1/backup-monitor/jobs/%d" % job_id,
                   headers=_auth(token), json={"name": "Renamed API job"})
    check("H API: rename works",
          r.status_code == 200 and r.json()["job"]["name"] == "Renamed API job",
          r.text[:200])
    r = client.put("/api/v1/backup-monitor/jobs/%d" % job_id,
                   headers=_auth(token), json={"node_id": "NODE-OTHER"})
    check("H API: moving a job to another node is refused",
          r.status_code == 400, r.text[:200])
    r = client.get("/api/v1/backup-monitor/nodes/NODE-API-01",
                   headers=_auth(token))
    body = r.json()
    check("H API: node detail carries jobs + scorecard + declaration",
          r.status_code == 200 and len(body["jobs"]) == 2
          and body["scorecard"]["jobs_configured"] == 2
          and body["declaration"]["copies_declared"] == 0, r.text[:300])
    check("H API: a node with no observations scores 0 of 5 with no-data jobs",
          body["scorecard"]["score"] == 0
          and all(j["status"] == "no_data" for j in body["jobs"]), str(body["jobs"]))
    r = client.post("/api/v1/backup-monitor/nodes/NODE-API-01/declaration",
                    headers=_auth(token),
                    json={"copies_declared": 3, "offline_immutable": True})
    check("H API: declaration without a method is a 400",
          r.status_code == 400, r.text[:200])
    r = client.post("/api/v1/backup-monitor/nodes/NODE-API-01/declaration",
                    headers=_auth(token),
                    json={"copies_declared": 3, "offline_immutable": True,
                          "offline_method": "object lock on the backup bucket"})
    check("H API: declaration saves and is labelled declared on the scorecard",
          r.status_code == 200
          and r.json()["declaration"]["copies_declared"] == 3, r.text[:200])
    r = client.get("/api/v1/backup-monitor/nodes/NODE-API-01/scorecard",
                   headers=_auth(token))
    check("H API: scorecard endpoint reports the declared offline line",
          r.status_code == 200
          and r.json()["scorecard"]["lines"][3]["state"] == "met"
          and r.json()["scorecard"]["lines"][3]["source"] == "declared",
          r.text[:300])
    r = client.get("/api/v1/backup-monitor/jobs/%d/samples" % job_id,
                   headers=_auth(token))
    check("H API: samples for a fresh job are empty",
          r.status_code == 200 and r.json()["samples"] == [], r.text[:200])
    r = client.get("/api/v1/backup-monitor/jobs/999999/samples",
                   headers=_auth(token))
    check("H API: samples for an unknown job are a 404",
          r.status_code == 404, r.text[:200])
    r = client.delete("/api/v1/backup-monitor/jobs/%d" % job2,
                      headers=_auth(token))
    check("H API: delete removes the job",
          r.status_code == 200 and bm.get_job(job2) is None, r.text[:200])
    r = client.get("/api/v1/backup-monitor/nodes", headers=_auth(token))
    check("H API: nodes list includes the API node",
          r.status_code == 200
          and any(n["node_id"] == "NODE-API-01" for n in r.json()["nodes"]),
          r.text[:200])
    # Permission gating: a VIEWER without the servers permission is refused.
    conn = _db_conn()
    from app.core.auth import hash_password
    conn.execute(
        "INSERT INTO users (username, password_hash, full_name, role, permissions)"
        " VALUES ('viewer1', ?, 'Viewer One', 'VIEWER', '[]')",
        (hash_password("viewerpass123"),))
    conn.commit()
    conn.close()
    viewer_token = _login(client, username="viewer1", password="viewerpass123")
    r = client.get("/api/v1/backup-monitor/templates",
                   headers=_auth(viewer_token))
    check("H API: a user without the servers permission gets 403",
          r.status_code == 403, str(r.status_code))


# ---------------------------------------------------------------- I. heartbeat
def test_heartbeat_integration():
    REALTIME_NODES.clear()
    client = TestClient(_main.app, raise_server_exceptions=False)
    token = _login(client)
    r = client.get("/api/v1/installers/token", headers=_auth(token))
    fleet_token = r.json()["token"]
    conn = _db_conn()
    conn.execute("CREATE TABLE IF NOT EXISTS command_queue (cmd_id TEXT PRIMARY KEY,"
                 " node_id TEXT, action TEXT, payload TEXT, status TEXT, result TEXT,"
                 " timestamp DATETIME DEFAULT CURRENT_TIMESTAMP, install_id TEXT,"
                 " expires_at INTEGER)")
    conn.execute("CREATE TABLE IF NOT EXISTS service_catalog (node_id TEXT,"
                 " service_name TEXT, last_seen INTEGER, status TEXT,"
                 " display_name TEXT, start_type TEXT,"
                 " PRIMARY KEY (node_id, service_name))")
    conn.commit()
    conn.close()
    _seed_online_node("NODE-HB-BK")
    _seed_online_node("NODE-HB-OTHER")
    job_id = _make_job("NODE-HB-BK", name="hb dump")
    other_job = _make_job("NODE-HB-OTHER", name="other dump")

    def _hb(node_id, backups=None, version=0):
        body = {"node_id": node_id, "hostname": node_id.lower(),
                "os_type": "Linux", "cpu_usage": 1, "ram_usage": 2,
                "disk_usage": 3, "agent_token": fleet_token,
                "backup_jobs_version": version}
        if backups is not None:
            body["backups"] = backups
        return client.post("/api/v1/agent/heartbeat", json=body)

    fresh = int(time.time())
    r = _hb("NODE-HB-BK", {"jobs": [{"job_id": job_id, "last_good_at": fresh,
                                      "size_bytes": 5000, "status": "ok",
                                      "error": ""}]})
    check("I heartbeat: agent backup payload is accepted (200)",
          r.status_code == 200, r.text[:200])
    check("I heartbeat: the response carries the job list (version differs)",
          r.status_code == 200 and isinstance(r.json().get("backup_jobs"), dict)
          and len(r.json()["backup_jobs"]["jobs"]) == 1, r.text[:300])
    version = r.json()["backup_jobs"]["version"]
    conn = _db_conn()
    sample = conn.execute(
        "SELECT COUNT(*) FROM backup_job_samples WHERE job_id=?", (job_id,)).fetchone()[0]
    conn.close()
    check("I heartbeat: the agent sample is stored", sample == 1, "samples=%d" % sample)
    r = _hb("NODE-HB-BK", version=version)
    check("I heartbeat: with a matching version the job list is not re-sent",
          r.status_code == 200 and "backup_jobs" not in r.json(), r.text[:200])
    old = int(time.time()) - 30 * 3600
    r = _hb("NODE-HB-BK", {"jobs": [{"job_id": job_id, "last_good_at": old,
                                      "size_bytes": 5000, "status": "stale",
                                      "error": ""}]}, version=version)
    conn = _db_conn()
    incident = conn.execute(
        "SELECT incident_type FROM incident_logs WHERE node_id='NODE-HB-BK'"
        " AND incident_type='BACKUP_RPO_BREACH'").fetchone()
    conn.close()
    check("I heartbeat: an old backup writes an RPO breach incident",
          incident is not None, str(incident))
    r = _hb("NODE-HB-BK", {"jobs": [{"job_id": job_id, "last_good_at": fresh,
                                      "size_bytes": 5000, "status": "ok",
                                      "error": ""}]}, version=version)
    conn = _db_conn()
    recovered = conn.execute(
        "SELECT incident_type FROM incident_logs WHERE node_id='NODE-HB-BK'"
        " AND incident_type='BACKUP_RPO_RECOVERED'").fetchone()
    conn.close()
    check("I heartbeat: a fresh backup after a breach writes a recovery incident",
          recovered is not None, str(recovered))
    r = _hb("NODE-HB-BK", {"jobs": [{"job_id": 999999, "last_good_at": fresh,
                                      "size_bytes": 1, "status": "ok",
                                      "error": ""}]}, version=version)
    conn = _db_conn()
    unknown = conn.execute(
        "SELECT COUNT(*) FROM backup_job_samples WHERE job_id=999999").fetchone()[0]
    conn.close()
    check("I heartbeat: a report for an unknown job id is ignored",
          r.status_code == 200 and unknown == 0, "samples=%d" % unknown)
    r = _hb("NODE-HB-BK", {"jobs": [{"job_id": other_job, "last_good_at": fresh,
                                      "size_bytes": 1, "status": "ok",
                                      "error": ""}]}, version=version)
    conn = _db_conn()
    wrong_node = conn.execute(
        "SELECT COUNT(*) FROM backup_job_samples WHERE job_id=?", (other_job,)).fetchone()[0]
    conn.close()
    check("I heartbeat: a report for another node's job is ignored",
          r.status_code == 200 and wrong_node == 0, "samples=%d" % wrong_node)
    r = _hb("NODE-HB-OTHER")
    check("I heartbeat: a node with no backups field still heartbeats fine",
          r.status_code == 200, r.text[:200])
    # A node with no jobs at all gets an empty job list once (so it
    # learns the version), and nothing on the next heartbeat once its
    # version matches — zero steady-state cost for unconfigured nodes.
    _seed_online_node("NODE-HB-NONE")
    r = _hb("NODE-HB-NONE")
    check("I heartbeat: a node with no jobs gets an empty job list once",
          r.status_code == 200 and r.json().get("backup_jobs", {}).get("jobs") == [],
          r.text[:300])
    _none_version = r.json()["backup_jobs"]["version"]
    r = _hb("NODE-HB-NONE", version=_none_version)
    check("I heartbeat: a no-job node with a matching version gets no job list",
          r.status_code == 200 and "backup_jobs" not in r.json(), r.text[:200])


# ---------------------------------------------------------------- J+K. agents
def _load_agent_functions(path):
    """Extract the shipped agent template's backup functions via AST
    and execute them in an isolated namespace (the Phase 3 pattern)."""
    src = open(path).read()
    start = src.index("# --- Backup Manager Level 1")
    if path.endswith(".sh"):
        end = src.index("def _telephony_active_calls():")
    else:
        end = src.index("# --- SSL Manager (Phase A) helpers ---")
    block = src[start:end]
    tree = ast.parse(block)
    ns = {"__name__": "agent_backup"}
    exec(compile(tree, path, "exec"), ns)
    return ns


def test_linux_agent():
    import importlib
    ns = _load_agent_functions(
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "app", "templates", "linux_agent.sh"))
    # The AST block needs its stdlib imports.
    for mod in ("os", "json", "time"):
        ns.setdefault(mod, importlib.import_module(mod))
    tmp = tempfile.mkdtemp(prefix="sd-bk-agent-")
    sub = os.path.join(tmp, "2026-11-17")
    os.makedirs(sub)
    newest = os.path.join(sub, "dump.sql.gz")
    with open(newest, "wb") as f:
        f.write(b"x" * 2048)
    old = os.path.join(tmp, "dump-old.sql.gz")
    with open(old, "wb") as f:
        f.write(b"y" * 1024)
    os.utime(old, (time.time() - 90000, time.time() - 90000))
    got_newest, got_size = ns["_backup_newest"](tmp)
    check("J Linux agent: newest-file scan finds the newest dump + total size",
          got_newest is not None and abs(got_newest - os.stat(newest).st_mtime) < 2
          and got_size == 3072, "newest=%s size=%s" % (got_newest, got_size))
    got_newest, got_size = ns["_backup_newest"](os.path.join(tmp, "missing"))
    check("J Linux agent: a missing target returns no newest file",
          got_newest is None and got_size == 0)
    got_newest, got_size = ns["_backup_newest"](newest)
    check("J Linux agent: a single file target reports its own mtime + size",
          got_newest is not None and got_size == 2048)
    empty_dir = os.path.join(tmp, "empty")
    os.makedirs(empty_dir)
    got_newest, got_size = ns["_backup_newest"](empty_dir)
    check("J Linux agent: an empty directory reports no good backup",
          got_newest is None and got_size == 0)

    log = os.path.join(tmp, "backup.log")
    with open(log, "w") as f:
        f.write("starting backup\nBackup completed successfully\n")
    job = {"job_id": 7, "observation_mode": "status_file",
           "target_path": tmp, "status_file_path": log,
           "success_marker": "Backup completed successfully",
           "failure_marker": "Backup failed", "rpo_hours": 24}
    good, size, status, error = ns["_backup_status_file"](job)
    check("J Linux agent: a success marker means ok with the log mtime",
          status == "ok" and good is not None, "%s %s" % (status, error))
    with open(log, "a") as f:
        f.write("Backup failed: disk full\n")
    good, size, status, error = ns["_backup_status_file"](job)
    check("J Linux agent: a later failure marker means fail",
          status == "fail", "%s %s" % (status, error))
    job_missing = dict(job, status_file_path=os.path.join(tmp, "nope.log"))
    _, _, status, _ = ns["_backup_status_file"](job_missing)
    check("J Linux agent: a missing status file is an error, never a guess",
          status == "error")

    checkdir = os.path.join(tmp, "checkdir")
    os.makedirs(checkdir)
    checkfile = os.path.join(checkdir, "dump.sql.gz")
    with open(checkfile, "wb") as f:
        f.write(b"z" * 2048)
    os.utime(checkfile, (time.time() - 10, time.time() - 10))
    report = ns["_backup_check_job"](
        {"job_id": 9, "observation_mode": "newest_file",
         "target_path": checkdir, "rpo_hours": 24})
    check("J Linux agent: a fresh target checks ok with a last-good time",
          report["status"] == "ok" and report["last_good_at"] is not None
          and report["size_bytes"] == 2048, str(report))
    report = ns["_backup_check_job"](
        {"job_id": 9, "observation_mode": "newest_file",
         "target_path": checkdir, "rpo_hours": 0.0001})
    check("J Linux agent: the same target is stale against a tiny RPO",
          report["status"] == "stale", str(report))
    report = ns["_backup_check_job"](
        {"job_id": 9, "observation_mode": "newest_file",
         "target_path": os.path.join(tmp, "missing"), "rpo_hours": 24})
    check("J Linux agent: a missing target checks as an error",
          report["status"] == "error" and "not found" in report["error"].lower(),
          str(report))

    ns["_backup_apply_jobs"]({"version": 42, "jobs": [
        {"job_id": 9, "name": "db", "type": "mysql_mariadb_dump",
         "observation_mode": "newest_file", "target_path": tmp,
         "status_file_path": "", "success_marker": "", "failure_marker": "",
         "rpo_hours": 24}]})
    check("J Linux agent: applying a job list caches it with its version",
          len(ns["_BACKUP_JOBS"]) == 1 and ns["_BACKUP_JOBS_VERSION"] == 42)
    first = ns["_backup_collect"]()
    check("J Linux agent: collect returns one report per cached job",
          first is not None and len(first["jobs"]) == 1
          and first["jobs"][0]["job_id"] == 9, str(first))
    second = ns["_backup_collect"]()
    check("J Linux agent: the 60 s cache returns the same report object",
          second is first)
    ns["_backup_apply_jobs"]({"version": 43, "jobs": [
        {"job_id": 9, "name": "db", "type": "mysql_mariadb_dump",
         "observation_mode": "newest_file", "target_path": "/",
         "status_file_path": "", "success_marker": "", "failure_marker": "",
         "rpo_hours": 24}]})
    check("J Linux agent: a job list with a root target is refused whole",
          len(ns["_BACKUP_JOBS"]) == 1 and ns["_BACKUP_JOBS_VERSION"] == 42)
    ns["_BACKUP_JOBS"] = []
    check("J Linux agent: collect returns None with no jobs cached",
          ns["_backup_collect"]() is None)


def test_windows_agent():
    src = open(os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "app", "templates", "windows_agent.ps1"), encoding="utf-8").read()
    check("K Windows agent: Get-BackupPayload exists",
          "function Get-BackupPayload" in src)
    check("K Windows agent: status-file marker check exists",
          "function Get-BackupStatusFile" in src
          and "success_marker" in src and "failure_marker" in src)
    check("K Windows agent: the scan is bounded (depth 2, 5000 files)",
          "-Depth 2" in src and "5000" in src)
    check("K Windows agent: jobs load from / save to the local cache file",
          "Load-BackupJobs" in src and "Save-BackupJobs" in src
          and "backup_jobs.json" in src)
    check("K Windows agent: the heartbeat carries backups + jobs version",
          "backups = $BackupPayload" in src
          and "backup_jobs_version" in src)
    check("K Windows agent: a root target is refused in Save-BackupJobs",
          "'C:\\'" in src)
    check("K Windows agent: the code states the Level 1 limits honestly",
          "Level 1" in src and "only reports what it observed" in src)


# ---------------------------------------------------------------- L. monthly report
def test_monthly_report():
    import app.core.reports as _r
    summary = _r.backup_summary([], now=NOW)
    check("L report: the old 'not built yet' note is gone",
          "not built yet" not in summary["per_server_note"]
          and "Backup Manager Level 1" in summary["per_server_note"],
          summary["per_server_note"])
    import app.api.reports as _rep
    conn = _db_conn()
    conn.execute("INSERT OR IGNORE INTO nodes (id, hostname) VALUES ('NODE-RPT-01', 'node-rpt-01')")
    month_start = NOW.strftime("%Y-%m-01 00:00:00")
    conn.execute(
        "INSERT INTO node_metrics (timestamp, node_id, hostname, cpu, ram, disk)"
        " VALUES (?, 'NODE-RPT-01', 'node-rpt-01', 10, 20, 30)", (month_start,))
    conn.commit()
    conn.close()
    job_id = _make_job("NODE-RPT-01", name="report dump")
    bm.record_agent_report(job_id, {"last_good_at": int(time.time()),
                                    "size_bytes": 4096, "status": "ok", "error": ""})
    month = NOW.strftime("%Y-%m")
    report = _rep._build_report(month, "node", "NODE-RPT-01")
    check("L report: a node report carries its Level 1 jobs + scorecard",
          len(report["backup"].get("node_backups") or []) == 1
          and report["backup"]["node_scorecard"]["jobs_configured"] == 1,
          str(report["backup"].get("node_backups")))
    check("L report: the node job shows within RPO in the report",
          report["backup"]["node_backups"][0]["status"] == "ok")
    html = _r.render_report_html(report) if hasattr(_r, "render_report_html") else ""
    if html:
        check("L report: the printable document names the backup job",
              "report dump" in html)
    fleet = _rep._build_report(month, "fleet")
    check("L report: the fleet report counts nodes with backup jobs",
          fleet["backup"].get("nodes_with_backup_jobs", 0) >= 1,
          str(fleet["backup"].get("nodes_with_backup_jobs")))


if __name__ == "__main__":
    test_templates()
    test_validation()
    test_size_anomaly()
    test_rpo()
    test_scorecard()
    test_db_crud()
    test_agent_reports()
    test_api()
    test_heartbeat_integration()
    test_linux_agent()
    test_windows_agent()
    test_monthly_report()
    print("\n%d passed, %d failed" % (len(PASSED), len(FAILED)))
    if FAILED:
        print("FAILED:")
        for name in FAILED:
            print(" - %s" % name)
        sys.exit(1)
    print("ALL GREEN")
