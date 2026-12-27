#!/usr/bin/env python3
"""Server Doctor — Phase 5 (Onboarding & Ops) verification suite.

Temp DB only. Never point these tests at a real DB file.

Covers:
- NB-B4 threshold validation (warning < critical, 0-100, no silent clamp)
- NB-B1 maintenance-window CRUD + break-glass end-early + check endpoint
- First-run wizard REMOVED (changes batch 1, 2026-11-17): every
  /api/v1/setup/* endpoint answers 404; no setup page, no banner
- Backup create/verify/list/download/restore, corrupt-backup refusal,
  retention, scheduled-backup due logic
- Staged agent update + verify + rollback (template snapshots in a
  temp template dir), master self-update honestly unsupported
- Watchdog v2 pure logic (flap/backoff/disk-full) + live /alert flap
  halt + resume + guarded service-restart backoff + disk-full skip
  (live alerts carry the fleet agent token since Roadmap Phase 0 —
  the unauthenticated /alert endpoint was closed, NB-P0-1)
- Delete-node cancels its maintenance windows
- NB-B3 init_db fails loudly (RuntimeError) instead of masking errors
"""
import sys
import os
import json
import sqlite3
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_TEMP_DIR = tempfile.mkdtemp(prefix="sd-phase5-tests-")
_TEMP_DB = os.path.join(_TEMP_DIR, "test.db")
_TEMPLATE_DIR = os.path.join(_TEMP_DIR, "templates")
os.makedirs(_TEMPLATE_DIR, exist_ok=True)


def _write_dummy_templates(version_label):
    """Minimal templates with real extraction markers, so staging
    can hash them: Phase 6 refuses templates whose agent code cannot
    be extracted and checksum-verified."""
    with open(os.path.join(_TEMPLATE_DIR, "linux_agent.sh"), "w") as f:
        f.write("# template %s: linux_agent.sh\n"
                "cat << 'PY_EOF' > /opt/server-doctor/agent.py\n"
                "# template %s: linux_agent.sh\n"
                "AGENT_VERSION = \"{{AGENT_VERSION}}\"\n"
                "PY_EOF\n" % (version_label, version_label))
    with open(os.path.join(_TEMPLATE_DIR, "windows_agent.ps1"), "w") as f:
        f.write("# template %s: windows_agent.ps1\n"
                "$AgentLogic = @'\n"
                "# template %s: windows_agent.ps1\n"
                "$AGENT_VERSION = '{{AGENT_VERSION}}';\n"
                "'@\n" % (version_label, version_label))


_write_dummy_templates("version A")

import app.core.db as _db
_db.DB_PATH = _TEMP_DB
_db.init_db()

import app.api.settings as _settings
_settings.DB_PATH = _TEMP_DB

import app.api.updates as _updates
_updates.TEMPLATE_DIR = _TEMPLATE_DIR

from app.core.state import REALTIME_NODES
from app.core import watchdog_v2 as w2
from app.core.validation import validate_rule_payload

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


def _login(client, username="admin", password="admin@123"):
    r = client.post("/api/v1/auth/login",
                    json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _auth(client, token):
    return {"Authorization": "Bearer %s" % token}


def _db_conn():
    conn = sqlite3.connect(_TEMP_DB)
    conn.row_factory = sqlite3.Row
    return conn


def test_validation():
    clean, err = validate_rule_payload({
        "node_id": "GLOBAL", "metric": "cpu", "threshold": 90,
        "warning_threshold": 75, "duration": 1, "channel": "telegram"})
    check("validation: valid rule accepted and normalised",
          err is None and clean["metric"] == "CPU"
          and clean["channel"] == "TELEGRAM" and clean["threshold"] == 90.0)
    _, err = validate_rule_payload({
        "node_id": "GLOBAL", "metric": "CPU", "threshold": 90,
        "warning_threshold": 90, "duration": 1})
    check("validation: warning == critical rejected",
          err is not None and "below" in err, err or "")
    _, err = validate_rule_payload({
        "node_id": "GLOBAL", "metric": "CPU", "threshold": 80,
        "warning_threshold": 85, "duration": 1})
    check("validation: inverted warning > critical rejected",
          err is not None and "below" in err, err or "")
    _, err = validate_rule_payload({
        "node_id": "GLOBAL", "metric": "CPU", "threshold": 101,
        "warning_threshold": 75, "duration": 1})
    check("validation: critical 101 rejected", err is not None, err or "")
    _, err = validate_rule_payload({
        "node_id": "GLOBAL", "metric": "CPU", "warning_threshold": 75,
        "duration": 1})
    check("validation: missing threshold rejected", err is not None)
    _, err = validate_rule_payload({
        "node_id": "GLOBAL", "metric": "GPU", "threshold": 90,
        "warning_threshold": 75, "duration": 1})
    check("validation: unknown metric rejected", err is not None)
    _, err = validate_rule_payload({
        "node_id": "GLOBAL", "metric": "CPU", "threshold": 90,
        "warning_threshold": 75, "duration": 1, "channel": "SMOKE"})
    check("validation: unknown channel rejected", err is not None)
    _, err = validate_rule_payload({
        "node_id": "GLOBAL", "metric": "CPU", "threshold": 90,
        "warning_threshold": 75, "duration": 2000})
    check("validation: duration 2000 rejected", err is not None)
    _, err = validate_rule_payload({
        "node_id": "GLOBAL", "metric": "CPU", "threshold": "high",
        "warning_threshold": 75, "duration": 1})
    check("validation: non-numeric threshold rejected", err is not None)


def test_nb_b3():
    # A seed failure must raise RuntimeError, not print-and-continue.
    old = _db.DB_PATH
    try:
        _db.DB_PATH = _TEMP_DIR  # a directory, not a database file
        try:
            _db._init_db_seed()
            check("NB-B3: seed failure raises RuntimeError", False)
        except RuntimeError as e:
            check("NB-B3: seed failure raises RuntimeError",
                  "seeding failed" in str(e).lower(), str(e))
        try:
            _db._init_db_schema()
            check("NB-B3: schema failure raises RuntimeError", False)
        except RuntimeError as e:
            check("NB-B3: schema failure raises RuntimeError",
                  "schema creation failed" in str(e).lower(), str(e))
    finally:
        _db.DB_PATH = old
    # And a good init_db still works (idempotent, second run clean).
    try:
        _db.init_db()
        check("NB-B3: healthy init_db still succeeds", True)
    except Exception as e:
        check("NB-B3: healthy init_db still succeeds", False, str(e))


def test_setup_removed(client, token):
    """Changes batch 1 (2026-11-17): the first-run wizard is gone —
    every /api/v1/setup/* endpoint answers 404, and no setup page or
    banner exists in the frontend."""
    h = _auth(client, token)
    for method, path, payload in (
        ("GET", "/api/v1/setup/status", None),
        ("POST", "/api/v1/setup/thresholds", {"rules": []}),
        ("POST", "/api/v1/setup/test-channel", {"channel": "webhook"}),
        ("POST", "/api/v1/setup/skip", {}),
        ("POST", "/api/v1/setup/complete", {}),
        ("POST", "/api/v1/setup/reset", {}),
    ):
        r = client.request(method, path, headers=h, json=payload)
        check("setup removed: %s %s -> 404" % (method, path),
              r.status_code == 404, str(r.status_code))


def test_maintenance(client, token):
    h = _auth(client, token)
    # Past window refused; end before start refused.
    r = client.post("/api/v1/maintenance", headers=h, json={
        "scope_type": "fleet", "starts_at": "2020-01-01 00:00:00",
        "ends_at": "2020-01-01 01:00:00", "reason": "old"})
    check("maintenance: already-ended window refused",
          r.status_code == 400, r.text)
    r = client.post("/api/v1/maintenance", headers=h, json={
        "scope_type": "fleet", "starts_at": "2999-01-01 02:00:00",
        "ends_at": "2999-01-01 01:00:00", "reason": "backwards"})
    check("maintenance: end before start refused",
          r.status_code == 400, r.text)
    r = client.post("/api/v1/maintenance", headers=h, json={
        "scope_type": "node", "scope_value": "",
        "starts_at": "2999-01-01 00:00:00", "ends_at": "2999-01-01 01:00:00"})
    check("maintenance: node scope without value refused",
          r.status_code == 400, r.text)
    # A window active right now (wide range around today).
    import datetime as _dt
    now = _dt.datetime.now()
    start = (now - _dt.timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
    end = (now + _dt.timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
    r = client.post("/api/v1/maintenance", headers=h, json={
        "scope_type": "node", "scope_value": "NODE-M1",
        "starts_at": start, "ends_at": end, "reason": "unit test window"})
    check("maintenance: create node window", r.status_code == 200, r.text)
    wid = r.json()["window"]["id"]
    r = client.get("/api/v1/maintenance/check/NODE-M1", headers=h)
    check("maintenance: check reports active for the node",
          r.status_code == 200 and r.json()["maintenance_active"] is True, r.text)
    r = client.get("/api/v1/maintenance", headers=h)
    check("maintenance: list shows the window",
          any(w["id"] == wid for w in r.json()["windows"]), r.text)
    # Break-glass: end early, audit fields recorded, no longer active.
    r = client.post("/api/v1/maintenance/%d/end" % wid, headers=h, json={})
    check("maintenance: break-glass end early",
          r.status_code == 200 and r.json()["window"]["ended_early"] == 1
          and r.json()["window"]["ended_by"] == "admin", r.text)
    r = client.get("/api/v1/maintenance/check/NODE-M1", headers=h)
    check("maintenance: check reports inactive after early end",
          r.json()["maintenance_active"] is False, r.text)
    r = client.post("/api/v1/maintenance/%d/end" % wid, headers=h, json={})
    check("maintenance: second early end refused",
          r.status_code == 400, r.text)
    r = client.delete("/api/v1/maintenance/%d" % wid, headers=h)
    check("maintenance: delete window", r.status_code == 200, r.text)
    r = client.delete("/api/v1/maintenance/%d" % wid, headers=h)
    check("maintenance: second delete is 404",
          r.status_code == 404, r.text)
    return wid


def test_delete_cancels_windows(client, token):
    h = _auth(client, token)
    import datetime as _dt
    now = _dt.datetime.now()
    r = client.post("/api/v1/maintenance", headers=h, json={
        "scope_type": "node", "scope_value": "NODE-DEL-1",
        "starts_at": (now - _dt.timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S"),
        "ends_at": (now + _dt.timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S"),
        "reason": "doomed window"})
    assert r.status_code == 200, r.text
    wid = r.json()["window"]["id"]
    r = client.delete("/api/v1/nodes/NODE-DEL-1?uninstall=false", headers=h)
    check("delete node: node delete returns success",
          r.status_code == 200, r.text)
    conn = _db_conn()
    row = conn.execute(
        "SELECT COUNT(*) FROM maintenance_windows WHERE id = ?", (wid,)).fetchone()
    conn.close()
    check("delete node: its maintenance window is cancelled",
          int(row[0]) == 0, str(row[0]))


def test_backup(client, token):
    h = _auth(client, token)
    from app.api import backup as _bk
    check("backup: corrupt file fails verification",
          _bk.verify_backup_file(os.path.join(_TEMP_DIR, "nope.db"))[0] is False)
    r = client.post("/api/v1/backup", headers=h, json={})
    check("backup: on-demand create verified", r.status_code == 200, r.text)
    rec = r.json()["backup"]
    path = os.path.join(_TEMP_DIR, "backups", rec["filename"])
    check("backup: file exists on disk", os.path.exists(path))
    ok, err = _bk.verify_backup_file(path)
    check("backup: file passes integrity + tables + users", ok, err)
    check("backup: retention note states whole-DB contents",
          "whole database file" in r.json().get("retention_note", ""), r.text)
    r = client.get("/api/v1/backup", headers=h)
    check("backup: list shows the backup with retention limit 7",
          r.status_code == 200 and r.json()["retention_limit"] == 7
          and len(r.json()["backups"]) == 1, r.text)
    bid = rec["id"]
    r = client.get("/api/v1/backup/%d/download" % bid, headers=h)
    check("backup: download returns the file",
          r.status_code == 200 and len(r.content) > 0, str(r.status_code))
    # Restore proves itself: change live data, restore, change is gone.
    conn = _db_conn()
    conn.execute(
        "INSERT OR REPLACE INTO system_settings VALUES ('marker', ?)",
        (json.dumps({"channel": "marker"}),))
    conn.commit()
    conn.close()
    r = client.post("/api/v1/backup/%d/restore" % bid, headers=h, json={})
    check("backup: restore verified + safety copy kept",
          r.status_code == 200 and "pre-restore-" in r.json().get("message", ""), r.text)
    conn = _db_conn()
    row = conn.execute(
        "SELECT COUNT(*) FROM system_settings WHERE channel='marker'").fetchone()
    conn.close()
    check("backup: restore actually rolled the live DB back",
          int(row[0]) == 0, str(row[0]))
    # Corrupt backup: refused, live DB untouched.
    conn = _db_conn()
    conn.execute(
        "INSERT INTO backup_records (filename, size_bytes, sha256, created_by, verified)"
        " VALUES ('garbage.db', 12, 'deadbeef', 'admin', 0)")
    bad_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
    conn.commit()
    conn.close()
    with open(os.path.join(_TEMP_DIR, "backups", "garbage.db"), "w") as f:
        f.write("this is not sqlite")
    conn = _db_conn()
    conn.execute("UPDATE backup_records SET sha256 = ? WHERE id = ?",
                 (__import__("hashlib").sha256(b"this is not sqlite").hexdigest(), bad_id))
    conn.commit()
    conn.close()
    r = client.post("/api/v1/backup/%d/restore" % bad_id, headers=h, json={})
    check("backup: corrupt backup restore refused",
          r.status_code == 400 and "verification" in r.json().get("message", ""), r.text)
    r = client.get("/api/v1/backup", headers=h)
    check("backup: live DB still usable after refused restore",
          r.status_code == 200, r.text)
    # Retention: 8th backup deletes the oldest.
    import app.api.backup as _bk2
    for _ in range(7):
        _bk2.create_backup(created_by="admin")
        time.sleep(1.1)
    r = client.get("/api/v1/backup", headers=h)
    check("backup: retention keeps at most 7",
          len(r.json()["backups"]) == 7, str(len(r.json()["backups"])))
    check("backup: schedule due logic (disabled by default)",
          _bk2._scheduled_backup_due() is False)
    # Backups were already made today (the retention loop above), so a
    # due check must say False even with the schedule enabled.
    _bk2._set_schedule_state({"enabled": True, "hour": 0})
    check("backup: not due when a backup was already made today",
          _bk2._scheduled_backup_due() is False)
    # With no backup today, the same schedule is due.
    import glob as _glob
    conn = _db_conn()
    conn.execute("DELETE FROM backup_records")
    conn.commit()
    conn.close()
    for _f in _glob.glob(os.path.join(_TEMP_DIR, "backups", "sd-backup-*.db")):
        os.remove(_f)
    check("backup: scheduled backup due when none was made today",
          _bk2._scheduled_backup_due() is True)
    _bk2.create_backup(created_by="admin")
    check("backup: not due again once today's backup exists",
          _bk2._scheduled_backup_due() is False)
    _bk2._set_schedule_state({"enabled": False, "hour": 2})


def test_updates(client, token):
    h = _auth(client, token)
    r = client.get("/api/v1/updates/status", headers=h)
    check("updates: status reports master self-update unsupported",
          r.status_code == 200
          and r.json()["master_self_update"]["supported"] is False
          and len(r.json()["master_self_update"]["needs"]) >= 4, r.text)
    # Phase 6: staging accepts a NEW version string (releases are
    # real versions now); only an invalid string is refused.
    r = client.post("/api/v1/updates/agent/stage", headers=h,
                    json={"version": "bad version!"})
    check("updates: staging an invalid version string is refused",
          r.status_code == 400, r.text)
    r = client.post("/api/v1/updates/agent/stage", headers=h, json={})
    check("updates: stage current version", r.status_code == 200, r.text)
    rec_a = r.json()["update"]
    check("updates: staged record carries a checksum",
          bool(rec_a["sha256"]) and rec_a["status"] == "staged", str(rec_a))
    # Change the templates, stage again: a previous version now exists.
    _write_dummy_templates("version B")
    r = client.post("/api/v1/updates/agent/stage", headers=h, json={})
    rec_b = r.json()["update"]
    check("updates: second stage records the previous version",
          rec_b["previous_version"] == rec_a["version"], str(rec_b))
    # Verify with nothing applied yet is an honest refusal.
    r = client.post("/api/v1/updates/agent/%d/verify" % rec_b["id"], headers=h, json={})
    check("updates: verify before apply refused",
          r.status_code == 400, r.text)
    # Apply with no online nodes is an honest refusal.
    r = client.post("/api/v1/updates/agent/%d/apply" % rec_b["id"], headers=h,
                    json={"node_id": "fleet"})
    check("updates: apply with no online nodes refused",
          r.status_code == 400, r.text)
    # Fake one online node, apply, verify pending, then completed.
    REALTIME_NODES["NODE-U1"] = {"is_online": True, "install_id": "inst-u1",
                                 "ip_address": "127.0.0.1", "os_type": "linux",
                                 "hostname": "node-u1"}
    try:
        r = client.post("/api/v1/updates/agent/%d/apply" % rec_b["id"], headers=h,
                        json={"node_id": "NODE-U1"})
        check("updates: apply queues one command",
              r.status_code == 200 and r.json().get("queued") == 1, r.text)
        r = client.post("/api/v1/updates/agent/%d/verify" % rec_b["id"], headers=h, json={})
        check("updates: verify while pending stays applying",
              r.status_code == 200 and r.json()["update"]["status"] == "applying"
              and r.json()["pending"] == 1, r.text)
        conn = _db_conn()
        conn.execute("UPDATE command_queue SET status='COMPLETED'"
                     " WHERE action='upgrade_agent'")
        conn.commit()
        conn.close()
        r = client.post("/api/v1/updates/agent/%d/verify" % rec_b["id"], headers=h, json={})
        check("updates: verify after COMPLETED marks applied",
              r.json()["update"]["status"] == "applied"
              and r.json()["completed"] == 1, r.text)
        # Rollback restores the version-A templates from the snapshot.
        r = client.post("/api/v1/updates/agent/%d/rollback" % rec_b["id"], headers=h, json={})
        check("updates: rollback succeeds with a previous version",
              r.status_code == 200, r.text)
        with open(os.path.join(_TEMPLATE_DIR, "linux_agent.sh")) as f:
            content = f.read()
        check("updates: rollback restored the previous template files",
              "version A" in content, content)
        r = client.get("/api/v1/updates/status", headers=h)
        check("updates: rolled-back record kept in history",
              any(u["status"] == "rolled_back" for u in r.json()["updates"]), r.text)
    finally:
        REALTIME_NODES.pop("NODE-U1", None)
    # Rollback with no previous version is refused honestly.
    conn = _db_conn()
    conn.execute("DELETE FROM agent_updates")
    conn.commit()
    conn.close()
    r = client.post("/api/v1/updates/agent/stage", headers=h, json={})
    only = r.json()["update"]
    r = client.post("/api/v1/updates/agent/%d/rollback" % only["id"], headers=h, json={})
    check("updates: rollback with no previous version refused",
          r.status_code == 400, r.text)


def test_watchdog_v2_pure():
    conn = sqlite3.connect(":memory:")
    w2.ensure_watchdog_tables(conn)
    check("watchdog v2: backoff is 30/60/120/300",
          [w2.backoff_delay_seconds(i) for i in (1, 2, 3, 4, 9)]
          == [30, 60, 120, 300, 300])
    check("watchdog v2: disk 95 blocks, 94.9 does not, unknown does not",
          w2.is_disk_full(95.0) is True and w2.is_disk_full(94.9) is False
          and w2.is_disk_full(None) is False)
    for _ in range(4):
        w2.record_restart_event(conn, "N1", "nginx", "crash")
    check("watchdog v2: 4 crashes in 10m is not flapping",
          w2.is_flapping(conn, "N1", "nginx") is False)
    w2.record_restart_event(conn, "N1", "nginx", "crash")
    check("watchdog v2: 5 crashes in 10m is flapping",
          w2.is_flapping(conn, "N1", "nginx") is True)
    halt = w2.create_halt(conn, "N1", "nginx", "test halt")
    check("watchdog v2: halt created and active",
          halt is not None and w2.halt_active(conn, "N1", "nginx") is not None)
    again = w2.create_halt(conn, "N1", "nginx", "second halt")
    check("watchdog v2: re-halt is idempotent (one halt, one alert)",
          again["halted_at"] == halt["halted_at"])
    check("watchdog v2: resume ends the halt",
          w2.resume_halt(conn, "N1", "nginx", "admin") is True
          and w2.halt_active(conn, "N1", "nginx") is None)
    check("watchdog v2: resume with no halt returns False",
          w2.resume_halt(conn, "N1", "nginx", "admin") is False)
    conn.close()


def test_watchdog_v2_live(client, token):
    h = _auth(client, token)
    # Roadmap Phase 0 (NB-P0-1): /alert is authenticated now. Real agents
    # send their token; the test does the same.
    tr = client.get("/api/v1/installers/token", headers=h)
    assert tr.status_code == 200, tr.text
    fleet_token = tr.json()["token"]
    conn = _db_conn()
    conn.execute(
        "INSERT INTO node_metrics (node_id, hostname, cpu, ram, disk)"
        " VALUES ('NODE-W2', 'node-w2', 10, 10, 50)")
    conn.execute(
        "INSERT INTO node_metrics (node_id, hostname, cpu, ram, disk)"
        " VALUES ('NODE-W3', 'node-w3', 10, 10, 99)")
    conn.commit()
    conn.close()
    # 5 crashes of the same service: the 5th halts auto-heal.
    for i in range(5):
        r = client.post("/api/v1/watchdog/alert", json={
            "node_id": "NODE-W2", "service": "nginx",
            "type": "CRASH_RESTART", "message": "crash %d" % i,
            "deep_logs": "segfault", "agent_token": fleet_token})
        assert r.status_code == 200, r.text
    r = client.get("/api/v1/watchdog/v2/status", headers=h)
    halts = r.json()["halts"]
    check("watchdog v2 live: 5 crashes halt the service",
          len(halts) == 1 and halts[0]["node_id"] == "NODE-W2"
          and halts[0]["service"] == "nginx", r.text)
    # A 6th crash while halted creates no second halt.
    client.post("/api/v1/watchdog/alert", json={
        "node_id": "NODE-W2", "service": "nginx",
        "type": "CRASH_RESTART", "message": "crash 6", "deep_logs": "",
        "agent_token": fleet_token})
    r = client.get("/api/v1/watchdog/v2/status", headers=h)
    check("watchdog v2 live: crash while halted adds no second halt",
          len(r.json()["halts"]) == 1, r.text)
    # Disk-full node: crash is logged as skipped, never halted.
    client.post("/api/v1/watchdog/alert", json={
        "node_id": "NODE-W3", "service": "nginx",
        "type": "CRASH_RESTART", "message": "crash diskfull", "deep_logs": "",
        "agent_token": fleet_token})
    conn = _db_conn()
    row = conn.execute(
        "SELECT COUNT(*) FROM incident_logs WHERE node_id='NODE-W3'"
        " AND incident_type='WATCHDOG_RESTART_SKIPPED'").fetchone()
    halt_row = conn.execute(
        "SELECT COUNT(*) FROM watchdog_halts WHERE node_id='NODE-W3'").fetchone()
    conn.close()
    check("watchdog v2 live: disk-full crash logged as skipped, no halt",
          int(row[0]) >= 1 and int(halt_row[0]) == 0,
          "skipped=%s halts=%s" % (row[0], halt_row[0]))
    # Resume the halt (break-glass, audit-logged).
    r = client.post("/api/v1/watchdog/v2/halts/NODE-W2/nginx/resume",
                    headers=h, json={})
    check("watchdog v2 live: resume ends the halt",
          r.status_code == 200, r.text)
    r = client.get("/api/v1/watchdog/v2/status", headers=h)
    check("watchdog v2 live: no active halts after resume",
          len(r.json()["halts"]) == 0, r.text)
    # Guarded service restart: backoff + maintenance guards.
    REALTIME_NODES["NODE-W2"] = {"is_online": True, "install_id": "inst-w2",
                                 "ip_address": "127.0.0.1", "os_type": "linux",
                                 "hostname": "node-w2"}
    try:
        r = client.post("/api/v1/watchdog/v2/service-restart", headers=h,
                        json={"node_id": "NODE-W2", "service": "nginx"})
        check("watchdog v2 live: guarded restart queues",
              r.status_code == 200 and r.json()["backoff_seconds"] == 30, r.text)
        r = client.post("/api/v1/watchdog/v2/service-restart", headers=h,
                        json={"node_id": "NODE-W2", "service": "nginx"})
        check("watchdog v2 live: immediate retry refused by backoff",
              r.status_code == 200 and r.json()["status"] == "error"
              and "retry_after_seconds" in r.json(), r.text)
        # 2026-11-18: manual restart honours the stored
        # per-service backoff schedule; corrupt stored data falls
        # back to the fixed schedule instead of breaking the guard.
        conn = _db_conn()
        conn.execute(
            "CREATE TABLE IF NOT EXISTS service_rules ("
            " node_id TEXT NOT NULL, service_name TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1,"
            " desired_state TEXT NOT NULL DEFAULT 'keep_running',"
            " auto_heal_on INTEGER NOT NULL DEFAULT 0, retry_limit INTEGER NOT NULL DEFAULT 3,"
            " window_min INTEGER NOT NULL DEFAULT 30, backoff_json TEXT NOT NULL DEFAULT '[30,60,120,300]',"
            " alert_channel TEXT NOT NULL DEFAULT 'NONE', custom_message TEXT NOT NULL DEFAULT '',"
            " maintenance_until INTEGER, maintenance_reason TEXT,"
            " created_by TEXT, updated_at INTEGER NOT NULL,"
            " PRIMARY KEY (node_id, service_name))")
        conn.execute(
            "INSERT INTO service_rules (node_id, service_name, version,"
            " desired_state, auto_heal_on, retry_limit, window_min,"
            " backoff_json, alert_channel, custom_message, updated_at)"
            " VALUES ('NODE-W4', 'nginx', 1, 'keep_running', 1, 3, 30,"
            " '[10,20,40]', 'NONE', '', 0)")
        conn.execute(
            "INSERT INTO service_rules (node_id, service_name, version,"
            " desired_state, auto_heal_on, retry_limit, window_min,"
            " backoff_json, alert_channel, custom_message, updated_at)"
            " VALUES ('NODE-W5', 'nginx', 1, 'keep_running', 1, 3, 30,"
            " 'not-json', 'NONE', '', 0)")
        conn.commit()
        conn.close()
        REALTIME_NODES["NODE-W4"] = {"is_online": True, "install_id": "inst-w4",
                                     "ip_address": "127.0.0.1", "os_type": "linux",
                                     "hostname": "node-w4"}
        REALTIME_NODES["NODE-W5"] = {"is_online": True, "install_id": "inst-w5",
                                     "ip_address": "127.0.0.1", "os_type": "linux",
                                     "hostname": "node-w5"}
        r = client.post("/api/v1/watchdog/v2/service-restart", headers=h,
                        json={"node_id": "NODE-W4", "service": "nginx"})
        check("watchdog v2 live: manual restart uses stored backoff [10,20,40]",
              r.status_code == 200 and r.json()["backoff_seconds"] == 10, r.text)
        r = client.post("/api/v1/watchdog/v2/service-restart", headers=h,
                        json={"node_id": "NODE-W5", "service": "nginx"})
        check("watchdog v2 live: corrupt stored backoff falls back to 30s",
              r.status_code == 200 and r.json()["backoff_seconds"] == 30, r.text)
        REALTIME_NODES.pop("NODE-W4", None)
        REALTIME_NODES.pop("NODE-W5", None)
        # Maintenance window pauses restarts.
        import datetime as _dt
        now = _dt.datetime.now()
        client.post("/api/v1/maintenance", headers=h, json={
            "scope_type": "node", "scope_value": "NODE-W2",
            "starts_at": (now - _dt.timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S"),
            "ends_at": (now + _dt.timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S"),
            "reason": "restart guard test"})
        r = client.post("/api/v1/watchdog/v2/service-restart", headers=h,
                        json={"node_id": "NODE-W2", "service": "nginx"})
        check("watchdog v2 live: restart refused inside maintenance",
              r.status_code == 200 and r.json()["status"] == "error"
              and "maintenance" in r.json()["message"].lower(), r.text)
        # Disk-full node refuses a guarded restart.
        REALTIME_NODES["NODE-W3"] = {"is_online": True, "install_id": "inst-w3",
                                     "ip_address": "127.0.0.1", "os_type": "linux",
                                     "hostname": "node-w3"}
        r = client.post("/api/v1/watchdog/v2/service-restart", headers=h,
                        json={"node_id": "NODE-W3", "service": "nginx"})
        check("watchdog v2 live: restart refused when disk is full",
              r.status_code == 200 and r.json()["status"] == "error"
              and "disk" in r.json()["message"].lower(), r.text)
    finally:
        REALTIME_NODES.pop("NODE-W2", None)
        REALTIME_NODES.pop("NODE-W3", None)


def test_rule_endpoints(client, token):
    h = _auth(client, token)
    r = client.post("/api/v1/watchdog/resource-rule", headers=h, json={
        "node_id": "GLOBAL", "metric": "CPU", "threshold": 80,
        "warning_threshold": 85, "duration": 1, "channel": "TELEGRAM"})
    check("NB-B4 endpoint: inverted create rejected",
          r.status_code == 200 and r.json().get("status") == "error", r.text)
    r = client.post("/api/v1/watchdog/resource-rule", headers=h, json={
        "node_id": "NODE-T1", "metric": "CPU", "threshold": 90,
        "warning_threshold": 75, "duration": 1, "channel": "TELEGRAM"})
    check("NB-B4 endpoint: valid create accepted",
          r.status_code == 200 and r.json().get("status") == "success", r.text)
    r = client.put("/api/v1/watchdog/resource-rule/NODE-T1/CPU", headers=h, json={
        "threshold": 70, "warning_threshold": 75, "duration": 1,
        "channel": "TELEGRAM"})
    check("NB-B4 endpoint: inverted update rejected",
          r.status_code == 200 and r.json().get("status") == "error"
          and "below" in r.json().get("message", ""), r.text)
    conn = _db_conn()
    row = conn.execute(
        "SELECT threshold FROM resource_rules WHERE node_id='NODE-T1'"
        " AND metric='CPU'").fetchone()
    conn.close()
    check("NB-B4 endpoint: rejected update stored nothing (still 90)",
          float(row[0]) == 90.0, str(row[0]))


def main():
    test_validation()
    test_nb_b3()
    test_watchdog_v2_pure()
    client = TestClient(_main.app, raise_server_exceptions=False)
    # Changes batch 1: the seeded admin signs in directly with
    # admin@123 — no forced password change, no setup wizard.
    token = _login(client)
    test_setup_removed(client, token)
    test_maintenance(client, token)
    test_delete_cancels_windows(client, token)
    test_backup(client, token)
    test_updates(client, token)
    test_watchdog_v2_live(client, token)
    test_rule_endpoints(client, token)
    print("\nPhase 5 suite: %d passed, %d failed" % (len(PASSED), len(FAILED)))
    if FAILED:
        print("FAILED: %s" % ", ".join(FAILED))
        sys.exit(1)
    print("SUCCESS: All Phase 5 tests passed!")


if __name__ == "__main__":
    main()
