#!/usr/bin/env python3
"""
Server Doctor - Roadmap Phase 0 (Security debt) verification suite.

Covers, on a throwaway temp DB only (never the live DB):
 1. Fleet-token rotation (grace period, revoke-old kills the old token).
 2. Per-agent migration: dual-accept while pending, legacy token refused
    once active, wrong secret never falls through to the token, cancel.
 3. Sunset: legacy auth refused everywhere after the date, upgrades and
    code installs still work, per-agent secrets unaffected.
 4. Pre-auth upsert: unauthenticated input creates no node/install row.
 5. Watchdog /alert authentication (NB-P0-1).
 6. Command TTL: expired commands never delivered, stale PROCESSING
    rows time out, reboot dedup (one live reboot per node).
 7. Mothership DB backup: create, verify, restore-to-live, corrupt
    restore refused.
 8. Agent local port closed (no listener/handler in either template,
    no master push to it).

Run: ~/workspace/.sd-test-venv/bin/python tests/test_roadmap_phase0.py
"""
import sys
import os
import json
import sqlite3
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_TEMP_DIR = tempfile.mkdtemp(prefix="sd-phase0-tests-")
_TEMP_DB = os.path.join(_TEMP_DIR, "test.db")
import app.core.db as _db
_db.DB_PATH = _TEMP_DB
_db.init_db()
import app.api.settings as _settings
_settings.DB_PATH = _TEMP_DB

from app.core.state import REALTIME_NODES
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


def _auth(token):
    return {"Authorization": "Bearer %s" % token}


def _db_conn():
    conn = sqlite3.connect(_TEMP_DB)
    conn.row_factory = sqlite3.Row
    return conn


def _hb(client, node_id, token=None, secret=None, install_id=None):
    body = {"node_id": node_id, "hostname": node_id.lower(),
            "os_type": "Linux", "cpu_usage": 1, "ram_usage": 2,
            "disk_usage": 3}
    if token:
        body["agent_token"] = token
    if secret:
        body["agent_secret"] = secret
    if install_id:
        body["install_id"] = install_id
    return client.post("/api/v1/agent/heartbeat", json=body)


def _seed_online_node(node_id, install_id):
    REALTIME_NODES[node_id] = {
        "node_id": node_id, "id": node_id, "hostname": node_id.lower(),
        "os_type": "Linux", "is_online": True, "install_id": install_id,
        "ip_address": "127.0.0.1",
        "last_heartbeat": "2026-11-17T10:00:00"}


def test_rotation(client, token):
    from app.api.installers import (
        get_agent_token, regenerate_agent_token, get_valid_agent_tokens)
    token0 = get_agent_token()
    token1 = regenerate_agent_token()
    check("rotation: new token differs from old",
          token1 and token1 != token0)
    check("rotation: old token still valid inside 7-day grace",
          token0 in get_valid_agent_tokens())
    r = client.post("/api/v1/installers/token/revoke-old", headers=_auth(token),
                    json={})
    check("rotation: revoke-old endpoint succeeds",
          r.status_code == 200 and r.json().get("revoked", 0) >= 1, r.text)
    check("rotation: old token invalid after revoke-old",
          token0 not in get_valid_agent_tokens())
    check("rotation: current token still valid after revoke-old",
          token1 in get_valid_agent_tokens())
    r = client.get("/api/v1/installers/install.sh?token=%s" % token0)
    check("rotation: installer download with revoked token refused",
          r.status_code == 403, str(r.status_code))
    r = client.get("/api/v1/installers/install.sh?token=%s" % token1)
    check("rotation: installer download with current token works",
          r.status_code == 200, str(r.status_code))
    return token1


def test_migration(client, token, fleet_token):
    # Legacy node 1: full migrate flow.
    node1, iid1 = "NODE-P0-LEGACY1", "P0INSTALL0001"
    _seed_online_node(node1, iid1)
    r = _hb(client, node1, token=fleet_token, install_id=iid1)
    check("migration: legacy node heartbeats on fleet token",
          r.status_code == 200 and r.json().get("status") == "success", r.text)
    r = client.post("/api/v1/fleet-auth/migrate/%s" % node1,
                    headers=_auth(token), json={})
    check("migration: migrate endpoint issues pending migration",
          r.status_code == 200 and r.json().get("migration_state") == "pending",
          r.text)
    conn = _db_conn()
    row = conn.execute(
        "SELECT cmd_id, payload, expires_at FROM command_queue "
        "WHERE node_id=? AND action='rotate_secret' AND status='PENDING'",
        (node1,)).fetchone()
    check("migration: rotate_secret command queued with 300 s TTL",
          row is not None and row["expires_at"] is not None
          and row["expires_at"] - int(time.time()) <= 300
          and row["expires_at"] - int(time.time()) > 200, str(dict(row) if row else None))
    secret = json.loads(row["payload"])["secret"]
    cmd_id = row["cmd_id"]
    cred = conn.execute(
        "SELECT migration_state FROM agent_credentials WHERE node_id=?",
        (node1,)).fetchone()
    check("migration: credential row is pending, secret never in response",
          cred is not None and cred["migration_state"] == "pending"
          and secret not in (r.text or ""), str(dict(cred) if cred else None))
    conn.close()
    # Dual-accept window: both credentials still work while pending.
    r = _hb(client, node1, token=fleet_token, install_id=iid1)
    check("migration: fleet token still works while pending (dual-accept)",
          r.status_code == 200 and r.json().get("status") == "success", r.text)
    r = _hb(client, node1, secret=secret, install_id=iid1)
    check("migration: new secret works while pending",
          r.status_code == 200 and r.json().get("status") == "success", r.text)
    # Agent confirms storing the secret.
    r = client.post("/api/v1/agent/command_result", json={
        "cmd_id": cmd_id, "node_id": node1, "result": "OK: SECRET_STORED",
        "agent_token": fleet_token, "agent_secret": secret})
    check("migration: agent confirmation accepted",
          r.status_code == 200 and r.json().get("status") == "success", r.text)
    conn = _db_conn()
    row = conn.execute(
        "SELECT payload, status FROM command_queue WHERE cmd_id=?",
        (cmd_id,)).fetchone()
    check("migration: rotate_secret payload wiped at terminal state",
          row is not None and row["payload"] == "{}"
          and row["status"] == "COMPLETED", str(dict(row) if row else None))
    cred = conn.execute(
        "SELECT migration_state FROM agent_credentials WHERE node_id=?",
        (node1,)).fetchone()
    check("migration: credential active after confirmation",
          cred is not None and cred["migration_state"] == "active")
    conn.close()
    # From now on the fleet token is refused for this node.
    r = _hb(client, node1, token=fleet_token, install_id=iid1)
    check("migration: fleet token refused for migrated node",
          r.json().get("status") == "rejected"
          and r.json().get("reason") == "legacy_token_refused_migrated", r.text)
    r = _hb(client, node1, secret=secret, install_id=iid1)
    check("migration: secret heartbeat still works after activation",
          r.status_code == 200 and r.json().get("status") == "success", r.text)
    r = _hb(client, node1, token=fleet_token, secret="wrong-secret",
            install_id=iid1)
    check("migration: wrong secret never falls through to fleet token",
          r.json().get("status") == "rejected"
          and r.json().get("reason") == "invalid_agent_secret", r.text)
    r = client.post("/api/v1/fleet-auth/migrate/%s" % node1,
                    headers=_auth(token), json={})
    check("migration: re-migrating a migrated node is refused",
          r.json().get("status") == "error", r.text)

    # Legacy node 2: cancel path.
    node2, iid2 = "NODE-P0-LEGACY2", "P0INSTALL0002"
    _seed_online_node(node2, iid2)
    r = client.post("/api/v1/fleet-auth/migrate/%s" % node2,
                    headers=_auth(token), json={})
    check("migration: second node migration issued", r.json().get("status") == "success", r.text)
    r = client.post("/api/v1/fleet-auth/migrate/%s/cancel" % node2,
                    headers=_auth(token), json={})
    check("migration: cancel succeeds", r.json().get("status") == "success", r.text)
    conn = _db_conn()
    cred = conn.execute(
        "SELECT 1 FROM agent_credentials WHERE node_id=? AND revoked_at IS NULL",
        (node2,)).fetchone()
    pend = conn.execute(
        "SELECT 1 FROM command_queue WHERE node_id=? AND action='rotate_secret' "
        "AND status='PENDING'", (node2,)).fetchone()
    conn.close()
    check("migration: cancel removes credential and expires the command",
          cred is None and pend is None)
    r = _hb(client, node2, token=fleet_token, install_id=iid2)
    check("migration: cancelled node keeps working on fleet token",
          r.status_code == 200 and r.json().get("status") == "success", r.text)

    # migrate-all: node2 (legacy, online) migrates; offline node skipped.
    _seed_online_node("NODE-P0-OFFLINE", "P0INSTALL0003")
    REALTIME_NODES["NODE-P0-OFFLINE"]["is_online"] = False
    r = client.post("/api/v1/fleet-auth/migrate-all",
                    headers=_auth(token), json={})
    body = r.json()
    check("migration: migrate-all migrates the online legacy node",
          "NODE-P0-LEGACY2" in body.get("migrated", []), r.text)
    check("migration: migrate-all reports the offline node as skipped",
          any(s.get("node_id") == "NODE-P0-OFFLINE"
              for s in body.get("skipped", [])), r.text)
    # Finish node2's migration via a secret heartbeat (activation path 2).
    conn = _db_conn()
    row = conn.execute(
        "SELECT payload FROM command_queue WHERE node_id=? "
        "AND action='rotate_secret' AND status='PENDING'",
        (node2,)).fetchone()
    secret2 = json.loads(row["payload"])["secret"]
    conn.close()
    r = _hb(client, node2, secret=secret2, install_id=iid2)
    check("migration: secret heartbeat activates a pending migration",
          r.status_code == 200 and r.json().get("status") == "success", r.text)
    conn = _db_conn()
    cred = conn.execute(
        "SELECT migration_state FROM agent_credentials WHERE node_id=?",
        (node2,)).fetchone()
    conn.close()
    check("migration: node2 credential active after secret heartbeat",
          cred is not None and cred["migration_state"] == "active")
    return node1, secret, node2, secret2


def test_preauth_upsert(client, fleet_token):
    # Unknown node + bad token + fresh install id: nothing is created.
    ghost, giid = "NODE-P0-GHOST", "P0GHOSTINSTALL01"
    r = _hb(client, ghost, token="bad-token", install_id=giid)
    check("pre-auth: bad-token heartbeat rejected",
          r.json().get("status") == "rejected", r.text)
    conn = _db_conn()
    row = conn.execute("SELECT 1 FROM installs WHERE install_id=?",
                       (giid,)).fetchone()
    ns = conn.execute("SELECT 1 FROM node_state WHERE node_id=?",
                      (ghost,)).fetchone()
    conn.close()
    check("pre-auth: rejected heartbeat creates no install row", row is None)
    check("pre-auth: rejected heartbeat creates no node_state row", ns is None)
    check("pre-auth: rejected heartbeat creates no live node",
          ghost not in REALTIME_NODES)
    # Revoked install: terminate, and no row is created for a fresh id.
    conn = _db_conn()
    conn.execute("INSERT OR REPLACE INTO installs (install_id, node_id, status, created_at) "
                 "VALUES ('P0REVOKED01', 'NODE-P0-LEGACY1', 'revoked', '2026-11-17')")
    conn.commit()
    conn.close()
    r = _hb(client, "NODE-P0-LEGACY1", token=fleet_token,
            install_id="P0REVOKED01")
    check("pre-auth: revoked install terminates pre-auth",
          r.json().get("status") == "terminate", r.text)
    # Bad enrollment code creates no credential.
    r = client.post("/api/v1/enroll", json={
        "code": "no-such-code", "hostname": "ghost", "os_type": "Linux"})
    check("pre-auth: bad enrollment code rejected",
          r.json().get("status") == "rejected", r.text)
    conn = _db_conn()
    n = conn.execute("SELECT COUNT(*) FROM agent_credentials").fetchone()[0]
    conn.close()
    check("pre-auth: bad enrollment created no credential rows beyond migrations",
          n == 2, str(n))
    # Unauthenticated command_result changes nothing.
    conn = _db_conn()
    conn.execute(
        "INSERT OR REPLACE INTO command_queue (cmd_id, node_id, action, payload, status, install_id) "
        "VALUES ('P0CMD0001', 'NODE-P0-LEGACY1', 'reboot', '{}', 'PENDING', 'P0INSTALL0001')")
    conn.commit()
    conn.close()
    r = client.post("/api/v1/agent/command_result", json={
        "cmd_id": "P0CMD0001", "node_id": "NODE-P0-LEGACY1",
        "result": "COMPLETED", "agent_token": "bad-token"})
    check("pre-auth: unauthenticated command_result refused",
          r.json().get("status") == "error", r.text)
    conn = _db_conn()
    row = conn.execute("SELECT status FROM command_queue WHERE cmd_id='P0CMD0001'").fetchone()
    conn.execute("DELETE FROM command_queue WHERE cmd_id='P0CMD0001'")
    conn.commit()
    conn.close()
    check("pre-auth: refused command_result leaves the command PENDING",
          row is not None and row["status"] == "PENDING")


def test_watchdog_alert_auth(client, fleet_token):
    conn = _db_conn()
    before = conn.execute(
        "SELECT COUNT(*) FROM incident_logs WHERE service='p0testsvc'").fetchone()[0]
    conn.close()
    r = client.post("/api/v1/watchdog/alert", json={
        "node_id": "NODE-P0-ALERT", "service": "p0testsvc",
        "type": "CRASH_RESTART", "message": "fake crash, no token"})
    check("alert-auth: unauthenticated alert refused",
          r.json().get("status") == "error", r.text)
    conn = _db_conn()
    after = conn.execute(
        "SELECT COUNT(*) FROM incident_logs WHERE service='p0testsvc'").fetchone()[0]
    conn.close()
    check("alert-auth: refused alert wrote no incident", after == before)
    r = client.post("/api/v1/watchdog/alert", json={
        "node_id": "NODE-P0-ALERT", "service": "p0testsvc",
        "type": "CRASH_RESTART", "message": "real crash, token auth",
        "agent_token": fleet_token})
    check("alert-auth: token-authenticated alert accepted",
          r.json().get("status") in ("alert_sent", "logged_silently"), r.text)
    conn = _db_conn()
    after2 = conn.execute(
        "SELECT COUNT(*) FROM incident_logs WHERE service='p0testsvc'").fetchone()[0]
    conn.close()
    check("alert-auth: accepted alert wrote an incident", after2 > before)


def test_command_ttl(client, token, secret1, secret2):
    node1, node2 = "NODE-P0-LEGACY1", "NODE-P0-LEGACY2"
    # Expired PENDING reboot must never be delivered; fresh one must.
    # (One live reboot per node is enforced by the dedup index, so the
    # expired and the fresh reboot live on different nodes here.)
    now = int(time.time())
    conn = _db_conn()
    conn.execute(
        "INSERT INTO command_queue (cmd_id, node_id, action, payload, status, install_id, expires_at) "
        "VALUES ('P0EXP0001', ?, 'reboot', '{}', 'PENDING', 'P0INSTALL0001', ?)",
        (node1, now - 10))
    conn.execute(
        "INSERT INTO command_queue (cmd_id, node_id, action, payload, status, install_id, expires_at) "
        "VALUES ('P0FRESH001', ?, 'reboot', '{}', 'PENDING', 'P0INSTALL0002', ?)",
        (node2, now + 300))
    # Stale PROCESSING row (20 min old) must time out, never re-deliver.
    old_ts = time.strftime("%Y-%m-%d %H:%M:%S",
                           time.gmtime(now - 1200))
    conn.execute(
        "INSERT INTO command_queue (cmd_id, node_id, action, payload, status, install_id, timestamp) "
        "VALUES ('P0STALE001', ?, 'service_action', '{}', 'PROCESSING', 'P0INSTALL0002', ?)",
        (node2, old_ts))
    conn.commit()
    conn.close()
    r = _hb(client, node2, secret=secret2, install_id="P0INSTALL0002")
    cmds = r.json().get("commands", [])
    ids = [c["cmd_id"] for c in cmds]
    check("ttl: fresh reboot is delivered", "P0FRESH001" in ids, str(ids))
    check("ttl: stale PROCESSING row is not re-delivered",
          "P0STALE001" not in ids, str(ids))
    r = _hb(client, node1, secret=secret1, install_id="P0INSTALL0001")
    ids1 = [c["cmd_id"] for c in r.json().get("commands", [])]
    check("ttl: expired reboot is not delivered",
          "P0EXP0001" not in ids1, str(ids1))
    conn = _db_conn()
    exp = conn.execute("SELECT status FROM command_queue WHERE cmd_id='P0EXP0001'").fetchone()
    stale = conn.execute("SELECT status FROM command_queue WHERE cmd_id='P0STALE001'").fetchone()
    conn.execute("DELETE FROM command_queue WHERE cmd_id IN ('P0EXP0001','P0FRESH001','P0STALE001')")
    conn.commit()
    conn.close()
    check("ttl: expired command marked EXPIRED",
          exp is not None and exp["status"] == "EXPIRED", str(dict(exp) if exp else None))
    check("ttl: stale PROCESSING command marked TIMEOUT",
          stale is not None and stale["status"] == "TIMEOUT", str(dict(stale) if stale else None))
    # Reboot dedup: two dispatches queue exactly one live reboot (the
    # older one is superseded). Called directly, not through the HTTP
    # endpoint: perform_action fires _dispatch_to_agent as a
    # fire-and-forget background task, and TestClient does not run
    # such tasks after the response — production uvicorn does. The
    # live-boot test covers the HTTP path against a real server.
    import asyncio as _aio
    from app.api.nodes import _dispatch_to_agent
    _aio.run(_dispatch_to_agent(node1, "reboot", {}, timeout=5))
    _aio.run(_dispatch_to_agent(node1, "reboot", {}, timeout=5))
    conn = _db_conn()
    rows = conn.execute(
        "SELECT cmd_id, status, expires_at FROM command_queue "
        "WHERE node_id=? AND action='reboot' AND status='PENDING'",
        (node1,)).fetchall()
    sup = conn.execute(
        "SELECT cmd_id FROM command_queue "
        "WHERE node_id=? AND action='reboot' AND status='SUPERSEDED'",
        (node1,)).fetchall()
    conn.close()
    check("ttl: exactly one live reboot queued for the node",
          len(rows) == 1, str([dict(x) for x in rows]))
    check("ttl: the older reboot was superseded, not queued twice",
          len(sup) == 1, str([dict(x) for x in sup]))
    if rows:
        check("ttl: queued reboot carries a 300 s TTL",
              rows[0]["expires_at"] is not None
              and rows[0]["expires_at"] - int(time.time()) <= 300
              and rows[0]["expires_at"] - int(time.time()) > 200,
              str(dict(rows[0])))
        conn = _db_conn()
        conn.execute("DELETE FROM command_queue WHERE node_id=? AND action='reboot'",
                     (node1,))
        conn.commit()
        conn.close()


def test_backup(client, token):
    from app.api import backup as _bk
    r = client.post("/api/v1/backup", headers=_auth(token), json={})
    check("backup: on-demand create succeeds",
          r.status_code == 200, r.text)
    rec = r.json()["backup"]
    path = os.path.join(_TEMP_DIR, "backups", rec["filename"])
    check("backup: file exists on disk", os.path.exists(path))
    ok, err = _bk.verify_backup_file(path)
    check("backup: file passes integrity + tables + users", ok, err)
    r = client.get("/api/v1/backup", headers=_auth(token))
    check("backup: list shows the backup with retention limit 7",
          r.status_code == 200 and r.json().get("retention_limit") == 7
          and len(r.json()["backups"]) == 1, r.text)
    bid = r.json()["backups"][0]["id"]
    r = client.get("/api/v1/backup/%d/download" % bid, headers=_auth(token))
    check("backup: download returns bytes",
          r.status_code == 200 and len(r.content) > 0, str(r.status_code))
    conn = _db_conn()
    conn.execute("INSERT OR REPLACE INTO node_state (node_id, data, updated_at) "
                 "VALUES ('NODE-P0-MARKER', '{}', '2026-11-17')")
    conn.commit()
    conn.close()
    r = client.post("/api/v1/backup/%d/restore" % bid, headers=_auth(token),
                    json={})
    check("backup: restore succeeds", r.status_code == 200, r.text)
    conn = _db_conn()
    marker = conn.execute("SELECT 1 FROM node_state WHERE node_id='NODE-P0-MARKER'").fetchone()
    conn.close()
    check("backup: restore rolled the DB back (marker row gone)",
          marker is None)
    r = client.get("/api/v1/nodes", headers=_auth(token))
    check("backup: API still answers after restore",
          r.status_code == 200, str(r.status_code))
    # Corrupt the backup file on disk: restore must refuse, live DB stays usable.
    with open(path, "wb") as fh:
        fh.write(b"this is not a sqlite database")
    r = client.post("/api/v1/backup/%d/restore" % bid, headers=_auth(token),
                    json={})
    check("backup: corrupt backup restore refused",
          r.status_code != 200 or r.json().get("status") == "error", r.text)
    r = client.get("/api/v1/nodes", headers=_auth(token))
    check("backup: live DB still usable after refused restore",
          r.status_code == 200, str(r.status_code))


def test_port_closed():
    import inspect
    from app.api import watchdog as _wd
    src = inspect.getsource(_wd)
    check("port-closed: master never pushes to the agent local port",
          ":5000/" not in src and "agent_tokens" not in src)
    from app.api.installers import LINUX_AGENT_TEMPLATE, WINDOWS_AGENT_TEMPLATE
    check("port-closed: linux agent has no listener or handler",
          "ActionHandler" not in LINUX_AGENT_TEMPLATE
          and "HTTPServer(('0.0.0.0'" not in LINUX_AGENT_TEMPLATE)
    check("port-closed: windows agent never had a listener (static review)",
          "HttpListener" in WINDOWS_AGENT_TEMPLATE
          and WINDOWS_AGENT_TEMPLATE.count("HttpListener") == 1)  # only the ACME challenge listener
    check("port-closed: both agents handle rotate_secret",
          "rotate_secret" in LINUX_AGENT_TEMPLATE
          and "rotate_secret" in WINDOWS_AGENT_TEMPLATE)


def test_sunset(client, token, fleet_token, node1, secret1):
    # A third node that NEVER migrates: the sunset checks need a node
    # whose fleet token is still legitimate before sunset.
    node3, iid3 = "NODE-P0-LEGACY3", "P0INSTALL0003"
    _seed_online_node(node3, iid3)
    r = _hb(client, node3, token=fleet_token, install_id=iid3)
    check("sunset: unmigrated node heartbeats on fleet token before sunset",
          r.status_code == 200 and r.json().get("status") == "success", r.text)
    r = client.get("/api/v1/fleet-auth/status", headers=_auth(token))
    check("sunset: status endpoint answers with counts",
          r.status_code == 200 and "legacy_count" in r.json()
          and "sunset_active" in r.json(), r.text)
    r = client.post("/api/v1/fleet-auth/sunset", headers=_auth(token),
                    json={"sunset_at": "not-a-date"})
    check("sunset: unparseable date refused",
          r.json().get("status") == "error", r.text)
    r = client.post("/api/v1/fleet-auth/sunset", headers=_auth(token),
                    json={"sunset_at": "2020-01-01"})
    check("sunset: past date sets sunset active",
          r.json().get("status") == "success"
          and r.json().get("sunset_active") is True, r.text)
    r = _hb(client, node3, token=fleet_token, install_id=iid3)
    check("sunset: legacy heartbeat refused after sunset",
          r.json().get("status") == "rejected"
          and r.json().get("reason") == "fleet_token_sunset", r.text)
    r = client.get("/api/v1/installers/install.sh?token=%s" % fleet_token)
    check("sunset: fresh installer download with token refused",
          r.status_code == 403, str(r.status_code))
    r = client.get("/api/v1/installers/install.sh?token=%s&upgrade=1" % fleet_token)
    check("sunset: upgrade download still allowed (safety updates)",
          r.status_code == 200, str(r.status_code))
    r = client.post("/api/v1/enrollment/code", headers=_auth(token), json={})
    code = r.json().get("code", "")
    r = client.get("/api/v1/installers/install.sh", headers={"X-Enrollment-Code": code})
    check("sunset: code-based install still works after sunset",
          r.status_code == 200, str(r.status_code))
    r = _hb(client, node1, secret=secret1, install_id="P0INSTALL0001")
    check("sunset: per-agent secret heartbeat unaffected by sunset",
          r.status_code == 200 and r.json().get("status") == "success", r.text)
    r = client.post("/api/v1/fleet-auth/sunset/clear", headers=_auth(token),
                    json={})
    check("sunset: clear restores the token",
          r.json().get("status") == "success"
          and r.json().get("sunset_active") is False, r.text)
    r = _hb(client, node3, token=fleet_token, install_id=iid3)
    check("sunset: legacy heartbeat works again after clear",
          r.status_code == 200 and r.json().get("status") == "success", r.text)


def main():
    client = TestClient(_main.app, raise_server_exceptions=False)
    token = _login(client)
    r = client.get("/api/v1/fleet-auth/status")
    check("fleet-auth: status endpoint requires login", r.status_code in (401, 403),
          str(r.status_code))
    fleet_token = test_rotation(client, token)
    node1, secret1, node2, secret2 = test_migration(client, token, fleet_token)
    test_preauth_upsert(client, fleet_token)
    test_watchdog_alert_auth(client, fleet_token)
    test_command_ttl(client, token, secret1, secret2)
    test_backup(client, token)
    test_port_closed()
    test_sunset(client, token, fleet_token, node1, secret1)
    print("\nPhase 0 suite: %d passed, %d failed" % (len(PASSED), len(FAILED)))
    if FAILED:
        print("FAILED: %s" % ", ".join(FAILED))
        sys.exit(1)
    print("SUCCESS: All Phase 0 tests passed!")


if __name__ == "__main__":
    main()
