#!/usr/bin/env python3
"""Server Doctor - Phase 6 (push channel, agent auto-update, 500+ nodes
proof is the separate scale harness) verification suite.

Covers, on a throwaway temp DB only (never the live DB):
 A. Wave computation: 1 canary, then 10% / 50% / 100% cumulative;
    empty waves dropped; deterministic order (sorted input -> the
    first node is the canary); opted-in nodes only (the API filters).
 B. Opt-in: default OFF, never offered when not opted in; set/get/
    list round-trip; the API refuses an unknown node.
 C. Health gate: a wave does not advance while a node has not
    reported the new version; reporting it is not enough — the gate
    needs 15 minutes of healthy heartbeats; a stale heartbeat after
    updating fails the gate; a skipped node stops counting.
 D. Halt: an agent reporting FAILED on the update command halts the
    rollout (via the real command_result endpoint) and writes the
    AGENT_UPDATE_HALTED incident; 15 minutes of silence after the
    offer halts it too; a halted rollout never resumes.
 E. Checksum agreement: the master's staged SHA-256 (from the raw
    templates) equals the agent's own hash of the rendered,
    downloaded code — for Linux (the real agent function, executed
    from the extracted template) and Windows (the same regex rules
    re-implemented in Python; PowerShell never runs on this VM);
    a tampered download hashes differently; the upgrade handlers
    refuse on mismatch and keep the running agent.
 F. Push channel (long-poll): unauthenticated poll is rejected; a
    queued command is delivered at once and marked PROCESSING so
    the heartbeat cannot deliver it again; an expired command is
    never delivered; a revoked install gets terminate; the heartbeat
    still delivers the same command when the poll never runs.
 G. Rollouts API: staging a version records both platform hashes;
    re-staging the same version with identical templates is
    refused; creating a rollout needs opted-in online nodes and
    opens wave 1 at once; advancing before the gate passes is
    refused with the exact unmet condition; pause/resume work; a
    halted rollout cannot resume; rollback restores the previous
    snapshot, re-queues the upgrade to the rollout's nodes only,
    and leaves the live templates restorable from its backup.
 H. Status endpoint: live agent version, staged record, active
    rollout, opted-in nodes, and the honest master-self-update
    position (not supported).

The 500-node proof is NOT in this suite: it is the scale harness
(phase6-scale-test.py in the goal dir), run separately because it
boots a real backend and 500 simulated nodes.

Run: ~/workspace/.sd-test-venv/bin/python tests/test_phase6.py
"""
import sys
import os
import ast
import datetime
import hashlib
import json
import re
import sqlite3
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_TEMP_DIR = tempfile.mkdtemp(prefix="sd-phase6-tests-")
_TEMP_DB = os.path.join(_TEMP_DIR, "test.db")
import app.core.db as _db
_db.DB_PATH = _TEMP_DB
# The async/sync settings layer has its own DB_PATH global (the
# same trap test_roadmap_phase0 sets both for); without this, the
# async endpoints (heartbeat, command_result, poll) read and write
# the default database path instead of the temp DB.
import app.api.settings as _settings
_settings.DB_PATH = _TEMP_DB
_db.init_db()

from app.core import agent_updates as au
from app.core.state import REALTIME_NODES
import app.main as _main
from fastapi.testclient import TestClient

PASSED = []
FAILED = []

TEMPLATE_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "app", "templates")


def check(name, cond, extra=""):
    if cond:
        PASSED.append(name)
        print("PASS: %s" % name)
    else:
        FAILED.append(name)
        print("FAIL: %s %s" % (name, extra))


def _conn():
    conn = sqlite3.connect(_TEMP_DB, timeout=20)
    conn.row_factory = sqlite3.Row
    return conn


def _now():
    return int(time.time())


def _now_iso():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _live_entry(node_id, version="1.0", online=True, install_id=None):
    return {"id": node_id, "node_id": node_id,
            "hostname": node_id.lower(), "os_type": "Linux",
            "agent_version": version, "is_online": online,
            "install_id": install_id or ("INST-" + node_id),
            "last_heartbeat": datetime.datetime.now().isoformat(),
            "ip_address": "127.0.0.1"}


def _seed_record(version, hashes=None):
    """A staged agent_updates row; hashes default to the live
    templates' stage-time hashes."""
    if hashes is None:
        hashes, err = au.template_hashes(TEMPLATE_DIR)
        assert hashes and not err, err
    conn = _conn()
    try:
        cur = conn.execute(
            "INSERT INTO agent_updates (version, target, status, sha256,"
            " previous_version, cmd_ids, created_at, created_by, notes,"
            " linux_sha256, windows_sha256)"
            " VALUES (?, 'fleet', 'staged', ?, '', '[]', ?, 'test', '',"
            " ?, ?)",
            (version, hashes[0], _now_iso(), hashes[0], hashes[1]))
        rid = cur.lastrowid
        conn.commit()
        return rid
    finally:
        conn.close()


def _set_node_times(rollout_id, node_id, updated_at=None,
                    last_healthy_at=None, offered_at=None):
    conn = _conn()
    try:
        sets, params = [], []
        if updated_at is not None:
            sets.append("updated_at=?")
            params.append(updated_at)
        if last_healthy_at is not None:
            sets.append("last_healthy_at=?")
            params.append(last_healthy_at)
        if offered_at is not None:
            sets.append("offered_at=?")
            params.append(offered_at)
        if sets:
            conn.execute(
                "UPDATE agent_rollout_nodes SET %s WHERE rollout_id=?"
                " AND node_id=?" % ", ".join(sets),
                params + [rollout_id, node_id])
            conn.commit()
    finally:
        conn.close()


def _rollout_status(rollout_id):
    r = au.get_rollout(rollout_id)
    return r["status"] if r else None


# ---------------------------------------------------------------- A. waves

def test_waves():
    check("A empty fleet has no waves", au.compute_waves([]) == [])
    check("A 1 node is one wave of 1",
          au.compute_waves(["N1"]) == [["N1"]])
    check("A 2 nodes roll out as [1, 1]",
          au.compute_waves(["N1", "N2"]) == [["N1"], ["N2"]])
    got = au.compute_waves(["N%02d" % i for i in range(1, 11)])
    check("A 10 nodes split [1, 4, 5]",
          [len(w) for w in got] == [1, 4, 5], str([len(w) for w in got]))
    got = au.compute_waves(["N%02d" % i for i in range(1, 21)])
    check("A 20 nodes split [1, 1, 8, 10]",
          [len(w) for w in got] == [1, 1, 8, 10],
          str([len(w) for w in got]))
    got = au.compute_waves(["N%03d" % i for i in range(1, 101)])
    check("A 100 nodes split [1, 9, 40, 50]",
          [len(w) for w in got] == [1, 9, 40, 50],
          str([len(w) for w in got]))
    nodes = ["N%03d" % i for i in range(1, 101)]
    check("A waves are deterministic (same input, same split)",
          au.compute_waves(nodes) == au.compute_waves(list(nodes)))
    check("A the canary is the first sorted node",
          au.compute_waves(sorted(nodes))[0] == [nodes[0]])
    check("A every node appears exactly once",
          sorted(n for w in au.compute_waves(nodes) for n in w) == nodes)


# ---------------------------------------------------------------- B. opt-in

def test_opt_in():
    check("B opt-in defaults OFF for an unknown node",
          au.get_opt_in("NODE-NEVER-SEEN") is False)
    check("B no nodes are opted in at first",
          au.opted_in_node_ids() == [])
    au.set_opt_in("NODE-A", True, "test")
    au.set_opt_in("NODE-B", True, "test")
    check("B opt-in round-trips",
          au.get_opt_in("NODE-A") is True
          and au.get_opt_in("NODE-B") is True)
    check("B opted-in list has both nodes",
          sorted(au.opted_in_node_ids()) == ["NODE-A", "NODE-B"])
    au.set_opt_in("NODE-B", False, "test")
    check("B opting out removes the node",
          au.get_opt_in("NODE-B") is False
          and au.opted_in_node_ids() == ["NODE-A"])
    rows = {r["node_id"]: r["opted_in"] for r in au.list_opt_ins()}
    check("B list_opt_ins reflects the states",
          rows.get("NODE-A") is True and rows.get("NODE-B") is False,
          str(rows))
    # A node that never opted in is never in a rollout's targets:
    # create_rollout takes an explicit list, and the API builds that
    # list from opted_in_node_ids() only (proved in section G).
    check("B a never-opted-in node is not in the opted-in list",
          "NODE-NEVER-SEEN" not in au.opted_in_node_ids())


# ---------------------------------------------------------------- C. gate

def test_health_gate():
    hashes, err = au.template_hashes(TEMPLATE_DIR)
    assert hashes and not err, err
    record_id = _seed_record("1.1", hashes)
    live = {"NODE-C1": _live_entry("NODE-C1"),
            "NODE-C2": _live_entry("NODE-C2")}
    rollout, err = au.create_rollout(record_id, ["NODE-C1", "NODE-C2"],
                                     "test", "1.1")
    assert rollout and not err, err
    rid = rollout["id"]
    check("C rollout is created running on wave 1",
          rollout["status"] == "running" and rollout["current_wave"] == 1)
    check("C wave membership is frozen [canary, wave 2]",
          [n["node_id"] for n in rollout["nodes"]] == ["NODE-C1", "NODE-C2"]
          and [n["wave"] for n in rollout["nodes"]] == [1, 2])
    queued, errors = au.open_wave(rid, 1, au.get_staged_record(record_id),
                                  live)
    check("C wave 1 opens: 1 command queued, no errors",
          queued == 1 and errors == [], str(errors))
    node = au.get_rollout(rid)["nodes"][0]
    check("C canary is offered with a command id",
          node["state"] == "offered" and node["cmd_id"]
          and node["offered_at"], str(node))
    # The command carries the version pin + both hashes.
    conn = _conn()
    row = conn.execute(
        "SELECT action, payload, status, expires_at FROM command_queue"
        " WHERE cmd_id=?", (node["cmd_id"],)).fetchone()
    conn.close()
    payload = json.loads(row["payload"])
    check("C queued command is a sealed upgrade_agent with the pin",
          row["action"] == "upgrade_agent"
          and payload.get("version") == "1.1"
          and payload.get("record_id") == record_id
          and payload.get("linux_sha256") == hashes[0]
          and payload.get("windows_sha256") == hashes[1]
          and row["status"] == "PENDING"
          and row["expires_at"] > _now(), str(payload))
    # Gate: the canary has not reported the new version yet.
    passed, detail = au.wave_gate(rid, 1)
    check("C gate refuses before the canary reports the new version",
          passed is False and "waiting for" in detail, detail)
    summary = au.evaluate_rollout(rid, live)
    check("C evaluate does not advance an un-updated wave",
          summary["advanced_to"] is None
          and summary["completed"] is False, str(summary))
    # The canary heartbeats on 1.1: marked updated, but the gate
    # still refuses — 15 minutes of healthy heartbeats are needed.
    live["NODE-C1"]["agent_version"] = "1.1"
    summary = au.evaluate_rollout(rid, live)
    check("C canary reporting 1.1 is marked updated",
          summary["marked_updated"] == ["NODE-C1"], str(summary))
    passed, detail = au.wave_gate(rid, 1)
    check("C gate refuses right after the update (15-min rule)",
          passed is False and "15 min" in detail, detail)
    # 16 minutes of healthy heartbeats: the gate passes and wave 2
    # opens on the next evaluation.
    _set_node_times(rid, "NODE-C1", updated_at=_now() - 16 * 60,
                    last_healthy_at=_now() - 30)
    passed, detail = au.wave_gate(rid, 1)
    check("C gate passes after 15 min of healthy heartbeats",
          passed is True, detail)
    summary = au.evaluate_rollout(rid, live)
    check("C evaluate advances to wave 2 and offers it",
          summary["advanced_to"] == 2 and summary["queued"] == 1,
          str(summary))
    # Stale heartbeat after updating fails the gate (direct check:
    # evaluate would refresh last_healthy_at for a healthy node, so
    # the stale branch is proven on wave_gate itself).
    _set_node_times(rid, "NODE-C1", updated_at=_now() - 16 * 60,
                    last_healthy_at=_now() - 600)
    passed, detail = au.wave_gate(rid, 1)
    check("C gate refuses when the updated node stopped heartbeating",
          passed is False and "stopped heartbeating" in detail, detail)
    _set_node_times(rid, "NODE-C1", last_healthy_at=_now())
    # Skipping the wave-2 node lets the gate pass without it.
    updated, err = au.skip_rollout_node(rid, "NODE-C2", "test",
                                        "stuck offline in the test")
    check("C skip-node records the skip",
          updated is not None and not err, str(err))
    passed, detail = au.wave_gate(rid, 2)
    check("C gate passes for a wave whose only member was skipped",
          passed is True, detail)


# ---------------------------------------------------------------- D. halt

def _mark_cmd_failed_via_api(client, fleet_token, cmd_id, node_id):
    # The agent heartbeats before it ever reports a result (the
    # real flow); the heartbeat registers the node and its install.
    client.post("/api/v1/agent/heartbeat", json={
        "node_id": node_id, "hostname": node_id.lower(),
        "os_type": "Linux", "cpu_usage": 1, "ram_usage": 2,
        "disk_usage": 3, "agent_token": fleet_token,
        "install_id": "INST-" + node_id})
    r = client.post("/api/v1/agent/command_result", json={
        "cmd_id": cmd_id, "node_id": node_id,
        "result": "FAILED: Downloaded agent code checksum mismatch"
                  " (expected abc, got def). Agent kept running.",
        "agent_token": fleet_token})
    assert r.status_code == 200, r.text
    conn = _conn()
    row = conn.execute(
        "SELECT status FROM command_queue WHERE cmd_id=?",
        (cmd_id,)).fetchone()
    conn.close()
    return row["status"] if row else None


def test_halt(client, fleet_token):
    hashes, err = au.template_hashes(TEMPLATE_DIR)
    assert hashes and not err, err
    # D1: FAILED command result halts the rollout + incident.
    record_id = _seed_record("1.1", hashes)
    live = {"NODE-D1": _live_entry("NODE-D1")}
    rollout, err = au.create_rollout(record_id, ["NODE-D1"], "test", "1.1")
    assert rollout and not err, err
    rid = rollout["id"]
    au.open_wave(rid, 1, au.get_staged_record(record_id), live)
    cmd_id = au.get_rollout(rid)["nodes"][0]["cmd_id"]
    status = _mark_cmd_failed_via_api(client, fleet_token, cmd_id,
                                      "NODE-D1")
    check("D the real command_result path marks the command FAILED",
          status == "FAILED", str(status))
    summary = au.evaluate_rollout(rid, live)
    check("D a FAILED update halts the rollout",
          summary["halted"] is not None
          and "reported the update failed" in summary["halted"],
          str(summary))
    check("D halted rollout status is halted",
          _rollout_status(rid) == "halted")
    conn = _conn()
    row = conn.execute(
        "SELECT incident_type FROM incident_logs WHERE incident_type=?"
        " ORDER BY timestamp DESC LIMIT 1",
        ("AGENT_UPDATE_HALTED",)).fetchone()
    conn.close()
    check("D halt writes the AGENT_UPDATE_HALTED incident",
          row is not None)
    # D2: 15 minutes of silence after the offer halts it too.
    record_id2 = _seed_record("1.1", hashes)
    live2 = {"NODE-D2": _live_entry("NODE-D2")}
    rollout2, err = au.create_rollout(record_id2, ["NODE-D2"], "test",
                                      "1.1")
    assert rollout2 and not err, err
    rid2 = rollout2["id"]
    au.open_wave(rid2, 1, au.get_staged_record(record_id2), live2)
    _set_node_times(rid2, "NODE-D2", offered_at=_now() - 16 * 60)
    summary = au.evaluate_rollout(rid2, {})  # node silent: no live entry
    check("D 15 min of silence after the offer halts the rollout",
          summary["halted"] is not None and "silent" in summary["halted"],
          str(summary))
    check("D silent rollout status is halted",
          _rollout_status(rid2) == "halted")
    return rid


# ---------------------------------------------------------------- E. checksums

DUMMY = {
    "{{MASTER_URL_BASE}}": "http://192.168.56.20:8001",
    "{{SECURE_TOKEN}}": "TEST_TOKEN_12345",
    "{{AGENT_VERSION}}": "1.1",
    "{{MASTER_ALERT_API}}": "http://192.168.56.20:8001/api/v1/watchdog/alert",
    "{{MASTER_HEARTBEAT}}": "http://192.168.56.20:8001/api/v1/agent/heartbeat",
    "{{MASTER_RESULT_API}}": "http://192.168.56.20:8001/api/v1/agent/command_result",
    "{{MASTER_RESULT}}": "http://192.168.56.20:8001/api/v1/agent/command_result",
    "{{MASTER_ALERT_URL}}": "http://192.168.56.20:8001/api/v1/watchdog/alert",
    "{{MASTER_POLL}}": "http://192.168.56.20:8001/api/v1/agent/poll",
    "{{INSTALL_ID}}": "TESTINSTALLID1234",
    "{{ENROLL_CODE}}": "TESTCODE123",
}


def _render(template):
    s = template
    for k, v in DUMMY.items():
        s = s.replace(k, v)
    return s


def _load_linux_ota():
    """The real _ota_canonical_code/_ota_sha256 from the Linux agent
    template, executed up to (not including) the main loop."""
    from app.api.installers import LINUX_AGENT_TEMPLATE
    src = _render(LINUX_AGENT_TEMPLATE)
    start = src.index("# --- Phase 6: OTA checksum verification")
    end = src.index("def _self_destruct():")
    ns = {"__name__": "agent_phase6_linux",
          "MASTER_HEARTBEAT_URL": DUMMY["{{MASTER_HEARTBEAT}}"]}
    exec(compile(ast.parse(src[start:end]), "linux_agent_ota", "exec"),
         ns)
    return ns, src


def _win_canonical(code, master_hb):
    """Get-OtaCanonicalCode, re-implemented in Python with the same
    regexes (PowerShell never runs on this VM — the rules, not the
    interpreter, are what this check proves)."""
    code = code.replace("\r\n", "\n").replace("\r", "\n")
    for name in ("MASTER_HB", "MASTER_RES", "MASTER_ALERT", "MASTER_POLL",
                 "AGENT_TOKEN", "AGENT_VERSION", "INSTALL_ID", "ENROLL_CODE"):
        code = re.sub(r"(?m)\$" + name + r"\s*=\s*'[^']*';",
                      "$" + name + " = '';", code)
    base = re.sub(r"/api/v1/.*", "", master_hb)
    if base:
        code = code.replace(base, "")
    code = re.sub(r"\$ENROLL_CODE\s+-ne\s+'[^']*'",
                  "$ENROLL_CODE -ne ''", code)
    return code


def test_checksums():
    from app.api.installers import (LINUX_AGENT_TEMPLATE,
                                    WINDOWS_AGENT_TEMPLATE)
    hashes, err = au.template_hashes(TEMPLATE_DIR)
    assert hashes and not err, err
    linux_hash, windows_hash = hashes
    # Linux: the agent's own function on the rendered download.
    ns, rendered = _load_linux_ota()
    extracted = au.extract_linux_agent_code(rendered)
    assert extracted is not None
    agent_hash = ns["_ota_sha256"](extracted)
    check("E master staged hash == agent hash of the rendered Linux code",
          agent_hash == linux_hash, "%s vs %s" % (agent_hash, linux_hash))
    check("E master hash is stable across extractions",
          au.code_sha256(au.extract_linux_agent_code(
              LINUX_AGENT_TEMPLATE)) == linux_hash)
    tampered = extracted.replace("AGENT_TOKEN", "AGENT_T0KEN", 1)
    check("E a tampered Linux download hashes differently",
          ns["_ota_sha256"](tampered) != linux_hash)
    check("E Linux template carries the checksum gate",
          "checksum mismatch" in rendered
          and "Agent kept running" in rendered)
    check("E Linux upgrade downloads the version-pinned package",
          "/api/v1/installers/agent/" in rendered)
    check("E Linux template carries the push poll + staging list",
          "MASTER_POLL" in rendered and "_PENDING_PUSH_CMDS" in rendered)
    # Windows: same rules, re-implemented.
    rendered_win = _render(WINDOWS_AGENT_TEMPLATE)
    extracted_win = au.extract_windows_agent_code(rendered_win)
    assert extracted_win is not None
    canon = _win_canonical(extracted_win, DUMMY["{{MASTER_HEARTBEAT}}"])
    win_hash = hashlib.sha256(canon.encode("utf-8")).hexdigest()
    check("E master staged hash == agent hash of the rendered Windows code",
          win_hash == windows_hash, "%s vs %s" % (win_hash, windows_hash))
    tampered_win = extracted_win.replace("MASTER_HB", "MASTER_HC", 1)
    canon_t = _win_canonical(tampered_win, DUMMY["{{MASTER_HEARTBEAT}}"])
    check("E a tampered Windows download hashes differently",
          hashlib.sha256(canon_t.encode("utf-8")).hexdigest()
          != windows_hash)
    check("E Windows template carries the checksum gate",
          "checksum mismatch" in rendered_win
          and "Agent kept running" in rendered_win)
    check("E Windows upgrade downloads the version-pinned package",
          "/api/v1/installers/agent/" in rendered_win)
    check("E Windows template carries the push poll + staging list",
          "MASTER_POLL" in rendered_win and "PendingPushCmds" in rendered_win)
    # Delimiter balance on the whole Windows template (the same
    # check test_phase7 runs for its block).
    for open_c, close_c, label in (("{", "}", "braces"),
                                   ("(", ")", "parens"),
                                   ("[", "]", "brackets")):
        check("E Windows template %s are balanced" % label,
              rendered_win.count(open_c) == rendered_win.count(close_c),
              "%d vs %d" % (rendered_win.count(open_c),
                            rendered_win.count(close_c)))


# ---------------------------------------------------------------- F. push

def _admin_headers(client):
    res = client.post("/api/v1/auth/login",
                      json={"username": "admin", "password": "admin@123"})
    assert res.status_code == 200, "login failed: %s" % res.text
    token = res.json().get("access_token") or res.json()["token"]
    return {"Authorization": "Bearer " + token}


def _queue_cmd(node_id, action="get_services", payload=None,
               expires_at=None, install_id=None):
    import uuid as _uuid
    cmd_id = _uuid.uuid4().hex
    conn = _conn()
    try:
        conn.execute(
            "INSERT INTO command_queue (cmd_id, node_id, action, payload,"
            " status, install_id, expires_at) VALUES (?, ?, ?, ?,"
            " 'PENDING', ?, ?)",
            (cmd_id, node_id, action, json.dumps(payload or {}),
             install_id, expires_at))
        conn.commit()
    finally:
        conn.close()
    return cmd_id


def _cmd_status(cmd_id):
    conn = _conn()
    try:
        row = conn.execute(
            "SELECT status FROM command_queue WHERE cmd_id=?",
            (cmd_id,)).fetchone()
        return row["status"] if row else None
    finally:
        conn.close()


def test_push(client, fleet_token):
    node = "NODE-P1"
    install_id = "INST-NODE-P1"
    REALTIME_NODES[node] = _live_entry(node, install_id=install_id)
    body = {"node_id": node, "agent_token": fleet_token,
            "install_id": install_id, "wait_sec": 1}
    # Unauthenticated poll is rejected.
    r = client.post("/api/v1/agent/poll", json=dict(
        body, agent_token="wrong-token"))
    check("F poll with a wrong token is rejected",
          r.status_code == 200 and r.json().get("status") == "rejected",
          r.text[:200])
    # A queued command is delivered at once...
    cmd_id = _queue_cmd(node, install_id=install_id)
    r = client.post("/api/v1/agent/poll", json=body)
    got = r.json()
    check("F poll delivers the queued command at once",
          r.status_code == 200 and got.get("status") == "success"
          and any(c.get("cmd_id") == cmd_id
                  for c in got.get("commands") or []),
          r.text[:300])
    check("F delivered command is marked PROCESSING",
          _cmd_status(cmd_id) == "PROCESSING")
    # ...and never delivered a second time.
    r = client.post("/api/v1/agent/poll", json=body)
    check("F a second poll does not re-deliver the command",
          r.status_code == 200 and r.json().get("commands") == [],
          r.text[:200])
    # An expired command is never delivered.
    expired_id = _queue_cmd(node, install_id=install_id,
                            expires_at=_now() - 10)
    r = client.post("/api/v1/agent/poll", json=body)
    check("F an expired command is never delivered",
          r.status_code == 200
          and all(c.get("cmd_id") != expired_id
                  for c in r.json().get("commands") or []),
          r.text[:200])
    check("F the expired command stays PENDING (expiry is a filter, "
          "not a rewrite)",
          _cmd_status(expired_id) == "PENDING")
    # The heartbeat still delivers the same command when the poll
    # never runs.
    hb_id = _queue_cmd(node, action="restart_service",
                       payload={"service": "nginx"},
                       install_id=install_id)
    r = client.post("/api/v1/agent/heartbeat", json={
        "node_id": node, "hostname": node.lower(), "os_type": "Linux",
        "cpu_usage": 1, "ram_usage": 2, "disk_usage": 3,
        "agent_token": fleet_token, "install_id": install_id})
    hb = r.json()
    check("F heartbeat still delivers the queued command",
          r.status_code == 200
          and any(c.get("cmd_id") == hb_id
                  for c in hb.get("commands") or []),
          r.text[:300])
    # A revoked install gets terminate.
    conn = _conn()
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS installs (install_id TEXT"
            " PRIMARY KEY, node_id TEXT, status TEXT, created_at TEXT)")
        conn.execute(
            "INSERT OR REPLACE INTO installs (install_id, node_id,"
            " status, created_at) VALUES (?, ?, 'revoked', ?)",
            ("INST-REVOKED", node, _now_iso()))
        conn.commit()
    finally:
        conn.close()
    r = client.post("/api/v1/agent/poll", json=dict(
        body, install_id="INST-REVOKED"))
    check("F poll for a revoked install returns terminate",
          r.status_code == 200 and r.json().get("status") == "terminate",
          r.text[:200])


# ---------------------------------------------------------------- G. API

def _scaffold_previous_record(version, src_linux, src_windows):
    """A staged record whose snapshot is the given template files
    (the genuine 1.0 package for the rollback test). Its created_at
    is set after every other record so the rollback picks it as the
    previous version."""
    import shutil as _shutil
    hashes = (au.code_sha256(au.extract_linux_agent_code(
        open(src_linux).read())),
        au.code_sha256(au.extract_windows_agent_code(
            open(src_windows).read())))
    conn = _conn()
    try:
        later = (datetime.datetime.now()
                 + datetime.timedelta(seconds=120)).strftime(
                     "%Y-%m-%d %H:%M:%S")
        cur = conn.execute(
            "INSERT INTO agent_updates (version, target, status, sha256,"
            " previous_version, cmd_ids, created_at, created_by, notes,"
            " linux_sha256, windows_sha256)"
            " VALUES (?, 'fleet', 'staged', ?, '', '[]', ?, 'test', '',"
            " ?, ?)",
            (version, hashes[0], later, hashes[0], hashes[1]))
        rid = cur.lastrowid
        conn.commit()
    finally:
        conn.close()
    snap = os.path.join(os.path.dirname(_TEMP_DB), "agent_snapshots",
                        str(rid))
    os.makedirs(snap, exist_ok=True)
    _shutil.copyfile(src_linux, os.path.join(snap, "linux_agent.sh"))
    _shutil.copyfile(src_windows,
                     os.path.join(snap, "windows_agent.ps1"))
    return rid, hashes


def test_rollouts_api(client, hdr, halted_rid):
    # Staging a version records both platform hashes.
    hashes, err = au.template_hashes(TEMPLATE_DIR)
    assert hashes and not err, err
    r = client.post("/api/v1/updates/agent/stage", headers=hdr,
                    json={"version": "1.2"})
    check("G staging version 1.2 succeeds",
          r.status_code == 200 and r.json().get("status") == "success",
          r.text[:300])
    rec = r.json().get("update") or {}
    check("G staged record carries both platform hashes",
          rec.get("linux_sha256") == hashes[0]
          and rec.get("windows_sha256") == hashes[1], str(rec)[:200])
    record_id = rec.get("id")
    r = client.post("/api/v1/updates/agent/stage", headers=hdr,
                    json={"version": "1.2"})
    check("G re-staging the same version with identical templates "
          "is refused",
          r.status_code == 400 and "already staged" in r.text,
          r.text[:200])
    # A rollout needs opted-in online nodes.
    r = client.post("/api/v1/updates/agent/rollouts", headers=hdr,
                    json={"record_id": record_id})
    check("G rollout with no opted-in nodes is refused",
          r.status_code == 400 and "No opted-in online nodes" in r.text,
          r.text[:200])
    r = client.post("/api/v1/updates/agent/opt-in", headers=hdr,
                    json={"node_id": "NODE-NEVER-SEEN", "opted_in": True})
    check("G opt-in for an unknown node is refused",
          r.status_code == 400 and "Unknown node" in r.text,
          r.text[:200])
    node = "NODE-G1"
    REALTIME_NODES[node] = _live_entry(node)
    r = client.post("/api/v1/updates/agent/opt-in", headers=hdr,
                    json={"node_id": node, "opted_in": True})
    check("G opt-in for a known node succeeds",
          r.status_code == 200
          and r.json().get("opt_in", {}).get("opted_in") is True,
          r.text[:200])
    r = client.post("/api/v1/updates/agent/rollouts", headers=hdr,
                    json={"record_id": record_id})
    body = r.json()
    check("G rollout creation opens wave 1 (canary) at once",
          r.status_code == 200 and body.get("status") == "success"
          and body.get("queued") == 1, r.text[:300])
    rollout_id = body["rollout"]["id"]
    r = client.get("/api/v1/updates/status", headers=hdr)
    st = r.json()
    check("H status shows the live version, staged record, active "
          "rollout and opted-in nodes",
          r.status_code == 200
          and st.get("agent_version") == "1.1"
          and st.get("active_rollout", {}).get("id") == rollout_id
          and node in (st.get("opted_in_nodes") or []),
          r.text[:300])
    check("H status is honest that master self-update is not "
          "supported",
          st.get("master_self_update", {}).get("supported") is False)
    # Advancing before the gate passes is refused with the reason.
    r = client.post(
        "/api/v1/updates/agent/rollouts/%d/advance" % rollout_id,
        headers=hdr, json={})
    check("G advance before the gate passes is refused with the "
          "unmet condition",
          r.status_code == 400 and "Health gate not met" in r.text
          and "waiting for" in r.text, r.text[:300])
    # Pause / resume round-trip.
    r = client.post(
        "/api/v1/updates/agent/rollouts/%d/pause" % rollout_id,
        headers=hdr, json={})
    check("G pause works",
          r.status_code == 200
          and r.json().get("rollout", {}).get("status") == "paused",
          r.text[:200])
    r = client.post(
        "/api/v1/updates/agent/rollouts/%d/resume" % rollout_id,
        headers=hdr, json={})
    check("G resume works",
          r.status_code == 200
          and r.json().get("rollout", {}).get("status") == "running",
          r.text[:200])
    # A halted rollout never resumes (the section-D rollout).
    r = client.post(
        "/api/v1/updates/agent/rollouts/%d/resume" % halted_rid,
        headers=hdr, json={})
    check("G a halted rollout cannot resume",
          r.status_code == 400 and "halted rollout" in r.text.lower(),
          r.text[:200])
    # Skip the canary: a 1-node rollout then completes on advance.
    r = client.post(
        "/api/v1/updates/agent/rollouts/%d/skip-node" % rollout_id,
        headers=hdr, json={"node_id": node, "reason": "test skip"})
    check("G skip-node works",
          r.status_code == 200, r.text[:200])
    r = client.post(
        "/api/v1/updates/agent/rollouts/%d/advance" % rollout_id,
        headers=hdr, json={})
    check("G advancing a fully-skipped wave completes the rollout",
          r.status_code == 200
          and r.json().get("rollout", {}).get("status") == "completed",
          r.text[:300])
    # Rollback: a genuine previous 1.0 package, restored + re-queued
    # to the rollout's nodes only, templates restorable afterwards.
    prev_id, prev_hashes = _scaffold_previous_record(
        "1.0",
        os.path.join(TEMPLATE_DIR, "linux_agent.sh.bak.phase6-1.0"),
        os.path.join(TEMPLATE_DIR, "windows_agent.ps1.bak.phase6-1.0"))
    node2 = "NODE-G2"
    REALTIME_NODES[node2] = _live_entry(node2)
    client.post("/api/v1/updates/agent/opt-in", headers=hdr,
                json={"node_id": node2, "opted_in": True})
    r = client.post("/api/v1/updates/agent/rollouts", headers=hdr,
                    json={"record_id": record_id})
    assert r.status_code == 200, r.text
    rollout2_id = r.json()["rollout"]["id"]
    pre_hashes, _ = au.template_hashes(TEMPLATE_DIR)
    r = client.post(
        "/api/v1/updates/agent/rollouts/%d/rollback" % rollout2_id,
        headers=hdr, json={})
    check("G rollback of a rollout succeeds",
          r.status_code == 200 and r.json().get("status") == "success",
          r.text[:300])
    check("G rolled-back rollout is marked rolled back",
          au.get_rollout(rollout2_id)["status"] == "rolled_back")
    conn = _conn()
    rows = conn.execute(
        "SELECT node_id, payload FROM command_queue WHERE action=?"
        " AND json_extract(payload, '$.record_id')=?",
        ("upgrade_agent", prev_id)).fetchall()
    conn.close()
    check("G rollback re-queues the previous package to the rollout "
          "nodes only",
          len(rows) == 2
          and sorted(r["node_id"] for r in rows) == [node, node2]
          and all(json.loads(r["payload"])["version"] == "1.0"
                  for r in rows),
          str([dict(x) for x in rows])[:300])
    post_hashes, _ = au.template_hashes(TEMPLATE_DIR)
    check("G rollback restored the previous (1.0) templates",
          post_hashes == prev_hashes, str(post_hashes))
    snap_root = os.path.join(os.path.dirname(_TEMP_DB),
                             "agent_snapshots")
    backups = sorted(
        d for d in os.listdir(snap_root)
        if d.startswith("current-backup-"))
    check("G rollback backed up the current templates first",
          len(backups) >= 1)
    # Restore the live templates from the rollback's own backup so
    # this suite leaves the working copy exactly as it found it.
    import shutil as _shutil
    newest = os.path.join(snap_root, backups[-1])
    for name in ("linux_agent.sh", "windows_agent.ps1"):
        _shutil.copyfile(os.path.join(newest, name),
                         os.path.join(TEMPLATE_DIR, name))
    restored, _ = au.template_hashes(TEMPLATE_DIR)
    check("G live templates restored to the pre-rollback hashes",
          restored == pre_hashes, str(restored))


def main():
    test_waves()
    test_opt_in()
    test_health_gate()
    from app.core.db import save_security_settings as _clear_sec
    _clear_sec({"ip_allowlist": []})
    conn = _conn()
    try:
        conn.execute("DELETE FROM user_mfa")
        conn.commit()
    finally:
        conn.close()
    with TestClient(_main.app, raise_server_exceptions=False) as client:
        hdr = _admin_headers(client)
        r = client.get("/api/v1/installers/token", headers=hdr)
        assert r.status_code == 200, r.text
        fleet_token = r.json()["token"]
        assert fleet_token, r.text
        halted_rid = test_halt(client, fleet_token)
        test_checksums()
        test_push(client, fleet_token)
        test_rollouts_api(client, hdr, halted_rid)
    print("\nPhase 6 suite: %d passed, %d failed"
          % (len(PASSED), len(FAILED)))
    if FAILED:
        print("FAILED: %s" % FAILED)
        sys.exit(1)
    print("SUCCESS: All %d Phase 6 tests passed!" % len(PASSED))


if __name__ == "__main__":
    main()
