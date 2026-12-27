#!/usr/bin/env python3
"""Server Doctor - Roadmap Phase 3 (Telephony Pack v1) verification suite.

Covers, on a throwaway temp DB only (never the live DB):
 A. AMI parsing in app/core/telephony.py (PJSIP registrations, chan_sip
    registry fallback, endpoints, channels, queue show, packet
    splitting, login/command response handling) — including
    malformed/empty input, which must yield empty results, never an
    exception or an invented number.
 B. The AMI client + full collection against the simulated AMI server
    (phase3_roadmap_sim_ami.py): healthy, trunk-down and idle
    scenarios; bad credentials; no credentials; closed port.
 C. Snapshot evaluation: healthy, trunk down, endpoint/churn/queue/
    DB/cert/disk-growth levels, AMI-down early return.
 D. Trunk-down classification from BOTH views (agent authoritative,
    external confirming, never cleared by the external view,
    restart_allowed always False, unknown without an agent sample).
 E. Call-aware restart + reload-before-restart ladder decisions
    (pure functions, boundary values included).
 F. Pure helpers: churn counting, disk growth per day, cert levels.
 G. Stack profiles (data): all six exist; apply-to-tag enrolls only
    the tagged nodes, writes monitor-only service rules
    (auto_heal_on False — the plain watchdog must never restart
    Asterisk mid-call), bumps the node rule version.
 H. Check transitions + evaluate_and_alert: one incident per
    transition, recovery on return to good, agent/external views
    deduped separately.
 I. Heal-job state machine (scripted command queue): reload queued,
    reload fixes it, reload fails -> restart, calls active -> wait
    -> abort after the timeout, trunk down -> refused at creation,
    non-AMI profile -> refused.
 J. API via TestClient: profiles, apply, node status (both views +
    trunk evidence), manual probe against the simulated AMI server,
    heal start, trunk-down heal refusal, FreeSWITCH heal refusal,
    404/400 paths, permission gating.
 K. Heartbeat integration: an agent telephony payload flows into
    samples + a trunk-down incident; a payload from a non-enrolled
    node is ignored (zero new work).
 L. Linux agent telephony functions (AST-extracted SHIPPED template
    code, not a copy): parsers agree with the master, collect
    returns None with no credentials file, reload allowlist.
 M. Windows template static checks: FreeSWITCH-only payload, ESL
    reachability, honest limits in the code.

Run: ~/workspace/.sd-test-venv/bin/python tests/test_roadmap_phase3.py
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

_TEMP_DIR = tempfile.mkdtemp(prefix="sd-phase3-tests-")
_TEMP_DB = os.path.join(_TEMP_DIR, "test.db")
import app.core.db as _db
_db.DB_PATH = _TEMP_DB
_db.init_db()
import app.api.settings as _settings
_settings.DB_PATH = _TEMP_DIR and _TEMP_DB

from app.core.state import REALTIME_NODES
from app.core import telephony as tel
import app.api.telephony as tel_api
import app.main as _main
from fastapi.testclient import TestClient
from phase3_roadmap_sim_ami import (FakeAMI, healthy_scenario,
                                    trunk_down_scenario, idle_scenario)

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


def _ensure_cmd_tables(conn):
    conn.execute(
        "CREATE TABLE IF NOT EXISTS command_queue (cmd_id TEXT PRIMARY KEY,"
        " node_id TEXT, action TEXT, payload TEXT, status TEXT, result TEXT,"
        " timestamp DATETIME DEFAULT CURRENT_TIMESTAMP, install_id TEXT,"
        " expires_at INTEGER)")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS service_catalog (node_id TEXT,"
        " service_name TEXT, last_seen INTEGER, status TEXT,"
        " display_name TEXT, start_type TEXT,"
        " PRIMARY KEY (node_id, service_name))")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS service_rules (node_id TEXT NOT NULL,"
        " service_name TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1,"
        " desired_state TEXT NOT NULL DEFAULT 'keep_running',"
        " auto_heal_on INTEGER NOT NULL DEFAULT 0,"
        " retry_limit INTEGER NOT NULL DEFAULT 3,"
        " window_min INTEGER NOT NULL DEFAULT 30,"
        " backoff_json TEXT NOT NULL DEFAULT '[30,60,120,300]',"
        " alert_channel TEXT NOT NULL DEFAULT 'NONE',"
        " custom_message TEXT NOT NULL DEFAULT '',"
        " maintenance_until INTEGER, maintenance_reason TEXT,"
        " created_by TEXT, updated_at INTEGER NOT NULL,"
        " PRIMARY KEY (node_id, service_name))")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS service_rules_meta (node_id TEXT PRIMARY KEY,"
        " version INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0)")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS node_tags (node_id TEXT PRIMARY KEY,"
        " tag TEXT NOT NULL DEFAULT '')")
    conn.commit()


def _healthy_snapshot(ts=None):
    """A healthy AMI snapshot (all checks ok except churn-unknown)."""
    return {
        "ami_reachable": True, "ami_logged_in": True,
        "version": "Asterisk 20.5.0",
        "trunks": [{"name": "mytrunk", "server": "sip.provider.example.com",
                    "auth": "sipuser", "state": "Registered",
                    "registered": True}],
        "endpoints": {"total": 4, "online": 4, "list": [
            {"name": "1001", "state": "Not in use", "online": True},
            {"name": "1002", "state": "In use", "online": True},
            {"name": "1003", "state": "Not in use", "online": True},
            {"name": "1004", "state": "Not in use", "online": True}]},
        "channels": {"active": 2, "active_calls": 1},
        "queues": [{"queue": "sales", "calls_waiting": 1,
                    "agents_logged_in": 2, "agents_available": 1}],
        "db": {"connections": 10, "max_connections": 100,
               "replication": True, "replication_lag_sec": 2},
        "certs": [{"name": "sip-tls.pem", "days_left": 90}],
        "recordings": {"size_bytes": 500 * 1024 * 1024,
                       "ts": ts or int(time.time())},
        "ts": ts or int(time.time())}


# ---------------------------------------------------------------- A. parsers

def test_parsers():
    regs = tel.parse_pjsip_registrations(
        "mytrunk/sip.provider.example.com  sipuser  Registered\n"
        "other/sip2.example.com  sipuser  Unregistered\n"
        "bad/sip3.example.com  sipuser  Rejected\n")
    check("A parsers: pjsip registrations (registered/unregistered/rejected)",
          len(regs) == 3 and regs[0]["registered"] is True
          and regs[1]["registered"] is False
          and regs[2]["state"] == "Rejected"
          and regs[0]["server"] == "sip.provider.example.com", str(regs))
    check("A parsers: header/separator/empty lines skipped, garbage ignored",
          tel.parse_pjsip_registrations(
              "<Registration/ServerURI>  <Auth>  <Status>\n"
              "===================================================\n"
              "\n"
              "not a registration line\n") == []
          and tel.parse_pjsip_registrations("") == []
          and tel.parse_pjsip_registrations(None) == [])
    legacy = tel.parse_sip_registry(
        "Host                            dnsmgr Username       Refresh State                Reg.Time\n"
        "sip.provider.example.com:5060   N      sipuser         105 Registered           Wed, 01 Jan 2026 00:00:00\n")
    check("A parsers: chan_sip registry fallback",
          len(legacy) == 1 and legacy[0]["registered"] is True
          and legacy[0]["server"] == "sip.provider.example.com", str(legacy))
    eps = tel.parse_pjsip_endpoints(
        " Endpoint:  1001                                                 Not in use    0 of inf\n"
        " Endpoint:  1002                                                 In use        1 of inf\n"
        " Endpoint:  1003                                                 Unavailable   0 of inf\n"
        " Endpoint:  1004                                                 Busy          1 of inf\n"
        "Objects found: 4\n")
    check("A parsers: endpoints (3 online of 4, Unavailable offline)",
          eps["total"] == 4 and eps["online"] == 3
          and eps["list"][0]["state"] == "Not in use"
          and eps["list"][2]["online"] is False, str(eps))
    check("A parsers: endpoints empty input",
          tel.parse_pjsip_endpoints("") == {"total": 0, "online": 0,
                                            "list": []})
    ch = tel.parse_core_channels(
        "Channel              Location             State   Application(Data)\n"
        "PJSIP/trunk-00000001  (None)               Up      AppDial((Outgoing Line))\n"
        "3 active channels\n2 active calls\n12 calls processed\n")
    check("A parsers: channels (3 active, 2 calls)",
          ch == {"active": 3, "active_calls": 2}, str(ch))
    check("A parsers: channels idle is honestly zero",
          tel.parse_core_channels("0 active channels\n0 active calls\n")
          == {"active": 0, "active_calls": 0})
    queues = tel.parse_queue_show(
        "sales has 2 calls (max unlimited) in 'ringall' strategy (3s holdtime, 5s talktime), W:0, C:10, A:2, SL:0.0%, SL2:0.0% within 0s\n"
        "   Members:\n"
        "      SIP/1001 (ringinuse enabled) (dynamic) (in use) has taken 3 calls (last was 12 secs ago)\n"
        "      SIP/1002 (ringinuse enabled) (dynamic) (Not in use) has taken 1 calls (last was 40 secs ago)\n"
        "   Callers:\n"
        "      SIP/provider-0000001 (wait: 0:05, prio: 0)\n"
        "      SIP/provider-0000002 (wait: 0:02, prio: 0)\n"
        "support has 0 calls (max unlimited) in 'ringall' strategy (3s holdtime, 5s talktime), W:0, C:0, A:0\n"
        "   Members:\n"
        "   Callers:\n")
    check("A parsers: queues (members, available, waiting)",
          len(queues) == 2 and queues[0]["queue"] == "sales"
          and queues[0]["calls_waiting"] == 2
          and queues[0]["agents_logged_in"] == 2
          and queues[0]["agents_available"] == 1
          and queues[1]["agents_logged_in"] == 0, str(queues))
    packets = tel.split_ami_packets(
        "Response: Success\r\nMessage: Authentication accepted\r\n\r\n"
        "Response: Success\r\nOutput: line one\r\nOutput: line two\r\n"
        "Output: --END COMMAND--\r\n\r\n")
    check("A parsers: AMI packets split + login ok + command output",
          len(packets) == 2 and tel.ami_login_ok(packets) is True
          and tel.command_output(packets) == "line one\nline two",
          str(packets))
    check("A parsers: refused login is not ok",
          tel.ami_login_ok([{"Response": "Error",
                             "Message": "Authentication failed"}]) is False)


# ---------------------------------------------------------------- B. fake AMI

def test_fake_ami():
    srv = FakeAMI(healthy_scenario())
    port = srv.start()
    try:
        snap = tel.collect_via_ami("127.0.0.1", port,
                                   "sd-ami", "sd-ami-secret")
        check("B fake AMI: full healthy collection",
              snap["ami_reachable"] is True
              and snap["ami_logged_in"] is True
              and snap["version"] == "Asterisk 20.5.0"
              and len(snap["trunks"]) == 2
              and all(t["registered"] for t in snap["trunks"])
              and snap["endpoints"] == {"total": 3, "online": 2, "list": [
                  {"name": "1001", "state": "Not in use", "online": True},
                  {"name": "1002", "state": "In use", "online": True},
                  {"name": "1003", "state": "Unavailable", "online": False}]}
              and snap["channels"] == {"active": 2, "active_calls": 1}
              and snap["queues"][0]["calls_waiting"] == 1
              and snap["queues"][0]["agents_logged_in"] == 2, str(snap))
        levels = {r["check"]: r["level"]
                  for r in tel.evaluate_snapshot(snap)}
        check("B fake AMI: healthy evaluation (endpoints warn: 2 of 3 online)",
              levels.get("ami") == "ok"
              and levels.get("trunk:mytrunk") == "ok"
              and levels.get("endpoints") == "warning"
              and levels.get("channels") == "ok"
              and levels.get("queue:sales") == "ok", str(levels))
        probe = tel.probe_ami("127.0.0.1", port, "sd-ami", "wrong-secret")
        check("B fake AMI: bad credentials = reachable, login refused",
              probe["reachable"] is True and probe["logged_in"] is False
              and "refused" in probe["error"], str(probe))
        probe = tel.probe_ami("127.0.0.1", port)
        check("B fake AMI: no credentials = reachable, login skipped",
              probe["reachable"] is True and probe["logged_in"] is False
              and probe["login_skipped"] is True, str(probe))
        probe = tel.probe_ami("127.0.0.1", 59998)
        check("B fake AMI: closed port = unreachable, never raises",
              probe["reachable"] is False and probe["error"] != "",
              str(probe))
        srv.scenario.update(trunk_down_scenario())
        snap2 = tel.collect_via_ami("127.0.0.1", port,
                                    "sd-ami", "sd-ami-secret")
        levels2 = {r["check"]: r["level"]
                   for r in tel.evaluate_snapshot(snap2)}
        check("B fake AMI: trunk-down scenario flips the trunk check",
              levels2.get("trunk:mytrunk") == "critical"
              and levels2.get("trunk:backup") == "ok", str(levels2))
        srv.scenario.update(idle_scenario())
        snap3 = tel.collect_via_ami("127.0.0.1", port,
                                    "sd-ami", "sd-ami-secret")
        check("B fake AMI: idle scenario (0 calls, 0 waiting, all online)",
              snap3["channels"] == {"active": 0, "active_calls": 0}
              and snap3["queues"][0]["calls_waiting"] == 0
              and snap3["endpoints"]["online"] == 3, str(snap3))
        check("B fake AMI: every command the product uses was served",
              set(["core show version", "pjsip show registrations",
                   "pjsip show endpoints", "core show channels",
                   "queue show"]) <= set(srv.commands), str(srv.commands))
    finally:
        srv.stop()


# ---------------------------------------------------------------- C. evaluation

def test_evaluation():
    healthy = _healthy_snapshot()
    levels = {r["check"]: r["level"]
              for r in tel.evaluate_snapshot(healthy)}
    check("C eval: healthy snapshot is all ok (churn needs a 2nd sample)",
          levels.get("ami") == "ok"
          and levels.get("trunk:mytrunk") == "ok"
          and levels.get("endpoints") == "ok"
          and levels.get("channels") == "ok"
          and levels.get("queue:sales") == "ok"
          and levels.get("db_connections") == "ok"
          and levels.get("db_replication") == "ok"
          and levels.get("cert:sip-tls.pem") == "ok"
          and levels.get("churn") == "unknown", str(levels))
    down = _healthy_snapshot()
    down["ami_reachable"] = False
    down["ami_logged_in"] = False
    down["error"] = "Could not reach AMI: Connection refused"
    results = tel.evaluate_snapshot(down)
    check("C eval: AMI down returns only the AMI check (early return)",
          len(results) == 1 and results[0]["check"] == "ami"
          and results[0]["level"] == "critical", str(results))
    refused = _healthy_snapshot()
    refused["ami_logged_in"] = False
    refused["error"] = "AMI reachable but login refused."
    results = tel.evaluate_snapshot(refused)
    check("C eval: AMI login refused is critical, not 'down'",
          len(results) == 1 and results[0]["level"] == "critical"
          and "login" in results[0]["detail"].lower(), str(results))
    trunk = _healthy_snapshot()
    trunk["trunks"] = [{"name": "mytrunk",
                        "server": "sip.provider.example.com",
                        "auth": "sipuser", "state": "Unregistered",
                        "registered": False}]
    levels = {r["check"]: r["level"]
              for r in tel.evaluate_snapshot(trunk)}
    detail = [r["detail"] for r in tel.evaluate_snapshot(trunk)
              if r["check"] == "trunk:mytrunk"][0]
    check("C eval: unregistered trunk is critical and names the carrier",
          levels.get("trunk:mytrunk") == "critical"
          and "carrier" in detail.lower(), detail)
    low = _healthy_snapshot()
    low["endpoints"] = {"total": 4, "online": 1, "list": [
        {"name": "100%d" % i, "state": "Unavailable", "online": False}
        if i > 1 else {"name": "1001", "state": "Not in use",
                       "online": True} for i in (1, 2, 3, 4)]}
    check("C eval: 1 of 4 endpoints online is critical",
          {r["check"]: r["level"] for r in tel.evaluate_snapshot(low)}
          .get("endpoints") == "critical")
    busy = _healthy_snapshot()
    busy["channels"] = {"active": 96, "active_calls": 90}
    check("C eval: 96/100 channels is critical",
          {r["check"]: r["level"] for r in tel.evaluate_snapshot(busy)}
          .get("channels") == "critical")
    queue = _healthy_snapshot()
    queue["queues"] = [{"queue": "sales", "calls_waiting": 20,
                        "agents_logged_in": 2, "agents_available": 0}]
    check("C eval: 20 callers waiting is critical",
          {r["check"]: r["level"] for r in tel.evaluate_snapshot(queue)}
          .get("queue:sales") == "critical")
    noagents = _healthy_snapshot()
    noagents["queues"] = [{"queue": "sales", "calls_waiting": 3,
                           "agents_logged_in": 0, "agents_available": 0}]
    check("C eval: callers waiting with zero agents logged in is warning",
          {r["check"]: r["level"]
           for r in tel.evaluate_snapshot(noagents)}
          .get("queue:sales") == "warning")
    db = _healthy_snapshot()
    db["db"] = {"connections": 97, "max_connections": 100,
                "replication": True, "replication_lag_sec": 5}
    check("C eval: 97/100 DB connections is critical",
          {r["check"]: r["level"] for r in tel.evaluate_snapshot(db)}
          .get("db_connections") == "critical")
    db["db"] = {"connections": 10, "max_connections": 100,
                "replication": True, "replication_lag_sec": 400}
    check("C eval: 400 s replication lag is critical",
          {r["check"]: r["level"] for r in tel.evaluate_snapshot(db)}
          .get("db_replication") == "critical")
    db["db"] = {"connections": 10, "max_connections": 100,
                "replication": False,
                "replication_error": "Slave_IO_Running: No"}
    check("C eval: broken replication is critical",
          {r["check"]: r["level"] for r in tel.evaluate_snapshot(db)}
          .get("db_replication") == "critical")
    cert = _healthy_snapshot()
    cert["certs"] = [{"name": "sip-tls.pem", "days_left": 5}]
    check("C eval: cert expiring in 5 days is critical",
          {r["check"]: r["level"] for r in tel.evaluate_snapshot(cert)}
          .get("cert:sip-tls.pem") == "critical")
    cert["certs"] = [{"name": "sip-tls.pem", "days_left": 20}]
    check("C eval: cert expiring in 20 days is warning",
          {r["check"]: r["level"] for r in tel.evaluate_snapshot(cert)}
          .get("cert:sip-tls.pem") == "warning")
    cert["certs"] = [{"name": "sip-tls.pem", "days_left": None}]
    check("C eval: unreadable cert expiry is unknown, never guessed",
          {r["check"]: r["level"] for r in tel.evaluate_snapshot(cert)}
          .get("cert:sip-tls.pem") == "unknown")
    prev = _healthy_snapshot(ts=int(time.time()) - 3600)
    prev["recordings"] = {"size_bytes": 500 * 1024 * 1024,
                          "ts": int(time.time()) - 3600}
    cur = _healthy_snapshot()
    cur["recordings"] = {"size_bytes": 500 * 1024 * 1024 + 3 * 1024 * 1024 * 1024,
                         "ts": int(time.time())}
    check("C eval: recordings growing 3 GB/day is critical",
          {r["check"]: r["level"]
           for r in tel.evaluate_snapshot(cur, prev_snapshot=prev)}
          .get("recordings_disk") == "critical")
    check("C eval: churn counts endpoint state changes between samples",
          tel.churn_count(prev["endpoints"], cur["endpoints"]) == 0
          and tel.churn_count(
              {"total": 2, "online": 2, "list": [
                  {"name": "1001", "online": True},
                  {"name": "1002", "online": True}]},
              {"total": 2, "online": 1, "list": [
                  {"name": "1001", "online": True},
                  {"name": "1002", "online": False}]}) == 1)


# ---------------------------------------------------------------- D. verdicts

def test_trunk_classification():
    agent_down = _healthy_snapshot()
    agent_down["trunks"] = [{"name": "mytrunk",
                             "server": "sip.provider.example.com",
                             "auth": "sipuser", "state": "Unregistered",
                             "registered": False}]
    external_ok = _healthy_snapshot()
    verdicts = tel.classify_trunk_down(agent_down, external_ok)
    check("D verdict: agent-down + external-reachable is still DOWN",
          len(verdicts) == 1 and verdicts[0]["down"] is True
          and verdicts[0]["severity"] == "critical"
          and verdicts[0]["restart_allowed"] is False
          and verdicts[0]["evidence"]["agent_view"].startswith(
              "not registered")
          and verdicts[0]["evidence"]["external_view"].startswith(
              "AMI reachable"), str(verdicts))
    external_down = _healthy_snapshot()
    external_down["ami_reachable"] = False
    external_down["ami_logged_in"] = False
    verdicts = tel.classify_trunk_down(agent_down, external_down)
    check("D verdict: external unreachable does not change the verdict",
          verdicts[0]["down"] is True
          and verdicts[0]["evidence"]["external_view"] == "AMI unreachable",
          str(verdicts))
    agent_ok = _healthy_snapshot()
    verdicts = tel.classify_trunk_down(agent_ok, external_ok)
    check("D verdict: registered trunk is ok, restart_allowed still False",
          verdicts[0]["down"] is False
          and verdicts[0]["restart_allowed"] is False
          and verdicts[0]["severity"] == "ok", str(verdicts))
    verdicts = tel.classify_trunk_down(None, external_ok)
    check("D verdict: no agent sample is unknown, never 'down'",
          len(verdicts) == 1 and verdicts[0]["down"] is None
          and verdicts[0]["severity"] == "unknown", str(verdicts))
    prev = _healthy_snapshot(ts=1700000000)
    verdicts = tel.classify_trunk_down(agent_down, external_ok, prev)
    check("D verdict: last successful registration comes from history",
          verdicts[0]["evidence"]["last_successful_registration"]
          == 1700000000, str(verdicts))


# ---------------------------------------------------------------- E. ladder

def test_call_aware_and_ladder():
    check("E call-aware: no calls proceeds at once",
          tel.call_aware_decision(0, 0)[0] == "proceed")
    check("E call-aware: calls present waits inside the timeout",
          tel.call_aware_decision(2, 0)[0] == "wait"
          and tel.call_aware_decision(2, 599)[0] == "wait")
    check("E call-aware: timeout expiry aborts, never forces",
          tel.call_aware_decision(2, 600)[0] == "abort"
          and tel.call_aware_decision(2, 601)[0] == "abort"
          and "abort" in tel.call_aware_decision(2, 600)[1].lower())
    check("E call-aware: custom timeout is honoured",
          tel.call_aware_decision(1, 120, timeout_sec=120)[0] == "abort"
          and tel.call_aware_decision(1, 119, timeout_sec=120)[0] == "wait")
    check("E ladder: checks ok means nothing to heal",
          tel.heal_ladder_decision("asterisk", True, True, 0,
                                   False, False, 0)["action"] == "none")
    check("E ladder: service down restarts (no reload possible)",
          tel.heal_ladder_decision("asterisk", False, False, 0,
                                   False, False, 0)["action"] == "restart")
    check("E ladder: running + failing + reload untried reloads first",
          tel.heal_ladder_decision("asterisk", True, False, 0,
                                   False, False, 0)["action"] == "reload")
    check("E ladder: reload fixed means nothing to heal",
          tel.heal_ladder_decision("asterisk", True, False, 0,
                                   True, True, 0)["action"] == "none")
    check("E ladder: reload failed + no calls restarts",
          tel.heal_ladder_decision("asterisk", True, False, 0,
                                   True, False, 0)["action"] == "restart")
    check("E ladder: reload failed + calls active waits",
          tel.heal_ladder_decision("asterisk", True, False, 3,
                                   True, False, 0)["action"] == "wait")
    check("E ladder: reload failed + calls past timeout aborts",
          tel.heal_ladder_decision("asterisk", True, False, 3,
                                   True, False, 700)["action"] == "abort")


# ---------------------------------------------------------------- F. helpers

def test_helpers():
    check("F helpers: cert levels (90 ok, 20 warn, 5 crit, 0 expired)",
          tel.cert_level(90) == "ok" and tel.cert_level(20) == "warning"
          and tel.cert_level(5) == "critical"
          and tel.cert_level(0) == "critical"
          and tel.cert_level(-3) == "critical"
          and tel.cert_level(None) == "unknown")
    check("F helpers: disk growth per day (1 GB over 1 day)",
          abs(tel.disk_growth_per_day(1000, 1000000,
                                      1000 + 1024 ** 3, 1000000 + 86400)
              - 1024 ** 3) < 1.0)
    check("F helpers: growth under 1 h is unmeasurable, not zero",
          tel.disk_growth_per_day(1000, 1000000, 2000, 1000000 + 1800)
          is None)
    check("F helpers: shrinking size (rotation) is not growth",
          tel.disk_growth_per_day(5000, 1000000, 1000, 1000000 + 86400)
          is None)
    check("F helpers: probe jitter is deterministic per node",
          tel.probe_jitter_seconds("NODE-A")
          == tel.probe_jitter_seconds("NODE-A")
          and 0 <= tel.probe_jitter_seconds("NODE-A") <= 30)
    check("F helpers: churn counts appearance/disappearance too",
          tel.churn_count(
              {"list": [{"name": "1001", "online": True}]},
              {"list": [{"name": "1001", "online": True},
                        {"name": "1002", "online": True}]}) == 1)


# ---------------------------------------------------------------- G. profiles

def test_profiles():
    profiles = tel.list_profiles()
    keys = sorted(p["key"] for p in profiles)
    check("G profiles: all six stack profiles exist",
          keys == sorted(["apache_nginx", "crm_web", "dialer", "freeswitch",
                          "mysql_mariadb", "freepbx_asterisk"]), str(keys))
    freepbx = tel.get_profile("freepbx_asterisk")
    check("G profiles: FreePBX profile watches asterisk + AMI checks",
          freepbx["services"] == ["asterisk"]
          and freepbx["ami"] is True
          and "trunk" in freepbx["checks"]
          and "churn" in freepbx["checks"]
          and freepbx["reload_commands"] == [
              "module reload res_pjsip.so", "core reload"], str(freepbx))
    check("G profiles: FreeSWITCH has no AMI, RTP quality is not a check",
          tel.get_profile("freeswitch")["ami"] is False
          and all("rtp" not in c.lower()
                  for p in profiles for c in p["checks"]))
    check("G profiles: unknown profile is None",
          tel.get_profile("not-a-profile") is None)
    conn = _db_conn()
    _ensure_cmd_tables(conn)
    tel.ensure_telephony_tables(conn)
    conn.execute("INSERT OR REPLACE INTO node_tags (node_id, tag) VALUES "
                 "('NODE-PBX-1', 'pbx'), ('NODE-PBX-2', 'pbx'),"
                 " ('NODE-WEB-1', 'web')")
    conn.commit()
    now = int(time.time())
    result = tel.apply_profile_to_tag(conn, "freepbx_asterisk", "pbx", now,
                                      actor="tester")
    check("G profiles: apply to tag enrolls only the tagged nodes",
          result["nodes"] == ["NODE-PBX-1", "NODE-PBX-2"]
          and "NODE-WEB-1" not in result["nodes"], str(result))
    row = conn.execute(
        "SELECT profile_key FROM telephony_node_profiles "
        "WHERE node_id='NODE-PBX-1'").fetchone()
    check("G profiles: profile row stored for the node",
          row is not None and row[0] == "freepbx_asterisk")
    rule = conn.execute(
        "SELECT auto_heal_on, desired_state FROM service_rules "
        "WHERE node_id='NODE-PBX-1' AND service_name='asterisk'"
        ).fetchone()
    check("G profiles: telephony service rule is monitor-only "
          "(plain watchdog must never restart Asterisk mid-call)",
          rule is not None and rule[0] == 0
          and rule[1] == "keep_running", str(rule))
    ver1 = tel.node_telephony_profile(conn, "NODE-PBX-1")
    check("G profiles: enrolled node reports its profile",
          ver1 is not None and ver1["key"] == "freepbx_asterisk")
    check("G profiles: untagged node has no profile",
          tel.node_telephony_profile(conn, "NODE-WEB-1") is None)
    try:
        tel.apply_profile_to_tag(conn, "no-such-profile", "pbx", now)
        raised = False
    except ValueError:
        raised = True
    check("G profiles: unknown profile is refused",
          raised is True)
    try:
        tel.apply_profile_to_tag(conn, "freepbx_asterisk", "   ", now)
        raised_empty = False
    except ValueError:
        raised_empty = True
    check("G profiles: empty tag is refused",
          raised_empty is True)
    result2 = tel.apply_profile_to_tag(conn, "dialer", "pbx", now + 5,
                                       actor="tester")
    check("G profiles: re-apply switches the profile for the same nodes",
          result2["nodes"] == ["NODE-PBX-1", "NODE-PBX-2"]
          and tel.node_telephony_profile(
              conn, "NODE-PBX-1")["key"] == "dialer")
    conn.close()


# ---------------------------------------------------------------- H. transitions

def test_transitions():
    conn = _db_conn()
    _ensure_cmd_tables(conn)
    tel.ensure_telephony_tables(conn)
    conn.execute("INSERT OR REPLACE INTO node_tags (node_id, tag) VALUES "
                 "('NODE-T-1', 'pbx')")
    conn.commit()
    tel.apply_profile_to_tag(conn, "freepbx_asterisk", "pbx",
                             int(time.time()), actor="tester")
    now = int(time.time())
    down = _healthy_snapshot(ts=now)
    down["trunks"] = [{"name": "mytrunk",
                       "server": "sip.provider.example.com",
                       "auth": "sipuser", "state": "Unregistered",
                       "registered": False}]
    tel.record_sample(conn, "NODE-T-1", "agent", down, now)
    results = tel.evaluate_and_alert(conn, "NODE-T-1", "node-t-1",
                                     "agent", down, now=now)
    incident = conn.execute(
        "SELECT incident_type, status FROM incident_logs WHERE "
        "node_id='NODE-T-1' AND incident_type='TELEPHONY_TRUNK_DOWN'"
        ).fetchone()
    check("H transitions: trunk-down fires one incident (agent view)",
          incident is not None and incident[1] == "CRITICAL",
          str(incident))
    row = conn.execute(
        "SELECT message FROM incident_logs WHERE node_id='NODE-T-1' "
        "AND incident_type='TELEPHONY_TRUNK_DOWN'").fetchone()
    check("H transitions: trunk-down message says Asterisk will not restart",
          row is not None and "will NOT be restarted" in row[0], str(row))
    # Same bad sample again: no second incident (dedup by transition).
    tel.record_sample(conn, "NODE-T-1", "agent", down, now + 60)
    tel.evaluate_and_alert(conn, "NODE-T-1", "node-t-1", "agent", down,
                           now=now + 60)
    count = conn.execute(
        "SELECT COUNT(*) FROM incident_logs WHERE node_id='NODE-T-1' "
        "AND incident_type='TELEPHONY_TRUNK_DOWN'").fetchone()[0]
    check("H transitions: a trunk that stays down does not re-fire",
          count == 1, "count=%d" % count)
    # Recovery: a good sample writes a SUCCESS incident, once.
    good = _healthy_snapshot(ts=now + 120)
    tel.record_sample(conn, "NODE-T-1", "agent", good, now + 120)
    tel.evaluate_and_alert(conn, "NODE-T-1", "node-t-1", "agent", good,
                           now=now + 120)
    rec = conn.execute(
        "SELECT COUNT(*) FROM incident_logs WHERE node_id='NODE-T-1' "
        "AND incident_type='TELEPHONY_TRUNK_DOWN' AND status='SUCCESS'"
        ).fetchone()
    check("H transitions: recovery writes a SUCCESS incident",
          rec is not None and rec[0] == 1, str(rec))
    # External view dedups separately from the agent view.
    ext_down = _healthy_snapshot(ts=now + 180)
    ext_down["trunks"] = [{"name": "mytrunk",
                           "server": "sip.provider.example.com",
                           "auth": "sipuser", "state": "Unregistered",
                           "registered": False}]
    tel.record_sample(conn, "NODE-T-1", "external", ext_down, now + 180)
    tel.evaluate_and_alert(conn, "NODE-T-1", "node-t-1", "external",
                           ext_down, now=now + 180)
    count = conn.execute(
        "SELECT COUNT(*) FROM incident_logs WHERE node_id='NODE-T-1' "
        "AND incident_type='TELEPHONY_TRUNK_DOWN'").fetchone()[0]
    check("H transitions: external view fires its own incident (own dedup)",
          count == 3, "count=%d" % count)
    conn.close()


# ---------------------------------------------------------------- I. heal jobs

def _seed_heal_node(conn, node_id="NODE-H-1", profile="freepbx_asterisk"):
    _ensure_cmd_tables(conn)
    tel.ensure_telephony_tables(conn)
    conn.execute("INSERT OR REPLACE INTO node_tags (node_id, tag) VALUES "
                 "(?, 'pbx')", (node_id,))
    conn.commit()
    tel.apply_profile_to_tag(conn, profile, "pbx", int(time.time()),
                             actor="tester")
    _seed_online_node(node_id)


def _new_job(conn, node_id="NODE-H-1", service="asterisk", started=None):
    import uuid as _uuid
    job_id = _uuid.uuid4().hex
    now = int(started or time.time())
    conn.execute(
        "INSERT INTO telephony_heal_jobs (job_id, node_id, service, state,"
        " step, reload_index, started_at, updated_at, detail,"
        " requested_by) VALUES (?, ?, ?, 'created', '', 0, ?, ?, '',"
        " 'tester')", (job_id, node_id, service, now, now))
    conn.commit()
    return tel_api._get_heal_job(conn, job_id)


def _cmd_status(conn, cmd_id):
    row = conn.execute(
        "SELECT status, result FROM command_queue WHERE cmd_id=?",
        (cmd_id,)).fetchone()
    return (row[0], row[1]) if row else (None, None)


def _set_cmd(conn, cmd_id, status, result):
    conn.execute("UPDATE command_queue SET status=?, result=? WHERE "
                 "cmd_id=?", (status, result, cmd_id))
    conn.commit()


def test_heal_jobs():
    conn = _db_conn()
    _seed_heal_node(conn)
    now = int(time.time())
    # 1. Created -> reload queued (one command, reload step).
    job = _new_job(conn, started=now)
    job = tel_api.heal_job_tick(conn, job, now)
    check("I heal: created job queues a reload first (never a restart)",
          job["state"] == "reload_queued"
          and job["reload_cmd_id"] != ""
          and _cmd_status(conn, job["reload_cmd_id"])[0] == "PENDING",
          str(job))
    queued = conn.execute(
        "SELECT action, payload FROM command_queue WHERE cmd_id=?",
        (job["reload_cmd_id"],)).fetchone()
    check("I heal: reload command carries the allowlisted reload",
          queued[0] == "telephony_reload"
          and json.loads(queued[1])["reload_command"]
          == "module reload res_pjsip.so", str(queued))
    # 2. Reload completes OK -> verifying -> fresh good sample -> done.
    _set_cmd(conn, job["reload_cmd_id"], "COMPLETED",
             "OK: Reload 'module reload res_pjsip.so' completed and all "
             "trunks are registered again.")
    job = tel_api.heal_job_tick(conn, job, now + 5)
    check("I heal: completed reload moves to verifying",
          job["state"] == "reload_verifying", str(job))
    good = _healthy_snapshot(ts=now + 30)
    tel.record_sample(conn, "NODE-H-1", "agent", good, now + 30)
    job = tel_api.heal_job_tick(conn, job, now + 100)
    check("I heal: fresh good sample after reload closes the job (no restart)",
          job["state"] == "done" and "reload" in job["detail"].lower(),
          str(job))
    check("I heal: no restart command was ever queued for the fixed job",
          conn.execute(
              "SELECT COUNT(*) FROM command_queue WHERE node_id='NODE-H-1'"
              " AND action='telephony_restart'").fetchone()[0] == 0)
    # 3. Reload fails -> restart queued when no calls are active.
    job2 = _new_job(conn, started=now + 200)
    job2 = tel_api.heal_job_tick(conn, job2, now + 200)
    _set_cmd(conn, job2["reload_cmd_id"], "FAILED",
             "FAILED: Reload 'module reload res_pjsip.so' ran but the "
             "trunks are still not all registered.")
    idle = _healthy_snapshot(ts=now + 210)
    idle["channels"] = {"active": 0, "active_calls": 0}
    tel.record_sample(conn, "NODE-H-1", "agent", idle, now + 210)
    job2 = tel_api.heal_job_tick(conn, job2, now + 210)
    check("I heal: failed reload with zero calls queues the restart",
          job2["state"] == "restart_queued"
          and job2["restart_cmd_id"] != "", str(job2))
    _set_cmd(conn, job2["restart_cmd_id"], "COMPLETED",
             "OK: asterisk restarted after the call-aware wait.")
    job2 = tel_api.heal_job_tick(conn, job2, now + 220)
    check("I heal: completed restart closes the job",
          job2["state"] == "done", str(job2))
    # 4. Reload fails + calls active -> wait -> abort after the timeout.
    job3 = _new_job(conn, started=now + 300)
    job3 = tel_api.heal_job_tick(conn, job3, now + 300)
    _set_cmd(conn, job3["reload_cmd_id"], "FAILED",
             "FAILED: Reload ran but the trunks are still not registered.")
    busy = _healthy_snapshot(ts=now + 310)
    busy["channels"] = {"active": 4, "active_calls": 3}
    tel.record_sample(conn, "NODE-H-1", "agent", busy, now + 310)
    job3 = tel_api.heal_job_tick(conn, job3, now + 310)
    check("I heal: failed reload with 3 active calls waits, no restart",
          job3["state"] == "waiting_calls"
          and job3["restart_cmd_id"] == "", str(job3))
    job3 = tel_api.heal_job_tick(conn, job3, now + 300 + 700)
    check("I heal: calls still active after the timeout aborts the job",
          job3["state"] == "aborted", str(job3))
    abort_incident = conn.execute(
        "SELECT incident_type FROM incident_logs WHERE node_id='NODE-H-1'"
        " AND incident_type='TELEPHONY_RESTART_ABORTED'").fetchone()
    check("I heal: the abort is recorded as an incident",
          abort_incident is not None)
    check("I heal: no restart command was queued for the aborted job",
          conn.execute(
              "SELECT COUNT(*) FROM command_queue WHERE node_id='NODE-H-1'"
              " AND action='telephony_restart' AND cmd_id=?",
              (job3.get("restart_cmd_id") or "none",)).fetchone()[0] == 0)
    # 5. Trunk down: the ladder refuses at creation (carrier problem).
    down = _healthy_snapshot(ts=now + 400)
    down["trunks"] = [{"name": "mytrunk",
                       "server": "sip.provider.example.com",
                       "auth": "sipuser", "state": "Unregistered",
                       "registered": False}]
    tel.record_sample(conn, "NODE-H-1", "agent", down, now + 400)
    job4 = _new_job(conn, started=now + 400)
    job4 = tel_api.heal_job_tick(conn, job4, now + 400)
    check("I heal: trunk down refuses the heal at creation (no commands)",
          job4["state"] == "failed" and "carrier" in job4["detail"].lower()
          and job4["reload_cmd_id"] == ""
          and job4["restart_cmd_id"] == "", str(job4))
    # 6. Non-AMI profile: the tick refuses too.
    _seed_heal_node(conn, node_id="NODE-H-2", profile="freeswitch")
    job5 = _new_job(conn, node_id="NODE-H-2", service="freeswitch",
                    started=now + 500)
    job5 = tel_api.heal_job_tick(conn, job5, now + 500)
    check("I heal: FreeSWITCH job refuses (ladder is Asterisk-only)",
          job5["state"] == "failed" and "Asterisk only" in job5["detail"],
          str(job5))
    conn.close()


# ---------------------------------------------------------------- J. API

def test_api():
    client = TestClient(_main.app, raise_server_exceptions=False)
    token = _login(client)
    r = client.get("/api/v1/installers/token", headers=_auth(token))
    assert r.status_code == 200, r.text
    fleet_token = r.json()["token"]
    # Profiles list (no auth -> 401).
    r = client.get("/api/v1/telephony/profiles")
    check("J api: profiles list needs a login (401 without token)",
          r.status_code == 401)
    r = client.get("/api/v1/telephony/profiles", headers=_auth(token))
    keys = sorted(p["key"] for p in r.json().get("profiles", []))
    check("J api: profiles list returns all six",
          r.status_code == 200 and keys == sorted([
              "apache_nginx", "crm_web", "dialer", "freeswitch",
              "mysql_mariadb", "freepbx_asterisk"]), r.text[:200])
    # Apply to a tag with no nodes yet: honest empty result.
    r = client.post("/api/v1/telephony/profiles/apply",
                    headers=_auth(token),
                    json={"profile": "freepbx_asterisk", "tag": "no-such-tag"})
    check("J api: apply to an empty tag is an honest empty enrolment",
          r.status_code == 200 and r.json().get("nodes") == [], r.text[:200])
    # Apply with a bad profile: 400.
    r = client.post("/api/v1/telephony/profiles/apply",
                    headers=_auth(token),
                    json={"profile": "nope", "tag": "pbx"})
    check("J api: unknown profile apply is 400",
          r.status_code == 400, r.text[:200])
    # Seed nodes + tags, apply for real. A dedicated tag ('pbx-api')
    # keeps this section isolated: earlier sections already enrolled
    # other nodes under the shared 'pbx' tag in this temp DB, and
    # applying to 'pbx' here would correctly enroll those too.
    conn = _db_conn()
    _ensure_cmd_tables(conn)
    conn.execute("INSERT OR REPLACE INTO node_tags (node_id, tag) VALUES "
                 "('NODE-API-1', 'pbx-api'), ('NODE-API-2', 'web')")
    conn.commit()
    conn.close()
    _seed_online_node("NODE-API-1")
    _seed_online_node("NODE-API-2")
    r = client.post("/api/v1/telephony/profiles/apply",
                    headers=_auth(token),
                    json={"profile": "freepbx_asterisk", "tag": "pbx-api",
                          "ami_user": "sd-ami", "ami_secret": "sd-ami-secret"})
    check("J api: apply enrolls the tagged node only",
          r.status_code == 200 and r.json().get("nodes") == ["NODE-API-1"],
          r.text[:300])
    r = client.get("/api/v1/telephony/nodes", headers=_auth(token))
    check("J api: nodes list shows the enrolled node",
          r.status_code == 200
          and "NODE-API-1" in [n["node_id"]
                               for n in r.json().get("nodes", [])],
          r.text[:300])
    r = client.get("/api/v1/telephony/nodes/NODE-API-2",
                   headers=_auth(token))
    check("J api: non-enrolled node is 404 with the reason",
          r.status_code == 404 and "not enrolled" in r.text.lower(),
          r.text[:200])
    # Manual probe against the simulated AMI server.
    srv = FakeAMI(healthy_scenario())
    port = srv.start()
    try:
        tel.BUILTIN_PROFILES["freepbx_asterisk"]["ami_port"] = port
        r = client.post("/api/v1/telephony/nodes/NODE-API-1/probe",
                        headers=_auth(token))
        body = r.json()
        check("J api: manual probe reaches the simulated AMI (both views)",
              r.status_code == 200 and body.get("ami_reachable") is True
              and body.get("ami_logged_in") is True
              and len(body.get("trunks", [])) == 2, r.text[:300])
        r = client.get("/api/v1/telephony/nodes/NODE-API-1",
                       headers=_auth(token))
        body = r.json()
        check("J api: node status shows external view + trunk verdicts",
              r.status_code == 200
              and body.get("external_view") is not None
              and len(body.get("trunk_verdicts", [])) == 1
              and body["trunk_verdicts"][0]["severity"] == "unknown"
              and body["trunk_verdicts"][0]["restart_allowed"] is False,
              r.text[:300])
        check("J api: node status evidence carries both views",
              body["trunk_verdicts"][0]["evidence"].get("agent_view")
              == "no agent sample yet"
              and "AMI reachable" in body["trunk_verdicts"][0]
              ["evidence"]["external_view"], str(body["trunk_verdicts"][:1]))
        # Heal on a healthy node: reload is queued, job is open.
        r = client.post("/api/v1/telephony/nodes/NODE-API-1/heal",
                        headers=_auth(token), json={"service": "asterisk"})
        body = r.json()
        check("J api: heal starts the ladder (reload first)",
              r.status_code == 200 and body.get("state") == "reload_queued",
              r.text[:300])
        # Second heal while one is open reuses the job.
        r = client.post("/api/v1/telephony/nodes/NODE-API-1/heal",
                        headers=_auth(token), json={"service": "asterisk"})
        check("J api: a second heal reuses the open job",
              r.status_code == 200
              and "already open" in r.json().get("message", ""), r.text[:200])
        # Heal for a service outside the profile: 400.
        r = client.post("/api/v1/telephony/nodes/NODE-API-1/heal",
                        headers=_auth(token), json={"service": "nginx"})
        check("J api: heal for a non-profile service is 400",
              r.status_code == 400, r.text[:200])
    finally:
        tel.BUILTIN_PROFILES["freepbx_asterisk"]["ami_port"] = 5038
        srv.stop()
    # FreeSWITCH heal refusal (profile has no AMI ladder).
    conn = _db_conn()
    conn.execute("INSERT OR REPLACE INTO node_tags (node_id, tag) VALUES "
                 "('NODE-FS-1', 'fswitch')")
    conn.commit()
    conn.close()
    _seed_online_node("NODE-FS-1")
    r = client.post("/api/v1/telephony/profiles/apply",
                    headers=_auth(token),
                    json={"profile": "freeswitch", "tag": "fswitch"})
    assert r.status_code == 200, r.text
    r = client.post("/api/v1/telephony/nodes/NODE-FS-1/heal",
                    headers=_auth(token), json={"service": "freeswitch"})
    check("J api: FreeSWITCH heal is refused honestly (Asterisk-only)",
          r.status_code == 400 and "Asterisk only" in r.text, r.text[:200])
    r = client.post("/api/v1/telephony/nodes/NODE-FS-1/probe",
                    headers=_auth(token))
    check("J api: FreeSWITCH probe is an ESL reachability probe",
          r.status_code == 200
          and r.json().get("esl_reachable") is False, r.text[:300])
    # 2026-11-18 (final integration): a slow DB write must never
    # stall the whole server. Hold the write lock from another
    # connection for 4 s, fire the apply in a thread, and prove
    # a health check still answers immediately — the apply waits
    # on the lock in its worker thread while the event loop
    # stays free. Before this fix the apply ran its blocking
    # sqlite3 calls on the event loop, and a 60 s busy-timeout
    # wait stalled every request, health included (live 500
    # 'database is locked' during the final proof). The apply and
    # the health check share this section's TestClient: two
    # requests through one portal loop run concurrently, so a
    # parked loop would delay the health check too.
    import threading as _threading
    # The lock holder owns its connection end to end: a sqlite3
    # connection may only be used in the thread that created it, so
    # the holder thread creates it, takes the lock, sleeps, and
    # releases it — the main thread never touches that connection.
    _lock_ready = _threading.Event()
    def _hold_lock():
        _c = sqlite3.connect(_TEMP_DB, timeout=5)
        _c.execute("BEGIN IMMEDIATE")
        _lock_ready.set()
        time.sleep(4)
        try:
            _c.rollback()
        finally:
            _c.close()
    _threading.Thread(target=_hold_lock, daemon=True).start()
    assert _lock_ready.wait(timeout=10), "lock holder did not start"
    _apply_box = {}
    def _do_apply():
        try:
            _apply_box["r"] = client.post(
                "/api/v1/telephony/profiles/apply",
                headers=_auth(token),
                json={"profile": "freepbx_asterisk", "tag": "pbx-api",
                      "ami_user": "sd-ami", "ami_secret": "sd-ami-secret"})
        except Exception as _e:
            _apply_box["err"] = repr(_e)
    _apply_thread = _threading.Thread(target=_do_apply, daemon=True)
    _apply_thread.start()
    time.sleep(0.5)
    _t0 = time.time()
    _hr = client.get("/api/health")
    _health_ms = (time.time() - _t0) * 1000
    check("J api: health answers while the apply waits on a DB lock",
          _hr.status_code == 200 and _health_ms < 2000,
          "health_ms=%.0f" % _health_ms)
    _apply_thread.join(timeout=30)
    _ar = _apply_box.get("r")
    check("J api: apply succeeds once the lock clears",
          _ar is not None and _ar.status_code == 200
          and _ar.json().get("nodes") == ["NODE-API-1"],
          str(_ar.text[:200]) if _ar is not None
          else ("no result; err=%s alive=%s"
                % (_apply_box.get("err"), _apply_thread.is_alive())))


# ---------------------------------------------------------------- K. heartbeat

def test_heartbeat_integration():
    # REALTIME_NODES accumulates seeds from the earlier sections; the
    # free tier allows 5 nodes, so clear it here and seed only the
    # two nodes this section uses — otherwise the licence gate would
    # refuse the "new" heartbeat before the telephony block runs.
    REALTIME_NODES.clear()
    client = TestClient(_main.app, raise_server_exceptions=False)
    token = _login(client)
    r = client.get("/api/v1/installers/token", headers=_auth(token))
    fleet_token = r.json()["token"]
    conn = _db_conn()
    _ensure_cmd_tables(conn)
    conn.execute("INSERT OR REPLACE INTO node_tags (node_id, tag) VALUES "
                 "('NODE-HB-1', 'pbx'), ('NODE-HB-2', 'pbx')")
    conn.commit()
    conn.close()
    _seed_online_node("NODE-HB-1")
    _seed_online_node("NODE-HB-2")
    # Enroll only NODE-HB-1 (apply to a tag both carry, then remove
    # NODE-HB-2 from the profile to prove the gate per node).
    r = client.post("/api/v1/telephony/profiles/apply",
                    headers=_auth(token),
                    json={"profile": "freepbx_asterisk", "tag": "pbx"})
    assert r.status_code == 200, r.text
    conn = _db_conn()
    conn.execute("DELETE FROM telephony_node_profiles WHERE "
                 "node_id='NODE-HB-2'")
    conn.commit()
    conn.close()

    def _hb(node_id, telephony):
        body = {"node_id": node_id, "hostname": node_id.lower(),
                "os_type": "Linux", "cpu_usage": 1, "ram_usage": 2,
                "disk_usage": 3, "agent_token": fleet_token,
                "telephony": telephony}
        return client.post("/api/v1/agent/heartbeat", json=body)

    down = _healthy_snapshot()
    down["trunks"] = [{"name": "mytrunk",
                       "server": "sip.provider.example.com",
                       "auth": "sipuser", "state": "Unregistered",
                       "registered": False}]
    r = _hb("NODE-HB-1", down)
    check("K heartbeat: agent telephony payload is accepted (200)",
          r.status_code == 200, r.text[:200])
    conn = _db_conn()
    sample = conn.execute(
        "SELECT COUNT(*) FROM telephony_samples WHERE node_id='NODE-HB-1'"
        " AND source='agent'").fetchone()[0]
    incident = conn.execute(
        "SELECT incident_type FROM incident_logs WHERE node_id='NODE-HB-1'"
        " AND incident_type='TELEPHONY_TRUNK_DOWN'").fetchone()
    conn.close()
    check("K heartbeat: agent sample stored + trunk-down incident written",
          sample == 1 and incident is not None,
          "samples=%d incident=%s" % (sample, incident))
    r = _hb("NODE-HB-2", down)
    conn = _db_conn()
    sample2 = conn.execute(
        "SELECT COUNT(*) FROM telephony_samples WHERE node_id='NODE-HB-2'"
        ).fetchone()[0]
    incident2 = conn.execute(
        "SELECT COUNT(*) FROM incident_logs WHERE node_id='NODE-HB-2'"
        " AND incident_type='TELEPHONY_TRUNK_DOWN'").fetchone()[0]
    conn.close()
    check("K heartbeat: payload from a non-enrolled node is ignored",
          r.status_code == 200 and sample2 == 0 and incident2 == 0,
          "samples=%d incidents=%d" % (sample2, incident2))
    # A node with no telephony field at all still heartbeats fine.
    r = client.post("/api/v1/agent/heartbeat",
                    json={"node_id": "NODE-HB-1",
                          "hostname": "node-hb-1", "os_type": "Linux",
                          "cpu_usage": 1, "ram_usage": 2, "disk_usage": 3,
                          "agent_token": fleet_token})
    check("K heartbeat: heartbeat without telephony still works",
          r.status_code == 200, r.text[:200])


# ---------------------------------------------------------------- L+M. agents

def test_linux_agent_functions():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "..", "app", "templates", "linux_agent.sh")
    lines = open(path).read().splitlines()
    start = next(i for i, ln in enumerate(lines)
                 if ln.startswith("cat << 'PY_EOF'")) + 1
    end = next(i for i, ln in enumerate(lines) if ln == "PY_EOF")
    code = "\n".join(lines[start:end])
    compile(code, "agent.py", "exec")
    check("L linux agent: shipped template Python compiles",
          True)
    tree = ast.parse(code)
    want = {"_telephony_parse_registrations", "_telephony_parse_endpoints",
            "_telephony_parse_channels", "_telephony_parse_queues",
            "_telephony_load_ami_creds", "_telephony_collect",
            "_telephony_collect_fresh", "_telephony_active_calls",
            "_telephony_ami_command", "_ssl_cert_info", "_ssl_days_left",
            "_ssl_parse_openssl_date"}
    nodes = [n for n in tree.body
             if isinstance(n, ast.FunctionDef) and n.name in want]
    mod = ast.Module(body=nodes, type_ignores=[])
    ns = {"__name__": "agent_extract", "re": __import__("re"),
          "socket": __import__("socket"),
          "subprocess": __import__("subprocess"),
          "time": time, "os": os, "json": json,
          "_TELEPHONY_CACHE_AT": 0, "_TELEPHONY_CACHE": None,
          "AMI_CREDS_PATH": "/etc/server-doctor/ami.json"}
    exec(compile(mod, "agent_extract.py", "exec"), ns)
    check("L linux agent: parsers agree with the master",
          ns["_telephony_parse_registrations"](
              "mytrunk/sip.provider.example.com  sipuser  Registered\n"
              "other/sip2.example.com  sipuser  Unregistered\n")
          == tel.parse_pjsip_registrations(
              "mytrunk/sip.provider.example.com  sipuser  Registered\n"
              "other/sip2.example.com  sipuser  Unregistered\n")
          and ns["_telephony_parse_endpoints"](
              " Endpoint:  1001  Not in use  0 of inf\n"
              " Endpoint:  1002  Unavailable  0 of inf\n")
          == tel.parse_pjsip_endpoints(
              " Endpoint:  1001  Not in use  0 of inf\n"
              " Endpoint:  1002  Unavailable  0 of inf\n")
          and ns["_telephony_parse_channels"]("3 active channels\n2 active calls")
          == tel.parse_core_channels("3 active channels\n2 active calls")
          and ns["_telephony_parse_queues"](
              "sales has 2 calls (max unlimited) in 'ringall' strategy\n"
              "   Members:\n"
              "      SIP/1001 (dynamic) (in use) has taken 3 calls\n"
              "      SIP/1002 (dynamic) (Not in use) has taken 1 calls\n"
              "   Callers:\n"
              "      SIP/provider-0000001 (wait: 0:05, prio: 0)\n")
          == tel.parse_queue_show(
              "sales has 2 calls (max unlimited) in 'ringall' strategy\n"
              "   Members:\n"
              "      SIP/1001 (dynamic) (in use) has taken 3 calls\n"
              "      SIP/1002 (dynamic) (Not in use) has taken 1 calls\n"
              "   Callers:\n"
              "      SIP/provider-0000001 (wait: 0:05, prio: 0)\n"))
    check("L linux agent: collect returns None with no credentials file",
          ns["_telephony_collect"]() is None)
    check("L linux agent: reload allowlist is exactly the two commands",
          "TELEPHONY_RELOAD_ALLOWLIST = (\"module reload res_pjsip.so\", "
          "\"core reload\")" in code)
    check("L linux agent: restart handler waits in a background thread",
          "_telephony_restart_worker" in code
          and "threading.Thread" in code
          and "_skip_result" in code)
    live_shell = [ln for ln in code.splitlines()
                  if "shell=True" in ln
                  and not ln.strip().startswith("#")
                  and "``" not in ln]
    check("L linux agent: zero live shell=True uses remain",
          live_shell == [], str(live_shell))


def test_windows_template_static():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "..", "app", "templates", "windows_agent.ps1")
    text = open(path).read()
    check("M windows: template braces/parens/brackets balance",
          text.count("{") == text.count("}")
          and text.count("(") == text.count(")")
          and text.count("[") == text.count("]"))
    check("M windows: FreeSWITCH-only telephony payload exists",
          "function Get-TelephonyPayload" in text
          and "telephony = $TelephonyPayload" in text)
    check("M windows: ESL reachability is a bounded TCP connect (2 s)",
          "8021" in text and "WaitOne(2000)" in text)
    check("M windows: honest limits are written in the code",
          "Linux/Asterisk only" in text
          and "does not speak AMI" in text)
    check("M windows: no AMI client on Windows (no 5038 dial)",
          "5038" not in text)


def main():
    test_parsers()
    test_fake_ami()
    test_evaluation()
    test_trunk_classification()
    test_call_aware_and_ladder()
    test_helpers()
    test_profiles()
    test_transitions()
    test_heal_jobs()
    test_api()
    test_heartbeat_integration()
    test_linux_agent_functions()
    test_windows_template_static()
    print("\nRoadmap Phase 3 suite: %d passed, %d failed"
          % (len(PASSED), len(FAILED)))
    if FAILED:
        print("FAILED:")
        for name in FAILED:
            print(" - %s" % name)
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
