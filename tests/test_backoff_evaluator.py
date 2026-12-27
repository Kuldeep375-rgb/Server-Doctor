#!/usr/bin/env python3
"""Server Doctor - backoff-aware auto-heal evaluator (2026-11-18).

Proves the fix for the bug the Roadmap Phase 1 soak found: the
agent-side watchdog evaluator restarted a down service on EVERY 10 s
tick and never read the stored ``backoff_json`` schedule, so a service
that takes 60 s to start burned its whole retry budget and halted even
though it recovers fine. The evaluator now honours the stored
per-service schedule: the first restart of an episode is immediate,
after attempt N the next attempt waits backoff[N-1] seconds
(30/60/120/300 by default, last value repeats).

Covers, on a throwaway temp DB only (never the live DB):
  (a) A down service is NOT restarted on every 10 s tick — attempts
      land at ~30/60/120/300 s spacing, with wait_backoff + seconds
      remaining on every tick in between.
  (b) A service that recovers at ~60 s is NOT halted: one restart,
      recovery, stable reset at 300 s, full budget afterwards.
  (c) Bad/empty backoff_json falls back to [30,60,120,300] and never
      crashes the evaluator; a valid custom schedule is honoured; a
      schedule-only re-sync updates the schedule without refunding the
      budget; a retry-limit change refunds the budget and resets the
      backoff state.
  (d) Manual-stop intent, maintenance, master halt and auto_start off
      are unchanged (none on every tick, including with a pending
      wait), and a halt still fires exactly once when the budget is
      exhausted.
  (e) A pending wait survives a rule-cache save/load round-trip (an
      agent restart mid-backoff keeps waiting).
  (f) Master side: a rule stored with a custom backoff_json
      round-trips through rules_snapshot, the queued set_rule payload
      carries it, the heartbeat rules_sync snapshot carries it, and
      GET /v2/status still exposes the backoff schedule.
  (g) Static checks: both agent templates contain the backoff parse
      helper, the wait_backoff branch, the engine restart/next-retry
      wiring and the once-per-wait log line, field for field.

The Linux agent functions under test are the SHIPPED template code:
the Python segment is extracted from app/templates/linux_agent.sh and
the real watchdog_evaluate / _apply_rules_sync / _parse_backoff_schedule
/ _backoff_delay_seconds / _save_rules / _load_rules functions are
executed with stubbed OS calls — no copy of the logic. The Windows
agent cannot execute on this VM (no PowerShell, no Windows host): it
is verified statically, exactly as Roadmap Phase 1 did, and the
progress file records that live Windows proof needs the owner's
Windows node.

Run: ~/workspace/.sd-test-venv/bin/python tests/test_backoff_evaluator.py
"""
import sys
import os
import ast
import json
import sqlite3
import tempfile
import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_TEMP_DIR = tempfile.mkdtemp(prefix="sd-backoff-tests-")
_TEMP_DB = os.path.join(_TEMP_DIR, "test.db")
import app.core.db as _db
_db.DB_PATH = _TEMP_DB
_db.init_db()
import app.api.settings as _settings
_settings.DB_PATH = _TEMP_DIR and _TEMP_DB

from app.core.state import REALTIME_NODES
from app.core import service_rules as srules
from app.core import watchdog_v2 as w2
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


# ------------------------------------------------- Linux agent, real code
def _load_linux_agent_ns():
    """Exec the SHIPPED agent functions (not a copy) with stubbed OS."""
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    text = open(os.path.join(base, "app", "templates",
                             "linux_agent.sh")).read()
    m1 = "cat << 'PY_EOF' > /opt/server-doctor/agent.py\n"
    m2 = "\nPY_EOF"
    py = text.split(m1, 1)[1].split(m2, 1)[0] + "\n"
    tree = ast.parse(py)
    wanted_fn = {"_valid_service_name", "_save_rules", "_load_rules",
                 "_rule_is_halted", "_rule_wants_heal",
                 "watchdog_evaluate", "_apply_rules_sync",
                 "_parse_backoff_schedule", "_backoff_delay_seconds"}
    wanted_assign = {"STABLE_PERIOD_SEC", "RULES_VERSION", "RULES_PATH",
                     "WATCHDOG_RULES", "WATCHLIST", "_LAST_SVC_STATUS",
                     "_SERVICE_NAME_RE", "DEFAULT_BACKOFF_SECONDS"}
    picked = []
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            picked.append(node)
        elif isinstance(node, ast.FunctionDef) and node.name in wanted_fn:
            picked.append(node)
        elif isinstance(node, ast.Assign):
            names = [t.id for t in node.targets
                     if isinstance(t, ast.Name)]
            if any(n in wanted_assign for n in names):
                picked.append(node)
    mod = ast.Module(body=picked, type_ignores=[])
    ns = {"__name__": "sd_agent_under_test"}
    ns["_log_errors"] = []
    ns["_log_error"] = lambda msg: ns["_log_errors"].append(msg)
    ns["_log_infos"] = []
    ns["_log_info"] = lambda msg: ns["_log_infos"].append(msg)
    exec(compile(mod, "linux_agent_extract", "exec"), ns)
    ns["RULES_PATH"] = os.path.join(_TEMP_DIR, "rules.json")
    return ns


def _fresh_rule(**kw):
    rule = {"auto_start": True, "max_retries": 3, "retries": 3,
            "cpu_alert_threshold": 0, "maintenance_until": 0,
            "alert_channel": "TELEGRAM", "custom_message": "",
            "desired_state": "keep_running", "halted": False,
            "halted_until": 0, "is_recovering": False,
            "halted_sent": False, "stable_since": 0,
            "last_cpu_alert": 0, "version": 1,
            "backoff_json": "[30,60,120,300]",
            "backoff": [30, 60, 120, 300], "backoff_attempt": 0,
            "next_retry_at": 0, "backoff_logged_at": 0}
    rule.update(kw)
    return rule


def _tick(ns, rule, state, now):
    """Drive watchdog_evaluate the way the engine does (state updates).

    Backoff-aware: a restart schedules the next attempt after
    backoff[attempt-1] seconds; recover and reset_budget clear the
    backoff state; wait_backoff changes nothing.
    """
    action, detail = ns["watchdog_evaluate"]("nginx", rule, state, now)
    if action == "restart":
        rule["retries"] -= 1
        rule["is_recovering"] = True
        rule["stable_since"] = 0
        rule["backoff_attempt"] = int(rule.get("backoff_attempt") or 0) + 1
        rule["next_retry_at"] = now + ns["_backoff_delay_seconds"](
            rule.get("backoff") or ns["DEFAULT_BACKOFF_SECONDS"],
            rule["backoff_attempt"])
        rule["backoff_logged_at"] = 0
    elif action == "recover":
        rule["stable_since"] = now
        rule["backoff_attempt"] = 0
        rule["next_retry_at"] = 0
        rule["backoff_logged_at"] = 0
    elif action == "reset_budget":
        rule["retries"] = rule["max_retries"]
        rule["halted_sent"] = False
        rule["is_recovering"] = False
        rule["stable_since"] = 0
        rule["backoff_attempt"] = 0
        rule["next_retry_at"] = 0
        rule["backoff_logged_at"] = 0
    elif action == "halt":
        rule["halted_sent"] = True
    return action, detail


def _sync_row(**kw):
    row = {"service_name": "nginx", "version": 5,
           "desired_state": "keep_running", "auto_heal_on": True,
           "retry_limit": 3, "window_min": 30,
           "backoff_json": "[30,60,120,300]", "alert_channel": "TELEGRAM",
           "custom_message": "", "maintenance_until": 0}
    row.update(kw)
    return row


# ------------------------------------------------------------- (a) spacing
def test_attempt_spacing():
    ns = _load_linux_agent_ns()
    ev = ns["watchdog_evaluate"]
    check("backoff: default schedule is [30,60,120,300] on the agent",
          ns["DEFAULT_BACKOFF_SECONDS"] == [30, 60, 120, 300]
          and ns["STABLE_PERIOD_SEC"] == 300,
          str(ns.get("DEFAULT_BACKOFF_SECONDS")))
    # Down service, 10 s ticks for 10 minutes, retry budget 10: the
    # old evaluator restarted on every tick (60 restarts); the fixed
    # one restarts at 0/30/90/210/510 s and waits in between.
    rule = _fresh_rule(max_retries=10, retries=10)
    attempts = []
    waits = []
    for t in range(1000, 1601, 10):
        action, detail = _tick(ns, rule, "inactive", float(t))
        if action == "restart":
            attempts.append(t - 1000)
        elif action == "wait_backoff":
            waits.append((t - 1000, detail))
    check("backoff (a): attempts land at 0/30/90/210/510 s, not every tick",
          attempts == [0, 30, 90, 210, 510], str(attempts))
    check("backoff (a): every in-between tick waits with seconds remaining",
          len(waits) == 56 and all(0 < d <= 300 for _, d in waits)
          and waits[0] == (10, 20) and waits[-1] == (600, 210),
          "waits=%d first=%s last=%s" % (len(waits), waits[0] if waits else None,
                                          waits[-1] if waits else None))
    check("backoff (a): budget spent is 5 restarts, not 60",
          rule["retries"] == 5, str(rule["retries"]))
    # A rule with no backoff fields at all (old disk cache) still
    # heals with the default schedule — the evaluator never assumes
    # the fields exist.
    rule = _fresh_rule(max_retries=10, retries=10)
    for k in ("backoff_json", "backoff", "backoff_attempt",
              "next_retry_at", "backoff_logged_at"):
        rule.pop(k, None)
    attempts = []
    for t in range(2000, 2301, 10):
        action, _ = _tick(ns, rule, "inactive", float(t))
        if action == "restart":
            attempts.append(t - 2000)
    check("backoff (a): old cache without backoff fields uses the default",
          attempts == [0, 30, 90, 210], str(attempts))
    # The delay helper itself: attempt N waits schedule[N-1], last
    # value repeats.
    check("backoff (a): delay helper walks the schedule, then repeats last",
          [ns["_backoff_delay_seconds"]([30, 60, 120, 300], n)
           for n in (1, 2, 3, 4, 5, 9)] == [30, 60, 120, 300, 300, 300])
    check("backoff (a): delay helper treats attempt < 1 as attempt 1",
          ns["_backoff_delay_seconds"]([30, 60, 120, 300], 0) == 30)


# ------------------------------------------------- (b) slow starter lives
def test_slow_starter_recovers():
    ns = _load_linux_agent_ns()
    rule = _fresh_rule()  # retry_limit 3, the old budget
    actions = []
    # Crash at 1000: immediate first restart. Still down at 1010 and
    # 1020: the old code restarted twice more here already.
    actions.append(_tick(ns, rule, "inactive", 1000.0)[0])  # restart
    actions.append(_tick(ns, rule, "inactive", 1010.0)[0])  # wait
    actions.append(_tick(ns, rule, "inactive", 1020.0)[0])  # wait
    # The service comes up at ~60 s (its normal startup time).
    actions.append(_tick(ns, rule, "active", 1060.0)[0])    # recover
    actions.append(_tick(ns, rule, "active", 1200.0)[0])    # none
    actions.append(_tick(ns, rule, "active", 1359.0)[0])    # none (299 s)
    actions.append(_tick(ns, rule, "active", 1360.0)[0])    # reset_budget
    check("backoff (b): slow starter (60 s) is NOT halted, budget refills",
          actions == ["restart", "wait_backoff", "wait_backoff", "recover",
                      "none", "none", "reset_budget"]
          and rule["retries"] == 3 and rule["halted_sent"] is False,
          "%s retries=%s" % (actions, rule["retries"]))
    # And the next failure after the reset starts a fresh episode with
    # an immediate first attempt — the reset cleared the backoff state.
    check("backoff (b): next failure after the reset restarts immediately",
          _tick(ns, rule, "inactive", 1370.0)[0] == "restart"
          and rule["backoff_attempt"] == 1
          and rule["next_retry_at"] == 1400.0,
          "attempt=%s next=%s" % (rule["backoff_attempt"],
                                   rule["next_retry_at"]))


# ------------------------------------------- (c) bad schedules + custom
def test_schedule_parsing_and_sync():
    ns = _load_linux_agent_ns()
    parse = ns["_parse_backoff_schedule"]
    for bad in ("not json", "", "[]", "[0,-5,\"x\"]", None, 12345):
        check("backoff (c): bad schedule %r falls back safely" % (bad,),
              parse(bad) == [30, 60, 120, 300], str(parse(bad)))
    check("backoff (c): huge values clamp to 3600, list caps at 8",
          parse("[30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 1]")
          == [30, 60, 120, 300, 600, 900, 1800, 3600])
    check("backoff (c): valid custom schedule parses as given",
          parse("[10,20,40]") == [10, 20, 40])
    check("backoff (c): a list input parses the same as its JSON string",
          parse([10, 20, 40]) == [10, 20, 40])
    # Custom schedule honoured end to end: 10/20/40/40 spacing.
    ns["WATCHDOG_RULES"].clear()
    ns["WATCHLIST"][:] = []
    ns["RULES_VERSION"] = 0
    ns["_apply_rules_sync"]({"version": 5, "rules": [
        _sync_row(backoff_json="[10,20,40]")]})
    rule = ns["WATCHDOG_RULES"]["nginx"]
    check("backoff (c): sync stores the custom schedule on the rule",
          rule["backoff"] == [10, 20, 40]
          and rule["backoff_json"] == "[10,20,40]", str(rule["backoff"]))
    rule["max_retries"] = 10
    rule["retries"] = 10
    attempts = []
    for t in range(3000, 3121, 5):
        action, _ = _tick(ns, rule, "inactive", float(t))
        if action == "restart":
            attempts.append(t - 3000)
    check("backoff (c): custom schedule spaces attempts 0/10/30/70/110",
          attempts == [0, 10, 30, 70, 110], str(attempts))
    # Schedule-only re-sync: same content except backoff_json, higher
    # version — the schedule updates, the spent budget does NOT refund,
    # and a pending wait is NOT cancelled. (max_retries goes back to 3
    # first: the spacing loop above set it to 10, and a retry-limit
    # change IS a healing-content change that refunds the budget.)
    ns["WATCHDOG_RULES"]["nginx"]["max_retries"] = 3
    ns["WATCHDOG_RULES"]["nginx"]["retries"] = 1
    ns["WATCHDOG_RULES"]["nginx"]["backoff_attempt"] = 2
    ns["WATCHDOG_RULES"]["nginx"]["next_retry_at"] = 5000.0
    ns["_apply_rules_sync"]({"version": 6, "rules": [
        _sync_row(version=6, backoff_json="[15,45]")]})
    rule = ns["WATCHDOG_RULES"]["nginx"]
    check("backoff (c): schedule-only change updates schedule, keeps budget",
          rule["backoff"] == [15, 45] and rule["retries"] == 1
          and rule["backoff_attempt"] == 2
          and rule["next_retry_at"] == 5000.0,
          "backoff=%s retries=%s attempt=%s next=%s"
          % (rule["backoff"], rule["retries"], rule["backoff_attempt"],
             rule["next_retry_at"]))
    # Retry-limit change: budget refunds AND the backoff state resets.
    ns["_apply_rules_sync"]({"version": 7, "rules": [
        _sync_row(version=7, retry_limit=5, backoff_json="[15,45]")]})
    rule = ns["WATCHDOG_RULES"]["nginx"]
    check("backoff (c): retry-limit change refunds budget + resets backoff",
          rule["retries"] == 5 and rule["max_retries"] == 5
          and rule["backoff_attempt"] == 0
          and rule["next_retry_at"] == 0, str(rule))
    # Bad schedule in a sync row falls back to the default, never crashes.
    ns["_apply_rules_sync"]({"version": 8, "rules": [
        _sync_row(version=8, backoff_json="garbage[[[")]})
    check("backoff (c): garbage backoff_json in a sync falls back to default",
          ns["WATCHDOG_RULES"]["nginx"]["backoff"] == [30, 60, 120, 300])
    ns["_apply_rules_sync"]({"version": 9, "rules": [
        _sync_row(version=9, backoff_json="")]})
    check("backoff (c): empty backoff_json in a sync falls back to default",
          ns["WATCHDOG_RULES"]["nginx"]["backoff"] == [30, 60, 120, 300])


# ------------------------------------ (d) manual stop / halt unchanged
def test_guards_unchanged():
    ns = _load_linux_agent_ns()
    ev = ns["watchdog_evaluate"]
    # A pending wait must never override a guard: all of these are
    # "none" even with next_retry_at in the future.
    pending = {"backoff_attempt": 2, "next_retry_at": 9999.0}
    check("backoff (d): intentionally-stopped service is never restarted",
          ev("nginx", _fresh_rule(
              desired_state="intentionally_stopped", **pending),
             "inactive", 3000.0)[0] == "none")
    check("backoff (d): service in maintenance is never restarted",
          ev("nginx", _fresh_rule(maintenance_until=9999, **pending),
             "inactive", 3000.0)[0] == "none")
    check("backoff (d): halted service is never restarted while halted",
          ev("nginx", _fresh_rule(halted=True, halted_until=9999, **pending),
             "inactive", 3000.0)[0] == "none")
    check("backoff (d): auto_start off is never restarted",
          ev("nginx", _fresh_rule(auto_start=False, **pending),
             "inactive", 3000.0)[0] == "none")
    # Halt still fires exactly once when the budget is exhausted, and
    # the evaluator never restarts after it.
    rule = _fresh_rule()
    actions = []
    actions.append(_tick(ns, rule, "inactive", 4000.0)[0])  # restart
    actions.append(_tick(ns, rule, "inactive", 4030.0)[0])  # restart
    actions.append(_tick(ns, rule, "inactive", 4090.0)[0])  # restart
    actions.append(_tick(ns, rule, "inactive", 4100.0)[0])  # halt
    actions.append(_tick(ns, rule, "inactive", 4110.0)[0])  # none
    actions.append(_tick(ns, rule, "inactive", 5000.0)[0])  # none
    check("backoff (d): halt still fires once when the budget is exhausted",
          actions == ["restart", "restart", "restart", "halt", "none", "none"]
          and rule["retries"] == 0, str(actions))
    # Crash inside the stable window still restarts the clock (1b
    # behaviour, now with backoff state attached).
    rule = _fresh_rule()
    _tick(ns, rule, "inactive", 6000.0)
    _tick(ns, rule, "active", 6010.0)
    _tick(ns, rule, "inactive", 6100.0)   # crash again at 90 s stable
    _tick(ns, rule, "active", 6110.0)     # recover again, clock restarts
    check("backoff (d): crash inside the stable window restarts the clock",
          _tick(ns, rule, "active", 6400.0)[0] == "none"
          and _tick(ns, rule, "active", 6410.0)[0] == "reset_budget")


# --------------------------------------------- (e) wait survives reload
def test_wait_persists_across_agent_restart():
    ns = _load_linux_agent_ns()
    ns["WATCHDOG_RULES"].clear()
    ns["WATCHLIST"][:] = []
    ns["RULES_VERSION"] = 0
    ns["_apply_rules_sync"]({"version": 5, "rules": [_sync_row()]})
    rule = ns["WATCHDOG_RULES"]["nginx"]
    _tick(ns, rule, "inactive", 7000.0)   # restart 1, next = 7030
    ns["_save_rules"]()
    ns2 = _load_linux_agent_ns()
    ns2["RULES_PATH"] = ns["RULES_PATH"]
    ns2["_load_rules"]()
    rule2 = ns2["WATCHDOG_RULES"]["nginx"]
    check("backoff (e): pending wait survives a rule-cache reload",
          rule2["backoff_attempt"] == 1
          and rule2["next_retry_at"] == 7030.0
          and rule2["backoff"] == [30, 60, 120, 300],
          "attempt=%s next=%s backoff=%s"
          % (rule2.get("backoff_attempt"), rule2.get("next_retry_at"),
             rule2.get("backoff")))
    check("backoff (e): reloaded agent still waits until 7030",
          ns2["watchdog_evaluate"]("nginx", rule2, "inactive", 7010.0)[0]
          == "wait_backoff"
          and ns2["watchdog_evaluate"]("nginx", rule2, "inactive", 7030.0)[0]
          == "restart")


# ------------------------------------------------------- (f) master side
def _login(client, username="admin", password="admin@123"):
    r = client.post("/api/v1/auth/login",
                    json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _auth(token):
    return {"Authorization": "Bearer %s" % token}


def _seed_online_node(node_id, install_id):
    REALTIME_NODES[node_id] = {
        "node_id": node_id, "id": node_id, "hostname": node_id.lower(),
        "os_type": "Linux", "is_online": True, "install_id": install_id,
        "ip_address": "127.0.0.1",
        "last_heartbeat": datetime.datetime.now().isoformat()}


def test_master_backoff_roundtrip(client, token, fleet_token):
    # Direct: a rule stored with a custom backoff_json round-trips
    # through rules_snapshot; the default is the documented schedule.
    # (Same manual table setup as the Phase 1 suite: init_db does not
    # create service_rules.)
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE service_rules (node_id TEXT NOT NULL,"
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
    w2.ensure_watchdog_tables(conn)
    row, _ver = srules.upsert_rule(
        conn, "NODE-B1", "nginx", 1700000000, actor="test",
        desired_state="keep_running", auto_heal_on=True, retry_limit=3,
        backoff_json="[10,20,40]")
    conn.commit()
    _version, rows = srules.rules_snapshot(conn, "NODE-B1")
    check("backoff (f): stored custom backoff_json round-trips via snapshot",
          len(rows) == 1 and rows[0]["backoff_json"] == "[10,20,40]",
          str(rows))
    row2, _ver2 = srules.upsert_rule(
        conn, "NODE-B1", "mysql", 1700000000, actor="test",
        desired_state="keep_running", auto_heal_on=True, retry_limit=3)
    conn.commit()
    _version, rows = srules.rules_snapshot(conn, "NODE-B1")
    mysql = [r for r in rows if r["service_name"] == "mysql"][0]
    check("backoff (f): rule without a schedule stores the default",
          mysql["backoff_json"] == "[30,60,120,300]",
          str(mysql["backoff_json"]))
    conn.close()
    # API: PUT a rule with a custom backoff, then the queued set_rule
    # payload and the heartbeat rules_sync snapshot both carry it.
    _seed_online_node("NODE-B1", "B1INST01")
    r = client.put("/api/v1/nodes/NODE-B1/svc/rules", headers=_auth(token),
                   json={"service": "nginx", "desired_state": "keep_running",
                         "auto_heal_on": True, "retry_limit": 3,
                         "backoff": [10, 20, 40],
                         "alert_channel": "TELEGRAM", "custom_message": ""})
    check("backoff (f): rule PUT with a custom backoff succeeds",
          r.status_code == 200, r.text)
    conn = sqlite3.connect(_TEMP_DB)
    conn.row_factory = sqlite3.Row
    prow = conn.execute(
        "SELECT payload FROM command_queue WHERE node_id=?"
        " AND action='set_rule' ORDER BY rowid DESC LIMIT 1",
        ("NODE-B1",)).fetchone()
    payload = json.loads(prow["payload"]) if prow else {}
    check("backoff (f): queued set_rule payload carries backoff_json",
          payload.get("backoff_json") == "[10, 20, 40]", str(payload))
    conn.close()
    body = {"node_id": "NODE-B1", "hostname": "node-b1", "os_type": "Linux",
            "cpu_usage": 1, "ram_usage": 2, "disk_usage": 3,
            "agent_token": fleet_token, "rules_version": 0,
            "install_id": "B1INST01"}
    r = client.post("/api/v1/agent/heartbeat", json=body)
    sync = (r.json() or {}).get("rules_sync") or {}
    srows = sync.get("rules") or []
    srow = [x for x in srows if x.get("service_name") == "nginx"]
    check("backoff (f): heartbeat rules_sync carries backoff_json",
          len(srow) == 1 and srow[0].get("backoff_json") == "[10, 20, 40]",
          str(srow))
    r = client.get("/api/v1/watchdog/v2/status", headers=_auth(token))
    check("backoff (f): v2 status still exposes the backoff schedule",
          r.status_code == 200
          and r.json().get("backoff_seconds") == [30, 60, 120, 300],
          r.text[:200])


# -------------------------------------------------- (g) template statics
def test_template_statics():
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    lin = open(os.path.join(base, "app", "templates",
                            "linux_agent.sh")).read()
    win = open(os.path.join(base, "app", "templates",
                            "windows_agent.ps1")).read()
    for name, text, needles in (
            ("linux", lin, [
                "def _parse_backoff_schedule",
                "def _backoff_delay_seconds",
                "return (\"wait_backoff\", int(_next - now))",
                "rule[\"next_retry_at\"] = _now + _delay",
                "elif action == \"wait_backoff\":",
                "Watchdog: %s is down, next restart attempt in %d seconds",
                "\"next_retry_at\": rule.get(\"next_retry_at\", 0)",
                "\"backoff_json\": _backoff_json",
            ]),
            ("windows", win, [
                "function ConvertTo-BackoffSchedule",
                "function Get-BackoffDelaySeconds",
                "if ($nextRetry -gt $NowEpoch) { return 'wait_backoff'; }",
                "$rule.next_retry_at = $nowEpoch + $delay;",
                "Write-AgentLog (\"Watchdog: {0} is down, next restart attempt in {1} seconds",
                "next_retry_at = $nextRetry;",
                "backoff_json = $backoffJson",
            ])):
        for needle in needles:
            check("backoff (g): %s template contains %r" % (name, needle[:48]),
                  needle in text)
    # The Windows template stays brace-balanced after the patch (a
    # rough syntax sanity check; PowerShell cannot run on this VM).
    check("backoff (g): windows template braces still balance",
          win.count("{") == win.count("}"),
          "%d vs %d" % (win.count("{"), win.count("}")))
    # No new UI surface: no frontend file mentions wait_backoff.
    fe_dir = os.path.join(base, "frontend", "src")
    fe_hits = []
    if os.path.isdir(fe_dir):
        for root, _dirs, files in os.walk(fe_dir):
            for fn in files:
                p = os.path.join(root, fn)
                try:
                    if "wait_backoff" in open(p).read():
                        fe_hits.append(p)
                except Exception:
                    pass
    check("backoff (g): no frontend file mentions wait_backoff",
          fe_hits == [], str(fe_hits))


def main():
    test_attempt_spacing()
    test_slow_starter_recovers()
    test_schedule_parsing_and_sync()
    test_guards_unchanged()
    test_wait_persists_across_agent_restart()
    client = TestClient(_main.app, raise_server_exceptions=False)
    token = _login(client)
    r = client.get("/api/v1/installers/token", headers=_auth(token))
    assert r.status_code == 200, r.text
    fleet_token = r.json().get("token") or r.json().get("agent_token")
    assert fleet_token, r.text
    test_master_backoff_roundtrip(client, token, fleet_token)
    test_template_statics()
    print("\nBackoff evaluator: %d checks, %d passed, %d failed"
          % (len(PASSED) + len(FAILED), len(PASSED), len(FAILED)))
    if FAILED:
        print("FAILED: %s" % ", ".join(FAILED))
        sys.exit(1)
    print("SUCCESS: Backoff-aware auto-heal evaluator verified.")


if __name__ == "__main__":
    main()
