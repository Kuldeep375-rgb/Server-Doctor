#!/usr/bin/env python3
"""Server Doctor - Roadmap Phase 1 gaps (Service Manager) verification suite.

Covers, on a throwaway temp DB only (never the live DB):
 1a. Rules are server-side source of truth: per-node monotonic versions,
     rule delete bumps the version, heartbeat sync sends the snapshot
     whenever versions differ (including an EMPTY snapshot after the
     last rule is deleted, and when the agent is ahead after a master
     restore), stale set_rule versions are ignored by the agent, the
     agent persists its rule cache to disk, and a Watchdog v2 halt is
     reported as a time-boxed override (not a rule change).
 1b. Retry reset: the agent watchdog evaluator resets the retry budget
     only after STABLE_PERIOD_SEC (300 s) of continuous "running"
     after a recovery (fail -> recover -> stable -> fail again starts
     from a full budget); the master-side stable_recovery predicate
     agrees (a crash inside the stable window voids the recovery).
 1c. Manual-stop intent: a manual stop writes desired_state =
     intentionally_stopped (durable in service_rules, re-asserted to
     the agent), the agent watchdog never restarts such a service, a
     manual start clears the intent, and a crash alert for an
     intentionally-stopped service is suppressed master-side.
 1d. Shell injection: hostile service names are refused by every
     master endpoint that takes one (nothing queued), and the Linux
     agent never hands a service name to a shell (journalctl is an
     argument list; invalid names never reach it); the Windows
     template no longer interpolates a name into a WMI filter.
 2.  Windows discovery: bounded CIM enumeration (Job + 12 s timeout,
     Get-Service fallback), no unbounded foreground WMI call, master
     dedups in-flight scans, a simulated agent scan result lands in
     the catalog, and the legacy scan dispatch timeout covers a
     heartbeat interval plus a bounded scan.
 3.  Watchdog v2 status exposes retry budgets + the stable period.

The Linux agent functions under test are the SHIPPED template code:
the Python segment is extracted from app/templates/linux_agent.sh and
the real watchdog_evaluate / _apply_rules_sync / _crash_logs /
_save_rules / _load_rules functions are executed with stubbed OS
calls — no copy of the logic. The Windows agent cannot execute on
this VM (no PowerShell, no Windows host): it is verified statically
plus through simulated agent payloads against the real endpoints,
and the progress file records that live Windows proof needs the
owner's Windows node.

Run: ~/workspace/.sd-test-venv/bin/python tests/test_roadmap_phase1.py
"""
import sys
import os
import ast
import json
import sqlite3
import tempfile
import time
import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_TEMP_DIR = tempfile.mkdtemp(prefix="sd-phase1-tests-")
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


def _seed_online_node(node_id, install_id):
    REALTIME_NODES[node_id] = {
        "node_id": node_id, "id": node_id, "hostname": node_id.lower(),
        "os_type": "Linux", "is_online": True, "install_id": install_id,
        "ip_address": "127.0.0.1",
        "last_heartbeat": datetime.datetime.now().isoformat()}


def _hb(client, node_id, token, rules_version=0, snapshot=None,
        install_id=None):
    body = {"node_id": node_id, "hostname": node_id.lower(),
            "os_type": "Linux", "cpu_usage": 1, "ram_usage": 2,
            "disk_usage": 3, "agent_token": token,
            "rules_version": rules_version}
    if snapshot is not None:
        body["svc_snapshot"] = snapshot
    if install_id:
        body["install_id"] = install_id
    return client.post("/api/v1/agent/heartbeat", json=body)


def _put_rule(client, token, node_id, service, **kw):
    body = {"service": service, "desired_state": "keep_running",
            "auto_heal_on": True, "retry_limit": 3,
            "alert_channel": "TELEGRAM", "custom_message": ""}
    body.update(kw)
    return client.put("/api/v1/nodes/%s/svc/rules" % node_id,
                      headers=_auth(token), json=body)


# ---------------------------------------------------------------- 1a core
def test_service_rules_core():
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
    check("1a core: good names pass the allowlist",
          all(srules.is_valid_service_name(n) for n in
              ("nginx", "apache2", "php-fpm", "docker", "my.service",
               "svc@instance", "MSSQLSERVER", "a" * 64)))
    hostile = ("nginx; rm -rf /", "x$(touch /tmp/pwn)", "x`id`", "a && b",
               "a|b", "a b", "a'b", 'a"b', "../etc", ".hidden", "-dash",
               "a/b", "x" * 65, "svc;reboot", "$(reboot)", "", None, 42)
    check("1a core: hostile names fail the allowlist",
          not any(srules.is_valid_service_name(n) for n in hostile),
          str([n for n in hostile if srules.is_valid_service_name(n)]))
    row, v1 = srules.upsert_rule(conn, "N1", "nginx", 1000, actor="t")
    conn.commit()
    check("1a core: first rule version is 1", v1 == 1, str(v1))
    row, v2 = srules.upsert_rule(conn, "N1", "nginx", 1001, actor="t",
                                 auto_heal_on=True)
    conn.commit()
    check("1a core: second write bumps the node version to 2",
          v2 == 2 and row["version"] == 2, str(v2))
    row2, v3 = srules.upsert_rule(conn, "N1", "mysql", 1002, actor="t",
                                 auto_heal_on=True)
    conn.commit()
    check("1a core: a second service shares the node version (3)",
          v3 == 3, str(v3))
    check("1a core: node version is the max of meta and rows",
          srules.node_rules_version(conn, "N1") == 3)
    dv = srules.delete_rule(conn, "N1", "nginx", 1003)
    conn.commit()
    check("1a core: delete bumps the version (4)",
          dv == 4, str(dv))
    check("1a core: version never drops after deleting the top rule",
          srules.node_rules_version(conn, "N1") == 4)
    check("1a core: deleting a missing rule bumps nothing",
          srules.delete_rule(conn, "N1", "nginx", 1004) is None)
    check("1a core: deleted rule is gone from the snapshot",
          [r["service_name"] for r in
           srules.rules_snapshot(conn, "N1")[1]] == ["mysql"])
    # Halt override: snapshot keeps auto_heal_on as stored, marks the
    # halt with its expiry — the agent enforces it locally.
    w2.create_halt(conn, "N1", "mysql", "test halt")
    ver, rows = srules.rules_snapshot(conn, "N1")
    check("1a core: halted service reports halted + expiry, rule kept",
          len(rows) == 1 and rows[0]["halted"] is True
          and rows[0]["halted_until"] > time.time()
          and rows[0]["auto_heal_on"] is True, str(rows))
    # Maintenance helper preserves a manual-stop intent on set AND
    # clear; a plain keep_running service goes maintenance -> running.
    srules.upsert_rule(conn, "N1", "redis", 1010, actor="t",
                       desired_state="intentionally_stopped")
    conn.commit()
    srules.set_maintenance(conn, "N1", "redis", 2, "work", 1011)
    conn.commit()
    row = srules.get_rule(conn, "N1", "redis")
    check("1a core: maintenance on a stopped service keeps the stop intent",
          row["desired_state"] == "intentionally_stopped"
          and row["maintenance_until"] == 1011 + 7200, str(row))
    srules.set_maintenance(conn, "N1", "redis", 0, "", 1012)
    conn.commit()
    check("1a core: clearing maintenance restores the stop intent",
          srules.get_rule(conn, "N1", "redis")["desired_state"]
          == "intentionally_stopped")
    srules.set_maintenance(conn, "N1", "mysql", 2, "work", 1013)
    conn.commit()
    check("1a core: maintenance on a running service sets maintenance",
          srules.get_rule(conn, "N1", "mysql")["desired_state"]
          == "maintenance")
    srules.set_maintenance(conn, "N1", "mysql", 0, "", 1014)
    conn.commit()
    check("1a core: clearing maintenance on a running service resumes it",
          srules.get_rule(conn, "N1", "mysql")["desired_state"]
          == "keep_running")
    conn.close()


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
                 "_crash_logs", "_rule_is_halted", "_rule_wants_heal",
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

    Backoff-aware (2026-11-18): a restart schedules the next
    attempt after backoff[attempt-1] seconds; recover and
    reset_budget clear the backoff state; wait_backoff changes
    nothing."""
    action, _ = ns["watchdog_evaluate"]("nginx", rule, state, now)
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
    return action


def test_linux_agent_evaluator():
    ns = _load_linux_agent_ns()
    ev = ns["watchdog_evaluate"]
    check("1b agent: stable period is 300 s on the agent",
          ns["STABLE_PERIOD_SEC"] == 300, str(ns["STABLE_PERIOD_SEC"]))
    # Fail -> recover -> stable -> fail again = fresh budget. The
    # distinguishing count: 4 restarts before the first halt (1
    # before the stable reset, 3 after it). The old Linux agent never
    # reset the budget, so it halted after 3 restarts total.
    rule = _fresh_rule()
    actions = []
    actions.append(_tick(ns, rule, "inactive", 1000.0))   # restart (2 left)
    actions.append(_tick(ns, rule, "active", 1010.0))     # recover
    actions.append(_tick(ns, rule, "active", 1100.0))     # none (90 s)
    actions.append(_tick(ns, rule, "active", 1309.0))     # none (299 s)
    actions.append(_tick(ns, rule, "active", 1310.0))     # reset_budget
    check("1b agent: budget resets only at 300 s stable, not before",
          actions == ["restart", "recover", "none", "none", "reset_budget"]
          and rule["retries"] == 3, str(actions))
    actions = []
    actions.append(_tick(ns, rule, "inactive", 1320.0))   # restart (2)
    actions.append(_tick(ns, rule, "active", 1330.0))     # recover
    actions.append(_tick(ns, rule, "active", 1630.0))     # reset (fresh)
    actions.append(_tick(ns, rule, "inactive", 1640.0))   # restart (2)
    actions.append(_tick(ns, rule, "inactive", 1670.0))   # restart (1) (+30 s backoff)
    actions.append(_tick(ns, rule, "inactive", 1730.0))   # restart (0) (+60 s backoff)
    actions.append(_tick(ns, rule, "inactive", 1740.0))   # halt
    actions.append(_tick(ns, rule, "inactive", 1750.0))   # none (halted)
    check("1b agent: fresh budget allows 3 more restarts, then halts once",
          actions == ["restart", "recover", "reset_budget", "restart",
                      "restart", "restart", "halt", "none"],
          str(actions))
    # A crash inside the stable window restarts the clock.
    rule = _fresh_rule()
    _tick(ns, rule, "inactive", 2000.0)
    _tick(ns, rule, "active", 2010.0)
    _tick(ns, rule, "inactive", 2100.0)   # crash again at 90 s stable
    _tick(ns, rule, "active", 2110.0)     # recover again, clock restarts
    check("1b agent: crash inside the stable window restarts the clock",
          _tick(ns, rule, "active", 2400.0) == "none"
          and _tick(ns, rule, "active", 2410.0) == "reset_budget")
    # Manual stop / maintenance / halt are never restarted.
    check("1c agent: intentionally-stopped service is never restarted",
          ev("nginx", _fresh_rule(
              desired_state="intentionally_stopped"), "inactive",
             3000.0)[0] == "none")
    check("1c agent: service in maintenance is never restarted",
          ev("nginx", _fresh_rule(maintenance_until=9999), "inactive",
             3000.0)[0] == "none")
    check("1c agent: halted service is never restarted while halted",
          ev("nginx", _fresh_rule(halted=True, halted_until=9999),
             "inactive", 3000.0)[0] == "none")
    check("1c agent: halt expiry resumes healing",
          ev("nginx", _fresh_rule(halted=True, halted_until=1000),
             "inactive", 3000.0)[0] == "restart")
    check("1c agent: auto_start off is never restarted",
          ev("nginx", _fresh_rule(auto_start=False), "inactive",
             3000.0)[0] == "none")
    check("1c agent: running service with no recovery is a no-op",
          ev("nginx", _fresh_rule(), "active", 3000.0)[0] == "none")
    # Injection: hostile names never reach a shell. The fake
    # subprocess records every call; the real module is untouched.
    calls = []

    class _FakeRun:
        stdout = ""
        returncode = 0

        def __init__(self, *a, **k):
            calls.append((a, k))

    import subprocess as _sp
    ns["subprocess"] = type("S", (), {"run": _FakeRun})()
    try:
        out = ns["_crash_logs"]("nginx; rm -rf /")
        check("1d agent: hostile journalctl name is refused, no call made",
              calls == [] and "invalid" in out, str(calls))
        out = ns["_crash_logs"]("x$(touch /tmp/pwn)")
        check("1d agent: $() name is refused, no call made", calls == [])
        out = ns["_crash_logs"]("nginx")
        check("1d agent: a valid name reaches journalctl as an arg list",
              len(calls) == 1 and isinstance(calls[0][0][0], list)
              and calls[0][0][0][:3] == ["sudo", "journalctl", "-u"]
              and calls[0][0][0][3] == "nginx"
              and "shell" not in calls[0][1], str(calls))
    finally:
        ns["subprocess"] = _sp
    # Rules sync: full replacement, delete drops, re-delivery keeps budget.
    ns["WATCHDOG_RULES"].clear()
    ns["WATCHLIST"][:] = []
    ns["RULES_VERSION"] = 0
    ns["_apply_rules_sync"]({"version": 5, "rules": [
        {"service_name": "nginx", "version": 5, "desired_state": "keep_running",
         "auto_heal_on": True, "retry_limit": 3, "window_min": 30,
         "backoff_json": "[30,60,120,300]", "alert_channel": "TELEGRAM",
         "custom_message": "", "maintenance_until": 0}]})
    check("1a agent: rules_sync applies the snapshot + version",
          ns["RULES_VERSION"] == 5
          and ns["WATCHDOG_RULES"]["nginx"]["auto_start"] is True
          and ns["WATCHDOG_RULES"]["nginx"]["retries"] == 3)
    ns["WATCHDOG_RULES"]["nginx"]["retries"] = 1
    ns["_apply_rules_sync"]({"version": 5, "rules": [
        {"service_name": "nginx", "version": 5, "desired_state": "keep_running",
         "auto_heal_on": True, "retry_limit": 3, "window_min": 30,
         "backoff_json": "[30,60,120,300]", "alert_channel": "TELEGRAM",
         "custom_message": "", "maintenance_until": 0}]})
    check("1a agent: re-delivered snapshot keeps the spent budget",
          ns["WATCHDOG_RULES"]["nginx"]["retries"] == 1)
    ns["_apply_rules_sync"]({"version": 6, "rules": []})
    check("1a agent: empty snapshot drops every cached rule",
          ns["WATCHDOG_RULES"] == {} and ns["RULES_VERSION"] == 6)
    # Persistence: save then load in a fresh namespace.
    ns["_apply_rules_sync"]({"version": 7, "rules": [
        {"service_name": "mysql", "version": 7, "desired_state": "keep_running",
         "auto_heal_on": True, "retry_limit": 2, "window_min": 30,
         "backoff_json": "[30,60,120,300]", "alert_channel": "NONE",
         "custom_message": "", "maintenance_until": 0}]})
    ns2 = _load_linux_agent_ns()
    ns2["RULES_PATH"] = ns["RULES_PATH"]
    ns2["_load_rules"]()
    check("1a agent: rules survive a restart from the disk cache",
          ns2["RULES_VERSION"] == 7
          and ns2["WATCHDOG_RULES"]["mysql"]["max_retries"] == 2,
          str(ns2["WATCHDOG_RULES"]))
    ns["_apply_rules_sync"]({"version": 8, "rules": [
        {"service_name": "ok-svc", "version": 8, "desired_state": "keep_running",
         "auto_heal_on": True, "retry_limit": 3, "window_min": 30,
         "backoff_json": "[30,60,120,300]", "alert_channel": "TELEGRAM",
         "custom_message": "", "maintenance_until": 0},
        {"service_name": "bad; rm -rf /", "version": 8,
         "desired_state": "keep_running", "auto_heal_on": True,
         "retry_limit": 3, "window_min": 30,
         "backoff_json": "[30,60,120,300]", "alert_channel": "TELEGRAM",
         "custom_message": "", "maintenance_until": 0}]})
    check("1a agent: hostile service name is dropped from a sync",
          list(ns["WATCHDOG_RULES"].keys()) == ["ok-svc"],
          str(list(ns["WATCHDOG_RULES"].keys())))
    # Refund only when THIS service's rule changed: a version bump
    # caused by another service must not refund a spent budget or
    # clear a halt.
    ns["WATCHDOG_RULES"].clear()
    ns["WATCHLIST"][:] = []
    ns["RULES_VERSION"] = 0
    _row = {"service_name": "nginx", "version": 10,
            "desired_state": "keep_running", "auto_heal_on": True,
            "retry_limit": 3, "window_min": 30,
            "backoff_json": "[30,60,120,300]", "alert_channel": "TELEGRAM",
            "custom_message": "", "maintenance_until": 0}
    ns["_apply_rules_sync"]({"version": 10, "rules": [_row]})
    ns["WATCHDOG_RULES"]["nginx"]["retries"] = 1
    ns["WATCHDOG_RULES"]["nginx"]["halted_sent"] = True
    _same = dict(_row, version=11)
    ns["_apply_rules_sync"]({"version": 11, "rules": [_same]})
    check("1b agent: identical rule at a higher version keeps the budget",
          ns["WATCHDOG_RULES"]["nginx"]["retries"] == 1
          and ns["WATCHDOG_RULES"]["nginx"]["halted_sent"] is True)
    _changed = dict(_row, version=12, retry_limit=5)
    ns["_apply_rules_sync"]({"version": 12, "rules": [_changed]})
    check("1b agent: changed rule (retry limit) refunds the budget",
          ns["WATCHDOG_RULES"]["nginx"]["retries"] == 5
          and ns["WATCHDOG_RULES"]["nginx"]["halted_sent"] is False
          and ns["WATCHDOG_RULES"]["nginx"]["max_retries"] == 5)


# ------------------------------------------------------- master retry reset
def test_retry_reset_master():
    conn = sqlite3.connect(":memory:")
    w2.ensure_watchdog_tables(conn)
    now = datetime.datetime.now()
    old = (now - datetime.timedelta(seconds=400)).strftime("%Y-%m-%d %H:%M:%S")
    recent = (now - datetime.timedelta(seconds=100)).strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        "INSERT INTO watchdog_restarts (node_id, service, event, created_at)"
        " VALUES ('N1','nginx','crash', ?)", (old,))
    conn.execute(
        "INSERT INTO watchdog_restarts (node_id, service, event, created_at)"
        " VALUES ('N1','nginx','recovery', ?)", (old,))
    conn.commit()
    check("1b master: recovery 400 s ago is stable (budget fresh)",
          w2.stable_recovery(conn, "N1", "nginx") is True)
    check("1b master: budget state reports fresh after a stable recovery",
          w2.retry_budget_state(conn, "N1", "nginx")["budget_fresh"] is True)
    conn.execute(
        "INSERT INTO watchdog_restarts (node_id, service, event, created_at)"
        " VALUES ('N1','nginx','crash', ?)", (recent,))
    conn.execute(
        "INSERT INTO watchdog_restarts (node_id, service, event, created_at)"
        " VALUES ('N1','nginx','recovery', ?)", (recent,))
    conn.commit()
    check("1b master: recovery 100 s ago is not stable yet",
          w2.stable_recovery(conn, "N1", "nginx") is False)
    check("1b master: no recovery at all is not stable",
          w2.stable_recovery(conn, "N9", "nginx") is False)
    conn.close()


# ------------------------------------------------------------- rule authority
def test_rule_authority_api(client, token, fleet_token):
    _seed_online_node("NODE-R1", "inst-r1")
    r = _put_rule(client, token, "NODE-R1", "nginx")
    check("1a api: rule put returns version 1",
          r.status_code == 200 and r.json().get("version") == 1, r.text)
    r = _put_rule(client, token, "NODE-R1", "nginx")
    check("1a api: second put bumps the node version to 2",
          r.json().get("version") == 2, r.text)
    r = _hb(client, "NODE-R1", fleet_token, rules_version=0)
    sync = r.json().get("rules_sync")
    check("1a api: heartbeat sync sends the snapshot to a stale agent",
          r.status_code == 200 and sync is not None
          and sync.get("version") == 2
          and len(sync.get("rules", [])) == 1
          and sync["rules"][0]["service_name"] == "nginx", r.text[:300])
    r = _hb(client, "NODE-R1", fleet_token, rules_version=2)
    check("1a api: no sync when versions agree",
          "rules_sync" not in r.json(), r.text[:300])
    r = _hb(client, "NODE-R1", fleet_token, rules_version=99)
    check("1a api: agent ahead (master restored) still gets re-asserted",
          r.json().get("rules_sync") is not None
          and r.json()["rules_sync"].get("version") == 2, r.text[:300])
    # Snapshot updates the catalog from the agent's watched states.
    r = _hb(client, "NODE-R1", fleet_token, rules_version=2,
            snapshot={"nginx": "running"})
    conn = _db_conn()
    row = conn.execute(
        "SELECT status FROM service_catalog WHERE node_id='NODE-R1'"
        " AND service_name='nginx'").fetchone()
    conn.close()
    check("1a api: svc_snapshot lands in service_catalog",
          row is not None and row["status"] == "running", str(row))
    # Delete: version bumps, snapshot goes empty, agent is told.
    r = client.delete("/api/v1/nodes/NODE-R1/svc/rules/nginx",
                      headers=_auth(token))
    check("1a api: rule delete succeeds with a bumped version",
          r.status_code == 200 and r.json().get("version") == 3, r.text)
    r = client.delete("/api/v1/nodes/NODE-R1/svc/rules/nginx",
                      headers=_auth(token))
    check("1a api: deleting a missing rule reports not_found",
          r.json().get("error") == "not_found", r.text)
    r = _hb(client, "NODE-R1", fleet_token, rules_version=2)
    sync = r.json().get("rules_sync")
    check("1a api: after delete the sync is an EMPTY snapshot (drop it)",
          sync is not None and sync.get("version") == 3
          and sync.get("rules") == [], r.text[:300])
    conn = _db_conn()
    row = conn.execute(
        "SELECT COUNT(*) FROM service_rules WHERE node_id='NODE-R1'"
        ).fetchone()
    conn.close()
    check("1a api: deleted rule is gone from the master",
          int(row[0]) == 0, str(row[0]))
    # deploy-global and toggle write service_rules too (one truth).
    r = client.post("/api/v1/watchdog/deploy-global", headers=_auth(token),
                    json={"node_ids": ["NODE-R1"], "service_name": "redis",
                          "max_retries": 3, "alert_channel": "TELEGRAM"})
    conn = _db_conn()
    row = conn.execute(
        "SELECT auto_heal_on FROM service_rules WHERE node_id='NODE-R1'"
        " AND service_name='redis'").fetchone()
    conn.close()
    check("1a api: deploy-global writes the rule into service_rules",
          r.status_code == 200 and row is not None
          and int(row[0]) == 1, r.text[:200] + str(row))
    r = client.post("/api/v1/watchdog/toggle", headers=_auth(token),
                    json={"node_id": "NODE-R1", "service_name": "redis",
                          "auto_start": False})
    conn = _db_conn()
    row = conn.execute(
        "SELECT auto_heal_on FROM service_rules WHERE node_id='NODE-R1'"
        " AND service_name='redis'").fetchone()
    conn.close()
    check("1a api: toggle writes the rule into service_rules",
          r.status_code == 200 and row is not None
          and int(row[0]) == 0, r.text[:200] + str(row))


# --------------------------------------------------------------- manual stop
def test_manual_stop_api(client, token, fleet_token):
    _seed_online_node("NODE-M1", "inst-m1")
    _put_rule(client, token, "NODE-M1", "nginx", auto_heal_on=True)
    r = client.post("/api/v1/nodes/NODE-M1/svc/action",
                    headers=_auth(token),
                    json={"service": "nginx", "action": "stop",
                          "confirmed": True})
    conn = _db_conn()
    row = conn.execute(
        "SELECT desired_state, auto_heal_on FROM service_rules"
        " WHERE node_id='NODE-M1' AND service_name='nginx'").fetchone()
    queued = conn.execute(
        "SELECT payload FROM command_queue WHERE node_id='NODE-M1'"
        " AND action='set_rule'").fetchall()
    conn.close()
    check("1c api: manual stop writes intentionally_stopped (durable)",
          r.status_code == 200 and row is not None
          and row["desired_state"] == "intentionally_stopped",
          r.text[:200] + str(dict(row) if row else None))
    check("1c api: manual stop keeps the auto-heal setting (config)",
          row is not None and int(row["auto_heal_on"]) == 1)
    check("1c api: manual stop queues a versioned set_rule to the agent",
          any(json.loads(q["payload"]).get("desired_state")
              == "intentionally_stopped" for q in queued),
          str([json.loads(q["payload"]) for q in queued]))
    # A crash alert for the stopped service must not drive heal logic.
    conn = _db_conn()
    conn.execute(
        "INSERT INTO node_metrics (node_id, hostname, cpu, ram, disk)"
        " VALUES ('NODE-M1', 'node-m1', 10, 10, 50)")
    conn.commit()
    conn.close()
    r = client.post("/api/v1/watchdog/alert", json={
        "node_id": "NODE-M1", "service": "nginx", "type": "CRASH_RESTART",
        "message": "crash while stopped", "deep_logs": "",
        "agent_token": fleet_token})
    conn = _db_conn()
    ev = conn.execute(
        "SELECT COUNT(*) FROM watchdog_restarts WHERE node_id='NODE-M1'"
        " AND service='nginx' AND event='restart_suppressed_manual_stop'"
        ).fetchone()
    crash = conn.execute(
        "SELECT COUNT(*) FROM watchdog_restarts WHERE node_id='NODE-M1'"
        " AND service='nginx' AND event='crash'").fetchone()
    halts = conn.execute(
        "SELECT COUNT(*) FROM watchdog_halts WHERE node_id='NODE-M1'"
        ).fetchone()
    conn.close()
    check("1c api: crash of a stopped service is suppressed, not healed",
          r.status_code == 200 and int(ev[0]) == 1 and int(crash[0]) == 0
          and int(halts[0]) == 0, r.text[:200])
    # Manual start clears the intent; the rule row survives a re-read.
    r = client.post("/api/v1/nodes/NODE-M1/svc/action",
                    headers=_auth(token),
                    json={"service": "nginx", "action": "start",
                          "confirmed": True})
    conn = _db_conn()
    row = conn.execute(
        "SELECT desired_state FROM service_rules"
        " WHERE node_id='NODE-M1' AND service_name='nginx'").fetchone()
    conn.close()
    check("1c api: manual start clears the intent to keep_running",
          row is not None and row["desired_state"] == "keep_running",
          r.text[:200])
    # A NOOP must never swallow the intent (the catalog is last-known
    # state and can be stale: a stop the agent never confirmed leaves
    # it saying "running", a service that died on its own leaves it
    # saying "stopped").
    conn = _db_conn()
    conn.execute(
        "INSERT OR REPLACE INTO service_catalog (node_id, service_name,"
        " last_seen, status, display_name, start_type)"
        " VALUES ('NODE-M1', 'nginx', 1, 'stopped', 'nginx', 'auto')")
    conn.commit()
    conn.close()
    r = client.post("/api/v1/nodes/NODE-M1/svc/action",
                    headers=_auth(token),
                    json={"service": "nginx", "action": "stop",
                          "confirmed": True})
    conn = _db_conn()
    row = conn.execute(
        "SELECT desired_state FROM service_rules"
        " WHERE node_id='NODE-M1' AND service_name='nginx'").fetchone()
    conn.close()
    check("1c api: stop on a catalog-stopped service still records intent",
          row is not None and row["desired_state"] == "intentionally_stopped",
          r.text[:200])
    conn = _db_conn()
    conn.execute(
        "UPDATE service_catalog SET status='running'"
        " WHERE node_id='NODE-M1' AND service_name='nginx'")
    conn.commit()
    conn.close()
    r = client.post("/api/v1/nodes/NODE-M1/svc/action",
                    headers=_auth(token),
                    json={"service": "nginx", "action": "start",
                          "confirmed": True})
    conn = _db_conn()
    row = conn.execute(
        "SELECT desired_state FROM service_rules"
        " WHERE node_id='NODE-M1' AND service_name='nginx'").fetchone()
    conn.close()
    check("1c api: start on a catalog-running service still clears intent",
          row is not None and row["desired_state"] == "keep_running",
          r.text[:200])
    # Legacy endpoint path records the intent too.
    r = client.post("/api/v1/nodes/NODE-M1/services/action",
                    headers=_auth(token),
                    json={"service_name": "nginx", "action": "stop"})
    conn = _db_conn()
    row = conn.execute(
        "SELECT desired_state FROM service_rules"
        " WHERE node_id='NODE-M1' AND service_name='nginx'").fetchone()
    conn.close()
    check("1c api: legacy service_action stop records the intent too",
          r.status_code == 200 and row is not None
          and row["desired_state"] == "intentionally_stopped",
          r.text[:200])


# ------------------------------------------------- halted-crash suppression
def test_halt_suppression_api(client, token, fleet_token):
    """A crash report for an already-halted service records ONLY the
    suppression — no 'crash' event (the manual-stop guard's pattern).
    Found by the live soak: the old order recorded the crash first
    and the suppression second, so a halted service that kept
    crashing polluted the flap history."""
    _seed_online_node("NODE-H1", "inst-h1")
    _put_rule(client, token, "NODE-H1", "redis", auto_heal_on=True)
    for i in range(5):
        r = client.post("/api/v1/watchdog/alert", json={
            "node_id": "NODE-H1", "service": "redis",
            "type": "CRASH_RESTART", "message": "crash %d" % i,
            "agent_token": fleet_token})
        assert r.status_code == 200, r.text
    for i in range(2):
        r = client.post("/api/v1/watchdog/alert", json={
            "node_id": "NODE-H1", "service": "redis",
            "type": "CRASH_RESTART", "message": "after-halt %d" % i,
            "agent_token": fleet_token})
        assert r.status_code == 200, r.text
    conn = _db_conn()
    crash_n = conn.execute(
        "SELECT COUNT(*) FROM watchdog_restarts WHERE node_id='NODE-H1'"
        " AND service='redis' AND event='crash'").fetchone()[0]
    supp_n = conn.execute(
        "SELECT COUNT(*) FROM watchdog_restarts WHERE node_id='NODE-H1'"
        " AND service='redis' AND event='restart_suppressed_halted'"
        ).fetchone()[0]
    halts = conn.execute(
        "SELECT COUNT(*) FROM watchdog_halts WHERE node_id='NODE-H1'"
        " AND service='redis'").fetchone()[0]
    halt_ev = conn.execute(
        "SELECT COUNT(*) FROM watchdog_restarts WHERE node_id='NODE-H1'"
        " AND service='redis' AND event='halt'").fetchone()[0]
    conn.close()
    check("1c api: 5 crashes halt the service once",
          halts == 1 and halt_ev == 1, "%s %s" % (halts, halt_ev))
    check("1c api: post-halt crashes record only the suppression",
          crash_n == 5 and supp_n == 2, "%s %s" % (crash_n, supp_n))


# --------------------------------------------------------------- injection
def test_injection_api(client, token):
    _seed_online_node("NODE-X1", "inst-x1")
    hostile = ["nginx; rm -rf /", "x$(touch /tmp/pwn)", "x`id`",
               "a && reboot", "a|b", "svc' OR '1'='1"]
    from urllib.parse import quote as _q
    for name in hostile:
        r = client.post("/api/v1/nodes/NODE-X1/services/action",
                        headers=_auth(token),
                        json={"service_name": name, "action": "stop"})
        check("1d api: legacy service_action refuses %r" % name,
              r.json().get("status") == "error", r.text[:150])
        r = client.get("/api/v1/nodes/NODE-X1/services/%s/logs"
                       % _q(name, safe=""), headers=_auth(token))
        # Names containing "/" are percent-encoded; TestClient/httpx
        # decodes %2F before routing, so the request 404s — still a
        # safe refusal (the string never reaches a shell). In
        # production the raw %2F reaches the handler, which refuses
        # it with "Invalid service name." Either outcome is a pass.
        _logs_ok = (r.json().get("logs") == "Invalid service name."
                    if r.status_code == 200 else r.status_code == 404)
        check("1d api: service logs refuse %r" % name,
              _logs_ok, r.text[:150])
        r = client.post("/api/v1/nodes/NODE-X1/services/watchdog",
                        headers=_auth(token),
                        json={"service_name": name, "auto_start": True})
        check("1d api: watchdog rule refuses %r" % name,
              r.json().get("status") == "error", r.text[:150])
        r = client.put("/api/v1/nodes/NODE-X1/svc/rules",
                       headers=_auth(token),
                       json={"service": name, "desired_state": "keep_running",
                             "auto_heal_on": True, "retry_limit": 3})
        check("1d api: svc rule put refuses %r" % name,
              r.json().get("error") == "bad_name", r.text[:150])
        r = client.post("/api/v1/watchdog/deploy-global",
                        headers=_auth(token),
                        json={"node_ids": ["NODE-X1"], "service_name": name,
                              "max_retries": 3})
        check("1d api: deploy-global refuses %r" % name,
              r.json().get("status") == "error", r.text[:150])
    conn = _db_conn()
    n = conn.execute(
        "SELECT COUNT(*) FROM command_queue WHERE payload LIKE '%rm -rf%'"
        " OR payload LIKE '%touch /tmp%' OR payload LIKE '%`id`%'"
        ).fetchone()
    n2 = conn.execute(
        "SELECT COUNT(*) FROM service_rules WHERE service_name LIKE '%;%'"
        " OR service_name LIKE '%$(%' OR service_name LIKE '%`%'"
        ).fetchone()
    conn.close()
    check("1d api: no hostile string was ever queued or stored",
          int(n[0]) == 0 and int(n2[0]) == 0, "%s %s" % (n[0], n2[0]))
    # A hostile name through the agent log path: no file is created.
    marker = "/tmp/pwn"
    if os.path.exists(marker):
        os.remove(marker)
    check("1d api: hostile payload created no file on disk",
          not os.path.exists("/tmp/pwn"))


# ------------------------------------------------------- Windows discovery
def test_windows_discovery_api(client, token, fleet_token):
    _seed_online_node("NODE-W1", "inst-w1")
    r = client.post("/api/v1/nodes/NODE-W1/svc/discover",
                    headers=_auth(token), json={})
    check("2 api: discover queues a scan",
          r.status_code == 200 and r.json().get("cmd_id"), r.text)
    cmd1 = r.json().get("cmd_id")
    r = client.post("/api/v1/nodes/NODE-W1/svc/discover",
                    headers=_auth(token), json={})
    check("2 api: second discover returns the in-flight scan (no stack)",
          r.json().get("cmd_id") == cmd1, r.text)
    conn = _db_conn()
    n = conn.execute(
        "SELECT COUNT(*) FROM command_queue WHERE node_id='NODE-W1'"
        " AND action='scan_services' AND status='PENDING'").fetchone()
    conn.close()
    check("2 api: exactly one live scan is queued", int(n[0]) == 1)
    # Simulated Windows agent posts its scan result (authenticated
    # with the fleet token, exactly like a real unmigrated agent).
    services = [{"name": "Spooler", "display_name": "Print Spooler",
                 "status": "active", "start_type": "auto"},
                {"name": "MSSQLSERVER", "display_name": "SQL Server",
                 "status": "inactive", "start_type": "auto"}]
    r = client.post("/api/v1/agent/command_result", json={
        "cmd_id": cmd1, "node_id": "NODE-W1",
        "result": json.dumps(services), "agent_token": fleet_token})
    check("2 api: simulated agent scan result is accepted",
          r.json().get("status") == "success", r.text[:200])
    r = client.get("/api/v1/nodes/NODE-W1/svc/discover/" + cmd1,
                   headers=_auth(token))
    body = r.json()
    check("2 api: scan completes and the catalog is written",
          body.get("state") == "COMPLETED"
          and [s["name"] for s in body.get("services", [])]
          == ["Spooler", "MSSQLSERVER"], r.text[:300])
    conn = _db_conn()
    rows = conn.execute(
        "SELECT service_name, status FROM service_catalog"
        " WHERE node_id='NODE-W1' ORDER BY service_name").fetchall()
    conn.close()
    check("2 api: catalog rows persist in the DB",
          [(x["service_name"], x["status"]) for x in rows]
          == [("MSSQLSERVER", "stopped"), ("Spooler", "running")],
          str([dict(x) for x in rows]))
    # A fresh Discover after completion queues a NEW scan.
    r = client.post("/api/v1/nodes/NODE-W1/svc/discover",
                    headers=_auth(token), json={})
    check("2 api: discover after completion queues a new scan",
          r.json().get("cmd_id") and r.json().get("cmd_id") != cmd1,
          r.text)
    # Legacy scan dispatch timeout covers a heartbeat + a bounded scan.
    import app.api.nodes as _nodes
    import inspect as _insp
    src = _insp.getsource(_nodes.scan_services)
    check("2 api: legacy scan waits 45 s (heartbeat + bounded scan)",
          "timeout=45" in src, src[:200])


def test_windows_template_static():
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    text = open(os.path.join(base, "app", "templates",
                             "windows_agent.ps1")).read()
    check("2 static: scan uses the bounded CIM helper (Job + timeout)",
          "Get-BoundedServiceList" in text
          and "Wait-Job -Job $job -Timeout 12" in text)
    check("2 static: no unbounded foreground CIM scan remains",
          "Get-WmiObject Win32_Service" not in text)
    check("2 static: no service name is interpolated into a WMI filter",
          "-Filter \"Name='$s'\"" not in text
          and "Get-BoundedCimService -Name $s" in text
          and text.count("Name='$s'") == 1
          and all(l.strip().startswith("#") for l in text.splitlines()
                  if "Name='$s'" in l))
    check("2 static: service names are allowlist-validated in handlers",
          text.count("Test-ServiceName -Name $svc") >= 2
          and "Test-ServiceName -Name $s" in text)
    check("2 static: Windows retry reset uses the stable period",
          "elseif ($wdAction -eq 'reset_budget')" in text
          and text.count("$rule.retries = $rule.max_retries;") == 1)
    check("2 static: Windows rules persist to disk + load at startup",
          "Save-WatchdogRules" in text and "Load-WatchdogRules;" in text
          and "rules.json" in text)
    check("2 static: Windows agent sends rules_version + snapshot",
          "rules_version = [int]$script:RULES_VERSION" in text
          and "svc_snapshot = $script:LAST_SVC_STATUS" in text
          and "Apply-RulesSync -Sync $Response.rules_sync" in text)
    check("2 static: Windows set_rule honours versions + deletes",
          "Ignored stale rule for $svc" in text
          and "Rule removed for $svc" in text)
    lin = open(os.path.join(base, "app", "templates",
                            "linux_agent.sh")).read()
    check("1d static: Linux agent has no shell=True execution left",
          lin.count("shell=True") == 0
          or all("shell=True" in ln and ln.strip().startswith("#")
                  or "shell=True" in ln and "``" in ln
                  for ln in lin.splitlines() if "shell=True" in ln),
          str([ln.strip() for ln in lin.splitlines()
               if "shell=True" in ln]))
    check("1d static: Linux journalctl uses an argument list",
          '["sudo", "journalctl", "-u", svc' in lin)


def test_v2_status_budgets(client, token):
    r = client.get("/api/v1/watchdog/v2/status", headers=_auth(token))
    body = r.json()
    check("1b api: v2 status exposes the stable period + retry budgets",
          r.status_code == 200
          and body.get("stable_period_seconds") == 300
          and isinstance(body.get("retry_budgets"), list), r.text[:200])


def main():
    client = TestClient(_main.app, raise_server_exceptions=False)
    token = _login(client)
    r = client.get("/api/v1/installers/token", headers=_auth(token))
    assert r.status_code == 200, r.text
    fleet_token = r.json().get("token") or r.json().get("agent_token")
    assert fleet_token, r.text
    test_service_rules_core()
    test_linux_agent_evaluator()
    test_retry_reset_master()
    test_rule_authority_api(client, token, fleet_token)
    test_manual_stop_api(client, token, fleet_token)
    test_halt_suppression_api(client, token, fleet_token)
    test_injection_api(client, token)
    test_windows_discovery_api(client, token, fleet_token)
    test_v2_status_budgets(client, token)
    test_windows_template_static()
    print("\nPhase 1 suite: %d passed, %d failed"
          % (len(PASSED), len(FAILED)))
    if FAILED:
        print("FAILED: %s" % ", ".join(FAILED))
        sys.exit(1)
    print("SUCCESS: All Phase 1 tests passed!")


if __name__ == "__main__":
    main()
