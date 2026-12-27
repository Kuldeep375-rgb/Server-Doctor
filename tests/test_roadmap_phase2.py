#!/usr/bin/env python3
"""Server Doctor - Roadmap Phase 2 (Client-ready monthly report v1) verification suite.

Covers, on a throwaway temp DB only (never the live DB):
 A. Pure computation in app/core/reports.py, against hand-computed
    expected values:
    - uptime math: perfect coverage = 100%; one 10-minute gap = 92.29%;
      trailing silence counts as downtime; no samples = None (never 0);
      first sample mid-period = 50% coverage.
    - incident episodes + MTTR: problem rows group into one episode per
      node until a recovery row closes it; MTTR averages only episodes
      that opened AND closed inside the period; unresolved incidents and
      incidents that opened before the period are listed but never
      averaged in; INFO/AUDIT rows are not incidents.
    - service reliability: crash -> recovery downtime, a crash with no
      recovery counts as down until the period end, restarts held back
      (maintenance / full disk / paused) do not count as restarts, a
      crash from before the period pairs with an in-period recovery but
      does not count towards the period's totals, no events = no uptime
      number (never 100%).
    - daily trend: hand-computed daily averages, gaps shown as gaps.
    - SSL status: expired / expired in period / expiring in period /
      healthy / unknown expiry.
    - backup status: no backup yet, within the daily target, older
      than the target.
    - month parsing + the 30-day retention window for available months.
    - plain-language incident labels carry no internal jargon.
 B. API via TestClient on a seeded temp DB:
    - months endpoint, fleet JSON, per-node JSON, unknown node 404,
      bad / future / too-old month 400.
    - permission gating: no token 401; a user without the report
      permission 403; report_dashboard opens the fleet report but not
      the node report; report_node opens the node report but not the
      fleet report.
    - empty-state honesty: a known node with no data in the period
      reports has_data False and "No data in this period", never zeros
      presented as measured.
    - printable HTML: fleet + per-node render end to end with all
      sections, real numbers, the Deep Softwares header, the print
      stylesheet (@page / @media print), and no internal jargon
      (watchdog / flap / DLQ) anywhere in the client-facing copy.

Run: ~/workspace/.sd-test-venv/bin/python tests/test_roadmap_phase2.py
"""
import sys
import os
import datetime
import sqlite3
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_TEMP_DIR = tempfile.mkdtemp(prefix="sd-phase2-roadmap-tests-")
_TEMP_DB = os.path.join(_TEMP_DIR, "test.db")
import app.core.db as _db
_db.DB_PATH = _TEMP_DB
_db.init_db()

from app.core import reports as rep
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


def D(y, m, d, h=0, mi=0, s=0):
    return datetime.datetime(y, m, d, h, mi, s)


# ---------------------------------------------------------------- A. pure

def _samples_every(start, end, step_sec):
    out = []
    cur = start
    while cur <= end:
        out.append(cur)
        cur += datetime.timedelta(seconds=step_sec)
    return out


# --- uptime ---
P_START = D(2026, 11, 1)
P_END = D(2026, 11, 2)
NOW = D(2026, 11, 2)

u = rep.compute_uptime(_samples_every(D(2026, 11, 1, 0, 0), D(2026, 11, 1, 23, 59, 45), 15),
                       P_START, P_END, now=NOW)
check("uptime: perfect coverage is 100%", u and u["uptime_pct"] == 100.0, str(u))
check("uptime: perfect coverage downtime 0", u and u["downtime_seconds"] == 0, str(u))
check("uptime: perfect coverage is 100%", u and u["coverage_pct"] == 100.0, str(u))

# One 10-minute gap: 00:00-01:00, gap, 01:10-02:00; period 00:00-02:00.
gap_samples = (_samples_every(D(2026, 11, 1, 0, 0), D(2026, 11, 1, 1, 0), 15)
               + _samples_every(D(2026, 11, 1, 1, 10), D(2026, 11, 1, 2, 0), 15))
u = rep.compute_uptime(gap_samples, D(2026, 11, 1, 0, 0), D(2026, 11, 1, 2, 0),
                       now=D(2026, 11, 1, 2, 0))
# downtime = 600 - 45 = 555; total 7200 -> (7200-555)/7200*100 = 92.29
check("uptime: 10-minute gap is 92.29%", u and u["uptime_pct"] == 92.29, str(u))
check("uptime: 10-minute gap downtime 555s", u and u["downtime_seconds"] == 555, str(u))

check("uptime: no samples is None, never 0",
      rep.compute_uptime([], P_START, P_END, now=NOW) is None)

# Node silent after 01:00, period ends 02:00: window 00:00-02:00 = 7200s,
# trailing gap 3600-45 = 3555s downtime -> (7200-3555)/7200 = 50.62%.
u = rep.compute_uptime(_samples_every(D(2026, 11, 1, 0, 0), D(2026, 11, 1, 1, 0), 15),
                       D(2026, 11, 1, 0, 0), D(2026, 11, 1, 2, 0),
                       now=D(2026, 11, 1, 2, 0))
check("uptime: trailing silence is downtime (50.62%)",
      u and u["uptime_pct"] == 50.62 and u["downtime_seconds"] == 3555, str(u))

# First sample mid-period: window 12:00-24:00 of a 24h period.
u = rep.compute_uptime(_samples_every(D(2026, 11, 1, 12, 0), D(2026, 11, 1, 23, 59, 45), 15),
                       P_START, P_END, now=NOW)
check("uptime: mid-period first sample is 50% coverage",
      u and u["coverage_pct"] == 50.0 and u["uptime_pct"] == 100.0, str(u))

# --- incidents / MTTR ---
PERIOD_S = D(2026, 11, 10, 0, 0)
PERIOD_E = D(2026, 11, 11, 0, 0)


def _row(node, ts, itype, status, service="SYSTEM", msg="m"):
    return {"timestamp": ts, "node_id": node, "hostname": node,
            "service": service, "incident_type": itype, "message": msg,
            "status": status}


rows = [
    # Node A: warning then critical, one episode, recovered in 30 min.
    _row("A", D(2026, 11, 10, 10, 0), "RESOURCE_WARNING", "WARNING"),
    _row("A", D(2026, 11, 10, 10, 5), "NODE_OFFLINE", "CRITICAL"),
    _row("A", D(2026, 11, 10, 10, 30), "NODE_ONLINE", "SUCCESS"),
    # Node A: second resolved episode, 10 minutes.
    _row("A", D(2026, 11, 10, 12, 0), "NODE_OFFLINE", "CRITICAL"),
    _row("A", D(2026, 11, 10, 12, 10), "NODE_ONLINE", "SUCCESS"),
    # Node A: unresolved incident (never recovered).
    _row("A", D(2026, 11, 10, 14, 0), "NODE_OFFLINE", "CRITICAL"),
    # Node B: opened before the period, recovered inside it.
    _row("B", D(2026, 11, 9, 23, 0), "NODE_OFFLINE", "CRITICAL"),
    _row("B", D(2026, 11, 10, 1, 0), "NODE_ONLINE", "SUCCESS"),
    # Bookkeeping rows: not incidents.
    _row("A", D(2026, 11, 10, 15, 0), "AUDIT", "INFO"),
    _row("A", D(2026, 11, 10, 15, 5), "MAINTENANCE_WINDOW", "INFO"),
]
res = rep.build_episodes(rows, PERIOD_S, PERIOD_E)
check("episodes: 4 episodes listed", res["total"] == 4, str(res["total"]))
check("episodes: 3 resolved, 1 unresolved",
      res["resolved_count"] == 3 and res["unresolved_count"] == 1, str(res))
# MTTR over the two in-period resolved episodes only: (1800+600)/2 = 1200.
check("MTTR: only in-period resolved episodes averaged (1200s)",
      res["mttr_seconds"] == 1200.0 and res["mttr_count"] == 2, str(res))
check("MTTR: text is 20m", res["mttr_text"] == "20m", str(res["mttr_text"]))
check("episodes: pre-period incident flagged, excluded from MTTR",
      res["excluded_before_period"] == 1, str(res))
eps = res["episodes"]
by_first = {e["first_seen"]: e for e in eps}
check("episodes: 10:00 episode severity Critical, duration 1800s",
      by_first["2026-11-10 10:00"]["severity"] == "Critical"
      and by_first["2026-11-10 10:00"]["duration_seconds"] == 1800,
      str(by_first.get("2026-11-10 10:00")))
check("episodes: unresolved episode has no recovery time",
      by_first["2026-11-10 14:00"]["resolved"] is False
      and by_first["2026-11-10 14:00"]["recovered_at"] is None,
      str(by_first.get("2026-11-10 14:00")))
check("episodes: plain-language type, no internal words",
      by_first["2026-11-10 10:00"]["types"] == ["Resource limit exceeded", "Server went offline"],
      str(by_first["2026-11-10 10:00"]["types"]))
check("episodes: pre-period episode is first and flagged",
      eps[0]["started_before_period"] is True
      and eps[0]["first_seen"] == "2026-11-09 23:00", str(eps[0]))

# No resolved incidents at all -> MTTR None.
res2 = rep.build_episodes([_row("A", D(2026, 11, 10, 14, 0), "NODE_OFFLINE", "CRITICAL")],
                          PERIOD_S, PERIOD_E)
check("MTTR: None when nothing resolved", res2["mttr_seconds"] is None
      and res2["mttr_text"] is None, str(res2))

# --- service reliability ---
PS = D(2026, 11, 10, 0, 0)
PE = D(2026, 11, 11, 0, 0)
events = [
    ("nginx", "crash", D(2026, 11, 10, 10, 0)),
    ("nginx", "recovery", D(2026, 11, 10, 10, 10)),
    ("mysql", "crash", D(2026, 11, 10, 12, 0)),
    ("redis", "crash", D(2026, 11, 10, 14, 0)),
    ("redis", "restart_skipped_maintenance", D(2026, 11, 10, 14, 0)),
    ("redis", "recovery", D(2026, 11, 10, 14, 5)),
    ("oldsvc", "crash", D(2026, 11, 9, 23, 0)),
    ("oldsvc", "recovery", D(2026, 11, 10, 0, 30)),
    ("stray", "crash", D(2026, 11, 10, 16, 0)),
    ("stray", "recovery", D(2026, 11, 10, 16, 10)),
]
out = rep.service_reliability(events, PS, PE, ["nginx", "mysql", "redis", "oldsvc", "quiet"])
by_name = {s["service"]: s for s in out}
ng = by_name["nginx"]
# downtime 600s of 86400 -> (86400-600)/86400*100 = 99.31
check("service: nginx downtime 600s, uptime 99.31%",
      ng["downtime_seconds"] == 600 and ng["uptime_pct"] == 99.31, str(ng))
check("service: nginx 1 crash, 1 restart", ng["crashes"] == 1 and ng["restarts"] == 1, str(ng))
my = by_name["mysql"]
check("service: mysql crash with no recovery is still down, downtime to period end",
      my["still_down"] is True and my["downtime_seconds"] == 43200, str(my))
check("service: mysql uptime 50%", my["uptime_pct"] == 50.0, str(my))
rd = by_name["redis"]
check("service: held-back restart does not count as a restart",
      rd["crashes"] == 1 and rd["restarts"] == 0 and rd["restarts_held_back"] == 1, str(rd))
old = by_name["oldsvc"]
check("service: pre-period crash pairs with in-period recovery but counts 0 crashes",
      old["crashes"] == 0 and old["downtime_seconds"] == 1800, str(old))
check("service: no events means no uptime number, never 100%",
      by_name["quiet"]["uptime_pct"] is None, str(by_name["quiet"]))
check("service: unwatched service with events is still listed",
      "stray" in by_name and by_name["stray"]["watched"] is False
      and by_name["stray"]["crashes"] == 1, str(by_name.get("stray")))

# --- trend ---
trend_rows = [
    (D(2026, 11, 10, 10, 0), 10.0, 50.0, 70.0),
    (D(2026, 11, 10, 11, 0), 20.0, 60.0, 72.0),
    (D(2026, 11, 11, 10, 0), 30.0, 55.0, 80.0),
]
tr = rep.daily_trend(trend_rows, D(2026, 11, 10), D(2026, 11, 13))
check("trend: day averages hand-computed",
      tr["days"][0]["avg_cpu"] == 15.0 and tr["days"][1]["avg_cpu"] == 30.0
      and tr["days"][2]["has_data"] is False, str(tr["days"]))
check("trend: summary avg cpu 20.0, peak disk 80.0, change +15.0",
      tr["summary"]["avg_cpu"] == 20.0 and tr["summary"]["peak_disk"] == 80.0
      and tr["summary"]["cpu_change_points"] == 15.0, str(tr["summary"]))

# --- SSL ---
today = datetime.date(2026, 11, 17)
certs = [
    {"node_id": "A", "hostname": "a.example.com", "port": 443, "display_name": "a.example.com",
     "not_after": datetime.date(2026, 11, 12), "live_ok": True, "source": ""},
    {"node_id": "A", "hostname": "b.example.com", "port": 443, "display_name": "b.example.com",
     "not_after": datetime.date(2026, 11, 25), "live_ok": True, "source": ""},
    {"node_id": "B", "hostname": "c.example.com", "port": 443, "display_name": "c.example.com",
     "not_after": datetime.date(2027, 6, 1), "live_ok": True, "source": ""},
    {"node_id": "B", "hostname": "d.example.com", "port": 443, "display_name": "d.example.com",
     "not_after": None, "live_ok": False, "source": ""},
]
ss = rep.ssl_summary(certs, D(2026, 11, 1), D(2026, 12, 1), today=today)
check("ssl: 1 expired, 1 of them in period, 1 expiring in period, 1 healthy, 1 unknown",
      len(ss["expired"]) == 1 and len(ss["expired_in_period"]) == 1
      and len(ss["expiring_in_period"]) == 1 and ss["healthy_count"] == 1
      and len(ss["unknown"]) == 1, str({k: len(v) if isinstance(v, list) else v for k, v in ss.items()}))

# --- backup ---
now_b = D(2026, 11, 17, 12, 0)
b = rep.backup_summary([], now=now_b)
check("backup: no records is 'No backup yet'", b["rpo_state"] == "No backup yet", str(b))
b = rep.backup_summary([{"created_at": D(2026, 11, 17, 10, 0), "verified": True,
                         "file_exists": True, "filename": "x.db", "size_bytes": 1}], now=now_b)
check("backup: 2-hour-old verified backup is within target",
      b["rpo_state"] == "Within target" and b["last_good_age_hours"] == 2.0, str(b))
b = rep.backup_summary([{"created_at": D(2026, 11, 16, 6, 0), "verified": True,
                         "file_exists": True, "filename": "x.db", "size_bytes": 1}], now=now_b)
check("backup: 30-hour-old backup is older than target",
      b["rpo_state"] == "Older than target", str(b))
b = rep.backup_summary([{"created_at": D(2026, 11, 17, 10, 0), "verified": True,
                         "file_exists": False, "filename": "gone.db", "size_bytes": 1}], now=now_b)
check("backup: verified record whose file is gone does not count",
      b["rpo_state"] == "No backup yet", str(b))

# --- months / labels ---
try:
    rep.parse_month("2026-13")
    check("month: 2026-13 refused", False)
except ValueError:
    check("month: 2026-13 refused", True)
try:
    rep.parse_month("november")
    check("month: free text refused", False)
except ValueError:
    check("month: free text refused", True)
s, e, label = rep.parse_month("2026-11")
check("month: November 2026 bounds", s == D(2026, 11, 1) and e == D(2026, 12, 1)
      and label == "November 2026", str((s, e, label)))
months = rep.available_months(now=D(2026, 11, 17, 12, 0))
check("months: only Oct + Nov inside 30-day retention",
      [m["month"] for m in months] == ["2026-10", "2026-11"], str(months))
check("months: October data starts 2026-10-18 (retention cut)",
      months[0]["data_from"] == "2026-10-18", str(months[0]))
check("months: November is current and incomplete",
      months[1]["current"] is True and months[1]["complete"] is False, str(months[1]))
check("labels: no internal jargon in any incident label",
      all("watchdog" not in rep.plain_incident_label(t).lower()
          and "flap" not in rep.plain_incident_label(t).lower()
          for t in ["NODE_OFFLINE", "CRASH_RESTART", "WATCHDOG_HALTED",
                    "RESOURCE_FLAPPING", "WATCHDOG_RESTART_SKIPPED", "UNKNOWN_TYPE_XYZ"]))
check("methodology: no internal jargon in client copy",
      all("watchdog" not in line.lower() and "flap" not in line.lower()
          and "dlq" not in line.lower() for line in rep.METHODOLOGY_LINES))
check("duration: 45s / 90m / 3d",
      rep.format_duration(45) == "45s" and rep.format_duration(5400) == "1h 30m"
      and rep.format_duration(3 * 86400 + 3600) == "3d 1h", rep.format_duration(5400))


# ---------------------------------------------------------------- B. API

def _login(client, username="admin", password="admin@123"):
    r = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _auth(token):
    return {"Authorization": "Bearer %s" % token}


# Seed the temp DB directly (the product code under test reads these rows).
# service_rules / service_catalog are created lazily by the Service
# Manager, not by init_db — create them through the product's own
# helper before seeding rows into them.
from app.api.nodes import _svc_ensure_tables
import app.api.settings as _settings
_settings.DB_PATH = _TEMP_DB
_svc_ensure_tables()
_conn = sqlite3.connect(_TEMP_DB)
_conn.execute("INSERT INTO nodes (id, hostname) VALUES (?, ?)", ("NODE-A", "alpha"))
_conn.execute("INSERT INTO nodes (id, hostname) VALUES (?, ?)", ("NODE-B", "beta"))
_conn.execute("INSERT INTO nodes (id, hostname) VALUES (?, ?)", ("NODE-C", "gamma"))
_now = datetime.datetime.now()
_fmt = "%Y-%m-%d %H:%M:%S"
# NODE-A: continuous metrics every 15 s for the last 6 hours (the real heartbeat cadence).
_t = _now - datetime.timedelta(hours=6)
while _t <= _now:
    _conn.execute("INSERT INTO node_metrics (timestamp, node_id, hostname, cpu, ram, disk) "
                  "VALUES (?, ?, ?, ?, ?, ?)",
                  (_t.strftime(_fmt), "NODE-A", "alpha", 20.0, 50.0, 70.0))
    _t += datetime.timedelta(seconds=15)
# NODE-B: metrics only in the first hour, then silence for 5 hours.
_t = _now - datetime.timedelta(hours=6)
_end_b = _now - datetime.timedelta(hours=5)
while _t <= _end_b:
    _conn.execute("INSERT INTO node_metrics (timestamp, node_id, hostname, cpu, ram, disk) "
                  "VALUES (?, ?, ?, ?, ?, ?)",
                  (_t.strftime(_fmt), "NODE-B", "beta", 80.0, 85.0, 90.0))
    _t += datetime.timedelta(seconds=15)
# Incidents: NODE-A warning -> recovery (resolved); NODE-B offline (unresolved).
_conn.execute("INSERT INTO incident_logs (timestamp, node_id, hostname, service, incident_type, message, status) "
              "VALUES (?, ?, ?, ?, ?, ?, ?)",
              ((_now - datetime.timedelta(hours=4)).strftime(_fmt), "NODE-A", "alpha",
               "SYSTEM", "RESOURCE_WARNING", "CPU over limit.", "WARNING"))
_conn.execute("INSERT INTO incident_logs (timestamp, node_id, hostname, service, incident_type, message, status) "
              "VALUES (?, ?, ?, ?, ?, ?, ?)",
              ((_now - datetime.timedelta(hours=3, minutes=30)).strftime(_fmt), "NODE-A", "alpha",
               "SYSTEM", "RECOVERY_SUCCESS", "Recovered.", "SUCCESS"))
_conn.execute("INSERT INTO incident_logs (timestamp, node_id, hostname, service, incident_type, message, status) "
              "VALUES (?, ?, ?, ?, ?, ?, ?)",
              ((_now - datetime.timedelta(hours=2)).strftime(_fmt), "NODE-B", "beta",
               "SYSTEM", "NODE_OFFLINE", "Agent stopped sending heartbeats.", "CRITICAL"))
# Restart events: NODE-A nginx crash -> recovery; NODE-B mysql crash, no recovery.
_conn.execute("INSERT INTO watchdog_restarts (node_id, service, event, detail, created_at) "
              "VALUES (?, ?, ?, ?, ?)",
              ("NODE-A", "nginx", "crash", "", (_now - datetime.timedelta(hours=4)).strftime(_fmt)))
_conn.execute("INSERT INTO watchdog_restarts (node_id, service, event, detail, created_at) "
              "VALUES (?, ?, ?, ?, ?)",
              ("NODE-A", "nginx", "recovery", "", (_now - datetime.timedelta(hours=3, minutes=50)).strftime(_fmt)))
_conn.execute("INSERT INTO watchdog_restarts (node_id, service, event, detail, created_at) "
              "VALUES (?, ?, ?, ?, ?)",
              ("NODE-B", "mysql", "crash", "", (_now - datetime.timedelta(hours=2)).strftime(_fmt)))
# Watchlist: NODE-A nginx via service_rules, NODE-B mysql via node_services.
_conn.execute("INSERT INTO service_rules (node_id, service_name, version, desired_state, auto_heal_on, "
              "retry_limit, window_min, backoff_json, alert_channel, custom_message, updated_at) "
              "VALUES (?, ?, 1, 'keep_running', 1, 3, 30, '[30,60,120,300]', 'NONE', '', ?)",
              ("NODE-A", "nginx", int(_now.timestamp())))
_conn.execute("INSERT INTO node_services (node_id, name, type, status, auto_start, max_retries, fallback) "
              "VALUES (?, ?, 'systemd', 'running', 1, 3, 'HALT_ALERT')", ("NODE-B", "mysql"))
# Certificates: one expired 5 days ago (NODE-A), one expiring in 10 days (NODE-B),
# one healthy (external, no node).
_conn.execute("INSERT INTO ssl_certificates (node_id, hostname, port, display_name, source, managed, "
              "not_after, last_checked_at, live_ok) VALUES (?, ?, 443, ?, 'manual_upload', 0, ?, ?, 1)",
              ("NODE-A", "old.example.com", "old.example.com",
               (_now - datetime.timedelta(days=5)).strftime(_fmt),
               _now.strftime(_fmt)))
_conn.execute("INSERT INTO ssl_certificates (node_id, hostname, port, display_name, source, managed, "
              "not_after, last_checked_at, live_ok) VALUES (?, ?, 443, ?, 'manual_upload', 0, ?, ?, 1)",
              ("NODE-B", "soon.example.com", "soon.example.com",
               (_now + datetime.timedelta(days=10)).strftime(_fmt),
               _now.strftime(_fmt)))
_conn.execute("INSERT INTO ssl_certificates (node_id, hostname, port, display_name, source, managed, "
              "not_after, last_checked_at, live_ok) VALUES (?, ?, 443, ?, 'manual_upload', 0, ?, ?, 1)",
              ("", "far.example.com", "far.example.com",
               (_now + datetime.timedelta(days=200)).strftime(_fmt),
               _now.strftime(_fmt)))
# One real verified backup file, 2 hours old.
import app.api.backup as _backup_mod
_bdir = _backup_mod._backup_dir()
_bname = "monthly-report-test-backup.db"
with open(os.path.join(_bdir, _bname), "w") as fh:
    fh.write("test backup content")
_conn.execute("INSERT INTO backup_records (filename, size_bytes, sha256, created_at, created_by, verified) "
              "VALUES (?, ?, ?, ?, ?, 1)",
              (_bname, 19, "deadbeef", (_now - datetime.timedelta(hours=2)).strftime(_fmt), "admin"))
_conn.commit()
_conn.close()

# Users: operator with fleet-report permission only, viewer with node-report only.
from app.core.auth import hash_password as _hash
_conn = sqlite3.connect(_TEMP_DB)
_conn.execute("INSERT INTO users (username, password_hash, full_name, email, role, permissions) "
              "VALUES (?, ?, ?, ?, ?, ?)",
              ("fleetop", _hash("FleetopPass123"), "Fleet Op", "", "OPERATOR",
               '["report_dashboard"]'))
_conn.execute("INSERT INTO users (username, password_hash, full_name, email, role, permissions) "
              "VALUES (?, ?, ?, ?, ?, ?)",
              ("nodeop", _hash("NodeopPass123"), "Node Op", "", "OPERATOR",
               '["report_node"]'))
_conn.execute("INSERT INTO users (username, password_hash, full_name, email, role, permissions) "
              "VALUES (?, ?, ?, ?, ?, ?)",
              ("plainop", _hash("PlainopPass123"), "Plain Op", "", "OPERATOR", '["dashboard"]'))
_conn.commit()
_conn.close()

client = TestClient(_main.app, raise_server_exceptions=False)
CUR_MONTH = _now.strftime("%Y-%m")
admin_token = _login(client)
fleet_token = _login(client, "fleetop", "FleetopPass123")
node_token = _login(client, "nodeop", "NodeopPass123")
plain_token = _login(client, "plainop", "PlainopPass123")

r = client.get("/api/v1/reports/months", headers=_auth(admin_token))
check("api: months endpoint 200 with current month",
      r.status_code == 200 and any(m["month"] == CUR_MONTH for m in r.json()["months"]), r.text[:200])
check("api: months endpoint needs auth", client.get("/api/v1/reports/months").status_code == 401)

r = client.get("/api/v1/reports/monthly?month=%s" % CUR_MONTH, headers=_auth(admin_token))
check("api: fleet report 200", r.status_code == 200, r.text[:200])
rep_json = r.json()
check("api: fleet report has 3 nodes, 2 with data",
      rep_json["summary"]["nodes_total"] == 3 and rep_json["summary"]["nodes_with_data"] == 2,
      str(rep_json["summary"]))
by_node = {u["node_id"]: u for u in rep_json["uptime"]}
check("api: NODE-A uptime is ~100% (continuous metrics)",
      by_node["NODE-A"]["has_data"] and by_node["NODE-A"]["uptime_pct"] is not None
      and by_node["NODE-A"]["uptime_pct"] > 99.0, str(by_node["NODE-A"]))
check("api: NODE-B uptime is low (5h silence in a 6h window)",
      by_node["NODE-B"]["has_data"] and by_node["NODE-B"]["uptime_pct"] is not None
      and by_node["NODE-B"]["uptime_pct"] < 50.0, str(by_node["NODE-B"]))
check("api: NODE-C (known, no metrics) is honest no-data, never 0",
      by_node["NODE-C"]["has_data"] is False and by_node["NODE-C"]["uptime_pct"] is None,
      str(by_node["NODE-C"]))
check("api: 1 resolved + 1 unresolved incident",
      rep_json["incidents"]["resolved_count"] == 1
      and rep_json["incidents"]["unresolved_count"] == 1, str(rep_json["incidents"]))
check("api: MTTR is 30 minutes (warning 4h ago to recovery 3.5h ago)",
      rep_json["incidents"]["mttr_seconds"] == 1800.0
      and rep_json["incidents"]["mttr_text"] == "30m", str(rep_json["incidents"]))
check("api: unresolved incident is listed, not averaged",
      any(e["resolved"] is False for e in rep_json["incidents"]["episodes"]),
      str(rep_json["incidents"]["episodes"]))
svc = {(s["node_id"], s["service"]): s for s in rep_json["services"]}
check("api: nginx service 1 crash 1 restart, downtime 600s",
      svc[("NODE-A", "nginx")]["crashes"] == 1 and svc[("NODE-A", "nginx")]["restarts"] == 1
      and svc[("NODE-A", "nginx")]["downtime_seconds"] == 600, str(svc.get(("NODE-A", "nginx"))))
check("api: mysql service still down",
      svc[("NODE-B", "mysql")]["still_down"] is True, str(svc.get(("NODE-B", "mysql"))))
check("api: backup within target (2h-old verified backup)",
      rep_json["backup"]["rpo_state"] == "Within target", str(rep_json["backup"]))
check("api: SSL 1 expired, 1 expiring in period, 1 healthy",
      len(rep_json["ssl"]["expired"]) == 1
      and len(rep_json["ssl"]["expiring_in_period"]) == 1
      and rep_json["ssl"]["healthy_count"] == 1, str(rep_json["ssl"]))
check("api: trend has data",
      rep_json["trend"]["summary"]["days_with_data"] >= 1, str(rep_json["trend"]["summary"]))
check("api: methodology present, no internal jargon in the JSON copy",
      isinstance(rep_json["methodology"], list)
      and all("watchdog" not in line.lower() and "flap" not in line.lower()
              and "dlq" not in line.lower() for line in rep_json["methodology"]))

r = client.get("/api/v1/reports/monthly/node?month=%s&node_id=NODE-C" % CUR_MONTH,
               headers=_auth(admin_token))
check("api: node report for data-less NODE-C is 200 and honest",
      r.status_code == 200 and r.json()["has_data"] is False
      and r.json()["uptime"][0]["has_data"] is False, r.text[:300])
r = client.get("/api/v1/reports/monthly/node?month=%s&node_id=NODE-A" % CUR_MONTH,
               headers=_auth(admin_token))
check("api: node report NODE-A has 1 node, 1 incident, nginx service",
      r.status_code == 200 and r.json()["summary"]["nodes_total"] == 1
      and r.json()["incidents"]["total"] == 1
      and any(s["service"] == "nginx" for s in r.json()["services"]), r.text[:300])
check("api: node report SSL is node-scoped (1 cert for NODE-A)",
      len(r.json()["ssl"]["expired"]) == 1 and r.json()["ssl"]["total"] == 1,
      str(r.json()["ssl"]))

check("api: unknown node 404",
      client.get("/api/v1/reports/monthly/node?month=%s&node_id=NOPE" % CUR_MONTH,
                 headers=_auth(admin_token)).status_code == 404)
check("api: bad month 400",
      client.get("/api/v1/reports/monthly?month=november",
                 headers=_auth(admin_token)).status_code == 400)
check("api: future month 400",
      client.get("/api/v1/reports/monthly?month=2099-01",
                 headers=_auth(admin_token)).status_code == 400)
check("api: month older than retention 400",
      client.get("/api/v1/reports/monthly?month=2026-09",
                 headers=_auth(admin_token)).status_code == 400)
check("api: fleet report needs auth", client.get("/api/v1/reports/monthly").status_code == 401)
check("api: user without report permission gets 403 on fleet",
      client.get("/api/v1/reports/monthly?month=%s" % CUR_MONTH,
                 headers=_auth(plain_token)).status_code == 403)
check("api: report_dashboard opens fleet but not node report",
      client.get("/api/v1/reports/monthly?month=%s" % CUR_MONTH,
                 headers=_auth(fleet_token)).status_code == 200
      and client.get("/api/v1/reports/monthly/node?month=%s&node_id=NODE-A" % CUR_MONTH,
                     headers=_auth(fleet_token)).status_code == 403)
check("api: report_node opens node report but not fleet",
      client.get("/api/v1/reports/monthly/node?month=%s&node_id=NODE-A" % CUR_MONTH,
                 headers=_auth(node_token)).status_code == 200
      and client.get("/api/v1/reports/monthly?month=%s" % CUR_MONTH,
                     headers=_auth(node_token)).status_code == 403)

# --- printable HTML ---
r = client.get("/api/v1/reports/monthly/print?month=%s" % CUR_MONTH, headers=_auth(admin_token))
html_text = r.text
check("print: fleet HTML 200", r.status_code == 200, r.text[:200])
check("print: Deep Softwares header present", "Deep Softwares" in html_text)
check("print: title + period present",
      "Monthly Service Report" in html_text and _now.strftime("%B %Y") in html_text)
check("print: print stylesheet present (@page and @media print)",
      "@page" in html_text and "@media print" in html_text)
check("print: all sections present",
      all(s in html_text for s in ["Server uptime", "Incidents and recovery time",
                                   "Resource trend", "Service reliability",
                                   "Backups", "Certificates",
                                   "How this report is put together"]), html_text[:500])
check("print: MTTR definition stated in the document",
      "Mean time to recovery" in html_text and "not part of the average" in html_text)
check("print: no-data honesty for NODE-C in the document",
      "gamma" in html_text and "No data in this period" in html_text)
check("print: real numbers present (uptime, MTTR 30m)",
      "30m" in html_text and "%" in html_text)
check("print: no internal jargon anywhere in the client document",
      all(w not in html_text.lower() for w in ("watchdog", "flap", "dlq")),
      [w for w in ("watchdog", "flap", "dlq") if w in html_text.lower()])
r = client.get("/api/v1/reports/monthly/node/print?month=%s&node_id=NODE-A" % CUR_MONTH,
               headers=_auth(admin_token))
check("print: node HTML 200, single server, print CSS present",
      r.status_code == 200 and "Server: alpha" in r.text and "@media print" in r.text,
      r.text[:300])
check("print: node print needs report_node (fleet-only user 403)",
      client.get("/api/v1/reports/monthly/node/print?month=%s&node_id=NODE-A" % CUR_MONTH,
                 headers=_auth(fleet_token)).status_code == 403)

print("\n%d passed, %d failed" % (len(PASSED), len(FAILED)))
if FAILED:
    print("FAILED: %s" % FAILED)
    sys.exit(1)
print("ALL ROADMAP PHASE 2 CHECKS PASSED")
