"""Watchdog v2 (Phase 5, blueprint section 10.5, client problem #2).

The Phase 1 watchdog restarts a crashed service up to ``max_retries``
and then halts — but only inside one agent process, with no master-side
memory of the loop. A service that crashes, restarts, crashes again
could loop forever across agent restarts, and the master never checked
whether the disk was full before asking for another restart, nor
whether the node was in a maintenance window.

This module is the master-side policy. It is deliberately pure logic
over a sqlite3 connection so it can be unit-tested without the API:

- Flap detection: 5 restarts of the same service on the same node
  inside 10 minutes (FLAP_THRESHOLD / FLAP_WINDOW_SEC) means the
  service is flapping. The master halts auto-heal for that service
  (one halt, one alert) instead of restarting it forever.
- Backoff: master-issued restarts wait 30s, then 60s, 120s, 300s
  (BACKOFF_SECONDS) between attempts. ``backoff_delay_seconds`` is the
  single source of truth for the delay.
- Disk-free check: a restart is never issued when the node's last
  reported disk usage is at or above DISK_FULL_PCT (95%). The check
  reads the last metric row the agent already sent — no new agent
  traffic, no per-heartbeat load.
- Maintenance integration: no restart or halt command is issued inside
  an active maintenance window (``maintenance_active()`` from
  app/core/db.py); the event is recorded and the alert path mutes
  itself through the same check in ``queue_alert``.

Halt lifetime: a halt lasts HALT_TTL_SEC (30 minutes) after the last
crash, then expires on its own. An administrator can also resume early
through the API (resume is audit-logged by the caller). Recovery of the
service does NOT auto-resume a halt: a service that stopped crashing
because it was halted must not be silently re-enabled.

Node load: zero. Everything here runs on the master from data the
agent already sends (heartbeats, crash alerts, metrics). No new agent
command, poll or metric is added.
"""

import datetime
import sqlite3

FLAP_THRESHOLD = 5
FLAP_WINDOW_SEC = 600
BACKOFF_SECONDS = (30, 60, 120, 300)
DISK_FULL_PCT = 95.0
HALT_TTL_SEC = 1800

# Roadmap Phase 1 (M4): the retry budget resets after a service
# recovers and stays stable for this long. The agent owns the live
# budget (its per-rule ``retries`` counter); the master owns the
# memory of it (the ``watchdog_restarts`` event log). Both sides use
# the same number: 300 seconds (5 minutes) of continuous "running"
# after a recovery. Shorter than that and a flapping service would
# earn a fresh budget every time it stayed up for a few seconds;
# longer than that and a genuinely fixed service would sit on an
# exhausted budget for no reason. Zabbix/Nagios use the same idea
# (flap history ages out of a window); here the window is explicit
# and the reset is testable: ``stable_recovery`` below.
STABLE_PERIOD_SEC = 300

CREATE_WATCHDOG_TABLES_SQL = """
CREATE TABLE IF NOT EXISTS watchdog_restarts
    (id INTEGER PRIMARY KEY AUTOINCREMENT,
     node_id TEXT NOT NULL,
     service TEXT NOT NULL,
     event TEXT NOT NULL,
     detail TEXT DEFAULT '',
     created_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')));
CREATE TABLE IF NOT EXISTS watchdog_halts
    (node_id TEXT NOT NULL,
     service TEXT NOT NULL,
     halted_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
     expires_at TEXT NOT NULL,
     reason TEXT DEFAULT '',
     resumed_at TEXT,
     resumed_by TEXT,
     PRIMARY KEY (node_id, service));
CREATE INDEX IF NOT EXISTS idx_watchdog_restarts_node
    ON watchdog_restarts(node_id, service, created_at);
"""


def ensure_watchdog_tables(conn):
    """Create the Watchdog v2 tables on an open connection (idempotent)."""
    conn.executescript(CREATE_WATCHDOG_TABLES_SQL)
    conn.commit()


def backoff_delay_for_schedule(schedule, attempt):
    """Delay before restart attempt N (1-based) on a given schedule.

    Same indexing as backoff_delay_seconds, but on the caller's
    schedule (the stored per-service backoff_json): attempt 1
    waits schedule[0], attempt 2 waits schedule[1], and later
    attempts repeat the last value. Attempt numbers below 1 are
    treated as attempt 1.
    """
    index = max(0, int(attempt) - 1)
    if index >= len(schedule):
        index = len(schedule) - 1
    return schedule[index]


def backoff_delay_seconds(attempt):
    """Delay before master-issued restart attempt N (1-based).

    Attempt 1 waits 30s, 2 waits 60s, 3 waits 120s, 4 and later wait
    300s. Attempt numbers below 1 are treated as attempt 1.
    """
    return backoff_delay_for_schedule(BACKOFF_SECONDS, attempt)


def is_disk_full(disk_pct):
    """True when the node's last reported disk usage means 'do not restart'.

    ``disk_pct`` is None when the node has never reported a disk metric:
    unknown is NOT treated as full (the restart proceeds and the caller
    logs that the disk state was unknown). Only a measured value at or
    above DISK_FULL_PCT blocks a restart.
    """
    if disk_pct is None:
        return False
    try:
        return float(disk_pct) >= DISK_FULL_PCT
    except (TypeError, ValueError):
        return False


def record_restart_event(conn, node_id, service, event, detail=""):
    """Append one restart-related event (crash, restart, halt, resume...)."""
    conn.execute(
        "INSERT INTO watchdog_restarts (node_id, service, event, detail)"
        " VALUES (?, ?, ?, ?)",
        (node_id, service, event, detail or ""),
    )
    conn.commit()


def recent_restart_count(conn, node_id, service, window_sec=FLAP_WINDOW_SEC,
                         now=None):
    """Crashes of this node+service inside the last ``window_sec`` seconds."""
    now = now or datetime.datetime.now()
    since = (now - datetime.timedelta(seconds=window_sec)).strftime(
        "%Y-%m-%d %H:%M:%S")
    row = conn.execute(
        "SELECT COUNT(*) FROM watchdog_restarts"
        " WHERE node_id = ? AND service = ? AND event = 'crash'"
        " AND created_at >= ?",
        (node_id, service, since)).fetchone()
    return int(row[0]) if row else 0


def is_flapping(conn, node_id, service, now=None):
    """True once FLAP_THRESHOLD crashes land inside the flap window."""
    return recent_restart_count(conn, node_id, service, now=now) >= FLAP_THRESHOLD


def halt_active(conn, node_id, service, now=None):
    """The active (unresumed, unexpired) halt row for node+service, or None."""
    now = now or datetime.datetime.now()
    row = conn.execute(
        "SELECT node_id, service, halted_at, expires_at, reason"
        " FROM watchdog_halts"
        " WHERE node_id = ? AND service = ? AND resumed_at IS NULL"
        " AND expires_at > ?",
        (node_id, service, now.strftime("%Y-%m-%d %H:%M:%S"))).fetchone()
    if not row:
        return None
    # Tuple access (not sqlite3.Row): callers use both connection types.
    keys = ("node_id", "service", "halted_at", "expires_at", "reason")
    return dict(zip(keys, row))


def create_halt(conn, node_id, service, reason, now=None):
    """Halt auto-heal for node+service. Returns the halt row dict.

    Re-halt is idempotent: if a halt is already active it is returned
    unchanged instead of creating a second halt (and a second alert).
    """
    existing = halt_active(conn, node_id, service, now=now)
    if existing:
        return existing
    now = now or datetime.datetime.now()
    expires = now + datetime.timedelta(seconds=HALT_TTL_SEC)
    conn.execute(
        "INSERT OR REPLACE INTO watchdog_halts"
        " (node_id, service, halted_at, expires_at, reason, resumed_at,"
        " resumed_by) VALUES (?, ?, ?, ?, ?, NULL, NULL)",
        (node_id, service, now.strftime("%Y-%m-%d %H:%M:%S"),
         expires.strftime("%Y-%m-%d %H:%M:%S"), reason))
    conn.commit()
    return halt_active(conn, node_id, service, now=now)


def resume_halt(conn, node_id, service, resumed_by, now=None):
    """End a halt early (break-glass resume). Returns True if one ended."""
    now = now or datetime.datetime.now()
    cur = conn.execute(
        "UPDATE watchdog_halts SET resumed_at = ?, resumed_by = ?"
        " WHERE node_id = ? AND service = ? AND resumed_at IS NULL",
        (now.strftime("%Y-%m-%d %H:%M:%S"), resumed_by, node_id, service))
    conn.commit()
    return cur.rowcount > 0


def last_disk_pct(conn, node_id):
    """The node's most recently reported disk usage percent, or None."""
    try:
        row = conn.execute(
            "SELECT disk FROM node_metrics WHERE node_id = ?"
            " AND disk IS NOT NULL ORDER BY timestamp DESC LIMIT 1",
            (node_id,)).fetchone()
    except sqlite3.Error:
        return None
    if not row:
        return None
    try:
        return float(row[0])
    except (TypeError, ValueError):
        return None


def last_restart_attempt_at(conn, node_id, service):
    """Timestamp of the last master-issued restart attempt, or None."""
    row = conn.execute(
        "SELECT created_at FROM watchdog_restarts"
        " WHERE node_id = ? AND service = ? AND event = 'restart_attempt'"
        " ORDER BY created_at DESC LIMIT 1",
        (node_id, service)).fetchone()
    if not row:
        return None
    try:
        return datetime.datetime.strptime(row[0], "%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return None


def restart_attempt_count(conn, node_id, service, window_sec=3600):
    """Master-issued restart attempts in the last hour (backoff input)."""
    now = datetime.datetime.now()
    since = (now - datetime.timedelta(seconds=window_sec)).strftime(
        "%Y-%m-%d %H:%M:%S")
    row = conn.execute(
        "SELECT COUNT(*) FROM watchdog_restarts"
        " WHERE node_id = ? AND service = ? AND event = 'restart_attempt'"
        " AND created_at >= ?",
        (node_id, service, since)).fetchone()
    return int(row[0]) if row else 0


def _parse_event_time(text):
    try:
        return datetime.datetime.strptime(str(text), "%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return None


def stable_recovery(conn, node_id, service, stable_seconds=STABLE_PERIOD_SEC,
                    now=None):
    """True when the service recovered and stayed up for the stable period.

    Roadmap Phase 1 (M4) retry-budget reset, master-side memory of it:
    the most recent ``recovery`` event for this node+service is at
    least ``stable_seconds`` old AND no ``crash`` event happened after
    it. A crash inside the stable window voids the recovery (the clock
    restarts at the next recovery); no recovery event at all means
    "not stable" — a service that never reported a recovery has no
    budget to reset. The agent applies the same rule to its live
    ``retries`` counter (see the agent templates); this predicate is
    what the master and the tests use to agree on whether the budget
    is fresh again.
    """
    now = now or datetime.datetime.now()
    rows = conn.execute(
        "SELECT event, created_at FROM watchdog_restarts"
        " WHERE node_id = ? AND service = ?"
        " AND event IN ('recovery', 'crash')"
        " ORDER BY created_at DESC, id DESC LIMIT 1",
        (node_id, service)).fetchone()
    if not rows:
        return False
    event, created_at = rows[0], rows[1]
    if event != "recovery":
        return False
    recovered_at = _parse_event_time(created_at)
    if recovered_at is None:
        return False
    return (now - recovered_at).total_seconds() >= stable_seconds


def retry_budget_state(conn, node_id, service, now=None):
    """One dict describing the retry budget for a node+service.

    ``crashes_in_window`` is the flap counter (5 in 10 minutes halts),
    ``attempts_in_hour`` is the backoff input, ``stable`` is the
    ``stable_recovery`` predicate above, and ``budget_fresh`` is True
    when a new failure now would start from a full budget: either the
    service is stably recovered, or it has no recent crashes at all
    (nothing to carry over). Exposed on ``GET /v2/status`` so the
    operator can see why a service will — or will not — be restarted
    on its next crash.
    """
    now = now or datetime.datetime.now()
    crashes = recent_restart_count(conn, node_id, service, now=now)
    attempts = restart_attempt_count(conn, node_id, service)
    stable = stable_recovery(conn, node_id, service, now=now)
    return {
        "node_id": node_id,
        "service": service,
        "crashes_in_window": crashes,
        "attempts_in_hour": attempts,
        "stable": stable,
        "stable_period_seconds": STABLE_PERIOD_SEC,
        "budget_fresh": bool(stable or crashes == 0),
    }
