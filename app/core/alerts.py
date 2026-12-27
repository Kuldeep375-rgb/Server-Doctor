"""Alert quality core (Phase 4, blueprint section 10.5).

Single home for the alerting rules that used to live as scattered
inline code in the heartbeat receiver:

- Node liveness states (STALE / UNKNOWN) derived from last-seen
  timestamps, so the dashboard, the Servers page and the alert engine
  can never disagree about whether a node is green.
- The resource-rule state machine (NB-B2 fix): an ordered
  last_alert_level replaces the single ``alert_sent`` flag that
  swallowed warning -> critical escalation.
- Flap suppression: rapid state changes produce one flapping summary
  instead of a flood of alerts.
- Delivery logging, retry with backoff and the dead-letter queue:
  every alert attempt is recorded with its outcome, failed deliveries
  retry on a bounded schedule, and after the last attempt they wait
  in the dead-letter queue for a manual retry or discard. Nothing
  fails silently.
- The generic outbound webhook channel (blueprint section 10.6):
  POST a JSON payload to a configured URL, HMAC-signed when a
  secret is configured.

Everything in this module is master-side only: zero load on monitored
nodes. The retry/backoff load on the master is bounded — at most one
retry worker pass per minute, at most 50 due deliveries per pass, and
at most 3 attempts per delivery (delays 60s, 300s, 900s).

Pure functions (derive_node_state, evaluate_rule, next_retry_delay,
validate_webhook_url, build_webhook_payload, sign_webhook_payload)
take plain values and are unit-testable without a database or FastAPI.
The delivery-log helpers take an explicit sqlite3 connection so tests
can pass a temp-DB connection; production callers use
:func:`delivery_conn`, which reads ``app.core.db.DB_PATH`` lazily so
test harnesses that patch it keep working.
"""

import datetime
import hashlib
import hmac
import json
import sqlite3

# ---------------------------------------------------------------------------
# Node liveness (blueprint section 10.5 rule 5)
# ---------------------------------------------------------------------------
# Agents heartbeat every 15 seconds. Data older than 2x the interval is
# STALE; silence longer than UNKNOWN_AFTER_SEC is UNKNOWN. A node that
# stops reporting is never shown green. These are documented constants,
# not hidden magic numbers; the 45-second offline gap already used by
# _refresh_node_status sits between them (STALE at 30s, offline flag at
# 45s, UNKNOWN at 120s), so the three views agree: a node is STALE
# before it is flagged offline, and UNKNOWN well after.
HEARTBEAT_INTERVAL_SEC = 15
# SD-027: thresholds live in app.core.liveness, the one shared
# implementation. Kept as aliases for existing imports.
from app.core.liveness import ONLINE_BEFORE_SEC as STALE_AFTER_SEC  # noqa: E402
from app.core.liveness import UNREACHABLE_AFTER_SEC as UNKNOWN_AFTER_SEC  # noqa: E402

# ---------------------------------------------------------------------------
# Flap suppression (blueprint section 10.5 rule 4)
# ---------------------------------------------------------------------------
# A rule that starts a new breach FLAP_TRANSITIONS times inside
# FLAP_WINDOW_SEC is flapping: one "flapping" summary is sent and
# further alerts for that rule are suppressed until the value
# recovers. Mirrors Nagios flap detection (adapted) and Zabbix's
# flapping handling; the window and count are constants so an
# operator can reason about them without reading code.
FLAP_WINDOW_SEC = 600
FLAP_TRANSITIONS = 3

# ---------------------------------------------------------------------------
# Delivery retry (blueprint section 10.6)
# ---------------------------------------------------------------------------
# Failed deliveries retry after 1 minute, then 5 minutes, then 15
# minutes — at most MAX_DELIVERY_ATTEMPTS attempts in total. After
# the last attempt the delivery moves to the dead-letter queue.
# Worst case per failed alert: 3 outbound attempts spread over ~21
# minutes. No unbounded retry loop exists anywhere in this module.
RETRY_DELAYS_SEC = (60, 300, 900)
MAX_DELIVERY_ATTEMPTS = 3

# ---------------------------------------------------------------------------
# Channel fallback (blueprint section 10.6)
# ---------------------------------------------------------------------------
# One ordered chain per starting channel. A send that fails after its
# retries tries the next channel in the chain; a channel is never
# tried twice for the same notification (the tried list comes from
# the delivery log rows sharing one alert_key). Default: email fails
# -> webhook -> Telegram (blueprint: "if email fails, the same alert
# still goes out over webhook"; Paessler's "two methods for critical"
# rule as a default, not advice). Admin-configurable via the Alerts
# page / GET+PUT /api/v1/alerts/fallback-config, stored in the
# system_settings row "alert_fallback".
FALLBACK_CHANNELS = ("EMAIL", "WEBHOOK", "TELEGRAM", "WHATSAPP")
DEFAULT_FALLBACK_CHAINS = {
    "EMAIL": ["WEBHOOK", "TELEGRAM"],
    "WEBHOOK": ["TELEGRAM"],
    "TELEGRAM": ["WEBHOOK"],
    "WHATSAPP": ["WEBHOOK", "TELEGRAM"],
}

# ---------------------------------------------------------------------------
# Escalation re-notify (blueprint section 10.6, step 2)
# ---------------------------------------------------------------------------
# Two steps only: Step 1 notify immediately; Step 2 re-notify while
# the incident is still unacknowledged, at a per-severity interval,
# until acknowledged, resolved, or the repeat cap is reached.
# Defaults follow the blueprint (Alertmanager repeat intervals):
# critical re-notifies every 60 minutes after a 30-minute first
# delay; warning every 240 minutes after a 120-minute first delay.
# Admin-configurable via the Alerts page / GET+PUT
# /api/v1/alerts/escalation-config, stored in the system_settings
# row "alert_escalation".
DEFAULT_ESCALATION_CONFIG = {
    "enabled": True,
    "first_delay_minutes": {"critical": 30, "warning": 120},
    "repeat_minutes": {"critical": 60, "warning": 240},
    "max_repeats": 5,
}
ESCALATION_SEVERITIES = ("critical", "warning")
# Plain-English cap note, shown next to the setting in the UI and
# returned by the config endpoint so no caller has to invent it.
ESCALATION_CAP_NOTE = (
    "At most %(max)d reminders per incident — after that the incident "
    "stays open on the dashboard but no more messages are sent.")
ESCALATION_WORKER_LIMIT = 50

# Ordered severity levels. Any move to a worse level is a new alert;
# recovery is reported for every level that fired, not only critical.
LEVEL_ORDER = {"none": 0, "warning": 1, "critical": 2}
LEVELS = ("none", "warning", "critical")

# Delivery statuses stored in alert_deliveries.status. "fallback"
# marks a row that exhausted its attempts on one channel and was
# handed to the next channel in the fallback chain — the notification
# has not failed yet, so the badge does not count it.
DELIVERY_STATUSES = (
    "sent", "failed", "pending_retry", "dead_letter",
    "suppressed", "muted", "discarded", "fallback",
)

# Hysteresis (blueprint section 10.5 rule 4): recover 5 points below
# the warning threshold (or the critical threshold when no warning
# threshold is configured), so a value hovering on the line does not
# flap between firing and recovering.
RECOVERY_HYSTERESIS = 5.0


def _parse_time(value):
    """Parse an ISO timestamp or datetime into a datetime, or None."""
    if value is None:
        return None
    if isinstance(value, datetime.datetime):
        return value
    try:
        return datetime.datetime.fromisoformat(str(value))
    except Exception:
        return None


def derive_node_state(last_heartbeat, now=None):
    """SD-027: delegate to app.core.liveness.classify -- the one
    shared rule for Dashboard, Assets, reports and incidents.
    States: online / reporting_late / unreachable / unknown /
    clock_error."""
    from app.core import liveness
    now = now or datetime.datetime.now()
    state = liveness.classify(last_heartbeat, now)
    age = liveness.age_seconds(last_heartbeat, now)
    reasons = {
        'online': 'Heartbeat %s seconds ago' % age,
        'reporting_late': 'Agent reporting late (%s seconds since heartbeat)' % age,
        'unreachable': 'Agent unreachable (%s seconds since heartbeat)' % age,
        'unknown': 'No usable heartbeat received',
        'clock_error': 'Heartbeat timestamp is in the future; check server time',
    }
    return {
        "state": state,
        "seconds_since_last_seen": age if state != 'unknown' else None,
        "last_seen": last_heartbeat,
        "reason": reasons[state],
    }


def with_derived_state(node):
    """Return a shallow copy of a realtime-node dict with the derived
    liveness fields attached (``derived_state``,
    ``seconds_since_last_seen``, ``state_reason``). The original dict
    is not mutated, so the derived fields are never persisted into
    node_state by the flush worker."""
    derived = derive_node_state(node.get("last_heartbeat"))
    copy = dict(node)
    copy["derived_state"] = derived["state"]
    copy["is_online"] = derived["state"] == "online"
    copy["seconds_since_last_seen"] = derived["seconds_since_last_seen"]
    copy["state_reason"] = derived["reason"]
    return copy


def new_rule_tracker():
    """Fresh per-(node, metric, rule) tracker for evaluate_rule."""
    return {
        "start_time": None,
        "last_alert_level": "none",
        "transitions": [],
        "flapping_notified": False,
    }


def _level_for(value, warn_limit, crit_limit):
    if value >= crit_limit:
        return "critical"
    if warn_limit and warn_limit > 0 and value >= warn_limit:
        return "warning"
    return "none"


def evaluate_rule(tracker, value, warn_limit, crit_limit, duration_sec, now):
    """Evaluate one resource-rule reading against its tracker.

    This is the NB-B2 fix. The old code kept a single ``alert_sent``
    boolean per tracker: once a WARNING alert fired, a later rise past
    the critical threshold found ``alert_sent`` already True and the
    CRITICAL alert was swallowed, and recovery was only reported when
    the previous severity was CRITICAL. This state machine keeps an
    ordered ``last_alert_level`` instead, so:

    - a move to a worse level fires a new alert once its ``for:``
      duration has been continuously breached;
    - recovery fires for every level that fired (warning included);
    - a value that drops below the recovery line (warning minus 5,
      or critical minus 5 when no warning threshold exists) clears
      the tracker.

    Flap suppression is applied at fire time: when a rule starts a
    new breach FLAP_TRANSITIONS times inside FLAP_WINDOW_SEC, the
    fire is replaced by a single ``flapping_summary`` action and
    later fires in the same window are ``suppressed_flapping``
    until the transitions age out of the window.

    Returns ``(action, new_tracker, detail)`` where action is one of
    ``none``, ``fire_warning``, ``fire_critical``, ``recover``,
    ``flapping_summary`` or ``suppressed_flapping``. ``detail`` is
    the previous level for ``recover`` and the transition count for
    ``flapping_summary`` / ``suppressed_flapping``; otherwise None.
    The tracker is never mutated in place; the caller stores the
    returned tracker.
    """
    tracker = {
        "start_time": tracker.get("start_time"),
        "last_alert_level": tracker.get("last_alert_level", "none"),
        "transitions": list(tracker.get("transitions") or []),
        "flapping_notified": bool(tracker.get("flapping_notified")),
    }
    recover_below = max(
        0.0, float(warn_limit if warn_limit and warn_limit > 0 else crit_limit)
        - RECOVERY_HYSTERESIS)
    if value <= recover_below:
        # The breach is over. The transition history AND the
        # flapping-notified flag are kept (pruned to the flap window)
        # so rapid ok -> problem -> ok cycles still count as
        # flapping after a recovery; only the live breach state
        # resets. Once the transitions age out of the window, the
        # next fire resets flapping_notified (see below) and a fresh
        # episode can summarise again.
        window_start = now - datetime.timedelta(seconds=FLAP_WINDOW_SEC)
        kept = [t for t in tracker["transitions"] if t >= window_start]
        cleared = new_rule_tracker()
        cleared["transitions"] = kept
        cleared["flapping_notified"] = tracker["flapping_notified"]
        if tracker["last_alert_level"] != "none":
            return "recover", cleared, tracker["last_alert_level"]
        return "none", cleared, None

    level = _level_for(value, warn_limit, crit_limit)
    if level == "none":
        # Between the recovery line and the warning threshold: the
        # breach is still open (or never started), but nothing fires.
        return "none", tracker, None

    if tracker["start_time"] is None:
        tracker["start_time"] = now
        tracker["transitions"].append(now)
    # Prune transitions outside the flap window.
    window_start = now - datetime.timedelta(seconds=FLAP_WINDOW_SEC)
    tracker["transitions"] = [t for t in tracker["transitions"] if t >= window_start]

    duration_passed = (now - tracker["start_time"]).total_seconds()
    if duration_passed < duration_sec:
        return "none", tracker, None

    if LEVEL_ORDER[level] <= LEVEL_ORDER[tracker["last_alert_level"]]:
        return "none", tracker, None

    flap_count = len(tracker["transitions"])
    if flap_count >= FLAP_TRANSITIONS:
        if tracker["flapping_notified"]:
            return "suppressed_flapping", tracker, flap_count
        tracker["flapping_notified"] = True
        tracker["last_alert_level"] = level
        return "flapping_summary", tracker, flap_count
    # Below the flap count the window has cooled off: a fresh episode
    # may summarise again later, so the flag resets here.
    tracker["flapping_notified"] = False
    tracker["last_alert_level"] = level
    return "fire_" + level, tracker, None


def next_retry_delay_seconds(attempt):
    """Backoff delay in seconds after ``attempt`` failed attempts.

    Attempt 1 -> 60s, attempt 2 -> 300s, attempt 3 -> 900s (the last
    delay is never used: after the third attempt the delivery moves
    to the dead-letter queue instead of scheduling another retry).
    """
    index = max(0, min(attempt - 1, len(RETRY_DELAYS_SEC) - 1))
    return RETRY_DELAYS_SEC[index]


# ---------------------------------------------------------------------------
# Delivery logging + retry + dead-letter queue
# ---------------------------------------------------------------------------

CREATE_ALERT_DELIVERIES_SQL = """
CREATE TABLE IF NOT EXISTS alert_deliveries
(id INTEGER PRIMARY KEY AUTOINCREMENT,
 created_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
 alert_key TEXT,
 channel TEXT NOT NULL,
 target TEXT NOT NULL DEFAULT '',
 hostname TEXT,
 metric TEXT,
 severity TEXT,
 status TEXT NOT NULL DEFAULT 'pending_retry',
 provider_response TEXT,
 error TEXT,
 attempt INTEGER NOT NULL DEFAULT 0,
 max_attempts INTEGER NOT NULL DEFAULT 3,
 next_retry_at TEXT,
 status_header TEXT,
 action_text TEXT,
 message TEXT,
 suppressed_reason TEXT)
"""

CREATE_ALERT_DELIVERIES_INDEXES_SQL = (
    "CREATE INDEX IF NOT EXISTS idx_alert_deliveries_status "
    "ON alert_deliveries(status, next_retry_at)",
    "CREATE INDEX IF NOT EXISTS idx_alert_deliveries_created "
    "ON alert_deliveries(created_at)",
)


def delivery_conn():
    """Open a sqlite3 connection to the product database.

    Reads ``app.core.db.DB_PATH`` at call time (not import time) so
    test harnesses that patch it keep working.
    """
    from app.core import db as _db
    conn = sqlite3.connect(_db.DB_PATH, timeout=20)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.row_factory = sqlite3.Row
    return conn


def ensure_delivery_tables(conn):
    conn.execute(CREATE_ALERT_DELIVERIES_SQL)
    for statement in CREATE_ALERT_DELIVERIES_INDEXES_SQL:
        conn.execute(statement)
    conn.commit()


def _row_to_delivery(row):
    return {
        "id": row["id"],
        "created_at": row["created_at"],
        "alert_key": row["alert_key"],
        "channel": row["channel"],
        "target": row["target"],
        "hostname": row["hostname"],
        "metric": row["metric"],
        "severity": row["severity"],
        "status": row["status"],
        "provider_response": row["provider_response"],
        "error": row["error"],
        "attempt": row["attempt"],
        "max_attempts": row["max_attempts"],
        "next_retry_at": row["next_retry_at"],
        "status_header": row["status_header"],
        "action_text": row["action_text"],
        "message": row["message"],
        "suppressed_reason": row["suppressed_reason"],
    }


def log_delivery(conn, channel, target="", hostname="", metric="", severity="",
                 status="pending_retry", provider_response="", error="",
                 attempt=0, max_attempts=MAX_DELIVERY_ATTEMPTS,
                 next_retry_at=None, alert_key=None, status_header="",
                 action_text="", message="", suppressed_reason=""):
    """Record one alert delivery attempt. Returns the new row id.

    Every alert attempt goes through here — sent, failed, suppressed
    or muted — so the delivery log is the complete proof surface for
    what was sent, where, and whether it arrived.
    """
    ensure_delivery_tables(conn)
    cursor = conn.execute(
        """INSERT INTO alert_deliveries
           (alert_key, channel, target, hostname, metric, severity, status,
            provider_response, error, attempt, max_attempts, next_retry_at,
            status_header, action_text, message, suppressed_reason)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (alert_key, str(channel or "").upper(), target or "", hostname or "",
         metric or "", severity or "", status, provider_response or "",
         error or "", int(attempt), int(max_attempts), next_retry_at,
         status_header or "", action_text or "",
         (message or "")[:4000], suppressed_reason or ""))
    conn.commit()
    return cursor.lastrowid


def record_attempt(conn, delivery_id, ok, provider_response="", error="",
                   now=None):
    """Record the outcome of one (re)try of an existing delivery.

    On success the row becomes ``sent``. On failure the attempt count
    rises and the next retry is scheduled with backoff; once
    ``max_attempts`` is reached the row becomes ``dead_letter``.
    Returns the new status, or None when the row does not exist.
    """
    now = now or datetime.datetime.now()
    ensure_delivery_tables(conn)
    row = conn.execute(
        "SELECT attempt, max_attempts FROM alert_deliveries WHERE id=?",
        (delivery_id,)).fetchone()
    if not row:
        return None
    attempt = int(row["attempt"]) + 1
    max_attempts = int(row["max_attempts"] or MAX_DELIVERY_ATTEMPTS)
    if ok:
        status, next_retry_at = "sent", None
    elif attempt >= max_attempts:
        status, next_retry_at = "dead_letter", None
    else:
        status = "pending_retry"
        delay = next_retry_delay_seconds(attempt)
        next_retry_at = (
            now + datetime.timedelta(seconds=delay)).isoformat()
    conn.execute(
        """UPDATE alert_deliveries SET status=?, provider_response=?,
           error=?, attempt=?, next_retry_at=? WHERE id=?""",
        (status, provider_response or "", error or "", attempt,
         next_retry_at, delivery_id))
    conn.commit()
    return status


def list_deliveries(conn, limit=100, status=None, channel=None):
    """Newest delivery rows first, optionally filtered by status/channel."""
    ensure_delivery_tables(conn)
    query = "SELECT * FROM alert_deliveries"
    params = []
    clauses = []
    if status:
        clauses.append("status=?")
        params.append(status)
    if channel:
        clauses.append("channel=?")
        params.append(str(channel).upper())
    if clauses:
        query += " WHERE " + " AND ".join(clauses)
    query += " ORDER BY id DESC LIMIT ?"
    params.append(int(limit))
    rows = conn.execute(query, params).fetchall()
    return [_row_to_delivery(r) for r in rows]


def list_dead_letter(conn, limit=100):
    """Rows waiting in the dead-letter queue (failed every attempt)."""
    return list_deliveries(conn, limit=limit, status="dead_letter")


def due_retries(conn, now=None, limit=50):
    """Pending-retry rows whose next attempt is due. Bounded: at most
    ``limit`` rows per worker pass, so a backlog can never stall the
    master or flood a provider."""
    now = now or datetime.datetime.now()
    ensure_delivery_tables(conn)
    rows = conn.execute(
        """SELECT * FROM alert_deliveries
           WHERE status='pending_retry'
             AND next_retry_at IS NOT NULL
             AND next_retry_at <= ?
           ORDER BY next_retry_at ASC LIMIT ?""",
        (now.isoformat(), int(limit))).fetchall()
    return [_row_to_delivery(r) for r in rows]


def retry_dead_letter(conn, delivery_id, now=None):
    """Manually retry a dead-letter delivery: it returns to the retry
    queue for one immediate attempt. Returns True when the row was a
    dead-letter row; False otherwise (wrong id or wrong status)."""
    now = now or datetime.datetime.now()
    ensure_delivery_tables(conn)
    cursor = conn.execute(
        """UPDATE alert_deliveries
           SET status='pending_retry', next_retry_at=?
           WHERE id=? AND status='dead_letter'""",
        (now.isoformat(), delivery_id))
    conn.commit()
    return cursor.rowcount == 1


def discard_dead_letter(conn, delivery_id):
    """Discard a dead-letter delivery. The row is kept with status
    ``discarded`` (an audit trail), never deleted, so a discarded
    alert stays visible as discarded rather than vanishing."""
    ensure_delivery_tables(conn)
    cursor = conn.execute(
        """UPDATE alert_deliveries SET status='discarded'
           WHERE id=? AND status='dead_letter'""",
        (delivery_id,))
    conn.commit()
    return cursor.rowcount == 1


def dead_letter_count(conn):
    ensure_delivery_tables(conn)
    row = conn.execute(
        "SELECT COUNT(*) FROM alert_deliveries WHERE status='dead_letter'"
    ).fetchone()
    return int(row[0]) if row else 0


def failed_notification_count(conn):
    """The failed-notification badge count: rows that failed outright
    (status ``failed``) plus rows in the dead-letter queue. A row
    still retrying (``pending_retry``) or in flight to a fallback
    channel (``fallback``) has not failed yet and is not counted; a
    row that exhausts every channel lands in the dead-letter queue
    and is counted. One function, used by the Dashboard badge and
    the Alerts page alike, so the two can never disagree."""
    ensure_delivery_tables(conn)
    row = conn.execute(
        "SELECT COUNT(*) FROM alert_deliveries "
        "WHERE status IN ('dead_letter', 'failed')").fetchone()
    return int(row[0]) if row else 0


# ---------------------------------------------------------------------------
# Channel fallback
# ---------------------------------------------------------------------------

def validate_fallback_chains(chains):
    """Validate an admin-supplied fallback-chain config. Returns
    (ok, error_message). A bad chain is refused at save time with a
    plain-language reason — never stored and then silently ignored.
    Rules: chains must be a dict; every key and every listed channel
    must be a known channel; no channel may list itself; no channel
    may appear twice in one chain (a duplicate would be a loop)."""
    if not isinstance(chains, dict):
        return False, "Fallback chains must be a mapping of channel to channel list."
    for start, chain in chains.items():
        start = str(start or "").upper()
        if start not in FALLBACK_CHANNELS:
            return False, "Unknown channel '%s' in fallback chains." % start
        if not isinstance(chain, list):
            return False, "Fallback chain for %s must be a list of channels." % start
        seen = set()
        for nxt in chain:
            nxt = str(nxt or "").upper()
            if nxt not in FALLBACK_CHANNELS:
                return False, "Unknown channel '%s' in the fallback chain for %s." % (nxt, start)
            if nxt == start:
                return False, "Channel %s cannot fall back to itself." % start
            if nxt in seen:
                return False, "Channel %s appears twice in the fallback chain for %s." % (nxt, start)
            seen.add(nxt)
    return True, ""


def normalise_fallback_chains(chains):
    """Return a clean copy of a validated chains mapping: upper-case
    keys and values, unknown channels dropped. Callers validate
    first; this only normalises casing."""
    out = {}
    for start, chain in (chains or {}).items():
        start = str(start or "").upper()
        if start not in FALLBACK_CHANNELS:
            continue
        out[start] = [str(c or "").upper() for c in (chain or [])
                      if str(c or "").upper() in FALLBACK_CHANNELS]
    return out


def next_fallback_channel(chains, start_channel, tried_channels):
    """The next untried channel in the chain for ``start_channel``,
    or None when the chain is exhausted. Loop-proof by construction:
    ``tried_channels`` is the delivery log's own record of what was
    already attempted for this notification, and a channel in it is
    never returned again — so a chain can never cycle, whatever the
    admin configured."""
    start = str(start_channel or "").upper()
    tried = {str(c or "").upper() for c in (tried_channels or [])}
    for nxt in (chains or {}).get(start, []):
        nxt = str(nxt or "").upper()
        if nxt not in tried:
            return nxt
    return None


def tried_channels_for_key(conn, alert_key):
    """Channels already attempted for one notification, in attempt
    order, read from the delivery log's real rows — never guessed.
    Empty alert_key returns an empty list."""
    ensure_delivery_tables(conn)
    if not alert_key:
        return []
    rows = conn.execute(
        "SELECT channel FROM alert_deliveries WHERE alert_key=? "
        "ORDER BY id ASC", (alert_key,)).fetchall()
    return [str(r[0]).upper() for r in rows]


def fallback_chain_summary(conn, alert_key):
    """Plain-English history of what happened to one notification
    across its fallback chain, built from the delivery log rows
    sharing its alert_key. Used as the DLQ row's error text when
    every channel in the chain has failed."""
    ensure_delivery_tables(conn)
    if not alert_key:
        return "No fallback chain recorded."
    rows = conn.execute(
        "SELECT channel, status, attempt, error, provider_response "
        "FROM alert_deliveries WHERE alert_key=? ORDER BY id ASC",
        (alert_key,)).fetchall()
    if not rows:
        return "No fallback chain recorded."
    parts = []
    for channel, status, attempt, error, provider_response in rows:
        if status == "sent":
            parts.append("%s delivered on attempt %d" % (
                channel, int(attempt or 0)))
        else:
            reason = (error or provider_response or "no reason recorded").strip()
            parts.append("%s failed after %d attempt(s) (%s)" % (
                channel, int(attempt or 0), reason))
    return "Fallback chain exhausted: " + "; ".join(parts) + "."


def get_delivery(conn, delivery_id):
    """One delivery row as a dict, or None."""
    ensure_delivery_tables(conn)
    row = conn.execute(
        "SELECT * FROM alert_deliveries WHERE id=?",
        (delivery_id,)).fetchone()
    return _row_to_delivery(row) if row else None


def handle_exhausted_delivery(conn, delivery_id, chains, now=None,
                              target_fn=None):
    """Fallback step for a delivery that just exhausted its retries.

    ``delivery_id`` must be a row in status ``dead_letter``. If a
    delivery row for the same ``alert_key`` already reached ``sent``,
    nothing happens (never re-send to a channel that already
    succeeded). Otherwise the next untried channel in the chain for
    the row's channel is picked from the delivery log's own tried
    list; the exhausted row moves to status ``fallback`` and a fresh
    ``pending_retry`` row is created for the next channel (new retry
    budget, due immediately). When the chain is exhausted the row
    stays ``dead_letter`` and its error carries the full chain
    history.

    Returns ("fallback", new_row_id, next_channel),
    ("dead_letter", None, None) when the chain is exhausted, or
    (None, None, None) when the row is not a dead-letter row or does
    not exist. ``target_fn`` (optional) maps a channel to its
    human-readable delivery target for the log row; without it the
    target is left blank."""
    now = now or datetime.datetime.now()
    ensure_delivery_tables(conn)
    row = get_delivery(conn, delivery_id)
    if not row or row["status"] != "dead_letter":
        return None, None, None
    alert_key = row["alert_key"]
    tried = tried_channels_for_key(conn, alert_key)
    # A sent row for the same notification ends the chain: the alert
    # got through on another channel (e.g. a manual retry), so no
    # fallback may send it again.
    sent = conn.execute(
        "SELECT COUNT(*) FROM alert_deliveries "
        "WHERE alert_key=? AND status='sent'", (alert_key,)).fetchone()
    if sent and int(sent[0]) > 0:
        return None, None, None
    nxt = next_fallback_channel(chains, row["channel"], tried)
    if not nxt:
        summary = fallback_chain_summary(conn, alert_key)
        conn.execute(
            "UPDATE alert_deliveries SET error=? WHERE id=?",
            (summary, delivery_id))
        conn.commit()
        return "dead_letter", None, None
    conn.execute(
        "UPDATE alert_deliveries SET status='fallback' WHERE id=?",
        (delivery_id,))
    target = ""
    if target_fn is not None:
        try:
            target = target_fn(nxt) or ""
        except Exception:
            target = ""
    error = "%s failed after %d attempt(s) (%s); trying %s." % (
        row["channel"], int(row["attempt"] or 0),
        (row["error"] or row["provider_response"] or "no reason recorded").strip(),
        nxt)
    cursor = conn.execute(
        """INSERT INTO alert_deliveries
           (alert_key, channel, target, hostname, metric, severity,
            status, provider_response, error, attempt, max_attempts,
            next_retry_at, status_header, action_text, message,
            suppressed_reason)
           VALUES (?, ?, ?, ?, ?, ?, 'pending_retry', '', ?, 0, ?, ?, ?, ?, ?, '')""",
        (alert_key, nxt, target, row["hostname"], row["metric"],
         row["severity"], error, MAX_DELIVERY_ATTEMPTS,
         now.isoformat(), row["status_header"], row["action_text"],
         row["message"]))
    conn.commit()
    return "fallback", cursor.lastrowid, nxt


# ---------------------------------------------------------------------------
# Generic outbound webhook (blueprint section 10.6)
# ---------------------------------------------------------------------------

def validate_webhook_url(url):
    """Honest config validation: a bad URL is a clear error, never a
    silent drop. Returns (ok, error_message)."""
    if not url or not isinstance(url, str):
        return False, "Webhook URL is required."
    url = url.strip()
    if not url.lower().startswith(("http://", "https://")):
        return False, "Webhook URL must start with http:// or https://."
    try:
        from urllib.parse import urlparse
        parts = urlparse(url)
    except Exception:
        return False, "Webhook URL could not be parsed."
    if not parts.netloc:
        return False, "Webhook URL must include a host name."
    return True, ""


def severity_from_header(status_header):
    """Map the existing human-readable alert header to a webhook
    severity string. Unknown headers are 'warning', never silently
    promoted to critical."""
    header = str(status_header or "").upper()
    if "CRITICAL" in header or "CRASHED" in header or "HALTED" in header:
        return "critical"
    if "RECOVERED" in header or "RESOLVED" in header or "STABLE" in header:
        return "resolved"
    if "FLAPPING" in header:
        return "warning"
    if "WARNING" in header:
        return "warning"
    return "warning"


def event_from_header(status_header):
    """Map the alert header to a webhook event type. Fire and resolve
    events are distinct (blueprint section 10.6): a resolve event
    closes the alert on the receiving side instead of leaving a
    dangling ticket."""
    header = str(status_header or "").upper()
    if "RECOVERED" in header or "RESOLVED" in header or "STABLE" in header:
        return "resolved"
    if "FLAPPING" in header:
        return "flapping"
    return "fired"


def build_webhook_payload(event, hostname, metric, severity, message,
                          node_id="", status_header="", action_text=""):
    """The JSON payload posted to a webhook URL. One shape for every
    event type, so Slack/Teams/Jira recipes can rely on it. The
    secret is never part of the payload — it travels only as the
    HMAC signature header."""
    return {
        "source": "Server Doctor",
        "event": event,
        "node_id": node_id or "",
        "hostname": hostname or "",
        "metric": metric or "",
        "severity": severity or "warning",
        "status": status_header or "",
        "action": action_text or "",
        "message": message or "",
        "timestamp": datetime.datetime.now().isoformat(),
    }


def sign_webhook_payload(secret, body_bytes):
    """HMAC-SHA256 hex signature of the raw request body, as used by
    Slack/Teams-style webhook receivers. Empty secret returns None
    (unsigned delivery); the secret value itself is never logged."""
    if not secret:
        return None
    return hmac.new(
        str(secret).encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()


def send_webhook(url, secret, payload, timeout=5):
    """POST the payload to the webhook URL.

    Returns ``(ok, detail)`` where detail is the provider's HTTP
    status on success or a plain-language error on failure. The URL
    is validated first (bad URL -> clear error, never a silent drop),
    and the secret never appears in the returned detail.
    """
    ok, error = validate_webhook_url(url)
    if not ok:
        return False, error
    try:
        import requests
        body = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "X-Server-Doctor-Event": str(payload.get("event", "fired")),
        }
        signature = sign_webhook_payload(secret, body)
        if signature:
            headers["X-Server-Doctor-Signature"] = "sha256=" + signature
        response = requests.post(url, data=body, headers=headers,
                                 timeout=timeout)
        if 200 <= response.status_code < 300:
            return True, "Webhook accepted (HTTP %d)." % response.status_code
        return False, "Webhook returned HTTP %d." % response.status_code
    except Exception:
        return False, "Could not reach the webhook URL. Check the URL and network connection."


# ---------------------------------------------------------------------------
# Escalation re-notify (blueprint section 10.6, step 2)
# ---------------------------------------------------------------------------
# One row per open incident in alert_escalations, keyed by
# (node_id or hostname) + "|" + metric. The worker re-notifies
# through the normal send path (same retry + fallback + DLQ as a
# first send), labelled "ESCALATED", until the incident is
# acknowledged, resolved, or the repeat cap is reached. Bounded:
# at most ESCALATION_WORKER_LIMIT due rows per worker pass, at most
# max_repeats re-notifies per incident.

CREATE_ALERT_ESCALATIONS_SQL = """
CREATE TABLE IF NOT EXISTS alert_escalations
(id INTEGER PRIMARY KEY AUTOINCREMENT,
 esc_key TEXT NOT NULL UNIQUE,
 hostname TEXT,
 node_id TEXT,
 metric TEXT,
 severity TEXT,
 channel TEXT NOT NULL,
 status_header TEXT,
 action_text TEXT,
 message TEXT,
 status TEXT NOT NULL DEFAULT 'open',
 fired_at TEXT,
 last_notified_at TEXT,
 next_escalation_at TEXT,
 escalation_count INTEGER NOT NULL DEFAULT 0,
 acknowledged_at TEXT,
 acknowledged_by TEXT,
 resolved_at TEXT)
"""

CREATE_ALERT_ESCALATIONS_INDEXES_SQL = (
    "CREATE INDEX IF NOT EXISTS idx_alert_escalations_status "
    "ON alert_escalations(status, next_escalation_at)",
)


def ensure_escalation_table(conn):
    conn.execute(CREATE_ALERT_ESCALATIONS_SQL)
    for statement in CREATE_ALERT_ESCALATIONS_INDEXES_SQL:
        conn.execute(statement)
    cols = {r[1] for r in conn.execute("PRAGMA table_info(alert_escalations)")}
    if "sd_case_id" not in cols:
        conn.execute("ALTER TABLE alert_escalations ADD COLUMN sd_case_id TEXT")
    if "sd_generation" not in cols:
        conn.execute("ALTER TABLE alert_escalations ADD COLUMN sd_generation INTEGER")
    conn.commit()


def escalation_key(node_id, hostname, metric):
    """Stable incident key: the node id when known, else the
    hostname, plus the metric. Fire and resolve events for the same
    node + metric share one key, so a resolve can close the row a
    fire opened."""
    return "%s|%s" % (node_id or hostname or "", metric or "")


def _escalation_row_to_dict(row):
    return {
        "id": row["id"],
        "esc_key": row["esc_key"],
        "hostname": row["hostname"],
        "node_id": row["node_id"],
        "metric": row["metric"],
        "severity": row["severity"],
        "channel": row["channel"],
        "status_header": row["status_header"],
        "action_text": row["action_text"],
        "message": row["message"],
        "status": row["status"],
        "fired_at": row["fired_at"],
        "last_notified_at": row["last_notified_at"],
        "next_escalation_at": row["next_escalation_at"],
        "escalation_count": row["escalation_count"],
        "acknowledged_at": row["acknowledged_at"],
        "acknowledged_by": row["acknowledged_by"],
        "resolved_at": row["resolved_at"],
        "sd_case_id": row["sd_case_id"] if "sd_case_id" in row.keys() else None,
        "sd_generation": row["sd_generation"] if "sd_generation" in row.keys() else None,
    }


def validate_escalation_config(cfg):
    """Validate an admin-supplied escalation config. Returns
    (ok, error_message). Intervals must be positive whole minutes;
    max_repeats must be 0-24 (0 disables re-notify entirely)."""
    if not isinstance(cfg, dict):
        return False, "Escalation config must be a mapping."
    for field in ("first_delay_minutes", "repeat_minutes"):
        values = cfg.get(field)
        if not isinstance(values, dict):
            return False, "Escalation %s must be a mapping of severity to minutes." % field
        for severity in ESCALATION_SEVERITIES:
            minutes = values.get(severity)
            if not isinstance(minutes, int) or isinstance(minutes, bool) \
                    or minutes < 1:
                return False, "Escalation %s for %s must be at least 1 minute." % (field, severity)
    max_repeats = cfg.get("max_repeats")
    if not isinstance(max_repeats, int) or isinstance(max_repeats, bool) \
            or max_repeats < 0 or max_repeats > 24:
        return False, "Max repeats must be a whole number from 0 to 24."
    return True, ""


def normalise_escalation_config(cfg):
    """Return a clean copy of a validated escalation config: the
    configured values over the defaults, so a partial save (only the
    critical interval, say) never drops the warning interval."""
    out = {
        "enabled": bool((cfg or {}).get("enabled", True)),
        "first_delay_minutes": dict(
            DEFAULT_ESCALATION_CONFIG["first_delay_minutes"]),
        "repeat_minutes": dict(DEFAULT_ESCALATION_CONFIG["repeat_minutes"]),
        "max_repeats": DEFAULT_ESCALATION_CONFIG["max_repeats"],
    }
    if not isinstance(cfg, dict):
        return out
    for field in ("first_delay_minutes", "repeat_minutes"):
        values = cfg.get(field)
        if isinstance(values, dict):
            for severity in ESCALATION_SEVERITIES:
                if severity in values:
                    out[field][severity] = values[severity]
    if isinstance(cfg.get("max_repeats"), int):
        out["max_repeats"] = cfg["max_repeats"]
    return out


def escalation_first_delay_seconds(cfg, severity):
    """Seconds until the first re-notify for a severity."""
    cfg = normalise_escalation_config(cfg)
    minutes = cfg["first_delay_minutes"].get(
        severity, cfg["first_delay_minutes"]["warning"])
    return int(minutes) * 60


def escalation_repeat_seconds(cfg, severity):
    """Seconds between repeats for a severity."""
    cfg = normalise_escalation_config(cfg)
    minutes = cfg["repeat_minutes"].get(
        severity, cfg["repeat_minutes"]["warning"])
    return int(minutes) * 60


def escalation_cap_note(cfg):
    """The plain-English cap note for the configured max repeats."""
    cfg = normalise_escalation_config(cfg)
    return ESCALATION_CAP_NOTE % {"max": cfg["max_repeats"]}


def register_incident(conn, esc_key, hostname, node_id, metric, severity,
                      channel, status_header, action_text, message,
                      cfg, now=None, sd_case_id=None, sd_generation=None):
    result = _register_incident_impl(
        conn, esc_key, hostname, node_id, metric, severity, channel,
        status_header, action_text, message, cfg, now=now)
    if sd_case_id:
        # Link this escalation to the exact Dashboard case + generation
        # it was scheduled under (ACK generation invalidation).
        ensure_escalation_table(conn)
        conn.execute(
            "UPDATE alert_escalations SET sd_case_id=?, sd_generation=? "
            "WHERE esc_key=?", (sd_case_id, sd_generation, esc_key))
        conn.commit()
    return result


def _register_incident_impl(conn, esc_key, hostname, node_id, metric, severity,
                      channel, status_header, action_text, message,
                      cfg, now=None):
    """Open (or update) the escalation row for a fired alert.

    A new incident arms its first re-notify at now + first delay
    for its severity. A re-fire at the same severity leaves the row
    alone (the timer keeps running — the owner was already paged).
    A worsening severity (warning -> critical) updates the row,
    resets the repeat count to 0 and re-arms the timer at the new
    severity's first delay, because the critical page is a new
    urgency. A row that was acknowledged or resolved stays closed:
    a fresh fire after that opens a new incident. Returns the row
    id, or None when the incident is already open at the same or a
    worse severity and nothing changed."""
    now = now or datetime.datetime.now()
    ensure_escalation_table(conn)
    severity = (severity or "warning").lower()
    if severity not in ESCALATION_SEVERITIES:
        severity = "warning"
    row = conn.execute(
        "SELECT * FROM alert_escalations WHERE esc_key=?",
        (esc_key,)).fetchone()
    first_delay = escalation_first_delay_seconds(cfg, severity)
    next_at = (now + datetime.timedelta(seconds=first_delay)).isoformat()
    if row is None:
        cursor = conn.execute(
            """INSERT INTO alert_escalations
               (esc_key, hostname, node_id, metric, severity, channel,
                status_header, action_text, message, status, fired_at,
                last_notified_at, next_escalation_at, escalation_count)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, 0)""",
            (esc_key, hostname or "", node_id or "", metric or "",
             severity, str(channel or "").upper(), status_header or "",
             action_text or "", (message or "")[:4000],
             now.isoformat(), now.isoformat(), next_at))
        conn.commit()
        return cursor.lastrowid
    existing = _escalation_row_to_dict(row)
    if existing["status"] != "open":
        # A fresh fire after ack/resolve opens a new incident.
        conn.execute(
            """UPDATE alert_escalations
               SET hostname=?, node_id=?, metric=?, severity=?,
                   channel=?, status_header=?, action_text=?,
                   message=?, status='open', fired_at=?,
                   last_notified_at=?, next_escalation_at=?,
                   escalation_count=0, acknowledged_at=NULL,
                   acknowledged_by=NULL, resolved_at=NULL
               WHERE id=?""",
            (hostname or "", node_id or "", metric or "", severity,
             str(channel or "").upper(), status_header or "",
             action_text or "", (message or "")[:4000],
             now.isoformat(), now.isoformat(), next_at, existing["id"]))
        conn.commit()
        return existing["id"]
    if LEVEL_ORDER[severity] <= LEVEL_ORDER.get(
            existing["severity"] or "warning", 1):
        return None
    # Worse severity: re-arm at the new severity's first delay.
    conn.execute(
        """UPDATE alert_escalations
           SET severity=?, channel=?, status_header=?, action_text=?,
               message=?, last_notified_at=?, next_escalation_at=?,
               escalation_count=0 WHERE id=?""",
        (severity, str(channel or "").upper(), status_header or "",
         action_text or "", (message or "")[:4000],
         now.isoformat(), next_at, existing["id"]))
    conn.commit()
    return existing["id"]


def resolve_incident(conn, esc_key, now=None):
    """Mark the open escalation row for an incident resolved. A
    resolved incident never re-notifies. Returns True when a row
    was open and is now resolved."""
    now = now or datetime.datetime.now()
    ensure_escalation_table(conn)
    cursor = conn.execute(
        """UPDATE alert_escalations
           SET status='resolved', resolved_at=?, next_escalation_at=NULL
           WHERE esc_key=? AND status='open'""",
        (now.isoformat(), esc_key))
    conn.commit()
    return cursor.rowcount == 1


def acknowledge_incident(conn, escalation_id, by="", now=None):
    """Acknowledge an open escalation: all further repeats stop
    immediately. Returns True when the row was open."""
    now = now or datetime.datetime.now()
    ensure_escalation_table(conn)
    cursor = conn.execute(
        """UPDATE alert_escalations
           SET status='acknowledged', acknowledged_at=?,
               acknowledged_by=?, next_escalation_at=NULL
           WHERE id=? AND status='open'""",
        (now.isoformat(), by or "", escalation_id))
    conn.commit()
    return cursor.rowcount == 1


def get_escalation(conn, escalation_id):
    ensure_escalation_table(conn)
    row = conn.execute(
        "SELECT * FROM alert_escalations WHERE id=?",
        (escalation_id,)).fetchone()
    return _escalation_row_to_dict(row) if row else None


def due_escalations(conn, cfg, now=None, limit=ESCALATION_WORKER_LIMIT):
    """Open incidents whose next re-notify is due and whose repeat
    cap has not been reached. Bounded per pass, so a backlog can
    never flood a provider."""
    now = now or datetime.datetime.now()
    ensure_escalation_table(conn)
    cfg = normalise_escalation_config(cfg)
    rows = conn.execute(
        """SELECT * FROM alert_escalations
           WHERE status='open'
             AND next_escalation_at IS NOT NULL
             AND next_escalation_at <= ?
             AND escalation_count < ?
           ORDER BY next_escalation_at ASC LIMIT ?""",
        (now.isoformat(), int(cfg["max_repeats"]), int(limit))).fetchall()
    return [_escalation_row_to_dict(r) for r in rows]


def record_escalation_sent(conn, escalation_id, cfg, now=None):
    """Advance an escalation row after a re-notify was sent: count
    rises, last_notified_at is now, and the next re-notify is
    scheduled at the per-severity repeat interval — or cleared when
    the cap is reached, so a stuck incident cannot spam forever.
    Returns the new count, or None when the row is not open."""
    now = now or datetime.datetime.now()
    ensure_escalation_table(conn)
    cfg = normalise_escalation_config(cfg)
    row = get_escalation(conn, escalation_id)
    if not row or row["status"] != "open":
        return None
    count = int(row["escalation_count"] or 0) + 1
    if count >= int(cfg["max_repeats"]):
        next_at = None
    else:
        delay = escalation_repeat_seconds(cfg, row["severity"])
        next_at = (now + datetime.timedelta(seconds=delay)).isoformat()
    conn.execute(
        """UPDATE alert_escalations
           SET escalation_count=?, last_notified_at=?,
               next_escalation_at=? WHERE id=?""",
        (count, now.isoformat(), next_at, escalation_id))
    conn.commit()
    return count


def list_escalations(conn, limit=100, status=None):
    """Newest escalation rows first, optionally filtered by status
    (open / acknowledged / resolved)."""
    ensure_escalation_table(conn)
    query = "SELECT * FROM alert_escalations"
    params = []
    if status:
        query += " WHERE status=?"
        params.append(status)
    query += " ORDER BY id DESC LIMIT ?"
    params.append(int(limit))
    rows = conn.execute(query, params).fetchall()
    return [_escalation_row_to_dict(r) for r in rows]


def open_escalation_count(conn):
    ensure_escalation_table(conn)
    row = conn.execute(
        "SELECT COUNT(*) FROM alert_escalations WHERE status='open'"
    ).fetchone()
    return int(row[0]) if row else 0
