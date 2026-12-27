"""Service rules: the master is the only authority (Roadmap Phase 1, M3).

Roadmap M3 rule: "Rules server par rahein (source of truth), agent
sirf cache rakhe." Before this module the rule truth was split three
ways: ``service_rules`` rows (one version per row), ``global_policies``
/ ``node_services`` written by the watchdog deploy/toggle paths, and
the agent's in-memory ``WATCHDOG_RULES`` dict, which no master code
ever re-read. Consequences that were all live:

- A rule deleted on the master kept being enforced by the agent: there
  was no rule-delete endpoint at all, and the heartbeat sync only sent
  a payload when the master version was HIGHER than the agent's and
  only when at least one rule row still existed.
- A stale queued ``set_rule`` command could overwrite a newer rule:
  the agent applied every ``set_rule`` unconditionally, with no
  version check.
- An agent restart lost every rule until an admin re-saved one: the
  agent kept rules in memory only.
- The deploy-global / toggle paths wrote ``global_policies`` /
  ``node_services`` but never ``service_rules``, so the heartbeat
  version sync (which reads ``service_rules`` only) never saw them.

This module is the single place that answers, for one node:

- ``node_rules_version`` — one monotonic version per node. It never
  decreases: it is the max of the per-node meta row and the highest
  rule-row version, so deleting the highest-version rule cannot make
  the version drop below what an agent has already seen.
- ``bump_node_rules_version`` — the only way the version moves.
- ``upsert_rule`` / ``delete_rule`` — the only writers of
  ``service_rules`` intent (desired_state, auto_heal_on, retry
  limits). Every caller goes through these, so a rule change always
  bumps the version and always leaves one row stating the intent.
- ``rules_snapshot`` — the authoritative rule list for a node, with an
  active Watchdog v2 halt applied as an override (a halted service is
  reported with ``halted`` True and the halt expiry, while
  ``auto_heal_on`` stays as stored — the agent enforces "no auto-start
  while halted" itself and resumes on its own when the halt expires).

The agent side of the contract lives in the agent templates: the agent
sends ``rules_version`` on every heartbeat, applies a ``rules_sync``
payload as a full replacement of its cached rules, persists its cache
to disk, and ignores a ``set_rule`` whose ``rule_version`` is older
than the version it already holds for that service. The heartbeat sync
in ``app/api/receiver.py`` sends the snapshot whenever the agent's
version differs from the master's — including when the snapshot is
empty (all rules deleted) and including when the agent is AHEAD (the
master was restored from an older backup: the master re-asserts its
current state instead of trusting the agent's newer cache).

Node load: zero new agent work. The version travels inside the
heartbeat the agent already sends, and the snapshot is embedded in
the heartbeat response only when the versions differ.
"""

import re
import sqlite3

# Same allowlist as the Service Manager endpoints in app/api/nodes.py
# (``_SVC_NAME_RE`` there). A service name that fails this check is
# never stored, never queued and never handed to a shell or to
# systemctl / the Windows Service Control Manager. The check exists
# here so the watchdog deploy/toggle paths (which used to accept any
# string) share exactly one definition with the /svc/* endpoints.
SERVICE_NAME_RE = re.compile(r"^[A-Za-z0-9_.@:-]{1,64}$")

DESIRED_STATES = ("keep_running", "intentionally_stopped", "maintenance")

CREATE_SERVICE_RULES_META_SQL = """
CREATE TABLE IF NOT EXISTS service_rules_meta (
    node_id TEXT PRIMARY KEY,
    version INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);
"""


def is_valid_service_name(name):
    """Allowlist check for a service name from any source (UI, API, agent).

    Rejects shell metacharacters (``;``, ``$()``, backticks, ``&&``,
    ``|``, quotes, whitespace, ``/``) by construction: only letters,
    digits and ``_.@:-`` are allowed, at most 64 characters, and the
    name may not start with ``.`` or ``-`` and may not contain ``..``.
    """
    if not isinstance(name, str):
        return False
    if not SERVICE_NAME_RE.match(name):
        return False
    if ".." in name or name.startswith((".", "-")):
        return False
    return True


def ensure_service_rules_meta(conn):
    """Create the per-node rule-version table (idempotent).

    No commit here: the caller owns the transaction (every rule write
    commits once, after the row change and the version bump together).
    """
    conn.execute(CREATE_SERVICE_RULES_META_SQL)


def node_rules_version(conn, node_id):
    """The node's current rule version (monotonic, never decreases)."""
    ensure_service_rules_meta(conn)
    meta = 0
    try:
        row = conn.execute(
            "SELECT version FROM service_rules_meta WHERE node_id = ?",
            (node_id,)).fetchone()
        if row:
            meta = int(row[0] or 0)
    except sqlite3.Error:
        meta = 0
    top = 0
    try:
        row = conn.execute(
            "SELECT MAX(version) FROM service_rules WHERE node_id = ?",
            (node_id,)).fetchone()
        if row and row[0]:
            top = int(row[0])
    except sqlite3.Error:
        top = 0
    return max(meta, top)


def bump_node_rules_version(conn, node_id, now):
    """Advance the node's rule version by one and return the new value.

    The caller must commit. Bumping is the only way the version moves,
    and every rule write (upsert, delete, maintenance change) bumps it,
    so an agent holding an older version always learns about the
    change on its next heartbeat.
    """
    ensure_service_rules_meta(conn)
    new_version = node_rules_version(conn, node_id) + 1
    conn.execute(
        "INSERT INTO service_rules_meta (node_id, version, updated_at)"
        " VALUES (?, ?, ?)"
        " ON CONFLICT(node_id) DO UPDATE SET version = excluded.version,"
        " updated_at = excluded.updated_at",
        (node_id, new_version, int(now)))
    return new_version


def get_rule(conn, node_id, service):
    """One service_rules row as a dict, or None."""
    try:
        cur = conn.execute(
            "SELECT node_id, service_name, version, desired_state,"
            " auto_heal_on, retry_limit, window_min, backoff_json,"
            " alert_channel, custom_message, maintenance_until,"
            " maintenance_reason, created_by, updated_at"
            " FROM service_rules WHERE node_id = ? AND service_name = ?",
            (node_id, service))
        cols = [c[0] for c in cur.description]
        row = cur.fetchone()
    except sqlite3.Error:
        return None
    if not row:
        return None
    return dict(zip(cols, row))


def upsert_rule(conn, node_id, service, now, actor="system",
                desired_state=None, auto_heal_on=None, retry_limit=None,
                window_min=None, backoff_json=None, alert_channel=None,
                custom_message=None, maintenance_until=None,
                maintenance_reason=None, clear_maintenance=False):
    """Create or update one rule, bumping the node version. Returns
    ``(row_dict, new_version)``. Fields passed as None keep their
    stored value (a missing row gets the safe defaults: monitor-only,
    no auto-heal). The caller must commit.

    ``desired_state`` is the manual-stop intent: ``"stop"`` writes
    ``intentionally_stopped`` and never touches ``auto_heal_on`` — the
    auto-heal setting is configuration, the desired state is intent,
    and the agent honours the intent even when auto-heal is on.
    """
    if not is_valid_service_name(service):
        raise ValueError("bad_name: %s" % service)
    if desired_state is not None and desired_state not in DESIRED_STATES:
        raise ValueError("bad_desired_state: %s" % desired_state)
    existing = get_rule(conn, node_id, service)
    new_version = bump_node_rules_version(conn, node_id, now)
    if existing:
        row = dict(existing)
        row["version"] = new_version
        if desired_state is not None:
            row["desired_state"] = desired_state
        if auto_heal_on is not None:
            row["auto_heal_on"] = 1 if auto_heal_on else 0
        if retry_limit is not None:
            row["retry_limit"] = max(0, min(20, int(retry_limit)))
        if window_min is not None:
            row["window_min"] = max(1, min(1440, int(window_min)))
        if backoff_json is not None:
            row["backoff_json"] = backoff_json
        if alert_channel is not None:
            row["alert_channel"] = str(alert_channel)[:32]
        if custom_message is not None:
            row["custom_message"] = str(custom_message)[:500]
        if clear_maintenance:
            row["maintenance_until"] = None
            row["maintenance_reason"] = None
        else:
            if maintenance_until is not None:
                row["maintenance_until"] = maintenance_until
            if maintenance_reason is not None:
                row["maintenance_reason"] = maintenance_reason
        row["updated_at"] = int(now)
        if actor:
            row["created_by"] = actor
        conn.execute(
            "UPDATE service_rules SET version=?, desired_state=?,"
            " auto_heal_on=?, retry_limit=?, window_min=?, backoff_json=?,"
            " alert_channel=?, custom_message=?, maintenance_until=?,"
            " maintenance_reason=?, created_by=?, updated_at=?"
            " WHERE node_id=? AND service_name=?",
            (row["version"], row["desired_state"], row["auto_heal_on"],
             row["retry_limit"], row["window_min"], row["backoff_json"],
             row["alert_channel"], row["custom_message"],
             row["maintenance_until"], row["maintenance_reason"],
             row["created_by"], row["updated_at"], node_id, service))
    else:
        row = {
            "node_id": node_id, "service_name": service,
            "version": new_version,
            "desired_state": desired_state or "keep_running",
            "auto_heal_on": 1 if auto_heal_on else 0,
            "retry_limit": max(0, min(20, int(retry_limit)))
            if retry_limit is not None else 3,
            "window_min": max(1, min(1440, int(window_min)))
            if window_min is not None else 30,
            "backoff_json": backoff_json or "[30,60,120,300]",
            "alert_channel": str(alert_channel)[:32]
            if alert_channel is not None else "NONE",
            "custom_message": str(custom_message)[:500]
            if custom_message is not None else "",
            "maintenance_until": maintenance_until,
            "maintenance_reason": maintenance_reason,
            "created_by": actor or "system",
            "updated_at": int(now),
        }
        conn.execute(
            "INSERT INTO service_rules (node_id, service_name, version,"
            " desired_state, auto_heal_on, retry_limit, window_min,"
            " backoff_json, alert_channel, custom_message,"
            " maintenance_until, maintenance_reason, created_by, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (row["node_id"], row["service_name"], row["version"],
             row["desired_state"], row["auto_heal_on"], row["retry_limit"],
             row["window_min"], row["backoff_json"], row["alert_channel"],
             row["custom_message"], row["maintenance_until"],
             row["maintenance_reason"], row["created_by"],
             row["updated_at"]))
    return row, new_version


def delete_rule(conn, node_id, service, now):
    """Delete one rule and bump the node version. Returns the new
    version, or None when no such rule existed (the version is NOT
    bumped for a no-op delete — nothing changed, so no agent needs to
    resync). The caller must commit. The bump is what tells every
    agent that a rule it may still be enforcing is gone: the next
    heartbeat sync sends the snapshot without that service, and the
    agent drops it from its cache.
    """
    existing = get_rule(conn, node_id, service)
    if not existing:
        return None
    conn.execute(
        "DELETE FROM service_rules WHERE node_id = ? AND service_name = ?",
        (node_id, service))
    return bump_node_rules_version(conn, node_id, now)


def set_maintenance(conn, node_id, service, hours, reason, now, actor="system"):
    """Set (hours > 0) or clear (hours == 0) a maintenance window on
    one rule. Returns ``(row, new_version)``. Clearing restores
    ``keep_running`` — unless the service was intentionally stopped
    before the window, in which case the stop intent survives the
    clear (a maintenance window must never silently re-enable a
    service an admin stopped on purpose). The version bump makes the
    change visible to the heartbeat sync.
    """
    until = int(now) + int(hours) * 3600 if hours > 0 else 0
    prev = get_rule(conn, node_id, service)
    # A maintenance window must never silently erase a manual-stop
    # intent: if the service was intentionally stopped, the window is
    # recorded (maintenance_until / reason) but the desired state
    # stays intentionally_stopped, and clearing the window restores
    # that same intent. The agent enforces the window from
    # maintenance_until either way, so no healing happens while the
    # window is open.
    if hours > 0:
        clear_desired = ("intentionally_stopped"
                         if prev and prev.get("desired_state")
                         == "intentionally_stopped" else "maintenance")
    else:
        clear_desired = ("intentionally_stopped"
                         if prev and prev.get("desired_state")
                         == "intentionally_stopped" else "keep_running")
    return upsert_rule(
        conn, node_id, service, now, actor=actor,
        desired_state=clear_desired,
        maintenance_until=until if hours > 0 else None,
        maintenance_reason=reason or None,
        clear_maintenance=(hours == 0))


def rules_snapshot(conn, node_id):
    """The authoritative rule list for a node: ``(version, [rows])``.

    Rows are plain dicts with the fields the agent needs
    (``service_name``, ``version``, ``desired_state``, ``auto_heal_on``,
    ``retry_limit``, ``window_min``, ``backoff_json``,
    ``alert_channel``, ``custom_message``, ``maintenance_until``). A
    service under an active Watchdog v2 halt is reported with
    ``auto_heal_on`` False and ``halted`` True, so an agent that
    restarts and resyncs cannot silently re-enable a halted service —
    the halt lives on the master until it expires or an admin resumes
    it. Reading the halt table must never break the snapshot: on any
    error the halt override is skipped, never the rules.
    """
    version = node_rules_version(conn, node_id)
    rows = []
    try:
        cur = conn.execute(
            "SELECT service_name, version, desired_state, auto_heal_on,"
            " retry_limit, window_min, backoff_json, alert_channel,"
            " custom_message, maintenance_until"
            " FROM service_rules WHERE node_id = ? ORDER BY service_name",
            (node_id,))
        cols = [c[0] for c in cur.description]
        rows = [dict(zip(cols, r)) for r in cur.fetchall()]
    except sqlite3.Error:
        rows = []
    for row in rows:
        row["auto_heal_on"] = bool(row.get("auto_heal_on"))
        row["halted"] = False
        row["halted_until"] = 0
    # Halt override: a service under an active Watchdog v2 halt is
    # reported with ``halted`` True and the halt's expiry as
    # ``halted_until`` (epoch seconds). ``auto_heal_on`` stays as
    # stored — the halt is a time-boxed override, not a rule change,
    # so the agent enforces "no auto-start while halted" itself and
    # resumes on its own when the halt expires, with no new rule
    # version and no master round-trip. Reading the halt table must
    # never break the snapshot: on any error the override is skipped,
    # never the rules.
    try:
        import datetime as _dt_mod
        from app.core import watchdog_v2 as _w2
        for row in rows:
            _halt = _w2.halt_active(conn, node_id, row["service_name"])
            if _halt is not None:
                row["halted"] = True
                try:
                    _exp = _dt_mod.datetime.strptime(
                        str(_halt["expires_at"]), "%Y-%m-%d %H:%M:%S")
                    row["halted_until"] = int(_exp.timestamp())
                except Exception:
                    row["halted_until"] = 0
    except Exception:
        pass
    return version, rows
