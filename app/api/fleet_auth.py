"""Automatic per-agent migration for legacy fleet-token nodes.

There is no admin migration UI and no migration endpoint any more
(kuldeep, 22 Dec 2026: simple and automatic, nothing for anyone to
do). The flow is entirely backend-driven:

* A node that already exists on this master (node_state / active
  install row / live registry) and still authenticates its heartbeat
  with the old shared fleet token is automatically issued its own
  per-agent secret over the already-authenticated command channel
  (``rotate_secret``, sealed when the node has a registered key).
  The agent stores the secret and uses it from the next heartbeat;
  the credential is ``pending`` until the agent confirms (first
  secret-authenticated heartbeat, or an OK command result), then
  ``active`` — and from that moment the shared token is refused for
  that node (see app/core/agent_auth.py). While ``pending`` both
  work, so a node can never be stranded mid-migration.
* An UNKNOWN node presenting the shared token is refused: the token
  is only a migration handshake for nodes this master already knows,
  never a way to enrol a new node. New installs use one-time codes.
* The shared token itself is never displayed, never returned by any
  endpoint, and stays valid only so an offline legacy node can still
  auto-migrate when it returns. There is no sunset and no revoke
  step for anyone to perform; once every known node is ``active``
  the token authenticates nothing.
* If a pending migration is never confirmed (command expired,
  agent restarted mid-flight), a later fleet-token heartbeat
  re-issues a fresh secret instead of leaving the node in
  dual-accept forever.

The issued secret is never returned to any caller or logged: it
travels only inside the rotate_secret command payload, which the
receiver wipes once the command reaches a terminal state.
"""
import datetime
import secrets
import time
import uuid

from app.core import agent_auth
from app.api.settings import get_db
from app.core.state import REALTIME_NODES
from app.core.sealing import seal_payload_for_node as _seal

# A migration command must reach a live agent promptly or not at all:
# the same 300 s TTL as agent upgrades (updates.py COMMAND_TTL_SEC).
_MIGRATION_TTL_SECONDS = 300

# A pending migration younger than this is left alone even if no live
# command row is visible — delivery/confirmation may still be in
# flight. Past it, with no live command, the secret is re-issued.
_PENDING_REISSUE_AFTER_SECONDS = 360

# Bound the per-heartbeat work for a legacy node: at most one
# auto-migration attempt per node per interval. Once the node is
# active it authenticates by secret and this code never runs again.
_ATTEMPT_INTERVAL_SECONDS = 30
_last_attempt = {}


def _known_legacy_node_sync(node_id):
    """True when this master already knows the node: live registry,
    persisted node_state, or an active install row. Raises on DB
    error so the caller can tell "unknown" from "could not check"."""
    if node_id in REALTIME_NODES:
        return True
    conn = get_db()
    try:
        row = conn.execute(
            "SELECT 1 FROM node_state WHERE node_id=?",
            (node_id,)).fetchone()
        if row:
            return True
        row = conn.execute(
            "SELECT 1 FROM installs WHERE node_id=? AND status='active'",
            (node_id,)).fetchone()
        return bool(row)
    finally:
        conn.close()


def _install_id_for_sync(conn, node_id):
    node = REALTIME_NODES.get(node_id) or {}
    if node.get("install_id"):
        return node["install_id"]
    try:
        row = conn.execute(
            "SELECT install_id FROM installs WHERE node_id=? "
            "AND status='active' ORDER BY created_at DESC LIMIT 1",
            (node_id,)).fetchone()
        return row[0] if row else None
    except Exception:
        return None


def _issue_migration_sync(node_id, conn):
    """Queue a fresh per-agent secret for a known legacy node on an
    open connection. Caller commits. The secret is queued to the
    agent, never returned."""
    from app.api.enrollment import hash_agent_secret
    secret = secrets.token_urlsafe(32)
    conn.execute(
        "INSERT OR REPLACE INTO agent_credentials "
        "(node_id, secret_hash, created_at, revoked_at, migration_state) "
        "VALUES (?, ?, ?, NULL, 'pending')",
        (node_id, hash_agent_secret(secret),
         datetime.datetime.now().isoformat()))
    conn.execute(
        "CREATE TABLE IF NOT EXISTS command_queue "
        "(cmd_id TEXT PRIMARY KEY, node_id TEXT, action TEXT, "
        "payload TEXT, status TEXT, result TEXT, "
        "timestamp DATETIME DEFAULT CURRENT_TIMESTAMP, install_id TEXT)")
    cols = [r[1] for r in conn.execute(
        "PRAGMA table_info(command_queue)").fetchall()]
    if "expires_at" not in cols:
        conn.execute(
            "ALTER TABLE command_queue ADD COLUMN expires_at INTEGER")
    if "sealed" not in cols:
        conn.execute(
            "ALTER TABLE command_queue ADD COLUMN sealed INTEGER DEFAULT 0")
    # Any earlier undelivered migration command carries a superseded
    # secret; expire it so only the newest secret can ever land.
    conn.execute(
        "UPDATE command_queue SET status='EXPIRED', payload='{}' "
        "WHERE node_id=? AND action='rotate_secret' AND status='PENDING'",
        (node_id,))
    cmd_id = uuid.uuid4().hex
    payload, sealed = _seal(node_id, {"secret": secret})
    conn.execute(
        "INSERT INTO command_queue "
        "(cmd_id, node_id, action, payload, sealed, status, install_id, expires_at) "
        "VALUES (?, ?, 'rotate_secret', ?, ?, 'PENDING', ?, ?)",
        (cmd_id, node_id, payload, sealed,
         _install_id_for_sync(conn, node_id),
         int(time.time()) + _MIGRATION_TTL_SECONDS))
    return cmd_id


def maybe_auto_migrate_sync(node_id):
    """Called after a heartbeat authenticated with the shared fleet
    token. Returns one of:
      "issued"   — a per-agent secret was queued for this node now
      "pending"  — migration already in flight, nothing to do
      "active"   — node already holds its own secret
      "unknown"  — node not known to this master; caller must refuse
      "throttled"— attempted very recently; try on a later heartbeat
    Raises on unexpected DB errors; the caller treats that as
    "proceed with the heartbeat, retry migration next time" so a
    transient failure never takes a known node offline.
    """
    now = time.time()
    if now - _last_attempt.get(node_id, 0) < _ATTEMPT_INTERVAL_SECONDS:
        return "throttled"
    _last_attempt[node_id] = now

    if not _known_legacy_node_sync(node_id):
        return "unknown"

    agent_auth.ensure_migration_state_column_sync()
    conn = get_db()
    try:
        row = conn.execute(
            "SELECT revoked_at, migration_state, created_at "
            "FROM agent_credentials WHERE node_id=?",
            (node_id,)).fetchone()
        if row and not row[0]:
            state = row[1] or "active"
            if state == "active":
                return "active"
            # Pending: leave it alone while a live command exists or
            # the issue is still fresh; re-issue only a stale one.
            live = conn.execute(
                "SELECT 1 FROM command_queue WHERE node_id=? "
                "AND action='rotate_secret' AND (status='PROCESSING' "
                "OR (status='PENDING' AND (expires_at IS NULL "
                "OR expires_at >= ?))) LIMIT 1",
                (node_id, int(now))).fetchone()
            if live:
                return "pending"
            try:
                issued_at = datetime.datetime.fromisoformat(row[2])
                age = (datetime.datetime.now() - issued_at).total_seconds()
            except Exception:
                age = _PENDING_REISSUE_AFTER_SECONDS + 1
            if age < _PENDING_REISSUE_AFTER_SECONDS:
                return "pending"
        _issue_migration_sync(node_id, conn)
        conn.commit()
        return "issued"
    finally:
        conn.close()
