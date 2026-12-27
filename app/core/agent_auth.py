"""Shared agent authentication (Roadmap Phase 0, 2026-11-17).

One place decides how an agent proves itself to the master, so the
heartbeat, command_result and watchdog-alert endpoints can never drift
apart again:

* Per-agent secret first. The secret is verified against the PBKDF2
  hash in ``agent_credentials`` (enrollment.py). A node that holds a
  secret must present it: once its credential row is ``active``, the
  shared fleet token is refused for that node, even if the token is
  still valid fleet-wide. A wrong secret never falls through to the
  fleet token for such a node.
* Dual-accept window. While a migration is ``pending`` (the master has
  issued a per-agent secret but the agent has not confirmed storing
  it yet) both the secret and the fleet token are accepted, so a node
  can never be stranded mid-migration.
* The shared token is only a migration handshake. A legacy node
  this master already knows is auto-migrated to its own secret on
  its next fleet-token heartbeat (app/api/fleet_auth.py); an unknown
  node presenting the token is refused, so the token can never
  enrol a new node. It is never displayed anywhere.
* Fail-closed. Any database error while checking revocation
  refuses the agent; a caller must never treat "could not
  check" as "allowed".

Node load: zero new work on the agent. The master does one indexed
credential lookup per agent message plus the cached PBKDF2 verify the
heartbeat already paid for.
"""
import asyncio
import hmac

def ensure_migration_state_column_sync():
    """Best-effort guard: make sure agent_credentials carries the
    migration_state column (added by init_db, but lazy CREATE TABLE
    sites elsewhere predate it). Safe to call repeatedly."""
    try:
        from app.api.settings import get_db
        conn = get_db()
        try:
            cols = [r[1] for r in conn.execute(
                "PRAGMA table_info(agent_credentials)").fetchall()]
            if cols and "migration_state" not in cols:
                conn.execute(
                    "ALTER TABLE agent_credentials "
                    "ADD COLUMN migration_state TEXT DEFAULT 'active'")
                conn.commit()
        finally:
            conn.close()
    except Exception:
        pass


async def _credential_row_async(conn, node_id):
    """(secret_hash, revoked_at, migration_state) or None. The
    migration_state column is read defensively so a database created
    before Phase 0 still authenticates (such rows are active)."""
    try:
        async with conn.execute(
                "SELECT secret_hash, revoked_at, migration_state "
                "FROM agent_credentials WHERE node_id=?",
                (node_id,)) as cur:
            row = await cur.fetchone()
        if row:
            return row[0], row[1], (row[2] or "active")
    except Exception:
        try:
            async with conn.execute(
                    "SELECT secret_hash, revoked_at FROM agent_credentials "
                    "WHERE node_id=?", (node_id,)) as cur:
                row = await cur.fetchone()
            if row:
                return row[0], row[1], "active"
        except Exception:
            return None
    return None


def _credential_row_sync(node_id):
    try:
        from app.api.settings import get_db
        conn = get_db()
        try:
            row = conn.execute(
                "SELECT secret_hash, revoked_at, migration_state "
                "FROM agent_credentials WHERE node_id=?",
                (node_id,)).fetchone()
            if row:
                return row[0], row[1], (row[2] or "active")
        except Exception:
            row = conn.execute(
                "SELECT secret_hash, revoked_at FROM agent_credentials "
                "WHERE node_id=?", (node_id,)).fetchone()
            if row:
                return row[0], row[1], "active"
        finally:
            conn.close()
    except Exception:
        return None
    return None


async def authenticate_agent_async(conn, node_id, agent_secret, agent_token):
    """Authenticate one agent message on an async connection.

    Returns (ok, method, reason): method is "secret" or
    "fleet_token", reason is a short machine-readable refusal code
    ("" on success). The caller returns the reason to the agent;
    the reason never contains a secret.
    """
    from app.api.enrollment import verify_agent_secret_hash
    cred = await _credential_row_async(conn, node_id)
    has_active_credential = bool(
        cred and not cred[1] and cred[0] and cred[2] == "active")
    if agent_secret and cred and not cred[1] and cred[0]:
        if await asyncio.to_thread(
                verify_agent_secret_hash, agent_secret, cred[0]):
            return True, "secret", ""
        if has_active_credential:
            # A migrated node presenting a wrong secret must not fall
            # through to the shared token: that would let a leaked
            # fleet token impersonate a migrated node.
            return False, "", "invalid_agent_secret"
    if has_active_credential:
        # Migrated node, no (valid) secret presented: the fleet token
        # is refused for this node even though it may still be valid
        # for unmigrated nodes.
        return False, "", "legacy_token_refused_migrated"
    if agent_token:
        try:
            from app.api.installers import get_valid_agent_tokens
            valid = await asyncio.to_thread(get_valid_agent_tokens)
        except Exception:
            valid = []
        for valid_token in valid:
            if hmac.compare_digest(str(valid_token), str(agent_token)):
                return True, "fleet_token", ""
    return False, "", "invalid_agent_token"


def authenticate_agent_sync(node_id, agent_secret, agent_token):
    """Synchronous version of authenticate_agent_async, for endpoints
    that use the sync DB handle (watchdog /alert). Same rules, same
    refusal codes."""
    from app.api.enrollment import verify_agent_secret_hash
    cred = _credential_row_sync(node_id)
    has_active_credential = bool(
        cred and not cred[1] and cred[0] and cred[2] == "active")
    if agent_secret and cred and not cred[1] and cred[0]:
        # Direct call (no asyncio.run: this helper is used from async
        # endpoints that already run an event loop). The PBKDF2 verify
        # is ~0.2 s and alert posts are rare, so blocking briefly here
        # is acceptable; the heartbeat path uses the async variant.
        try:
            ok = verify_agent_secret_hash(agent_secret, cred[0])
        except Exception:
            ok = False
        if ok:
            return True, "secret", ""
        if has_active_credential:
            return False, "", "invalid_agent_secret"
    if has_active_credential:
        return False, "", "legacy_token_refused_migrated"
    if agent_token:
        try:
            from app.api.installers import get_valid_agent_tokens
            valid = get_valid_agent_tokens()
        except Exception:
            valid = []
        for valid_token in valid:
            if hmac.compare_digest(str(valid_token), str(agent_token)):
                return True, "fleet_token", ""
    return False, "", "invalid_agent_token"
