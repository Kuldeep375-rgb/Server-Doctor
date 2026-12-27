"""Phase 6 — push command channel (long-poll).

Roadmap M13 P3 asks for a "push command channel (long-poll ya
WebSocket)"; §4 rule 5 says the heartbeat is always the fallback —
the push channel is only a speed shortcut, never the only path.
This module implements the long-poll half: the agent holds one HTTP
request open to the master (up to 25 s); the master answers
immediately when a command is queued for that node, or with an
empty list when the wait expires. The agent then executes the
command through the exact same code path as a heartbeat-delivered
command.

What the poll is NOT:
- Not a telemetry path. No metrics, no rules sync, no update
  offers ever ride the poll — those stay on the heartbeat (the
  standing rule: update checks ride the existing heartbeat, no
  new polling).
- Not a second delivery channel that can double-deliver. A
  command handed out by the poll is marked PROCESSING in the same
  step, exactly like the heartbeat delivery in
  ``app/api/receiver.py`` — a command is delivered once, by
  whichever path reaches the agent first.
- Not a WebSocket. The codebase already has one WebSocket
  (``watchdog.py`` log streaming); a long-poll needs no new
  connection machinery on either side, and an asyncio endpoint
  holds 500 concurrent polls without a thread per connection.

Load bound: one held request per node, checked against the
database every 2 s (at most ~13 small ``command_queue`` lookups
per poll). The 500-node proof runs with the push channel live, so
the number is measured, not assumed.
"""

import asyncio
import json
import time

from fastapi import APIRouter, Request

from app.api.settings import get_async_db

router = APIRouter(prefix="/api/v1/agent", tags=["Agent Push Channel"])

# The agent waits at most this long per poll; the client timeout
# must be longer (agents use 35 s). Longer waits hold more
# connections for no benefit — commands are answered the moment
# they appear, the wait only bounds the empty case.
POLL_WAIT_SEC = 25
POLL_CHECK_EVERY_SEC = 2


async def _fetch_pending_commands(node_id, install_id):
    """PENDING commands for one node, with the same TTL rules as
    the heartbeat delivery in app/api/receiver.py (the reference
    implementation — keep the two in step).

    A PENDING command past its expires_at is never returned (the
    expiry is a filter in the SELECT, not an UPDATE — the heartbeat
    already does the expiry marking every 15 s, and the poll must
    not add write contention). Delivery marks the rows PROCESSING
    in the same short connection, so the heartbeat cannot deliver
    the same command again.

    Each check opens its own short connection: a poll holds NO
    connection while it sleeps, so 500 concurrent polls do not
    stack 500 idle database threads.
    """
    now_epoch = int(time.time())
    conn = await get_async_db()
    try:
        if install_id:
            query = ("SELECT cmd_id, action, payload, sealed FROM command_queue"
                     " WHERE node_id = ? AND status = 'PENDING'"
                     " AND (expires_at IS NULL OR expires_at >= ?)"
                     " AND (install_id = ? OR (install_id IS NULL"
                     " AND action != 'uninstall'))")
            params = (node_id, now_epoch, install_id)
        else:
            query = ("SELECT cmd_id, action, payload, sealed FROM command_queue"
                     " WHERE node_id = ? AND status = 'PENDING'"
                     " AND (expires_at IS NULL OR expires_at >= ?)"
                     " AND install_id IS NULL")
            params = (node_id, now_epoch)
        pending = []
        async with conn.execute(query, params) as cursor:
            rows = await cursor.fetchall()
            for r in rows:
                try:
                    sealed_flag = int(r[3] or 0)
                except Exception:
                    sealed_flag = 0
                pending.append({"cmd_id": r[0], "action": r[1],
                                "payload": json.loads(r[2]),
                                "sealed": sealed_flag})
        if pending:
            for cmd in pending:
                await conn.execute(
                    "UPDATE command_queue SET status='PROCESSING'"
                    " WHERE cmd_id=?", (cmd["cmd_id"],))
            await conn.commit()
        return pending
    finally:
        try:
            await conn.close()
        except Exception:
            pass


@router.post("/poll")
async def agent_poll(request: Request):
    """Long-poll for commands. Agent-authenticated exactly like the
    heartbeat (per-agent secret first, fleet token fallback).

    Body: {"node_id", "agent_secret", "agent_token", "install_id",
    "wait_sec"}. Returns {"status": "success", "commands": [...]}
    as soon as a command exists, or with an empty list when the
    wait expires. A revoked install gets {"status": "terminate"},
    mirroring the heartbeat. A poll that errors or times out on the
    agent side means "no commands" — the agent simply waits for
    its next heartbeat; no command is ever lost because the poll
    is down.
    """
    try:
        data = await request.json()
    except Exception:
        data = {}
    node_id = data.get("node_id", "Unknown-Node")
    install_id = data.get("install_id")
    try:
        wait_sec = int(data.get("wait_sec") or POLL_WAIT_SEC)
    except (TypeError, ValueError):
        wait_sec = POLL_WAIT_SEC
    wait_sec = max(1, min(wait_sec, 30))

    from app.core.agent_auth import authenticate_agent_async as _auth
    # Auth + revocation check on a short connection; the wait loop
    # below opens its own connection per check and holds none while
    # it sleeps (see _fetch_pending_commands).
    conn = await get_async_db()
    try:
        auth_ok, _method, auth_reason = await _auth(
            conn, node_id, data.get("agent_secret", ""),
            data.get("agent_token", ""))
        if not auth_ok:
            return {"status": "rejected",
                    "reason": auth_reason or "invalid_agent_token"}
        # Revoked install: terminate, like the heartbeat.
        if install_id:
            try:
                async with conn.execute(
                        "SELECT status FROM installs WHERE install_id=?",
                        (install_id,)) as cur:
                    row = await cur.fetchone()
                    if row and row[0] == "revoked":
                        return {"status": "terminate"}
            except Exception:
                pass
    finally:
        try:
            await conn.close()
        except Exception:
            pass
    deadline = time.time() + wait_sec
    while True:
        pending = await _fetch_pending_commands(node_id, install_id)
        if pending:
            return {"status": "success", "commands": pending}
        if time.time() >= deadline:
            return {"status": "success", "commands": []}
        await asyncio.sleep(POLL_CHECK_EVERY_SEC)
