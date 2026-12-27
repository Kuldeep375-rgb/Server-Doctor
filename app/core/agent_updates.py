"""Phase 6 — agent auto-update: staged rollouts with opt-in, waves,
health gate, auto-halt and checksum-verified downloads.

Governing rule (research D-1, Datadog 8 Mar 2023): no silent
auto-update, ever — opt-in, staged 1 canary -> 10% -> 50% -> 100%
with a health gate (agent healthy 15 min) before the next wave,
one-click rollback to the previous agent version, never fleet-wide
on a shared clock window.

This module is the pure core: wave computation, the health gate,
halt/skip rules, the staged-package checksums, and the SQLite
helpers. It knows nothing about HTTP. The API layer
(``app/api/updates.py``) owns the endpoints; the heartbeat hook in
``app/api/receiver.py`` calls :func:`evaluate_rollout` on each
heartbeat while a rollout is running.

Delivery rides the existing command channel, not a second channel:
opening a wave queues one sealed ``upgrade_agent`` command per wave
node (300 s TTL, same as every other command). The command payload
carries ``{"version", "record_id", "linux_sha256",
"windows_sha256"}`` and the agent downloads the version-pinned
package from the staged record's snapshot (see
``app/api/installers.py`` record-package endpoints). There is no
separate ``agent_update`` heartbeat field: two delivery paths for
the same offer would risk double delivery.

Checksum scheme (both sides must agree — proven by
``tests/test_phase6.py`` rendering the template, extracting the
inner code, canonicalising with the agent's own function, and
comparing against the stage-time hash):
- Master: take the extracted inner agent code, replace every
  ``{{PLACEHOLDER}}`` with the empty string, normalise line endings
  to LF, SHA-256 the UTF-8 bytes.
- Agent: after extracting the inner code from the downloaded
  installer, blank the values of the known placeholder-derived
  assignments, blank the master base URL wherever it appears, and
  normalise the enrolment-code comparison literal — then hash the
  same way. A mismatch means the download is not the staged
  package (corrupt download, template swapped mid-flight, wrong
  record) and the agent refuses it, keeps running, and reports
  FAILED. An ``upgrade_agent`` command with NO hash (queued before
  this build) still proceeds as before — that back-compat path is
  stated in code, never hidden.
"""

import datetime
import hashlib
import json
import math
import os
import re
import time
import uuid

from app.core import db as _dbmod
from app.core.sealing import seal_payload_for_node as _seal

# ---------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------

HEALTH_GATE_MINUTES = 15
HEALTH_GATE_SEC = HEALTH_GATE_MINUTES * 60
# A node counts as "still heartbeating" if its last heartbeat is this
# fresh. Heartbeats arrive every 15 s; 120 s covers a missed beat and
# a slow network without calling a live node dead.
HEALTHY_HEARTBEAT_SEC = 120
# A wave node that was offered an update and then goes silent for
# this long has failed the update (it never came back on the new
# version, or never came back at all).
SILENT_AFTER_OFFER_SEC = HEALTH_GATE_SEC

COMMAND_TTL_SEC = 300

# Waves are fractions of the opted-in total, per the D-1 rule:
# 1 canary -> 10% -> 50% -> 100%.
WAVE_FRACTIONS = (0.10, 0.50, 1.00)

# ---------------------------------------------------------------------
# Checksum helpers (master side)
# ---------------------------------------------------------------------

# Only the installer's own placeholder names are blanked. A bare
# ``{{...}}`` pattern would also eat real code: the Windows agent
# has PowerShell format strings '{{{0}}}' (a literal brace around
# the {0} slot), whose inner ``{{0}}`` is code, not a placeholder.
# The full inventory (both templates): MASTER_URL_BASE, INSTALL_ID,
# ENROLL_CODE, SECURE_TOKEN, AGENT_VERSION, MASTER_ALERT_API,
# MASTER_ALERT_URL, MASTER_HEARTBEAT, MASTER_RESULT_API,
# MASTER_RESULT, MASTER_POLL.
_PLACEHOLDER_RE = re.compile(
    r"\{\{(?:MASTER_URL_BASE|INSTALL_ID|ENROLL_CODE|SECURE_TOKEN|"
    r"AGENT_VERSION|MASTER_ALERT_API|MASTER_ALERT_URL|MASTER_HEARTBEAT|"
    r"MASTER_RESULT_API|MASTER_RESULT|MASTER_POLL)\}\}")
_LINUX_EXTRACT_RE = re.compile(
    r"cat << 'PY_EOF' > /opt/server-doctor/agent\.py\n(.*?)\nPY_EOF",
    re.DOTALL)
_WINDOWS_EXTRACT_RE = re.compile(
    r"\$AgentLogic\s*=\s*@'\n(.*?)\n'@\s*$", re.DOTALL | re.MULTILINE)


def canonical_agent_code(code: str) -> str:
    """Canonical form of extracted inner agent code for hashing.

    Every installer ``{{PLACEHOLDER}}`` becomes the empty string and
    line endings become LF. The agent performs the equivalent
    blanking on the values it downloaded (see the agent templates),
    so both sides hash the same text. Only the known placeholder
    names are blanked — see _PLACEHOLDER_RE.
    """
    code = code.replace("\r\n", "\n").replace("\r", "\n")
    return _PLACEHOLDER_RE.sub("", code)


def code_sha256(code: str) -> str:
    """SHA-256 of the canonical form, hex."""
    return hashlib.sha256(
        canonical_agent_code(code).encode("utf-8")).hexdigest()


def extract_linux_agent_code(template_text: str):
    """Inner agent.py from a linux_agent.sh template, or None."""
    m = _LINUX_EXTRACT_RE.search(template_text)
    return m.group(1) + "\n" if m else None


def extract_windows_agent_code(template_text: str):
    """Inner agent.ps1 from a windows_agent.ps1 template, or None."""
    m = _WINDOWS_EXTRACT_RE.search(template_text)
    return m.group(1) + "\n" if m else None


def template_hashes(template_dir: str):
    """(linux_sha256, windows_sha256) for the live templates in a dir.

    Returns (None, error) if either template is missing or the inner
    code cannot be extracted — the caller refuses to stage instead
    of hashing something else and calling it the package.
    """
    out = []
    for name, extract in (("linux_agent.sh", extract_linux_agent_code),
                          ("windows_agent.ps1", extract_windows_agent_code)):
        path = os.path.join(template_dir, name)
        if not os.path.exists(path):
            return None, "Agent template %s is missing." % name
        with open(path, "r", encoding="utf-8", errors="strict") as f:
            code = extract(f.read())
        if code is None:
            return None, ("Could not extract the agent code from %s; "
                           "refusing to hash a package that cannot be "
                           "verified." % name)
        out.append(code_sha256(code))
    return tuple(out), None


# ---------------------------------------------------------------------
# Tables (also created by app/core/db.py init_db; created here too so
# the module works on a database predating the migration, like the
# receiver's inline CREATEs)
# ---------------------------------------------------------------------

_TABLES_ENSURED_FOR = None


def ensure_tables(conn=None):
    """Create the Phase 6 update tables if they do not exist.

    Runs once per database path per process (the heartbeat hook
    calls into this module on every heartbeat, so a per-call
    CREATE + ALTER round would be pure overhead after the first
    run). A different DB_PATH re-runs it — test harnesses that
    switch databases mid-process still get their tables.
    """
    global _TABLES_ENSURED_FOR
    if conn is None and _TABLES_ENSURED_FOR == _dbmod.DB_PATH:
        return
    own_conn = conn is None
    close = False
    if conn is None:
        conn = _dbmod.get_safe_conn()
        close = True
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS agent_update_opt_in"
            " (node_id TEXT PRIMARY KEY, opted_in INTEGER NOT NULL"
            " DEFAULT 0, updated_at TEXT, updated_by TEXT)")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS agent_rollouts"
            " (id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " record_id INTEGER NOT NULL, status TEXT NOT NULL"
            " DEFAULT 'running', current_wave INTEGER NOT NULL"
            " DEFAULT 1, waves_json TEXT NOT NULL DEFAULT '[]',"
            " started_at TEXT, updated_at TEXT, started_by TEXT,"
            " halt_reason TEXT, notes TEXT DEFAULT '')")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS agent_rollout_nodes"
            " (rollout_id INTEGER NOT NULL, node_id TEXT NOT NULL,"
            " wave INTEGER NOT NULL, state TEXT NOT NULL DEFAULT"
            " 'pending', cmd_id TEXT, offered_at INTEGER,"
            " updated_at INTEGER, last_healthy_at INTEGER,"
            " fail_reason TEXT, PRIMARY KEY (rollout_id, node_id))")
        conn.execute(
            "ALTER TABLE agent_updates ADD COLUMN linux_sha256 TEXT")
        conn.execute(
            "ALTER TABLE agent_updates ADD COLUMN windows_sha256 TEXT")
        conn.commit()
    except Exception:
        # The ALTERs fail on a second run (duplicate column) — that
        # is the expected idempotent path, not an error.
        try:
            conn.commit()
        except Exception:
            pass
    finally:
        if close:
            try:
                conn.close()
            except Exception:
                pass
    if own_conn:
        _TABLES_ENSURED_FOR = _dbmod.DB_PATH


def _now_iso():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ---------------------------------------------------------------------
# Opt-in
# ---------------------------------------------------------------------

def set_opt_in(node_id: str, opted_in: bool, actor: str) -> dict:
    """Opt a node into (or out of) automatic agent updates.

    Default is OFF: a node that never opted in is never offered an
    update by any rollout. Opting out mid-rollout does not remove
    the node from a running wave's frozen membership — it stops
    FUTURE rollouts offering it anything.
    """
    ensure_tables()
    conn = _dbmod.get_safe_conn()
    try:
        conn.execute(
            "INSERT INTO agent_update_opt_in"
            " (node_id, opted_in, updated_at, updated_by)"
            " VALUES (?, ?, ?, ?)"
            " ON CONFLICT(node_id) DO UPDATE SET opted_in=excluded.opted_in,"
            " updated_at=excluded.updated_at, updated_by=excluded.updated_by",
            (node_id, 1 if opted_in else 0, _now_iso(), actor))
        conn.commit()
    finally:
        conn.close()
    return {"node_id": node_id, "opted_in": bool(opted_in),
            "updated_by": actor}


def get_opt_in(node_id: str) -> bool:
    ensure_tables()
    conn = _dbmod.get_safe_conn()
    try:
        row = conn.execute(
            "SELECT opted_in FROM agent_update_opt_in WHERE node_id=?",
            (node_id,)).fetchone()
        return bool(row and row[0])
    finally:
        conn.close()


def list_opt_ins() -> list:
    """All opt-in rows (admin view)."""
    ensure_tables()
    conn = _dbmod.get_safe_conn()
    try:
        rows = conn.execute(
            "SELECT node_id, opted_in, updated_at, updated_by"
            " FROM agent_update_opt_in ORDER BY node_id").fetchall()
        return [{"node_id": r[0], "opted_in": bool(r[1]),
                 "updated_at": r[2], "updated_by": r[3]} for r in rows]
    finally:
        conn.close()


def opted_in_node_ids() -> list:
    ensure_tables()
    conn = _dbmod.get_safe_conn()
    try:
        rows = conn.execute(
            "SELECT node_id FROM agent_update_opt_in WHERE opted_in=1"
            " ORDER BY node_id").fetchall()
        return [r[0] for r in rows]
    finally:
        conn.close()


# ---------------------------------------------------------------------
# Waves
# ---------------------------------------------------------------------

def compute_waves(node_ids):
    """Split an ordered node list into rollout waves.

    Wave 1 is exactly 1 canary node; the later waves are 10%, 50%
    and 100% of the total (cumulative). Empty waves are dropped, so
    a 2-node fleet rolls out as [1, 1] and a 1-node fleet as [1].
    Input order is kept — callers pass node_ids sorted so the canary
    is deterministic.
    """
    nodes = list(node_ids)
    n = len(nodes)
    if n == 0:
        return []
    if n == 1:
        return [nodes]
    cuts = [1]
    for frac in WAVE_FRACTIONS[:-1]:
        cuts.append(max(cuts[-1], int(math.ceil(frac * n))))
    cuts.append(n)
    waves = []
    start = 0
    for cut in cuts:
        if cut > start:
            waves.append(nodes[start:cut])
            start = cut
    return waves


# ---------------------------------------------------------------------
# Rollouts
# ---------------------------------------------------------------------

def _rollout_to_dict(row, nodes=None):
    d = {
        "id": row[0], "record_id": row[1], "status": row[2],
        "current_wave": row[3],
        "waves": json.loads(row[4] or "[]"),
        "started_at": row[5], "updated_at": row[6],
        "started_by": row[7], "halt_reason": row[8],
        "notes": row[9] or "",
    }
    if nodes is not None:
        d["nodes"] = nodes
    return d


def _node_to_dict(row):
    return {
        "node_id": row[1], "wave": row[2], "state": row[3],
        "cmd_id": row[4], "offered_at": row[5],
        "updated_at": row[6], "last_healthy_at": row[7],
        "fail_reason": row[8],
    }


def get_rollout(rollout_id: int):
    ensure_tables()
    conn = _dbmod.get_safe_conn()
    try:
        row = conn.execute(
            "SELECT id, record_id, status, current_wave, waves_json,"
            " started_at, updated_at, started_by, halt_reason, notes"
            " FROM agent_rollouts WHERE id=?", (rollout_id,)).fetchone()
        if not row:
            return None
        nrows = conn.execute(
            "SELECT rollout_id, node_id, wave, state, cmd_id,"
            " offered_at, updated_at, last_healthy_at, fail_reason"
            " FROM agent_rollout_nodes WHERE rollout_id=?"
            " ORDER BY wave, node_id", (rollout_id,)).fetchall()
        return _rollout_to_dict(row, [_node_to_dict(r) for r in nrows])
    finally:
        conn.close()


def list_rollouts():
    ensure_tables()
    conn = _dbmod.get_safe_conn()
    try:
        rows = conn.execute(
            "SELECT id, record_id, status, current_wave, waves_json,"
            " started_at, updated_at, started_by, halt_reason, notes"
            " FROM agent_rollouts ORDER BY id DESC").fetchall()
        out = []
        for row in rows:
            nrows = conn.execute(
                "SELECT rollout_id, node_id, wave, state, cmd_id,"
                " offered_at, updated_at, last_healthy_at, fail_reason"
                " FROM agent_rollout_nodes WHERE rollout_id=?"
                " ORDER BY wave, node_id", (row[0],)).fetchall()
            out.append(_rollout_to_dict(
                row, [_node_to_dict(r) for r in nrows]))
        return out
    finally:
        conn.close()


def create_rollout(record_id: int, node_ids, started_by: str,
                   target_version: str):
    """Create a rollout with frozen wave membership.

    ``node_ids`` must already be the opted-in, online nodes, sorted
    (deterministic canary). Membership never changes afterwards: a
    node that enrols or opts in later joins the NEXT rollout, never
    the running one — a running wave's membership changing under it
    would break the health gate's meaning.
    Returns (rollout_dict, error). ``error`` is set when there is
    nothing to roll out to.
    """
    waves = compute_waves(sorted(node_ids))
    if not waves:
        return None, ("No opted-in online nodes to update. Opt a node "
                      "in first — updates are never offered to a node "
                      "that did not opt in.")
    ensure_tables()
    conn = _dbmod.get_safe_conn()
    try:
        now = _now_iso()
        cur = conn.execute(
            "INSERT INTO agent_rollouts"
            " (record_id, status, current_wave, waves_json, started_at,"
            " updated_at, started_by, notes) VALUES (?, 'running', 1,"
            " ?, ?, ?, ?, ?)",
            (record_id, json.dumps(waves), now, now, started_by,
             "Target agent version %s." % target_version))
        rollout_id = cur.lastrowid
        for wi, wave in enumerate(waves, start=1):
            for node_id in wave:
                conn.execute(
                    "INSERT INTO agent_rollout_nodes"
                    " (rollout_id, node_id, wave, state)"
                    " VALUES (?, ?, ?, 'pending')",
                    (rollout_id, node_id, wi))
        conn.commit()
    finally:
        conn.close()
    return get_rollout(rollout_id), None


def queue_update_command(node, payload):
    """Queue one sealed ``upgrade_agent`` command for a node.

    ``node`` is the REALTIME_NODES entry (must be online and carry
    an install_id). Returns (cmd_id, error). The payload carries the
    target version, the staged record id and both platform hashes;
    the agent picks its own platform's hash.
    """
    node_id = node.get("id") or node.get("node_id")
    if not node or not node.get("is_online"):
        return None, "Node %s is offline." % node_id
    cmd_id = uuid.uuid4().hex
    now = int(time.time())
    conn = _dbmod.get_safe_conn()
    try:
        conn.execute(
            "INSERT INTO command_queue"
            " (cmd_id, node_id, action, payload, sealed, status,"
            " install_id, expires_at)"
            " VALUES (?, ?, 'upgrade_agent', ?, ?, 'PENDING', ?, ?)",
            (cmd_id, node_id, *_seal(node_id, payload),
             node.get("install_id"), now + COMMAND_TTL_SEC))
        conn.commit()
    finally:
        conn.close()
    return cmd_id, None


def open_wave(rollout_id: int, wave_no: int, record, live_nodes):
    """Queue the update to every node of one wave.

    ``record`` is the staged-record dict (version, id, linux_sha256,
    windows_sha256). ``live_nodes`` maps node_id -> REALTIME_NODES
    entry. Returns (queued, errors). A node that went offline since
    the rollout was created is left `pending` with a recorded
    reason — the wave does not fail for it, and the gate cannot pass
    while it is still pending (an admin can skip it explicitly).
    """
    rollout = get_rollout(rollout_id)
    if not rollout:
        return 0, ["No rollout with id %s." % rollout_id]
    payload = {"version": record["version"],
               "record_id": record["id"],
               "linux_sha256": record.get("linux_sha256") or "",
               "windows_sha256": record.get("windows_sha256") or ""}
    queued = 0
    errors = []
    now = int(time.time())
    conn = _dbmod.get_safe_conn()
    try:
        for node in rollout["nodes"]:
            if node["wave"] != wave_no or node["state"] != "pending":
                continue
            node_id = node["node_id"]
            live = live_nodes.get(node_id)
            if not live or not live.get("is_online"):
                conn.execute(
                    "UPDATE agent_rollout_nodes SET fail_reason=?"
                    " WHERE rollout_id=? AND node_id=?",
                    ("Node went offline before its wave opened.",
                     rollout_id, node_id))
                errors.append("Node %s is offline." % node_id)
                continue
            cmd_id, err = queue_update_command(live, payload)
            if err:
                errors.append(err)
                continue
            conn.execute(
                "UPDATE agent_rollout_nodes SET state='offered',"
                " cmd_id=?, offered_at=? WHERE rollout_id=? AND node_id=?",
                (cmd_id, now, rollout_id, node_id))
            queued += 1
        conn.execute(
            "UPDATE agent_rollouts SET current_wave=?, updated_at=?"
            " WHERE id=?", (wave_no, _now_iso(), rollout_id))
        conn.commit()
    finally:
        conn.close()
    return queued, errors


# ---------------------------------------------------------------------
# Health gate + evaluation (called from the heartbeat hook)
# ---------------------------------------------------------------------

def wave_gate(rollout_id: int, wave_no: int, now_epoch=None):
    """Is the health gate for one wave met?

    Every node in the wave must be `updated` (it heartbeated with
    the target version), the LAST of them must have updated at least
    15 minutes ago (healthy FOR 15 min, not just once), and every
    one of them must have heartbeated within the last 120 s (still
    healthy now). Skipped nodes do not count against the gate — a
    skip is an explicit admin decision, recorded on the node row.
    Returns (passed, detail_string).
    """
    now = int(now_epoch if now_epoch is not None else time.time())
    rollout = get_rollout(rollout_id)
    if not rollout:
        return False, "No rollout with id %s." % rollout_id
    members = [n for n in rollout["nodes"] if n["wave"] == wave_no]
    members = [n for n in members if n["state"] != "skipped"]
    if not members:
        return True, ("Wave %d has no active members (all skipped)."
                      % wave_no)
    not_updated = [n["node_id"] for n in members
                   if n["state"] != "updated"]
    if not_updated:
        return False, ("Wave %d: waiting for %s to report the new "
                       "version." % (wave_no, ", ".join(not_updated)))
    newest_update = max(n["updated_at"] or 0 for n in members)
    waited = now - newest_update
    if waited < HEALTH_GATE_SEC:
        return False, ("Wave %d: newest update %d min ago; the health "
                       "gate needs %d min of healthy heartbeats before "
                       "the next wave."
                       % (wave_no, waited // 60, HEALTH_GATE_MINUTES))
    stale = [n["node_id"] for n in members
             if not n["last_healthy_at"]
             or (now - n["last_healthy_at"]) > HEALTHY_HEARTBEAT_SEC]
    if stale:
        return False, ("Wave %d: %s stopped heartbeating after updating."
                       % (wave_no, ", ".join(stale)))
    return True, ("Wave %d: all %d node(s) on the new version, healthy "
                  "for %d+ min." % (wave_no, len(members),
                                    HEALTH_GATE_MINUTES))


def _halt_rollout(conn, rollout_id, reason):
    """Mark a rollout halted and write the Phase 4 incident.

    Caller holds no lock; this is the single writer of the halted
    state. The incident is the alert surface (it flows through the
    normal incident/alert path); the halt itself never depends on
    the alert senders working.
    """
    conn.execute(
        "UPDATE agent_rollouts SET status='halted', halt_reason=?,"
        " updated_at=? WHERE id=?", (reason, _now_iso(), rollout_id))
    # The incident is written on the SAME connection the caller
    # passed in, so it commits atomically with the halt. The previous
    # code called save_incident() here, which opens a second
    # connection to write — but the caller holds an uncommitted write
    # transaction on this database, so that second write blocked on
    # the lock until its timeout and the incident was silently lost
    # (a self-deadlock: the caller cannot commit until this function
    # returns). The maintenance check below is read-only, so its own
    # connection cannot deadlock.
    try:
        _supp = 1 if _dbmod.maintenance_active("fleet") else 0
        conn.execute(
            "INSERT INTO incident_logs (timestamp, node_id, hostname,"
            " service, incident_type, message, status, suppressed)"
            " VALUES (?, 'fleet', 'fleet', 'SYSTEM',"
            " 'AGENT_UPDATE_HALTED', ?, 'CRITICAL', ?)",
            (_now_iso(),
             "Agent update rollout %s halted: %s" % (rollout_id, reason),
             _supp))
    except Exception:
        pass


def get_staged_record(record_id: int):
    """The staged-record row a rollout points at (version + hashes).

    Read directly from ``agent_updates`` so the heartbeat hook does
    not import the API layer.
    """
    ensure_tables()
    conn = _dbmod.get_safe_conn()
    try:
        row = conn.execute(
            "SELECT id, version, target, status, sha256,"
            " previous_version, cmd_ids, created_at, applied_at,"
            " verified_at, rolled_back_at, created_by, notes,"
            " linux_sha256, windows_sha256 FROM agent_updates"
            " WHERE id=?", (record_id,)).fetchone()
        if not row:
            return None
        return {
            "id": row[0], "version": row[1], "target": row[2],
            "status": row[3], "sha256": row[4],
            "previous_version": row[5],
            "cmd_ids": json.loads(row[6] or "[]"),
            "created_at": row[7], "applied_at": row[8],
            "verified_at": row[9], "rolled_back_at": row[10],
            "created_by": row[11], "notes": row[12],
            "linux_sha256": row[13], "windows_sha256": row[14],
        }
    finally:
        conn.close()


def latest_staged_record():
    """The newest staged/applying record, or None.

    This is the record the Infrastructure Assets update flow
    targets: staging a version newer than the live agent version
    makes it the update target for the nodes the admin selects
    there (the admin's explicit selection replaces the old
    per-node opt-in step; checksum, rollback, offline queueing
    and same-version skip are unchanged). Same dict shape as
    :func:`get_staged_record`.
    """
    ensure_tables()
    conn = _dbmod.get_safe_conn()
    try:
        row = conn.execute(
            "SELECT id, version, target, status, sha256,"
            " previous_version, cmd_ids, created_at, applied_at,"
            " verified_at, rolled_back_at, created_by, notes,"
            " linux_sha256, windows_sha256 FROM agent_updates"
            " WHERE status IN ('staged', 'applying')"
            " ORDER BY created_at DESC, id DESC LIMIT 1").fetchone()
        if not row:
            return None
        return {
            "id": row[0], "version": row[1], "target": row[2],
            "status": row[3], "sha256": row[4],
            "previous_version": row[5],
            "cmd_ids": json.loads(row[6] or "[]"),
            "created_at": row[7], "applied_at": row[8],
            "verified_at": row[9], "rolled_back_at": row[10],
            "created_by": row[11], "notes": row[12],
            "linux_sha256": row[13], "windows_sha256": row[14],
        }
    finally:
        conn.close()


def _live_info(live_nodes):
    """node_id -> {"last_heartbeat": epoch, "agent_version": str}."""
    info = {}
    for node_id, node in (live_nodes or {}).items():
        try:
            last = node.get("last_heartbeat") or ""
            epoch = int(datetime.datetime.fromisoformat(
                str(last)).timestamp()) if last else 0
        except Exception:
            epoch = 0
        info[node_id] = {
            "last_heartbeat": epoch,
            "agent_version": str(node.get("agent_version") or ""),
        }
    return info


def evaluate_rollout(rollout_id: int, live_nodes):
    """Heartbeat-hook evaluation for one running rollout.

    ``live_nodes`` is the REALTIME_NODES dict (full entries). The
    hook calls this on each heartbeat while a rollout is running;
    it is best-effort and never raises (a failure here must never
    break a heartbeat). Returns a summary dict of what it did:
    nodes marked updated, whether it halted (and why), whether it
    advanced to the next wave (and how many commands that queued),
    or whether the rollout completed.
    """
    summary = {"rollout_id": rollout_id, "marked_updated": [],
               "halted": None, "advanced_to": None, "queued": 0,
               "completed": False, "gate": ""}
    try:
        ensure_tables()
        rollout = get_rollout(rollout_id)
        if not rollout or rollout["status"] != "running":
            return summary
        record = get_staged_record(rollout["record_id"])
        if not record:
            return summary
        target_version = str(record["version"])
        live = _live_info(live_nodes)
        now = int(time.time())
        conn = _dbmod.get_safe_conn()
        try:
            wave = rollout["current_wave"]
            members = [n for n in rollout["nodes"]
                       if n["wave"] == wave]
            # 1. Mark nodes updated when they heartbeat on the target
            # version; notice failed commands and silent nodes.
            halt_reason = None
            for node in members:
                node_id = node["node_id"]
                state = node["state"]
                info = live.get(node_id) or {}
                if state in ("updated", "skipped"):
                    # Still-healthy tracking for the gate.
                    if info.get("agent_version") == target_version:
                        conn.execute(
                            "UPDATE agent_rollout_nodes"
                            " SET last_healthy_at=? WHERE rollout_id=?"
                            " AND node_id=?",
                            (now, rollout_id, node_id))
                    continue
                if state not in ("offered", "updating", "pending"):
                    continue
                if info.get("agent_version") == target_version:
                    conn.execute(
                        "UPDATE agent_rollout_nodes SET state='updated',"
                        " updated_at=?, last_healthy_at=? WHERE"
                        " rollout_id=? AND node_id=?",
                        (now, now, rollout_id, node_id))
                    summary["marked_updated"].append(node_id)
                    continue
                # The agent picked the command up (PROCESSING) but has
                # not reported the new version yet: still updating.
                if node.get("cmd_id"):
                    row = conn.execute(
                        "SELECT status FROM command_queue WHERE cmd_id=?",
                        (node["cmd_id"],)).fetchone()
                    status = str(row[0]).upper() if row else ""
                    if status == "FAILED":
                        conn.execute(
                            "UPDATE agent_rollout_nodes SET state='failed',"
                            " fail_reason=? WHERE rollout_id=? AND node_id=?",
                            ("The agent reported the update failed.",
                             rollout_id, node_id))
                        halt_reason = (
                            "Node %s reported the update failed."
                            % node_id)
                        break
                    if status == "PROCESSING" and state != "updating":
                        conn.execute(
                            "UPDATE agent_rollout_nodes SET state='updating'"
                            " WHERE rollout_id=? AND node_id=?",
                            (rollout_id, node_id))
                # Silent after the offer: 15 min with no heartbeat.
                if node.get("offered_at") and node["state"] in (
                        "offered", "updating"):
                    last_hb = info.get("last_heartbeat") or 0
                    silent_for = now - max(node["offered_at"], last_hb)
                    if silent_for > SILENT_AFTER_OFFER_SEC:
                        conn.execute(
                            "UPDATE agent_rollout_nodes SET state='failed',"
                            " fail_reason=? WHERE rollout_id=? AND node_id=?",
                            ("No heartbeat for 15 minutes after the "
                             "update was offered.", rollout_id, node_id))
                        halt_reason = (
                            "Node %s went silent after the update was "
                            "offered (no heartbeat for 15 minutes)."
                            % node_id)
                        break
            if halt_reason:
                _halt_rollout(conn, rollout_id, halt_reason)
                conn.commit()
                summary["halted"] = halt_reason
                return summary
            conn.commit()
        finally:
            conn.close()
        # 2. Gate the current wave; advance or complete.
        passed, detail = wave_gate(rollout_id, wave, now)
        summary["gate"] = detail
        if not passed:
            return summary
        rollout = get_rollout(rollout_id)
        total_waves = len(rollout["waves"])
        if wave >= total_waves:
            conn = _dbmod.get_safe_conn()
            try:
                conn.execute(
                    "UPDATE agent_rollouts SET status='completed',"
                    " updated_at=? WHERE id=?", (_now_iso(), rollout_id))
                conn.commit()
            finally:
                conn.close()
            summary["completed"] = True
            return summary
        queued, errors = open_wave(rollout_id, wave + 1, record,
                                   live_nodes)
        summary["advanced_to"] = wave + 1
        summary["queued"] = queued
        if errors:
            summary["gate"] = detail + " Next wave: %s" % "; ".join(
                errors)
        return summary
    except Exception:
        return summary


def set_rollout_status(rollout_id: int, status: str, halt_reason=""):
    """Pause / resume / halt a rollout (admin action)."""
    if status not in ("paused", "running", "halted"):
        return None, "Unknown rollout status %s." % status
    rollout = get_rollout(rollout_id)
    if not rollout:
        return None, "No rollout with id %s." % rollout_id
    ensure_tables()
    conn = _dbmod.get_safe_conn()
    try:
        conn.execute(
            "UPDATE agent_rollouts SET status=?, halt_reason=?,"
            " updated_at=? WHERE id=?",
            (status, halt_reason or rollout["halt_reason"],
             _now_iso(), rollout_id))
        conn.commit()
    finally:
        conn.close()
    return get_rollout(rollout_id), None


def skip_rollout_node(rollout_id: int, node_id: str, actor: str,
                      reason: str):
    """Explicitly skip one node in a rollout (admin decision).

    A skipped node no longer counts against its wave's health gate.
    The skip is recorded on the node row with the actor and reason —
    it is never silent.
    """
    rollout = get_rollout(rollout_id)
    if not rollout:
        return None, "No rollout with id %s." % rollout_id
    if rollout["status"] not in ("running", "paused"):
        return None, ("Rollout %s is %s; only a running or paused "
                      "rollout can skip a node."
                      % (rollout_id, rollout["status"]))
    member = [n for n in rollout["nodes"] if n["node_id"] == node_id]
    if not member:
        return None, ("Node %s is not in rollout %s."
                      % (node_id, rollout_id))
    if member[0]["state"] in ("updated", "skipped"):
        return None, ("Node %s is already %s."
                      % (node_id, member[0]["state"]))
    ensure_tables()
    conn = _dbmod.get_safe_conn()
    try:
        conn.execute(
            "UPDATE agent_rollout_nodes SET state='skipped',"
            " fail_reason=? WHERE rollout_id=? AND node_id=?",
            ("Skipped by %s: %s" % (actor, reason or "no reason given"),
             rollout_id, node_id))
        conn.commit()
    finally:
        conn.close()
    return get_rollout(rollout_id), None


def mark_rollout_rolled_back(rollout_id: int):
    ensure_tables()
    conn = _dbmod.get_safe_conn()
    try:
        conn.execute(
            "UPDATE agent_rollouts SET status='rolled_back',"
            " updated_at=? WHERE id=?", (_now_iso(), rollout_id))
        conn.commit()
    finally:
        conn.close()
    return get_rollout(rollout_id)
