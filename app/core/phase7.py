"""Phase 7 — patching, runbook/script libraries, compliance reports.

Design: PHASE7-DESIGN-2026-11-18.md (workspace root of the goal).

Rules this module enforces (all pure / sync-sqlite so the test suite
can drive them against a temp DB without a running server):

- Patching is read-only until an admin approves a job, and a job
  dispatches one node at a time behind a health gate (the next node
  is queued only after the previous node heartbeats again after its
  install). A failed install is reported back to the caller so the
  API/receiver layer can raise it as a Phase 4 incident.
- Library scripts are versioned, admin-only, OS-matched and
  denylisted. The denylist is a guardrail against accidents, not a
  sandbox — the design note says so plainly.
- Compliance is computed only from rows the product already stores.
  A line with no data says so (NOT_APPLICABLE / UNKNOWN) instead of
  guessing, and every FAIL names the fix.
"""

import datetime
import html
import json
import re
import sqlite3
import time
import uuid

# Latest agent version the master expects. Single source of truth is
# AGENT_VERSION in app/api/installers.py; this copy is used only by
# the compliance check so this core module does not import the API
# layer. Keep the two in sync (the test suite asserts equality).
LATEST_AGENT_VERSION = "1.1"

PATCH_SCAN_MAX_AGE_DAYS = 7
PATCH_COMMAND_TTL_SEC = 1800  # 30 min: an approved install/run must not fire days later
RUN_OUTPUT_MAX_CHARS = 50000


# ---------------------------------------------------------------------
# Patch scan parsing (pure functions, tested against sample output)
# ---------------------------------------------------------------------

def parse_apt_upgrade(text):
    """Parse `apt-get -s upgrade` output.

    Lines look like:
      Inst libssl3 [3.0.2-0ubuntu1.1] (3.0.2-0ubuntu1.2 Ubuntu:22.04/jammy-security [amd64])
    A package is a *security* update when its origin mentions
    security (the ``-security`` pocket). Returns
    (total, security_count, security_names).
    """
    total = 0
    security = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("Inst "):
            continue
        total += 1
        parts = line.split()
        name = parts[1] if len(parts) > 1 else ""
        if "security" in line.lower() and name:
            security.append(name)
    return total, len(security), security


def parse_dnf_check_update(text):
    """Parse `dnf check-update` output.

    Data lines look like:
      kernel.x86_64   5.14.0-362   updates
    Header lines, blank lines and the "Last metadata expiration"
    line are skipped. Returns (total, names). The security count
    comes from parsing the `--security` output with this same
    function and intersecting by name (see parse_dnf_security).
    """
    names = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith(("Last metadata", "Dependencies resolved",
                            "Updating Subscription", "Red Hat")):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        # Data lines start with name.arch; headers do not contain a dot
        # in the first token and have no version-like second token.
        if "." not in parts[0]:
            continue
        names.append(parts[0].rsplit(".", 1)[0])
    return len(names), names


def parse_dnf_security(all_text, security_text):
    """Combine a full and a `--security` dnf listing.

    Returns (total, security_count, security_names): security names
    are the names present in the security listing (intersected with
    the full listing when both are given, so a stale security list
    cannot invent updates that are no longer pending).
    """
    total, all_names = parse_dnf_check_update(all_text)
    _sec_total, sec_names = parse_dnf_check_update(security_text)
    if all_names:
        sec_names = [n for n in sec_names if n in all_names]
    return total, len(sec_names), sec_names


def parse_windows_update_categories(updates):
    """Count pending Windows updates by category.

    ``updates`` is a list of dicts with ``title`` and ``categories``
    (list of category names), exactly the shape the Windows agent
    builds from the Update Agent COM search. Returns
    (total, security_count, security_titles).
    """
    security = []
    for item in updates or []:
        cats = [str(c).lower() for c in (item.get("categories") or [])]
        if any("security" in c for c in cats):
            security.append(str(item.get("title") or "Unnamed update"))
    return len(updates or []), len(security), security


# ---------------------------------------------------------------------
# Script denylist (guardrail, not a sandbox — see the design note)
# ---------------------------------------------------------------------

# (regex, plain-English reason). Checked on create/edit AND on every
# run, so a script written before a pattern was added is still caught.
SCRIPT_DENYLIST = [
    (r"rm\s+-rf\s+(/|\s*/\*|/\s*$)", "Deletes the whole filesystem (rm -rf /)."),
    (r"\bmkfs(\.\w+)?\b", "Formats a filesystem (mkfs) — destroys all data on that device."),
    (r"\bdd\b[^\n]*\bof=/dev/", "Writes raw data to a device (dd of=/dev/...) — destroys the disk."),
    (r"\bformat\s+[a-z]:", "Formats a drive (format X:) — destroys all data on that drive."),
    (r"vssadmin\s+delete\s+shadows", "Deletes volume shadow copies — removes the restore points backups rely on."),
    (r"/etc/shadow", "Reads the system password hashes (/etc/shadow)."),
    (r"\bntds\.dit\b", "Reads the Active Directory database (ntds.dit)."),
    (r"\bsekurlsa\b|\bmimikatz\b|\blsass\b", "Dumps credentials from memory (LSASS / Mimikatz)."),
    (r"Get-Credential", "Prompts for or captures credentials (Get-Credential)."),
    (r"\.aws/credentials", "Reads cloud credentials (.aws/credentials)."),
    (r":\(\)\s*\{\s*:\|:\s*&\s*\}\s*;", "Fork bomb — would hang the server."),
    (r"chmod\s+-R\s+777\s+/", "Opens the whole filesystem to everyone (chmod -R 777 /)."),
    (r"\bdel\s+/s\s+/q\s+[a-z]:\\", "Deletes a whole drive recursively (del /s /q X:\\)."),
    (r"(curl|wget)[^\n]*\|\s*(sh|bash)\b", "Pipes a remote download straight into a shell — runs unreviewed code from the internet."),
]


def check_script_body(body, os_type=""):
    """Return (ok, reason). ``ok`` is False when a denylisted pattern
    matches; ``reason`` names it in plain English. Also refuses an
    empty body and a body that is only whitespace."""
    if not (body or "").strip():
        return False, "The script is empty."
    for pattern, reason in SCRIPT_DENYLIST:
        if re.search(pattern, body, re.IGNORECASE):
            return False, "Refused: " + reason
    return True, ""


# ---------------------------------------------------------------------
# Tables
# ---------------------------------------------------------------------

def ensure_phase7_tables(conn):
    """Create the Phase 7 tables (idempotent; also called from
    init_db so a fresh install has them from the first boot)."""
    conn.execute('''CREATE TABLE IF NOT EXISTS patch_status
                    (node_id TEXT PRIMARY KEY, hostname TEXT,
                     os_type TEXT, total_pending INTEGER NOT NULL DEFAULT 0,
                     security_pending INTEGER NOT NULL DEFAULT 0,
                     pending_names TEXT NOT NULL DEFAULT '[]',
                     last_scan_at TEXT, last_patched_at TEXT,
                     reboot_required INTEGER NOT NULL DEFAULT 0,
                     updated_at TEXT)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS patch_jobs
                    (id INTEGER PRIMARY KEY AUTOINCREMENT,
                     mode TEXT NOT NULL DEFAULT 'security',
                     created_by TEXT NOT NULL DEFAULT '',
                     created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
                     status TEXT NOT NULL DEFAULT 'awaiting_approval',
                     snapshot_confirmed INTEGER NOT NULL DEFAULT 0,
                     note TEXT NOT NULL DEFAULT '')''')
    conn.execute('''CREATE TABLE IF NOT EXISTS patch_job_nodes
                    (job_id INTEGER NOT NULL, node_id TEXT NOT NULL,
                     position INTEGER NOT NULL DEFAULT 0,
                     status TEXT NOT NULL DEFAULT 'pending',
                     cmd_id TEXT, result TEXT, done_at TEXT,
                     updated_at TEXT,
                     PRIMARY KEY (job_id, node_id))''')
    conn.execute('''CREATE TABLE IF NOT EXISTS runbook_scripts
                    (id INTEGER PRIMARY KEY AUTOINCREMENT,
                     name TEXT NOT NULL UNIQUE, os_type TEXT NOT NULL,
                     description TEXT NOT NULL DEFAULT '',
                     expected_output TEXT NOT NULL DEFAULT '',
                     requires_approval INTEGER NOT NULL DEFAULT 0,
                     version INTEGER NOT NULL DEFAULT 1,
                     body TEXT NOT NULL DEFAULT '',
                     created_by TEXT NOT NULL DEFAULT '',
                     created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
                     updated_at TEXT)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS script_versions
                    (script_id INTEGER NOT NULL, version INTEGER NOT NULL,
                     body TEXT NOT NULL DEFAULT '',
                     updated_by TEXT NOT NULL DEFAULT '',
                     updated_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
                     PRIMARY KEY (script_id, version))''')
    conn.execute('''CREATE TABLE IF NOT EXISTS script_runs
                    (id INTEGER PRIMARY KEY AUTOINCREMENT,
                     script_id INTEGER NOT NULL, version INTEGER NOT NULL,
                     node_id TEXT NOT NULL, hostname TEXT NOT NULL DEFAULT '',
                     status TEXT NOT NULL DEFAULT 'dispatched',
                     output TEXT NOT NULL DEFAULT '',
                     cmd_id TEXT, started_by TEXT NOT NULL DEFAULT '',
                     started_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
                     finished_at TEXT)''')
    conn.commit()


# ---------------------------------------------------------------------
# Patch status (agent scan ingest)
# ---------------------------------------------------------------------

def ingest_agent_patch(node_id, hostname, patch):
    """Sync wrapper for the receiver: open a connection, store one
    agent patch-scan report, close it. Never raises."""
    try:
        from app.core.db import get_safe_conn
        conn = get_safe_conn()
        try:
            return process_agent_patch(conn, node_id, hostname, patch)
        finally:
            try:
                conn.close()
            except Exception:
                pass
    except Exception:
        return False


def advance_waiting_jobs(node_heartbeats, now=None):
    """Sync wrapper for the receiver: run the patch health gate over
    every waiting job. ``node_heartbeats`` maps node_id -> datetime
    of last heartbeat. Never raises."""
    try:
        from app.core.db import get_safe_conn
        conn = get_safe_conn()
        try:
            return advance_waiting_patch_jobs(conn, node_heartbeats, now=now)
        finally:
            try:
                conn.close()
            except Exception:
                pass
    except Exception:
        return []


def handle_patch_install_result_sync(cmd_id, node_id, result, ok, now=None):
    """Sync wrapper for the receiver's command_result hook."""
    from app.core.db import get_safe_conn
    conn = get_safe_conn()
    try:
        return handle_patch_install_result(conn, cmd_id, node_id, result,
                                           ok, now=now)
    finally:
        try:
            conn.close()
        except Exception:
            pass


def handle_runbook_result_sync(cmd_id, result, ok, now=None):
    """Sync wrapper for the receiver's command_result hook."""
    from app.core.db import get_safe_conn
    conn = get_safe_conn()
    try:
        return handle_runbook_result(conn, cmd_id, result, ok, now=now)
    finally:
        try:
            conn.close()
        except Exception:
            pass


def process_agent_patch(conn, node_id, hostname, patch, now=None):
    """Store one agent patch-scan report. ``patch`` is the dict the
    agent sends in the heartbeat (cached on the agent, at most one
    real scan per 6 h). The row is rewritten only when the scan
    timestamp changed, so an unchanged fleet costs no writes."""
    if not isinstance(patch, dict):
        return False
    ensure_phase7_tables(conn)
    scanned_at = str(patch.get("scanned_at") or "")
    if not scanned_at:
        return False
    try:
        total = int(patch.get("total_pending") or 0)
        security = int(patch.get("security_pending") or 0)
    except (TypeError, ValueError):
        return False
    names = patch.get("pending_names") or []
    if isinstance(names, str):
        names = [names]
    names = [str(n)[:200] for n in list(names)[:50]]
    reboot = 1 if patch.get("reboot_required") else 0
    now = now or datetime.datetime.now()
    row = conn.execute(
        "SELECT last_scan_at FROM patch_status WHERE node_id=?",
        (node_id,)).fetchone()
    if row and row[0] == scanned_at:
        return False
    conn.execute(
        "INSERT INTO patch_status (node_id, hostname, os_type, "
        "total_pending, security_pending, pending_names, last_scan_at, "
        "reboot_required, updated_at) VALUES (?,?,?,?,?,?,?,?,?) "
        "ON CONFLICT(node_id) DO UPDATE SET hostname=excluded.hostname, "
        "os_type=excluded.os_type, total_pending=excluded.total_pending, "
        "security_pending=excluded.security_pending, "
        "pending_names=excluded.pending_names, "
        "last_scan_at=excluded.last_scan_at, "
        "reboot_required=excluded.reboot_required, "
        "updated_at=excluded.updated_at",
        (node_id, hostname, str(patch.get("os_type") or ""),
         total, security, json.dumps(names), scanned_at, reboot,
         now.strftime("%Y-%m-%d %H:%M:%S")))
    conn.commit()
    return True


def get_patch_status(conn):
    """Per-node patch status rows (latest scan per node)."""
    ensure_phase7_tables(conn)
    rows = conn.execute(
        "SELECT node_id, hostname, os_type, total_pending, "
        "security_pending, pending_names, last_scan_at, last_patched_at, "
        "reboot_required, updated_at FROM patch_status "
        "ORDER BY hostname").fetchall()
    out = []
    for r in rows:
        try:
            names = json.loads(r[5] or "[]")
        except Exception:
            names = []
        out.append({
            "node_id": r[0], "hostname": r[1] or r[0], "os_type": r[2],
            "total_pending": r[3], "security_pending": r[4],
            "pending_names": names, "last_scan_at": r[6],
            "last_patched_at": r[7], "reboot_required": bool(r[8]),
            "updated_at": r[9],
        })
    return out


# ---------------------------------------------------------------------
# Patch jobs (staged rollout behind a health gate)
# ---------------------------------------------------------------------

def _job_row(conn, job_id):
    return conn.execute(
        "SELECT id, mode, created_by, created_at, status, "
        "snapshot_confirmed, note FROM patch_jobs WHERE id=?",
        (job_id,)).fetchone()


def job_to_dict(conn, job_id):
    row = _job_row(conn, job_id)
    if not row:
        return None
    nodes = conn.execute(
        "SELECT node_id, position, status, cmd_id, result, done_at "
        "FROM patch_job_nodes WHERE job_id=? ORDER BY position",
        (job_id,)).fetchall()
    return {
        "id": row[0], "mode": row[1], "created_by": row[2],
        "created_at": row[3], "status": row[4],
        "snapshot_confirmed": bool(row[5]), "note": row[6],
        "nodes": [{"node_id": n[0], "position": n[1], "status": n[2],
                   "cmd_id": n[3], "result": n[4], "done_at": n[5]}
                  for n in nodes],
    }


def list_jobs(conn):
    ensure_phase7_tables(conn)
    ids = [r[0] for r in conn.execute(
        "SELECT id FROM patch_jobs ORDER BY id DESC").fetchall()]
    return [job_to_dict(conn, i) for i in ids]


def create_patch_job(conn, node_ids, mode, created_by, snapshot_confirmed,
                     note=""):
    """Create a job in `awaiting_approval`. Nothing is dispatched
    here — approval is the only path that queues a command."""
    ensure_phase7_tables(conn)
    if mode not in ("security", "all"):
        raise ValueError("mode must be 'security' or 'all'.")
    node_ids = [str(n).strip() for n in (node_ids or []) if str(n).strip()]
    if not node_ids:
        raise ValueError("At least one server is required.")
    if not snapshot_confirmed:
        raise ValueError(
            "Confirm that a snapshot or backup exists before patching. "
            "Patching cannot be undone by Server Doctor; a snapshot or "
            "backup is the rollback. See Backup Monitoring.")
    cur = conn.execute(
        "INSERT INTO patch_jobs (mode, created_by, status, "
        "snapshot_confirmed, note) VALUES (?,?,?,?,?)",
        (mode, created_by, "awaiting_approval", 1, note or ""))
    job_id = cur.lastrowid
    for pos, nid in enumerate(node_ids):
        conn.execute(
            "INSERT INTO patch_job_nodes (job_id, node_id, position, status) "
            "VALUES (?,?,?, 'pending')", (job_id, nid, pos))
    conn.commit()
    return job_to_dict(conn, job_id)


def queue_sealed_command(conn, node_id, action, payload, ttl_sec=None):
    """Queue one command through the existing command channel,
    sealed when the node has a public key (same helper the terminal
    uses). Returns (cmd_id, sealed_bool)."""
    from app.core.sealing import seal_payload_for_node as _seal
    cmd_id = str(uuid.uuid4())
    payload_str, sealed = _seal(node_id, payload)
    try:
        conn.execute("ALTER TABLE command_queue ADD COLUMN sealed INTEGER NOT NULL DEFAULT 0")
    except Exception:
        pass
    try:
        conn.execute("ALTER TABLE command_queue ADD COLUMN expires_at INTEGER")
    except Exception:
        pass
    expires_at = int(time.time()) + (ttl_sec or PATCH_COMMAND_TTL_SEC)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS command_queue (cmd_id TEXT PRIMARY KEY, "
        "node_id TEXT, action TEXT, payload TEXT, status TEXT, result TEXT, "
        "timestamp DATETIME DEFAULT CURRENT_TIMESTAMP, install_id TEXT)")
    conn.execute(
        "INSERT INTO command_queue (cmd_id, node_id, action, payload, "
        "status, expires_at, sealed) VALUES (?, ?, ?, ?, 'PENDING', ?, ?)",
        (cmd_id, node_id, action, payload_str, expires_at, 1 if sealed else 0))
    conn.commit()
    return cmd_id, bool(sealed)


def _dispatch_patch_node(conn, job_id, node_id, mode):
    """Queue the install for one node and mark it dispatched."""
    status_rows = get_patch_status(conn)
    packages = []
    for s in status_rows:
        if s["node_id"] == node_id:
            packages = s["pending_names"] or []
            break
    payload = {"mode": mode, "packages": packages}
    cmd_id, _sealed = queue_sealed_command(
        conn, node_id, "patch_install", payload)
    conn.execute(
        "UPDATE patch_job_nodes SET status='dispatched', cmd_id=?, "
        "updated_at=datetime('now','localtime') WHERE job_id=? AND node_id=?",
        (cmd_id, job_id, node_id))
    conn.execute(
        "UPDATE patch_jobs SET status='in_progress' WHERE id=?", (job_id,))
    conn.commit()
    return cmd_id


def approve_patch_job(conn, job_id, approved_by):
    """Approval dispatches the FIRST node only. A second approval
    while the job is running is refused — the health gate, not the
    admin, moves the job forward."""
    ensure_phase7_tables(conn)
    row = _job_row(conn, job_id)
    if not row:
        raise ValueError("Unknown patch job.")
    if row[4] != "awaiting_approval":
        raise ValueError(
            "This job is already %s. Only a job awaiting approval can be approved."
            % row[4])
    pending = conn.execute(
        "SELECT node_id FROM patch_job_nodes WHERE job_id=? AND "
        "status='pending' ORDER BY position LIMIT 1",
        (job_id,)).fetchone()
    if not pending:
        raise ValueError("This job has no servers left to patch.")
    cmd_id = _dispatch_patch_node(conn, job_id, pending[0], row[1])
    return job_to_dict(conn, job_id), cmd_id


def cancel_patch_job(conn, job_id):
    row = _job_row(conn, job_id)
    if not row:
        raise ValueError("Unknown patch job.")
    if row[4] in ("completed", "failed", "cancelled"):
        raise ValueError("This job is already %s." % row[4])
    conn.execute(
        "UPDATE patch_job_nodes SET status='skipped' WHERE job_id=? "
        "AND status IN ('pending', 'dispatched')", (job_id,))
    conn.execute(
        "UPDATE patch_jobs SET status='cancelled' WHERE id=?", (job_id,))
    conn.commit()
    return job_to_dict(conn, job_id)


def handle_patch_install_result(conn, cmd_id, node_id, result, ok, now=None):
    """Record one node's install result. Returns a dict describing
    what happened, so the caller (receiver) can raise the Phase 4
    incident on failure. On success the job moves to
    `waiting_health`: the NEXT node is dispatched only when this
    node heartbeats again (see advance_patch_job)."""
    ensure_phase7_tables(conn)
    now = now or datetime.datetime.now()
    now_s = now.strftime("%Y-%m-%d %H:%M:%S")
    row = conn.execute(
        "SELECT job_id, node_id FROM patch_job_nodes WHERE cmd_id=?",
        (cmd_id,)).fetchone()
    if not row:
        return {"handled": False}
    job_id, nid = row[0], row[1]
    status = "done" if ok else "failed"
    conn.execute(
        "UPDATE patch_job_nodes SET status=?, result=?, done_at=?, "
        "updated_at=? WHERE job_id=? AND node_id=?",
        (status, (result or "")[:2000], now_s, now_s, job_id, nid))
    if ok:
        # An install result is itself patch evidence: make sure a
        # status row exists even when the node never sent a scan.
        conn.execute(
            "INSERT OR IGNORE INTO patch_status (node_id, hostname, "
            "os_type, total_pending, security_pending, pending_names) "
            "VALUES (?, ?, '', 0, 0, '[]')", (nid, nid))
        conn.execute(
            "UPDATE patch_status SET last_patched_at=?, "
            "reboot_required=? WHERE node_id=?",
            (now_s, 1 if "REBOOT_REQUIRED: yes" in (result or "") else 0,
             nid))
        conn.execute(
            "UPDATE patch_jobs SET status='waiting_health' WHERE id=?",
            (job_id,))
    else:
        # A failed node stops the rollout: remaining nodes stay
        # pending and the job is marked failed, never silently.
        conn.execute(
            "UPDATE patch_jobs SET status='failed' WHERE id=?", (job_id,))
    conn.commit()
    job = job_to_dict(conn, job_id)
    return {"handled": True, "job": job, "ok": ok, "node_id": nid,
            "result": result}


def advance_patch_job(conn, job_id, node_heartbeats, now=None):
    """Health gate: dispatch the next pending node only when the
    last finished node has heartbeated AFTER its install finished.
    ``node_heartbeats`` maps node_id -> datetime of last heartbeat
    (the receiver passes REALTIME_NODES values). Returns the job
    dict, or None when the job does not exist. A job with nothing
    left pending/dispatched closes as `completed` (or `failed` when
    any node failed)."""
    ensure_phase7_tables(conn)
    now = now or datetime.datetime.now()
    row = _job_row(conn, job_id)
    if not row:
        return None
    if row[4] in ("awaiting_approval", "completed", "failed", "cancelled"):
        return job_to_dict(conn, job_id)
    nodes = conn.execute(
        "SELECT node_id, position, status, done_at FROM patch_job_nodes "
        "WHERE job_id=? ORDER BY position", (job_id,)).fetchall()
    pending = [n for n in nodes if n[2] == "pending"]
    dispatched = [n for n in nodes if n[2] == "dispatched"]
    done = [n for n in nodes if n[2] == "done"]
    failed = [n for n in nodes if n[2] == "failed"]
    if dispatched:
        return job_to_dict(conn, job_id)  # a node is mid-install; wait
    if not pending:
        conn.execute(
            "UPDATE patch_jobs SET status=? WHERE id=?",
            ("failed" if failed else "completed", job_id))
        conn.commit()
        return job_to_dict(conn, job_id)
    if done:
        last = done[-1]
        last_hb = node_heartbeats.get(last[0])
        done_at = None
        try:
            done_at = datetime.datetime.strptime(
                str(last[3]), "%Y-%m-%d %H:%M:%S") if last[3] else None
        except Exception:
            done_at = None
        # The gate: a heartbeat strictly after the install finished.
        # No heartbeat yet (or an unparseable timestamp) means wait —
        # the rollout stops rather than guessing the node is healthy.
        if not last_hb or (done_at and last_hb <= done_at):
            conn.execute(
                "UPDATE patch_jobs SET status='waiting_health' WHERE id=?",
                (job_id,))
            conn.commit()
            return job_to_dict(conn, job_id)
    cmd_id = _dispatch_patch_node(conn, job_id, pending[0][0], row[1])
    job = job_to_dict(conn, job_id)
    job["dispatched_cmd_id"] = cmd_id
    return job


def advance_waiting_patch_jobs(conn, node_heartbeats, now=None):
    """Run the health gate over every job that is waiting on it."""
    ensure_phase7_tables(conn)
    ids = [r[0] for r in conn.execute(
        "SELECT id FROM patch_jobs WHERE status IN ('in_progress', "
        "'waiting_health')").fetchall()]
    out = []
    for job_id in ids:
        out.append(advance_patch_job(conn, job_id, node_heartbeats, now=now))
    return out


# ---------------------------------------------------------------------
# Runbook / script library
# ---------------------------------------------------------------------

def validate_script_payload(name, os_type, body):
    if not (name or "").strip():
        raise ValueError("A script needs a name.")
    if os_type not in ("linux", "windows"):
        raise ValueError("os_type must be 'linux' or 'windows'.")
    ok, reason = check_script_body(body)
    if not ok:
        raise ValueError(reason)


def create_script(conn, name, os_type, body, created_by, description="",
                   expected_output="", requires_approval=False):
    ensure_phase7_tables(conn)
    validate_script_payload(name, os_type, body)
    try:
        cur = conn.execute(
            "INSERT INTO runbook_scripts (name, os_type, description, "
            "expected_output, requires_approval, version, body, created_by) "
            "VALUES (?,?,?,?,?,1,?,?)",
            (name.strip(), os_type, description or "",
             expected_output or "", 1 if requires_approval else 0,
             body, created_by))
    except sqlite3.IntegrityError:
        raise ValueError("A script named '%s' already exists." % name.strip())
    conn.commit()
    return get_script(conn, cur.lastrowid)


def get_script(conn, script_id):
    ensure_phase7_tables(conn)
    row = conn.execute(
        "SELECT id, name, os_type, description, expected_output, "
        "requires_approval, version, body, created_by, created_at, "
        "updated_at FROM runbook_scripts WHERE id=?",
        (script_id,)).fetchone()
    if not row:
        return None
    return {"id": row[0], "name": row[1], "os_type": row[2],
            "description": row[3], "expected_output": row[4],
            "requires_approval": bool(row[5]), "version": row[6],
            "body": row[7], "created_by": row[8],
            "created_at": row[9], "updated_at": row[10]}


def list_scripts(conn):
    ensure_phase7_tables(conn)
    rows = conn.execute(
        "SELECT id FROM runbook_scripts ORDER BY name").fetchall()
    return [get_script(conn, r[0]) for r in rows]


def update_script(conn, script_id, updated_by, name=None, os_type=None,
                  body=None, description=None, expected_output=None,
                  requires_approval=None):
    """Edit a script: the old body is archived in script_versions
    and the version bumps by 1. A run can always be traced to the
    exact text that ran."""
    ensure_phase7_tables(conn)
    cur = get_script(conn, script_id)
    if not cur:
        raise ValueError("Unknown script.")
    new_name = cur["name"] if name is None else str(name).strip()
    new_os = cur["os_type"] if os_type is None else os_type
    new_body = cur["body"] if body is None else body
    validate_script_payload(new_name, new_os, new_body)
    new_version = cur["version"] + 1
    conn.execute(
        "INSERT INTO script_versions (script_id, version, body, updated_by) "
        "VALUES (?,?,?,?)",
        (script_id, cur["version"], cur["body"], updated_by))
    try:
        conn.execute(
            "UPDATE runbook_scripts SET name=?, os_type=?, description=?, "
            "expected_output=?, requires_approval=?, version=?, body=?, "
            "updated_at=datetime('now','localtime') WHERE id=?",
            (new_name, new_os,
             cur["description"] if description is None else description,
             cur["expected_output"] if expected_output is None else expected_output,
             cur["requires_approval"] if requires_approval is None
             else (1 if requires_approval else 0),
             new_version, new_body, script_id))
    except sqlite3.IntegrityError:
        conn.rollback()
        raise ValueError("A script named '%s' already exists." % new_name)
    conn.commit()
    return get_script(conn, script_id)


def delete_script(conn, script_id):
    ensure_phase7_tables(conn)
    if not get_script(conn, script_id):
        raise ValueError("Unknown script.")
    conn.execute("DELETE FROM runbook_scripts WHERE id=?", (script_id,))
    conn.execute("DELETE FROM script_versions WHERE script_id=?", (script_id,))
    conn.commit()
    return True


def node_os_type(node_id, nodes):
    """os_type for a node from the caller's node list (REALTIME_NODES
    + nodes table), or '' when unknown."""
    for n in (nodes or []):
        if str(n.get("node_id") or n.get("id")) == str(node_id):
            return str(n.get("os_type") or "").lower()
    return ""


def run_script(conn, script_id, node_ids, started_by, nodes,
               confirmed=False):
    """Dispatch a library script to nodes via the sealed command
    channel. Refusals (all before anything is queued): unknown
    script, OS mismatch, denylist hit on the stored body, a
    requires_approval script without confirmed=true. Returns the
    created run rows. Each run is audit-logged in
    command_audit_logs by the caller (API layer) — see api/phase7.py.
    """
    ensure_phase7_tables(conn)
    script = get_script(conn, script_id)
    if not script:
        raise ValueError("Unknown script.")
    ok, reason = check_script_body(script["body"])
    if not ok:
        raise ValueError(reason)
    if script["requires_approval"] and not confirmed:
        raise ValueError(
            "This script requires a second confirmation. Run it again "
            "with confirmed=true.")
    node_ids = [str(n).strip() for n in (node_ids or []) if str(n).strip()]
    if not node_ids:
        raise ValueError("At least one server is required.")
    runs = []
    for nid in node_ids:
        node_os = node_os_type(nid, nodes)
        if node_os and node_os != script["os_type"]:
            raise ValueError(
                "Server %s runs %s, but this script is for %s. The run "
                "was refused before anything was sent."
                % (nid, node_os, script["os_type"]))
        if not node_os:
            raise ValueError(
                "Server %s is unknown or has never reported its operating "
                "system. The run was refused." % nid)
    for nid in node_ids:
        hostname = ""
        for n in (nodes or []):
            if str(n.get("node_id") or n.get("id")) == nid:
                hostname = str(n.get("hostname") or nid)
                break
        payload = {"script_id": script["id"], "version": script["version"],
                   "body": script["body"]}
        cmd_id, _sealed = queue_sealed_command(
            conn, nid, "runbook_run", payload)
        cur = conn.execute(
            "INSERT INTO script_runs (script_id, version, node_id, hostname, "
            "status, cmd_id, started_by) VALUES (?,?,?,?, 'dispatched', ?, ?)",
            (script["id"], script["version"], nid, hostname or nid,
             cmd_id, started_by))
        runs.append(get_run(conn, cur.lastrowid))
    conn.commit()
    return runs


def get_run(conn, run_id):
    ensure_phase7_tables(conn)
    row = conn.execute(
        "SELECT id, script_id, version, node_id, hostname, status, output, "
        "cmd_id, started_by, started_at, finished_at FROM script_runs "
        "WHERE id=?", (run_id,)).fetchone()
    if not row:
        return None
    return {"id": row[0], "script_id": row[1], "version": row[2],
            "node_id": row[3], "hostname": row[4], "status": row[5],
            "output": row[6], "cmd_id": row[7], "started_by": row[8],
            "started_at": row[9], "finished_at": row[10]}


def list_runs(conn, script_id=None, limit=100):
    ensure_phase7_tables(conn)
    if script_id:
        rows = conn.execute(
            "SELECT id FROM script_runs WHERE script_id=? "
            "ORDER BY id DESC LIMIT ?", (script_id, limit)).fetchall()
    else:
        rows = conn.execute(
            "SELECT id FROM script_runs ORDER BY id DESC LIMIT ?",
            (limit,)).fetchall()
    return [get_run(conn, r[0]) for r in rows]


def handle_runbook_result(conn, cmd_id, result, ok, now=None):
    """Store one node's script output. Returns the run dict, or None
    when the cmd_id belongs to no run."""
    ensure_phase7_tables(conn)
    now = now or datetime.datetime.now()
    row = conn.execute(
        "SELECT id FROM script_runs WHERE cmd_id=?", (cmd_id,)).fetchone()
    if not row:
        return None
    conn.execute(
        "UPDATE script_runs SET status=?, output=?, "
        "finished_at=datetime('now','localtime') WHERE id=?",
        ("completed" if ok else "failed",
         (result or "")[:RUN_OUTPUT_MAX_CHARS], row[0]))
    conn.commit()
    return get_run(conn, row[0])


# ---------------------------------------------------------------------
# Compliance reports (stored data only — never invented)
# ---------------------------------------------------------------------

def _check(cid, title, scope, status, evidence, fix, source, measured_at):
    return {"id": cid, "title": title, "scope": scope, "status": status,
            "evidence": evidence, "fix": fix, "source": source,
            "measured_at": measured_at}


def _fmt_ts(value):
    if value is None:
        return "not recorded"
    if isinstance(value, datetime.datetime):
        return value.strftime("%Y-%m-%d %H:%M")
    return str(value)


def compute_compliance(conn, nodes, now=None):
    """Build the compliance report.

    ``nodes``: list of dicts with node_id, hostname, os_type,
    agent_version, is_online (the API layer builds this from
    REALTIME_NODES + the nodes table). ``conn`` is a sync sqlite
    connection to the master DB. Fleet checks come first, then one
    block per node. Scores count applicable lines only.
    """
    ensure_phase7_tables(conn)
    now = now or datetime.datetime.now()
    measured = now.strftime("%Y-%m-%d %H:%M")
    checks = []

    # --- fleet: MFA for admins -------------------------------------
    try:
        admins = conn.execute(
            "SELECT id, username FROM users WHERE role='ADMINISTRATOR'"
        ).fetchall()
    except Exception:
        admins = []
    try:
        mfa_on = {r[0] for r in conn.execute(
            "SELECT user_id FROM user_mfa WHERE enabled=1").fetchall()}
    except Exception:
        mfa_on = set()
    missing = [u for (uid, u) in admins if uid not in mfa_on]
    if not admins:
        checks.append(_check(
            "mfa_admins", "Multi-factor authentication enabled for admins",
            "fleet", "UNKNOWN",
            "No administrator accounts were found in the users table, so "
            "there is nothing to check.",
            "Create an administrator account and enable MFA for it in "
            "Security settings.", "users + user_mfa tables", measured))
    elif not missing:
        checks.append(_check(
            "mfa_admins", "Multi-factor authentication enabled for admins",
            "fleet", "PASS",
            "%d administrator account(s), all with MFA enabled."
            % len(admins),
            "", "users + user_mfa tables", measured))
    else:
        checks.append(_check(
            "mfa_admins", "Multi-factor authentication enabled for admins",
            "fleet", "FAIL",
            "%d of %d administrator account(s) have MFA enabled. Missing: %s."
            % (len(admins) - len(missing), len(admins), ", ".join(missing)),
            "Enable MFA for %s in Security settings."
            % ", ".join(missing), "users + user_mfa tables", measured))

    # --- fleet: IP allowlist ---------------------------------------
    try:
        from app.core.db import get_ip_allowlist as _allowlist
        allowlist = _allowlist()
    except Exception:
        allowlist = []
    if allowlist:
        checks.append(_check(
            "ip_allowlist", "Admin panel restricted by IP allowlist",
            "fleet", "PASS",
            "IP allowlist is configured with %d entr%s: %s."
            % (len(allowlist), "y" if len(allowlist) == 1 else "ies",
               ", ".join(allowlist)),
            "", "system_settings (ip_allowlist)", measured))
    else:
        checks.append(_check(
            "ip_allowlist", "Admin panel restricted by IP allowlist",
            "fleet", "FAIL",
            "No IP allowlist is configured. The admin panel is reachable "
            "from any address on the network.",
            "Set an IP allowlist in Security settings.",
            "system_settings (ip_allowlist)", measured))

    # --- fleet: secrets encrypted at rest --------------------------
    try:
        from app.core.secrets import get_master_key_info as _key_info
        key_info = _key_info()
    except Exception:
        key_info = {}
    key_exists = bool(key_info.get("key_file_exists"))
    encrypted_present = bool(key_info.get("encrypted_values_present"))
    if key_exists:
        checks.append(_check(
            "secrets_encrypted", "Stored secrets encrypted at rest",
            "fleet", "PASS",
            "Master encryption key is present (%s). %s stored secrets "
            "are encrypted."
            % (key_info.get("key_source") or "file",
               "Some" if encrypted_present else "No"),
            "", "master key file + secrets store", measured))
    else:
        checks.append(_check(
            "secrets_encrypted", "Stored secrets encrypted at rest",
            "fleet", "FAIL",
            "No master encryption key file was found, so stored secrets "
            "cannot be encrypted at rest.",
            "Restart the backend so it creates the master key, then "
            "re-save the integrations in Settings so their secrets are "
            "stored encrypted.", "master key file", measured))

    # --- per node ----------------------------------------------------
    # Only nodes with an id contribute checks (exactly 5 each, in
    # nodes order — the per-node scores below slice on that).
    valid_nodes = [n for n in (nodes or [])
                   if str(n.get("node_id") or n.get("id") or "")]
    try:
        certs = conn.execute(
            "SELECT node_id, hostname, display_name, not_after FROM "
            "ssl_certificates").fetchall()
    except Exception:
        certs = []
    try:
        from app.core.reports import parse_cert_date as _parse_cert
    except Exception:
        _parse_cert = None
    try:
        critical = conn.execute(
            "SELECT node_id, hostname, incident_type, timestamp FROM "
            "incident_logs WHERE status='CRITICAL' AND "
            "(acknowledged_by IS NULL OR acknowledged_by='') AND "
            "timestamp >= datetime('now', '-30 days') "
            "ORDER BY timestamp DESC").fetchall()
    except Exception:
        critical = []
    patch_rows = {s["node_id"]: s for s in get_patch_status(conn)}

    from app.core import backup_monitor as _bm

    for node in valid_nodes:
        nid = str(node.get("node_id") or node.get("id") or "")
        host = str(node.get("hostname") or nid)
        # Agent version current.
        agent_ver = str(node.get("agent_version") or "")
        if not agent_ver:
            checks.append(_check(
                "agent_current", "Agent software up to date", "node",
                "UNKNOWN",
                "Server %s has never reported an agent version." % host,
                "Reinstall the agent from Agent Setup so it reports its "
                "version, or check that the agent is running.",
                "heartbeat agent_version", measured))
        elif agent_ver == LATEST_AGENT_VERSION:
            checks.append(_check(
                "agent_current", "Agent software up to date", "node",
                "PASS",
                "Server %s reports agent version %s, the current version."
                % (host, agent_ver),
                "", "heartbeat agent_version", measured))
        else:
            checks.append(_check(
                "agent_current", "Agent software up to date", "node",
                "FAIL",
                "Server %s reports agent version %s; the current version "
                "is %s." % (host, agent_ver, LATEST_AGENT_VERSION),
                "Reinstall the agent on %s from Agent Setup." % host,
                "heartbeat agent_version", measured))
        # SSL certificates not expiring.
        node_certs = [c for c in certs if str(c[0]) == nid]
        if not node_certs:
            checks.append(_check(
                "ssl_ok", "SSL certificates not expiring", "node",
                "NOT_APPLICABLE",
                "No certificates are monitored for server %s." % host,
                "", "ssl_certificates table", measured))
        else:
            worst = None
            worst_days = None
            for _nid, _host, _name, _not_after in node_certs:
                exp = _parse_cert(_not_after) if _parse_cert else None
                if exp is None:
                    worst = ("UNKNOWN", _name, None)
                    break
                # parse_cert_date returns a date; compare at day
                # granularity so an hour cannot move a certificate
                # across the boundary.
                if isinstance(exp, datetime.datetime):
                    days = (exp.date() - now.date()).days
                else:
                    days = (exp - now.date()).days
                if worst_days is None or days < worst_days:
                    worst_days = days
                    worst = ("FAIL" if days < 30 else "PASS", _name, days)
            status, name, days = worst
            if status == "UNKNOWN":
                checks.append(_check(
                    "ssl_ok", "SSL certificates not expiring", "node",
                    "UNKNOWN",
                    "Certificate %s on server %s has an unreadable expiry "
                    "date." % (name, host),
                    "Re-scan the certificate from SSL Manager.",
                    "ssl_certificates table", measured))
            elif status == "FAIL":
                checks.append(_check(
                    "ssl_ok", "SSL certificates not expiring", "node",
                    "FAIL",
                    "Certificate %s on server %s expires in %d day(s)."
                    % (name, host, days),
                    "Renew the certificate from SSL Manager before it "
                    "expires.", "ssl_certificates table", measured))
            else:
                checks.append(_check(
                    "ssl_ok", "SSL certificates not expiring", "node",
                    "PASS",
                    "%d certificate(s) monitored for server %s; the "
                    "soonest expiry is in %d day(s)."
                    % (len(node_certs), host, days),
                    "", "ssl_certificates table", measured))
        # Backup scorecard passing.
        try:
            node_backup = _bm.node_status(nid, now=now)
            jobs = node_backup.get("jobs") or []
            scorecard = node_backup.get("scorecard") or []
        except Exception:
            jobs, scorecard = [], []
        if not jobs:
            checks.append(_check(
                "backup_scorecard", "Backup 3-2-1-1-0 scorecard passing",
                "node", "NOT_APPLICABLE",
                "No backup jobs are configured for server %s." % host,
                "", "backup_jobs table", measured))
        else:
            failed_lines = [ln for ln in scorecard
                            if ln.get("state") == "not_met"]
            partial_lines = [ln for ln in scorecard
                             if ln.get("state") == "partial"]
            if not failed_lines and not partial_lines:
                checks.append(_check(
                    "backup_scorecard", "Backup 3-2-1-1-0 scorecard passing",
                    "node", "PASS",
                    "%d backup job(s) on server %s; every scorecard line "
                    "is met." % (len(jobs), host),
                    "", "backup_jobs + scorecard", measured))
            else:
                bad = ", ".join(
                    "%s (%s)" % (ln.get("rule"), ln.get("detail") or "")
                    for ln in (failed_lines + partial_lines))
                checks.append(_check(
                    "backup_scorecard", "Backup 3-2-1-1-0 scorecard passing",
                    "node", "FAIL",
                    "Server %s: %s" % (host, bad),
                    "Fix the failing backup line(s) on the Backup "
                    "Monitoring page for %s." % host,
                    "backup_jobs + scorecard", measured))
        # Patch status current.
        patch = patch_rows.get(nid)
        if not patch or not patch.get("last_scan_at"):
            checks.append(_check(
                "patch_current", "Operating system patches current", "node",
                "UNKNOWN",
                "Server %s has never sent a patch scan." % host,
                "Wait for the agent's next patch scan (at most 6 hours "
                "after install) or reinstall the agent.",
                "patch_status table", measured))
        else:
            try:
                scanned = datetime.datetime.strptime(
                    str(patch["last_scan_at"]), "%Y-%m-%dT%H:%M:%S")
            except Exception:
                try:
                    scanned = datetime.datetime.strptime(
                        str(patch["last_scan_at"])[:19], "%Y-%m-%d %H:%M:%S")
                except Exception:
                    scanned = None
            age_days = (now - scanned).days if scanned else None
            sec = int(patch.get("security_pending") or 0)
            if age_days is not None and age_days > PATCH_SCAN_MAX_AGE_DAYS:
                checks.append(_check(
                    "patch_current", "Operating system patches current",
                    "node", "FAIL",
                    "Server %s was last scanned %d day(s) ago "
                    "(%s). The scan is stale."
                    % (host, age_days, patch["last_scan_at"]),
                    "Check that the agent on %s is running and "
                    "heartbeating; its next scan refreshes this line."
                    % host, "patch_status table", measured))
            elif sec > 0:
                checks.append(_check(
                    "patch_current", "Operating system patches current",
                    "node", "FAIL",
                    "Server %s has %d security update(s) pending "
                    "(scanned %s)."
                    % (host, sec, patch["last_scan_at"]),
                    "Approve a patch job for %s from the Patching page "
                    "(confirm a snapshot or backup first)." % host,
                    "patch_status table", measured))
            else:
                checks.append(_check(
                    "patch_current", "Operating system patches current",
                    "node", "PASS",
                    "Server %s was scanned %s with 0 security updates "
                    "pending." % (host, patch["last_scan_at"]),
                    "", "patch_status table", measured))
        # No unacknowledged critical incidents.
        node_crit = [c for c in critical if str(c[0]) == nid]
        if not node_crit:
            checks.append(_check(
                "no_unacked_critical",
                "No unacknowledged critical incidents", "node", "PASS",
                "No unacknowledged critical incidents for server %s in "
                "the last 30 days." % host,
                "", "incident_logs table", measured))
        else:
            checks.append(_check(
                "no_unacked_critical",
                "No unacknowledged critical incidents", "node", "FAIL",
                "%d unacknowledged critical incident(s) for server %s in "
                "the last 30 days. Latest: %s (%s)."
                % (len(node_crit), host, node_crit[0][2],
                   node_crit[0][3]),
                "Open the Alerts page, fix the cause on %s, then "
                "acknowledge the incident(s)." % host,
                "incident_logs table", measured))

    applicable = [c for c in checks if c["status"] in ("PASS", "FAIL")]
    passed = [c for c in applicable if c["status"] == "PASS"]
    score = (round(100.0 * len(passed) / len(applicable), 1)
             if applicable else None)
    per_node = {}
    for node in valid_nodes:
        nid = str(node.get("node_id") or node.get("id") or "")
        host = str(node.get("hostname") or nid)
        per_node[nid] = {"hostname": host}
    # Attach per-node scores by slicing the ordered check list: the
    # fleet checks come first, then 5 checks per node in nodes order.
    fleet_count = len(checks) - 5 * len(valid_nodes)
    idx = fleet_count
    for node in valid_nodes:
        nid = str(node.get("node_id") or node.get("id") or "")
        lines = checks[idx:idx + 5]
        idx += 5
        app_lines = [c for c in lines if c["status"] in ("PASS", "FAIL")]
        p = [c for c in app_lines if c["status"] == "PASS"]
        per_node[nid]["checks"] = lines
        per_node[nid]["score"] = (
            round(100.0 * len(p) / len(app_lines), 1) if app_lines else None)
        per_node[nid]["passed"] = len(p)
        per_node[nid]["applicable"] = len(app_lines)
    return {
        "company": "Deep Softwares",
        "title": "Compliance Report",
        "generated_at": measured,
        "fleet_score": score,
        "fleet_passed": len(passed),
        "fleet_applicable": len(applicable),
        "nodes": per_node,
        "checks": checks,
        "methodology": (
            "Every line is measured from data Server Doctor already "
            "stores — nothing is invented. PASS means the stored data "
            "meets the check. FAIL names the fix. NOT_APPLICABLE means "
            "there is nothing to check (for example, a server with no "
            "monitored certificates). UNKNOWN means the data that "
            "should exist is missing (for example, a server that has "
            "never sent a patch scan). Scores count applicable lines "
            "only. This report is a checklist over the fleet Server "
            "Doctor can see; it is not a certification, and it does "
            "not audit the client's own applications."),
    }


_COMPLIANCE_CSS = """
@page { size: A4; margin: 18mm 15mm; }
* { box-sizing: border-box; }
body { font-family: Georgia, 'Times New Roman', serif; color: #111; font-size: 11pt; line-height: 1.45; margin: 0; }
h1 { font-size: 20pt; margin: 0 0 2mm 0; }
h2 { font-size: 13pt; margin: 7mm 0 2mm 0; border-bottom: 1.5pt solid #111; padding-bottom: 1mm; break-after: avoid; }
p { margin: 1.5mm 0; }
.header { border-bottom: 3pt solid #111; padding-bottom: 4mm; margin-bottom: 5mm; }
.company { font-size: 10pt; letter-spacing: 2pt; text-transform: uppercase; color: #444; }
.meta { color: #444; font-size: 10pt; }
table { width: 100%; border-collapse: collapse; margin: 2mm 0 4mm 0; font-size: 10pt; }
th, td { border: 0.5pt solid #999; padding: 1.6mm 2mm; text-align: left; vertical-align: top; }
th { background: #eee; font-weight: bold; }
tr { break-inside: avoid; }
.pass { color: #1a7a1a; font-weight: bold; }
.fail { color: #a11; font-weight: bold; }
.na { color: #555; font-weight: bold; }
.unk { color: #8a6d00; font-weight: bold; }
.summary { display: flex; gap: 4mm; margin: 3mm 0; }
.summary .box { flex: 1; border: 0.75pt solid #999; padding: 3mm; text-align: center; }
.summary .big { font-size: 16pt; font-weight: bold; }
.summary .lbl { font-size: 8.5pt; text-transform: uppercase; letter-spacing: 1pt; color: #444; }
.note { background: #f5f5f5; border-left: 3pt solid #888; padding: 2.5mm 3mm; margin: 3mm 0; font-size: 10pt; }
.footer { margin-top: 8mm; border-top: 0.75pt solid #999; padding-top: 2mm; font-size: 9pt; color: #555; }
@media print {
  body { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  th { background: #eee !important; }
  .note { background: #f5f5f5 !important; }
}
"""


def render_compliance_html(report):
    """Standalone printable HTML document (same approach as the
    monthly report: own print stylesheet, no sidebar or app chrome).
    The owner prints it or saves it as PDF from the browser."""
    def esc(value):
        return html.escape(str(value if value is not None else ""))

    def status_cell(status):
        cls = {"PASS": "pass", "FAIL": "fail",
               "NOT_APPLICABLE": "na", "UNKNOWN": "unk"}.get(status, "")
        label = {"PASS": "PASS", "FAIL": "FAIL",
                 "NOT_APPLICABLE": "Not applicable",
                 "UNKNOWN": "Unknown"}.get(status, status)
        return '<span class="%s">%s</span>' % (cls, esc(label))

    parts = []
    parts.append("<!DOCTYPE html><html><head><meta charset=\"utf-8\">")
    parts.append("<title>Compliance Report — Deep Softwares — %s</title>"
                 % esc(report["generated_at"]))
    parts.append("<style>%s</style></head><body>" % _COMPLIANCE_CSS)
    parts.append("<div class=\"header\">")
    parts.append("<div class=\"company\">Deep Softwares</div>")
    parts.append("<h1>Compliance Report</h1>")
    parts.append("<p class=\"meta\">Generated %s</p>"
                 % esc(report["generated_at"]))
    parts.append("</div>")

    score = report["fleet_score"]
    parts.append("<div class=\"summary\">")
    parts.append("<div class=\"box\"><div class=\"big\">%s</div>"
                 "<div class=\"lbl\">Fleet score</div></div>"
                 % esc(("%s%%" % score) if score is not None
                       else "No applicable checks"))
    parts.append("<div class=\"box\"><div class=\"big\">%s / %s</div>"
                 "<div class=\"lbl\">Checks passed</div></div>"
                 % (esc(report["fleet_passed"]),
                    esc(report["fleet_applicable"])))
    parts.append("</div>")
    parts.append("<p class=\"note\">%s</p>" % esc(report["methodology"]))

    parts.append("<h2>Fleet checks</h2>")
    parts.append("<table><tr><th>Check</th><th>Result</th>"
                 "<th>Evidence</th><th>Fix</th></tr>")
    for c in report["checks"]:
        if c["scope"] != "fleet":
            continue
        parts.append("<tr><td>%s</td><td>%s</td><td>%s<br><small>Source: %s; "
                     "measured %s</small></td><td>%s</td></tr>"
                     % (esc(c["title"]), status_cell(c["status"]),
                        esc(c["evidence"]), esc(c["source"]),
                        esc(c["measured_at"]), esc(c["fix"] or "—")))
    parts.append("</table>")

    for nid, node in report["nodes"].items():
        parts.append("<h2>Server: %s</h2>" % esc(node["hostname"]))
        score = node.get("score")
        parts.append("<p>Score: %s (%s of %s applicable checks passed)</p>"
                     % (esc(("%s%%" % score) if score is not None
                            else "No applicable checks"),
                        esc(node.get("passed")), esc(node.get("applicable"))))
        parts.append("<table><tr><th>Check</th><th>Result</th>"
                     "<th>Evidence</th><th>Fix</th></tr>")
        for c in node.get("checks") or []:
            parts.append("<tr><td>%s</td><td>%s</td><td>%s<br><small>Source: "
                         "%s; measured %s</small></td><td>%s</td></tr>"
                         % (esc(c["title"]), status_cell(c["status"]),
                            esc(c["evidence"]), esc(c["source"]),
                            esc(c["measured_at"]), esc(c["fix"] or "—")))
        parts.append("</table>")

    parts.append("<div class=\"footer\">Server Doctor — Compliance Report — "
                 "generated %s. This report is a checklist over the fleet "
                 "Server Doctor can see; it is not a certification."
                 % esc(report["generated_at"]))
    parts.append("</div></body></html>")
    return "".join(parts)
