"""Database backup module (Phase 5, blueprint section 10.9).

Part D of the research requires an embedded SQLite database with a
daily VERIFIED backup. Until now there was no backup at all — the
Settings page even had a fake Backup tab (removed in Phase 1, NB-F7).
This module is the real one:

- On-demand backup (POST /): the live database is copied with the
  SQLite online-backup API (a plain file copy of a WAL database can
  catch a half-written page), then the copy is verified before it is
  listed: ``PRAGMA integrity_check`` must return ``ok`` and the
  expected tables (users, license_vault, system_settings,
  resource_rules, maintenance_windows, node_state) must all be
  present. A copy that fails verification is deleted, never listed.
- Scheduled backup: POST /schedule stores ``{"enabled": true,
  "hour": 2}`` in setup_state. A daemon thread started from the app
  lifespan checks once an hour and creates a backup when the scheduled
  hour has arrived and no backup was made today. The schedule is a
  setting, not a promise about the process: if the backend is stopped
  at the scheduled hour, that day's backup is made at the next check
  after startup, and the record says so in its filename timestamp.
- Restore (POST /{id}/restore): the backup is NEVER copied blindly
  over the live file. It is first copied to a temp file, opened, and
  verified the same way as a new backup (integrity + expected tables
  + at least one user row, so a restore can never lock everyone out).
  Only then is it written into the live database with the SQLite
  backup API, and the pre-restore database is kept as a safety backup
  first (``pre-restore-<timestamp>.db`` in the same directory). A
  corrupt backup is refused with an honest error and the live database
  is untouched.
- List / download / delete: the UI lists every backup with its size,
  SHA-256 and verification state. Download re-checks the SHA-256
  before serving the file, so a tampered or truncated file is never
  handed out as a good backup.

What a backup contains — stated plainly in every response: the WHOLE
database file, including the licence vault and the users table. There
is no separate "licence backup" or "users backup" to forget; restoring
restores all of it. Retention is 7 backups: creating an 8th deletes
the oldest backup file and its record. The limit is stated in the
list response, never hidden.
"""

import datetime
import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import threading
import time

from fastapi import APIRouter, Depends
from fastapi.responses import FileResponse, JSONResponse

from app.core.auth import get_current_user, require_permission
from app.core import db as _dbmod

router = APIRouter(prefix="/api/v1/backup", tags=["Backups"])

RETENTION_LIMIT = 7
BACKUP_RETENTION_NOTE = (
    "Backups contain the whole database file, including the licence "
    "vault and the users table. The newest %d backups are kept; "
    "creating a new one deletes the oldest." % RETENTION_LIMIT)
REQUIRED_TABLES = ("users", "license_vault", "system_settings",
                   "resource_rules", "maintenance_windows", "node_state")


def _db_path():
    # Resolved lazily (like the Phase 2 JWT secret file): test harnesses
    # patch app.core.db.DB_PATH before import, so the path must be read
    # at call time, never at module import.
    return _dbmod.DB_PATH


def _backup_dir():
    path = os.path.join(os.path.dirname(_db_path()), "backups")
    os.makedirs(path, exist_ok=True)
    return path


def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_backup_file(path):
    """Verify a backup file. Returns (ok, error).

    The file must open as SQLite, ``PRAGMA integrity_check`` must
    return ``ok``, every expected table must exist, and the users table
    must hold at least one row (a restore with zero users would lock
    every operator out, so such a file is not a usable backup).
    """
    if not os.path.exists(path):
        return False, "Backup file does not exist."
    try:
        conn = sqlite3.connect("file:%s?mode=ro" % path, uri=True, timeout=10)
        try:
            row = conn.execute("PRAGMA integrity_check").fetchone()
            if not row or str(row[0]).lower() != "ok":
                return False, "Integrity check failed: %s" % (row[0] if row else "no result")
            tables = {r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'")}
            missing = [t for t in REQUIRED_TABLES if t not in tables]
            if missing:
                return False, "Backup is missing tables: %s" % ", ".join(missing)
            users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            if int(users or 0) < 1:
                return False, "Backup has no users. Restoring it would lock everyone out."
        finally:
            conn.close()
    except sqlite3.Error as e:
        return False, "Backup file is not a readable database: %s" % e
    return True, ""


def _record_backup(filename, size_bytes, sha256, created_by, verified=True):
    conn = _dbmod.get_safe_conn()
    cur = conn.execute(
        "INSERT INTO backup_records"
        " (filename, size_bytes, sha256, created_by, verified, includes)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        (filename, size_bytes, sha256, created_by, 1 if verified else 0,
         "whole database file (licence vault + users included)"))
    record_id = cur.lastrowid
    conn.commit()
    conn.close()
    return record_id


def _enforce_retention():
    """Delete backups beyond RETENTION_LIMIT, oldest first."""
    conn = _dbmod.get_safe_conn()
    rows = conn.execute(
        "SELECT id, filename FROM backup_records ORDER BY created_at DESC"
    ).fetchall()
    conn.close()
    removed = []
    for row in rows[RETENTION_LIMIT:]:
        path = os.path.join(_backup_dir(), row[1])
        try:
            os.remove(path)
        except OSError:
            pass
        conn = _dbmod.get_safe_conn()
        conn.execute("DELETE FROM backup_records WHERE id = ?", (row[0],))
        conn.commit()
        conn.close()
        removed.append(row[1])
    return removed


def create_backup(created_by="admin"):
    """Create one verified backup. Returns (record_dict, error)."""
    source = _db_path()
    if not os.path.exists(source):
        return None, "Live database file does not exist at %s." % source
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    filename = "sd-backup-%s.db" % stamp
    dest = os.path.join(_backup_dir(), filename)
    try:
        src_conn = sqlite3.connect("file:%s?mode=ro" % source, uri=True, timeout=20)
        dst_conn = sqlite3.connect(dest, timeout=20)
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()
    except sqlite3.Error as e:
        try:
            os.remove(dest)
        except OSError:
            pass
        return None, "Backup copy failed: %s" % e
    ok, err = verify_backup_file(dest)
    if not ok:
        try:
            os.remove(dest)
        except OSError:
            pass
        return None, "Backup failed verification and was discarded: %s" % err
    size = os.path.getsize(dest)
    sha = _sha256_file(dest)
    record_id = _record_backup(filename, size, sha, created_by, verified=True)
    removed = _enforce_retention()
    return {
        "id": record_id, "filename": filename, "size_bytes": size,
        "sha256": sha, "created_at": stamp, "created_by": created_by,
        "verified": 1, "includes": "whole database file (licence vault + users included)",
        "retention_removed": removed,
    }, None


def _list_records():
    conn = _dbmod.get_safe_conn()
    rows = conn.execute(
        "SELECT id, filename, size_bytes, sha256, created_at, created_by,"
        " verified, includes FROM backup_records ORDER BY created_at DESC"
    ).fetchall()
    conn.close()
    out = []
    for r in rows:
        out.append({
            "id": r[0], "filename": r[1], "size_bytes": r[2],
            "sha256": r[3], "created_at": r[4], "created_by": r[5],
            "verified": r[6], "includes": r[7],
            "file_exists": os.path.exists(os.path.join(_backup_dir(), r[1])),
        })
    return out


def _schedule_state():
    try:
        conn = _dbmod.get_safe_conn()
        row = conn.execute(
            "SELECT value FROM setup_state WHERE key = 'backup_schedule'"
        ).fetchone()
        conn.close()
        if row and row[0]:
            state = json.loads(row[0])
            if isinstance(state, dict):
                return {"enabled": bool(state.get("enabled", False)),
                        "hour": int(state.get("hour", 2))}
    except Exception:
        pass
    return {"enabled": False, "hour": 2}


def _set_schedule_state(state):
    conn = _dbmod.get_safe_conn()
    conn.execute(
        "INSERT INTO setup_state (key, value, updated_at)"
        " VALUES ('backup_schedule', ?, datetime('now', 'localtime'))"
        " ON CONFLICT(key) DO UPDATE SET value = excluded.value,"
        " updated_at = datetime('now', 'localtime')",
        (json.dumps(state),))
    conn.commit()
    conn.close()


def _scheduled_backup_due(now=None):
    """True when the schedule says a backup is due right now."""
    state = _schedule_state()
    if not state["enabled"]:
        return False
    now = now or datetime.datetime.now()
    if now.hour < state["hour"]:
        return False
    today = now.strftime("%Y-%m-%d")
    records = _list_records()
    # created_at is the database timestamp "YYYY-MM-DD HH:MM:SS".
    for record in records:
        if str(record["created_at"]).startswith(today):
            return False
    return True


def _scheduler_loop():
    """Hourly check for the scheduled backup (daemon thread)."""
    while True:
        try:
            if _scheduled_backup_due():
                create_backup(created_by="scheduled")
        except Exception as e:
            print("[backup-scheduler] scheduled backup failed: %s" % e,
                  flush=True)
        time.sleep(3600)


_SCHEDULER_STARTED = False


def ensure_backup_scheduler():
    """Start the hourly scheduled-backup thread (once per process)."""
    global _SCHEDULER_STARTED
    if _SCHEDULER_STARTED:
        return
    _SCHEDULER_STARTED = True
    threading.Thread(target=_scheduler_loop, daemon=True,
                     name="backup-scheduler").start()


@router.get("")
async def list_backups(_auth=Depends(require_permission("settings"))):
    """List backups with retention stated plainly."""
    return {"status": "success", "backups": _list_records(),
            "retention_limit": RETENTION_LIMIT,
            "retention_note": BACKUP_RETENTION_NOTE,
            "schedule": _schedule_state()}


@router.post("")
async def create_backup_endpoint(
        current_user: dict = Depends(get_current_user),
        _auth=Depends(require_permission("settings"))):
    """Create an on-demand backup (verified before it is listed)."""
    actor = str(current_user.get("username") or "admin")
    record, err = create_backup(created_by=actor)
    if err:
        return JSONResponse(status_code=500, content={
            "status": "error", "message": err})
    return {"status": "success", "backup": record,
            "retention_note": BACKUP_RETENTION_NOTE}


@router.post("/schedule")
async def set_schedule(payload: dict,
                       current_user: dict = Depends(get_current_user),
                       _auth=Depends(require_permission("settings"))):
    """Enable/disable the daily scheduled backup and set its hour."""
    enabled = payload.get("enabled")
    if not isinstance(enabled, bool):
        return JSONResponse(status_code=400, content={
            "status": "error",
            "message": "enabled must be true or false."})
    try:
        hour = int(payload.get("hour", 2))
    except (TypeError, ValueError):
        return JSONResponse(status_code=400, content={
            "status": "error", "message": "hour must be a whole number."})
    if not 0 <= hour <= 23:
        return JSONResponse(status_code=400, content={
            "status": "error", "message": "hour must be between 0 and 23."})
    state = {"enabled": enabled, "hour": hour}
    _set_schedule_state(state)
    ensure_backup_scheduler()
    return {"status": "success", "schedule": state,
            "message": ("Daily backup scheduled at %02d:00 local time. The "
                        "backup runs when the backend is up at that hour; "
                        "if the backend is stopped then, it runs at the "
                        "next hourly check after startup."
                        % hour) if enabled else
                       "Scheduled backup disabled. On-demand backups still work."}


@router.get("/{backup_id}/download")
async def download_backup(backup_id: int,
                          _auth=Depends(require_permission("settings"))):
    """Download a backup. The SHA-256 is re-checked before serving."""
    conn = _dbmod.get_safe_conn()
    row = conn.execute(
        "SELECT filename, sha256 FROM backup_records WHERE id = ?",
        (backup_id,)).fetchone()
    conn.close()
    if not row:
        return JSONResponse(status_code=404, content={
            "status": "error", "message": "No backup with id %s." % backup_id})
    path = os.path.join(_backup_dir(), row[0])
    if not os.path.exists(path):
        return JSONResponse(status_code=410, content={
            "status": "error",
            "message": "Backup file %s is missing from disk. The record is "
                       "kept so the loss is visible." % row[0]})
    if _sha256_file(path) != row[1]:
        return JSONResponse(status_code=410, content={
            "status": "error",
            "message": "Backup file %s no longer matches its recorded "
                       "checksum. It is not served." % row[0]})
    return FileResponse(path, filename=row[0],
                        media_type="application/octet-stream")


@router.delete("/{backup_id}")
async def delete_backup(backup_id: int,
                        current_user: dict = Depends(get_current_user),
                        _auth=Depends(require_permission("settings"))):
    """Delete a backup file and its record."""
    conn = _dbmod.get_safe_conn()
    row = conn.execute(
        "SELECT filename FROM backup_records WHERE id = ?",
        (backup_id,)).fetchone()
    if not row:
        conn.close()
        return JSONResponse(status_code=404, content={
            "status": "error", "message": "No backup with id %s." % backup_id})
    conn.execute("DELETE FROM backup_records WHERE id = ?", (backup_id,))
    conn.commit()
    conn.close()
    try:
        os.remove(os.path.join(_backup_dir(), row[0]))
    except OSError:
        pass
    return {"status": "success", "deleted": backup_id}


@router.post("/{backup_id}/restore")
async def restore_backup(backup_id: int,
                         current_user: dict = Depends(get_current_user),
                         _auth=Depends(require_permission("settings"))):
    """Restore a backup — verified first, safety copy kept, never blind.

    Steps: (1) the backup file is copied to a temp file and verified
    (integrity + expected tables + at least one user); a corrupt backup
    is refused and the live database is untouched. (2) The live
    database is copied to ``pre-restore-<timestamp>.db`` in the backup
    directory, so a bad restore can be undone. (3) The verified backup
    is written into the live database with the SQLite backup API.
    (4) The live database is verified again after the write.
    """
    actor = str(current_user.get("username") or "admin")
    conn = _dbmod.get_safe_conn()
    row = conn.execute(
        "SELECT filename, sha256 FROM backup_records WHERE id = ?",
        (backup_id,)).fetchone()
    conn.close()
    if not row:
        return JSONResponse(status_code=404, content={
            "status": "error", "message": "No backup with id %s." % backup_id})
    path = os.path.join(_backup_dir(), row[0])
    if not os.path.exists(path):
        return JSONResponse(status_code=410, content={
            "status": "error", "message": "Backup file %s is missing from disk." % row[0]})
    if _sha256_file(path) != row[1]:
        return JSONResponse(status_code=410, content={
            "status": "error",
            "message": "Backup file %s no longer matches its recorded "
                       "checksum. Restore refused." % row[0]})
    tmpdir = tempfile.mkdtemp(prefix="sd-restore-")
    tmp_path = os.path.join(tmpdir, "verify.db")
    try:
        shutil.copyfile(path, tmp_path)
        ok, err = verify_backup_file(tmp_path)
        if not ok:
            return JSONResponse(status_code=400, content={
                "status": "error",
                "message": "Backup failed verification and was NOT restored: %s" % err})
        live = _db_path()
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        safety = os.path.join(_backup_dir(), "pre-restore-%s.db" % stamp)
        src_conn = sqlite3.connect("file:%s?mode=ro" % live, uri=True, timeout=20)
        safety_conn = sqlite3.connect(safety, timeout=20)
        try:
            src_conn.backup(safety_conn)
        finally:
            safety_conn.close()
            src_conn.close()
        src_conn = sqlite3.connect("file:%s?mode=ro" % tmp_path, uri=True, timeout=20)
        dst_conn = sqlite3.connect(live, timeout=20)
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()
        ok, err = verify_backup_file(live)
        if not ok:
            return JSONResponse(status_code=500, content={
                "status": "error",
                "message": "Restore wrote the database but the live file "
                           "failed verification afterwards: %s. The "
                           "pre-restore copy is %s." % (err, safety)})
        return {"status": "success",
                "message": "Backup %s restored and verified. The database "
                           "before this restore is kept as %s."
                           % (row[0], os.path.basename(safety)),
                "safety_backup": os.path.basename(safety)}
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
