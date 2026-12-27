"""Backup Manager Level 1 — monitoring + 3-2-1-1-0 scorecard
(Roadmap Phase 5 L1, roadmap section 7 Level 1).

Level 1 WATCHES backups that already run on client nodes; it does not
run them. An administrator defines a backup job per node (name, type,
expected schedule / RPO target, and how the agent observes it: a
target directory or file checked for freshness and size, and/or a
status or log file to parse). The agent reports what it observes in
the heartbeat it already sends; the Master computes last-good age,
size anomalies and fail history, fires an RPO-breach alert through
the existing Phase 4 alert engine, and renders a 3-2-1-1-0 scorecard
per node.

Honesty rule (roadmap section 7, and the standing rule of this
product): every scorecard line is labelled as OBSERVED or DECLARED.
A declared copy count, a declared media type or a declared
offline/immutable copy is the administrator's word, not a
measurement. Nothing declared is ever presented as a verified fact.
The one line no agent observation can prove in Level 1 — offline /
immutable — is reported as "declared" only, never "verified".

Size-anomaly rule (documented constants below, so an operator can
reason about them without reading code): the current size is compared
with the median of the previous good samples (up to 10, at least 3
required before any anomaly can fire, so a new job never alerts on
its own first runs). A size of zero, a shrink below half the median,
or a growth above twice the median is an anomaly. An anomaly is
recorded as an incident and shown on the job; it does not queue a
separate alert — the RPO breach is the alert, and an anomaly on a
job that keeps producing fresh backups must not spam the owner.

RPO breach: a job whose last good backup is older than its RPO
target is in breach. One incident + one alert per transition into
breach, one incident + one recovery alert per transition out of it
(the same transition discipline as the Telephony Pack check states).
A job that has never reported a good backup is "no data", never a
breach: until the first agent report there is nothing to measure,
and a silent agent is already covered by the STALE / UNKNOWN node
alerts. A breach alert is muted-but-recorded inside an active
maintenance window, like every other alert, because it goes through
``queue_alert``.

Load: backup checks run ONLY on nodes with jobs configured, batched
into the existing 15-second heartbeat, and the agent caches each
check for 60 seconds (the same pattern as the Telephony Pack).
A node with no jobs sends nothing extra and the Master does no extra
work for it. Agent cost on a configured node is a bounded directory
scan (depth 3, at most 5000 entries) once a minute, plus a tail read
of at most 200 lines of a status file.

NOT in this round (roadmap section 7 Level 2, section 12 scope
guard): orchestration (wrapping restic / borg / native dumps / VSS),
central policy, immutability enforcement, scheduled restore tests
and the restore wizard. The restore wizard / restore test belongs
to Level 2 and is deliberately not built here.
"""

import datetime
import hashlib
import json
import re
import sqlite3
import statistics

# ---------------------------------------------------------------------------
# Documented constants
# ---------------------------------------------------------------------------

# Size anomaly: current size vs the median of previous good samples.
SIZE_ANOMALY_MIN_BASELINE = 3    # samples needed before an anomaly can fire
SIZE_ANOMALY_BASELINE_WINDOW = 10  # previous good samples considered
SIZE_ANOMALY_SHRINK_BELOW = 0.5  # below half the median -> "shrink"
SIZE_ANOMALY_GROWTH_ABOVE = 2.0  # above twice the median -> "growth"

# Sample retention: samples older than this are pruned when a new
# sample lands, so the table cannot grow without bound on a 100-node
# fleet. 30 days matches the product's metric retention.
SAMPLE_RETENTION_DAYS = 30
SAMPLES_PER_JOB_CAP = 500

# Incident types written to incident_logs (see app/core/db.save_incident).
INCIDENT_RPO_BREACH = "BACKUP_RPO_BREACH"
INCIDENT_RPO_RECOVERED = "BACKUP_RPO_RECOVERED"
INCIDENT_SIZE_ANOMALY = "BACKUP_SIZE_ANOMALY"

# RPO target bounds (hours): 1 hour to 30 days. A target outside this
# range is a configuration mistake, refused at the API.
RPO_HOURS_MIN = 1
RPO_HOURS_MAX = 720

# Observation modes the agent understands.
OBSERVATION_MODES = ("newest_file", "status_file")

# Job types: the five built-in templates plus a free-form custom job.
JOB_TYPES = (
    "mysql_mariadb_dump", "recordings_volume", "asterisk_dialer_configs",
    "windows_folder", "generic_folder", "custom",
)

# ---------------------------------------------------------------------------
# Job templates (roadmap section 7, telephony specifics included).
# A template pre-fills the job definition; the administrator still
# confirms the path and the schedule before the job is created.
# ---------------------------------------------------------------------------

JOB_TEMPLATES = (
    {
        "id": "mysql_mariadb_dump",
        "name": "MySQL / MariaDB dump",
        "description": "A database dump job (mysqldump / mariadb-dump) that writes a .sql or .sql.gz file into a directory. The agent watches the dump directory for the newest file.",
        "type": "mysql_mariadb_dump",
        "observation_mode": "newest_file",
        "suggested_target": "/var/backups/mysql",
        "suggested_status_file": "",
        "rpo_hours": 24,
        "media": "disk",
        "offsite": 0,
        "notes": "Point at the directory that holds the dump files, not at a single dump file. A consistent dump needs the database to be dumped with a single transaction; this monitor only checks that a fresh dump file exists, it does not verify the dump contents.",
    },
    {
        "id": "recordings_volume",
        "name": "Recordings volume",
        "description": "Call recordings (Asterisk monitor / voicemail) that grow every day. The agent watches the recordings directory for fresh files and reports its size.",
        "type": "recordings_volume",
        "observation_mode": "newest_file",
        "suggested_target": "/var/spool/asterisk/monitor",
        "suggested_status_file": "",
        "rpo_hours": 24,
        "media": "disk",
        "offsite": 0,
        "notes": "Recordings are large and retention is separate from other backups. A sudden size drop usually means a retention job deleted more than expected; a sudden growth usually means recordings stopped being archived.",
    },
    {
        "id": "asterisk_dialer_configs",
        "name": "/etc/asterisk + dialer configs",
        "description": "Asterisk configuration and dialer configuration files. They change rarely, so the RPO target is a week.",
        "type": "asterisk_dialer_configs",
        "observation_mode": "newest_file",
        "suggested_target": "/etc/asterisk",
        "suggested_status_file": "",
        "rpo_hours": 168,
        "media": "disk",
        "offsite": 0,
        "notes": "Configs change rarely; a week between good backups is the default target. Include the dialer configuration directory in the same job only if it lives under the same path, otherwise create a second job for it.",
    },
    {
        "id": "windows_folder",
        "name": "Windows folder backup",
        "description": "A Windows backup job (Windows Server Backup, a scheduled copy, or a third-party tool) that writes into a folder. The agent watches the folder for the newest file.",
        "type": "windows_folder",
        "observation_mode": "newest_file",
        "suggested_target": "C:\\Backups",
        "suggested_status_file": "",
        "rpo_hours": 24,
        "media": "disk",
        "offsite": 0,
        "notes": "Point at the folder the backup job writes into. The Windows agent checks the folder once a minute; a very large folder is scanned to a bounded depth, so the newest file is found without walking the whole tree.",
    },
    {
        "id": "generic_folder",
        "name": "Generic folder / file backup",
        "description": "Any other backup that leaves a file or a directory behind: a scheduled copy, an rsync target, or an application export.",
        "type": "generic_folder",
        "observation_mode": "newest_file",
        "suggested_target": "",
        "suggested_status_file": "",
        "rpo_hours": 24,
        "media": "",
        "offsite": 0,
        "notes": "Set the target path and the media type (disk, NAS, cloud, tape) when creating the job. If the backup writes a status or log file instead, use the status-file observation mode.",
    },
)


def list_templates():
    """The built-in job templates (data, no secrets, no side effects)."""
    return [dict(t) for t in JOB_TEMPLATES]


def get_template(template_id):
    for template in JOB_TEMPLATES:
        if template["id"] == template_id:
            return dict(template)
    return None


# ---------------------------------------------------------------------------
# Validation (shared by create and update; one rule, one place)
# ---------------------------------------------------------------------------

# A target path must be absolute: a Unix path, a Windows drive path,
# or a UNC path. A relative path depends on the agent's working
# directory, which the operator cannot see — refused.
_ABSOLUTE_PATH = re.compile(r"^(/(?:[^/\x00]+/)*[^/\x00]*|[A-Za-z]:[\\/][^\\x00]*|\\\\[^\\]+\\[^\\]+.*)$")


def _clean_str(value, limit=200):
    if value is None:
        return ""
    text = str(value).strip()
    return text[:limit]


def validate_job(payload, partial=False):
    """Validate a job definition. Returns (clean, error).

    Exactly one of the two is set, so a caller cannot use a
    half-validated payload (the same convention as
    app/core/validation.py). ``partial`` is for updates: only the
    fields present are validated, the rest keep their stored values.
    """
    if not isinstance(payload, dict):
        return None, "Job definition must be an object."
    clean = {}
    error = None

    def _fail(message):
        return None, message

    if not partial or "name" in payload:
        name = _clean_str(payload.get("name"), 120)
        if not name:
            return _fail("Job name is required.")
        clean["name"] = name
    if not partial or "node_id" in payload:
        node_id = _clean_str(payload.get("node_id"), 120)
        if not node_id:
            return _fail("A node is required.")
        clean["node_id"] = node_id
    if not partial or "type" in payload:
        job_type = _clean_str(payload.get("type"), 40)
        if job_type not in JOB_TYPES:
            return _fail("Job type must be one of: %s." % ", ".join(JOB_TYPES))
        clean["type"] = job_type
    if not partial or "observation_mode" in payload:
        mode = _clean_str(payload.get("observation_mode"), 20)
        if mode not in OBSERVATION_MODES:
            return _fail("Observation mode must be newest_file or status_file.")
        clean["observation_mode"] = mode
    if not partial or "target_path" in payload:
        target = _clean_str(payload.get("target_path"), 500)
        if not target:
            return _fail("Target path is required.")
        if "\x00" in target or ".." in target.replace("\\", "/").split("/"):
            return _fail("Target path must not contain '..' or null bytes.")
        if not _ABSOLUTE_PATH.match(target):
            return _fail("Target path must be an absolute path (for example /var/backups/mysql or C:\\Backups).")
        if target in ("/", "\\", "C:\\", "C:/"):
            return _fail("Target path must not be the filesystem root.")
        clean["target_path"] = target
    if "status_file_path" in payload or not partial:
        status_file = _clean_str(payload.get("status_file_path") or "", 500)
        if status_file:
            if "\x00" in status_file or ".." in status_file.replace("\\", "/").split("/"):
                return _fail("Status file path must not contain '..' or null bytes.")
            if not _ABSOLUTE_PATH.match(status_file):
                return _fail("Status file path must be an absolute path.")
        clean["status_file_path"] = status_file
    if "success_marker" in payload or "failure_marker" in payload or not partial:
        clean["success_marker"] = _clean_str(payload.get("success_marker") or "", 200)
        clean["failure_marker"] = _clean_str(payload.get("failure_marker") or "", 200)
    if not partial or "rpo_hours" in payload:
        try:
            rpo = float(payload.get("rpo_hours"))
        except (TypeError, ValueError):
            return _fail("RPO target must be a number of hours.")
        if not (RPO_HOURS_MIN <= rpo <= RPO_HOURS_MAX):
            return _fail("RPO target must be between %d and %d hours." % (RPO_HOURS_MIN, RPO_HOURS_MAX))
        clean["rpo_hours"] = rpo
    if "offsite" in payload or not partial:
        clean["offsite"] = 1 if payload.get("offsite") in (1, True, "1", "true", "True") else 0
    if "media" in payload or not partial:
        clean["media"] = _clean_str(payload.get("media") or "", 80)
    if "notes" in payload or not partial:
        clean["notes"] = _clean_str(payload.get("notes") or "", 500)
    if "active" in payload:
        clean["active"] = 1 if payload.get("active") in (1, True, "1", "true", "True") else 0
    # A status-file job without a status file has nothing to parse.
    mode = clean.get("observation_mode") or (payload.get("observation_mode") if partial else None)
    status_file = clean.get("status_file_path")
    if partial and mode is None:
        mode = None  # resolved by the caller against the stored row
    if mode == "status_file" and not status_file and not partial:
        return _fail("A status-file job needs a status file path.")
    return clean, None


def validate_declaration(payload):
    """Validate a per-node scorecard declaration. Returns (clean, error)."""
    if not isinstance(payload, dict):
        return None, "Declaration must be an object."
    try:
        copies = int(payload.get("copies_declared", 0))
    except (TypeError, ValueError):
        return None, "Declared copy count must be a whole number."
    if not (0 <= copies <= 20):
        return None, "Declared copy count must be between 0 and 20."
    offline = payload.get("offline_immutable")
    offline_flag = 1 if offline in (1, True, "1", "true", "True") else 0
    method = _clean_str(payload.get("offline_method") or "", 200)
    if offline_flag and not method:
        return None, "An offline / immutable copy needs a method (for example: object lock on the backup bucket, or a weekly offline disk)."
    return {"copies_declared": copies, "offline_immutable": offline_flag,
            "offline_method": method}, None


# ---------------------------------------------------------------------------
# Pure evaluation helpers (unit-testable without a database)
# ---------------------------------------------------------------------------

def size_anomaly(current_size, prior_sizes):
    """Size anomaly of the current sample vs previous good samples.

    prior_sizes: sizes of previous GOOD samples, newest first.
    Returns "" (no anomaly) or one of "empty", "shrink", "growth".
    Fewer than SIZE_ANOMALY_MIN_BASELINE prior samples means no
    baseline exists yet, so no anomaly can fire — a new job never
    alerts on its own first runs.
    """
    try:
        current = int(current_size) if current_size is not None else None
    except (TypeError, ValueError):
        return ""
    if current is None:
        return ""
    baseline_values = []
    for size in (prior_sizes or [])[:SIZE_ANOMALY_BASELINE_WINDOW]:
        try:
            value = int(size)
        except (TypeError, ValueError):
            continue
        if value > 0:
            baseline_values.append(value)
    if len(baseline_values) < SIZE_ANOMALY_MIN_BASELINE:
        return ""
    median = statistics.median(baseline_values)
    if median <= 0:
        return ""
    if current == 0:
        return "empty"
    if current < SIZE_ANOMALY_SHRINK_BELOW * median:
        return "shrink"
    if current > SIZE_ANOMALY_GROWTH_ABOVE * median:
        return "growth"
    return ""


def describe_anomaly(anomaly):
    return {
        "empty": "The latest backup is empty (0 bytes) while previous backups had content.",
        "shrink": "The latest backup is less than half the size of recent backups.",
        "growth": "The latest backup is more than twice the size of recent backups.",
    }.get(anomaly or "", "")


def evaluate_rpo(rpo_hours, last_good_at, now=None):
    """RPO state of one job from its last good backup.

    Returns (status, age_hours): status is "ok", "breach" or
    "no_data" (no good backup ever observed — not a breach, see the
    module docstring), age_hours is None when there is no good backup.
    """
    now = now or datetime.datetime.now()
    if last_good_at is None:
        return "no_data", None
    if isinstance(last_good_at, str):
        try:
            last_good = datetime.datetime.fromisoformat(last_good_at)
        except ValueError:
            return "no_data", None
    else:
        last_good = last_good_at
    age_hours = (now - last_good).total_seconds() / 3600.0
    if age_hours < 0:
        age_hours = 0.0
    if age_hours > float(rpo_hours):
        return "breach", age_hours
    return "ok", age_hours


def compute_scorecard(jobs, declaration=None):
    """3-2-1-1-0 scorecard for one node.

    jobs: per-job status dicts with keys job_id, name, target_path,
    media, offsite, status ("ok" / "breach" / "no_data" / "fail"),
    size_anomaly ("" or a value), fail_24h (bool).
    declaration: {"copies_declared": int, "offline_immutable": int,
    "offline_method": str} or None.

    Every line carries ``source`` ("observed" or "declared") and
    ``detail`` in plain language. A line is "met" only on the stated
    evidence; "partial" means some evidence exists but the rule is
    not fully met; "not_met" means no evidence. The offline /
    immutable line can only ever be "declared" — Level 1 cannot
    observe immutability from the agent, and the scorecard says so.
    """
    declaration = declaration or {}
    copies_declared = int(declaration.get("copies_declared") or 0)
    offline_flag = bool(declaration.get("offline_immutable"))
    offline_method = str(declaration.get("offline_method") or "")

    fresh = [j for j in (jobs or []) if j.get("status") == "ok"]
    fresh_targets = {str(j.get("target_path") or "").lower() for j in fresh}
    fresh_targets.discard("")
    fresh_media = {str(j.get("media") or "").strip().lower() for j in fresh}
    fresh_media.discard("")
    offsite_fresh = [j for j in fresh if j.get("offsite")]
    any_breach = any(j.get("status") == "breach" for j in (jobs or []))
    any_fail = any(j.get("status") == "fail" for j in (jobs or []))
    any_fail_24h = any(j.get("fail_24h") for j in (jobs or []))
    any_anomaly = any(j.get("size_anomaly") for j in (jobs or []))

    lines = []

    # 1 — 3 copies. Each fresh job at a distinct target counts as one
    # observed copy. A declared total above the observed count is the
    # administrator's word, shown but never counted as observed.
    observed_copies = len(fresh_targets) if fresh_targets else len(fresh)
    if observed_copies >= 3:
        state, detail = "met", "%d fresh backups at distinct locations observed." % observed_copies
    elif observed_copies > 0:
        state = "partial"
        detail = ("%d fresh backup(s) observed at distinct locations; "
                  "3 copies needed. Administrator declares %d copies in total."
                  % (observed_copies, copies_declared))
    else:
        state = "not_met"
        detail = ("No fresh backup observed. Administrator declares %d copies in total."
                  % copies_declared)
    lines.append({"rule": "3 copies", "state": state, "source": "observed",
                  "observed_copies": observed_copies,
                  "declared_copies": copies_declared, "detail": detail,
                  "observed": True})

    # 2 — 2 different media. The media label per job is declared by
    # the administrator; what is observed is that a fresh backup
    # exists on a job carrying that label.
    if len(fresh_media) >= 2:
        state, detail = "met", "Fresh backups observed on %d different media types (%s)." % (
            len(fresh_media), ", ".join(sorted(fresh_media)))
    elif len(fresh_media) == 1:
        state, detail = "partial", "Fresh backups observed on only one media type (%s); 2 needed." % sorted(fresh_media)[0]
    else:
        state, detail = "not_met", "No fresh backup observed on any declared media type."
    lines.append({"rule": "2 different media", "state": state,
                  "source": "declared media, observed freshness",
                  "observed_media": sorted(fresh_media), "detail": detail,
                  "observed": True})

    # 3 — 1 offsite. The offsite flag per job is declared; observed
    # is a fresh backup on a job carrying it.
    if offsite_fresh:
        state, detail = "met", "Fresh backup observed on an offsite job (%s)." % offsite_fresh[0].get("name", "")
    elif any(j.get("offsite") for j in (jobs or [])):
        state, detail = "partial", "An offsite job exists but its last good backup is not fresh."
    else:
        state, detail = "not_met", "No job is marked as offsite."
    lines.append({"rule": "1 offsite", "state": state,
                  "source": "declared location, observed freshness",
                  "detail": detail, "observed": True})

    # 4 — 1 offline / immutable. Declared only in Level 1: Level 1
    # has no way to observe immutability or offline state from the
    # agent. Level 2 upgrades the line when the agent recorded an
    # engine-enforced append-only repository (borg init
    # --append-only): then the source is "enforced by engine",
    # not the administrator's word. Restic local repositories
    # cannot enforce append-only in restic 0.16.4, so they stay
    # declared — the flag is the request, the recorded enforcement
    # is the truth.
    any_append_only_enforced = any(j.get("append_only_enforced") for j in (jobs or []))
    if any_append_only_enforced:
        state, detail = "met", "Enforced by the backup engine: an append-only repository (borg) recorded by the agent on a completed run."
    elif offline_flag:
        state, detail = "met", "Declared by the administrator: %s. Not verified by observation in Level 1." % (offline_method or "offline / immutable copy")
    else:
        state, detail = "not_met", "No offline / immutable copy declared. Level 1 cannot verify this from the agent; declare it when it exists."
    lines.append({"rule": "1 offline / immutable", "state": state,
                  "source": ("enforced by engine" if any_append_only_enforced else "declared"),
                  "offline_method": offline_method,
                  "detail": detail,
                  "observed": bool(any_append_only_enforced)})

    # 5 — 0 errors. Observed: no job in breach, no failed report in
    # the last 24 hours, no current size anomaly, and (Level 2) no
    # failed backup run and no failed restore test in the last 24
    # hours — a backup that cannot be restored is an error,
    # whatever the job status says. When no job has ever reported
    # at all, there is nothing to verify — the line is not met (a
    # silent job is not a healthy job). Callers that do not carry
    # last_observed_at (synthetic status dicts) are treated as
    # observed, so the rule only applies where the data exists.
    if not jobs:
        state, detail = "not_met", "No backup jobs configured for this node, so there is nothing to verify."
    elif any("last_observed_at" in j for j in (jobs or [])) and not any(j.get("last_observed_at") for j in (jobs or [])):
        state, detail = "not_met", "No backup observation received from this node yet, so there is nothing to verify."
    elif any_breach or any_fail or any_fail_24h or any_anomaly or any(j.get("l2_failed_24h") for j in (jobs or [])):
        reasons = []
        if any_breach:
            reasons.append("a job is past its RPO target")
        if any_fail or any_fail_24h:
            reasons.append("a backup reported a failure in the last 24 hours")
        if any_anomaly:
            reasons.append("a size anomaly is present")
        l2_reasons = [str(j.get("l2_failure_reason") or "a Level 2 backup run or restore test failed")
                      for j in (jobs or []) if j.get("l2_failed_24h")]
        if l2_reasons:
            reasons.append(l2_reasons[0])
        state, detail = "not_met", "Errors observed: %s." % "; ".join(reasons)
    else:
        state, detail = "met", "No job in breach, no failure in the last 24 hours, no size anomaly."
    lines.append({"rule": "0 errors", "state": state, "source": "observed",
                  "detail": detail, "observed": True})

    met = sum(1 for line in lines if line["state"] == "met")
    observed_met = sum(1 for line in lines
                       if line["state"] == "met" and line.get("observed"))
    declared_met = sum(1 for line in lines
                       if line["state"] == "met" and not line.get("observed"))
    return {
        "score": met,
        "score_text": "%d of 5" % met,
        "observed_met": observed_met,
        "declared_met": declared_met,
        "lines": lines,
        "jobs_configured": len(jobs or []),
        "jobs_fresh": len(fresh),
        "honesty_note": ("Lines marked observed are measured from agent reports. "
                         "Lines marked declared are the administrator's word and "
                         "are not verified by observation in Level 1. "
                         "Level 2: the offline / immutable line reads "
                         "enforced by engine only when the agent recorded an "
                         "append-only repository on a completed run; a failed "
                         "backup run or restore test in the last 24 hours "
                         "counts against the 0 errors line."),
    }


# ---------------------------------------------------------------------------
# Storage (tables live in app/core/db.init_db; ensure_* is the safety
# net for databases created before this phase, mirroring the
# Telephony Pack pattern)
# ---------------------------------------------------------------------------

CREATE_BACKUP_JOBS_SQL = """
CREATE TABLE IF NOT EXISTS backup_jobs
(id INTEGER PRIMARY KEY AUTOINCREMENT,
 node_id TEXT NOT NULL, name TEXT NOT NULL, type TEXT NOT NULL DEFAULT 'generic_folder',
 observation_mode TEXT NOT NULL DEFAULT 'newest_file',
 target_path TEXT NOT NULL, status_file_path TEXT DEFAULT '',
 success_marker TEXT DEFAULT '', failure_marker TEXT DEFAULT '',
 rpo_hours REAL NOT NULL DEFAULT 24, offsite INTEGER NOT NULL DEFAULT 0,
 media TEXT DEFAULT '', notes TEXT DEFAULT '', active INTEGER NOT NULL DEFAULT 1,
 created_by TEXT DEFAULT '', created_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
 updated_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')))
"""

CREATE_BACKUP_JOB_SAMPLES_SQL = """
CREATE TABLE IF NOT EXISTS backup_job_samples
(id INTEGER PRIMARY KEY AUTOINCREMENT,
 job_id INTEGER NOT NULL, observed_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
 last_good_at TEXT, size_bytes INTEGER, status TEXT NOT NULL DEFAULT 'unknown',
 error TEXT DEFAULT '', anomaly TEXT DEFAULT '')
"""

CREATE_BACKUP_JOB_STATE_SQL = """
CREATE TABLE IF NOT EXISTS backup_job_state
(job_id INTEGER PRIMARY KEY, last_alert_level TEXT NOT NULL DEFAULT 'none',
 last_breach_at TEXT, last_recovery_at TEXT, last_good_at TEXT,
 last_size_bytes INTEGER, last_anomaly TEXT DEFAULT '',
 updated_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')))
"""

CREATE_BACKUP_NODE_DECLARATIONS_SQL = """
CREATE TABLE IF NOT EXISTS backup_node_declarations
(node_id TEXT PRIMARY KEY, copies_declared INTEGER NOT NULL DEFAULT 0,
 offline_immutable INTEGER NOT NULL DEFAULT 0, offline_method TEXT DEFAULT '',
 updated_by TEXT DEFAULT '', updated_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')))
"""


def ensure_backup_tables(conn):
    conn.execute(CREATE_BACKUP_JOBS_SQL)
    conn.execute(CREATE_BACKUP_JOB_SAMPLES_SQL)
    conn.execute(CREATE_BACKUP_JOB_STATE_SQL)
    conn.execute(CREATE_BACKUP_NODE_DECLARATIONS_SQL)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_backup_jobs_node ON backup_jobs(node_id, active)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_backup_samples_job ON backup_job_samples(job_id, observed_at)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_backup_samples_observed ON backup_job_samples(observed_at)")
    conn.commit()


def _conn():
    from app.core import db as _db
    conn = sqlite3.connect(_db.DB_PATH, timeout=20)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.row_factory = sqlite3.Row
    ensure_backup_tables(conn)
    return conn


def _job_row(row):
    return {
        "id": row["id"], "node_id": row["node_id"], "name": row["name"],
        "type": row["type"], "observation_mode": row["observation_mode"],
        "target_path": row["target_path"],
        "status_file_path": row["status_file_path"] or "",
        "success_marker": row["success_marker"] or "",
        "failure_marker": row["failure_marker"] or "",
        "rpo_hours": float(row["rpo_hours"]),
        "offsite": bool(row["offsite"]), "media": row["media"] or "",
        "notes": row["notes"] or "", "active": bool(row["active"]),
        "created_by": row["created_by"] or "",
        "created_at": row["created_at"], "updated_at": row["updated_at"],
    }


def list_jobs(node_id=None, active_only=True):
    conn = _conn()
    try:
        query = "SELECT * FROM backup_jobs"
        params = []
        clauses = []
        if node_id:
            clauses.append("node_id=?")
            params.append(node_id)
        if active_only:
            clauses.append("active=1")
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY node_id, name"
        return [_job_row(r) for r in conn.execute(query, params).fetchall()]
    finally:
        conn.close()


def get_job(job_id):
    conn = _conn()
    try:
        row = conn.execute("SELECT * FROM backup_jobs WHERE id=?", (job_id,)).fetchone()
        return _job_row(row) if row else None
    finally:
        conn.close()


def create_job(clean, created_by=""):
    conn = _conn()
    try:
        cur = conn.execute(
            "INSERT INTO backup_jobs (node_id, name, type, observation_mode,"
            " target_path, status_file_path, success_marker, failure_marker,"
            " rpo_hours, offsite, media, notes, active, created_by)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
            (clean["node_id"], clean["name"], clean["type"],
             clean["observation_mode"], clean["target_path"],
             clean.get("status_file_path", ""), clean.get("success_marker", ""),
             clean.get("failure_marker", ""), clean["rpo_hours"],
             clean.get("offsite", 0), clean.get("media", ""),
             clean.get("notes", ""), created_by))
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def update_job(job_id, clean):
    conn = _conn()
    try:
        sets = []
        params = []
        for key in ("node_id", "name", "type", "observation_mode",
                    "target_path", "status_file_path", "success_marker",
                    "failure_marker", "rpo_hours", "offsite", "media",
                    "notes", "active"):
            if key in clean:
                sets.append("%s=?" % key)
                params.append(clean[key])
        if not sets:
            return False
        sets.append("updated_at=datetime('now', 'localtime')")
        params.append(job_id)
        cur = conn.execute(
            "UPDATE backup_jobs SET %s WHERE id=?" % ", ".join(sets), params)
        conn.commit()
        return cur.rowcount == 1
    finally:
        conn.close()


def delete_job(job_id):
    conn = _conn()
    try:
        conn.execute("DELETE FROM backup_job_samples WHERE job_id=?", (job_id,))
        conn.execute("DELETE FROM backup_job_state WHERE job_id=?", (job_id,))
        cur = conn.execute("DELETE FROM backup_jobs WHERE id=?", (job_id,))
        conn.commit()
        return cur.rowcount == 1
    finally:
        conn.close()


def delete_node_data(node_id):
    """Purge every backup row for a deleted node (called from delete_node)."""
    conn = _conn()
    try:
        rows = conn.execute(
            "SELECT id FROM backup_jobs WHERE node_id=?", (node_id,)).fetchall()
        job_ids = [r[0] for r in rows]
        for job_id in job_ids:
            conn.execute("DELETE FROM backup_job_samples WHERE job_id=?", (job_id,))
            conn.execute("DELETE FROM backup_job_state WHERE job_id=?", (job_id,))
        conn.execute("DELETE FROM backup_jobs WHERE node_id=?", (node_id,))
        conn.execute("DELETE FROM backup_node_declarations WHERE node_id=?", (node_id,))
        conn.commit()
        return len(job_ids)
    finally:
        conn.close()


def get_declaration(node_id):
    conn = _conn()
    try:
        row = conn.execute(
            "SELECT * FROM backup_node_declarations WHERE node_id=?",
            (node_id,)).fetchone()
        if not row:
            return {"node_id": node_id, "copies_declared": 0,
                    "offline_immutable": False, "offline_method": ""}
        return {"node_id": row["node_id"],
                "copies_declared": int(row["copies_declared"] or 0),
                "offline_immutable": bool(row["offline_immutable"]),
                "offline_method": row["offline_method"] or ""}
    finally:
        conn.close()


def set_declaration(node_id, clean, updated_by=""):
    conn = _conn()
    try:
        conn.execute(
            "INSERT INTO backup_node_declarations"
            " (node_id, copies_declared, offline_immutable, offline_method, updated_by)"
            " VALUES (?, ?, ?, ?, ?)"
            " ON CONFLICT(node_id) DO UPDATE SET"
            " copies_declared=excluded.copies_declared,"
            " offline_immutable=excluded.offline_immutable,"
            " offline_method=excluded.offline_method,"
            " updated_by=excluded.updated_by,"
            " updated_at=datetime('now', 'localtime')",
            (node_id, clean["copies_declared"], clean["offline_immutable"],
             clean["offline_method"], updated_by))
        conn.commit()
        return True
    finally:
        conn.close()


def get_job_state(job_id):
    conn = _conn()
    try:
        row = conn.execute(
            "SELECT * FROM backup_job_state WHERE job_id=?", (job_id,)).fetchone()
        if not row:
            return {"job_id": job_id, "last_alert_level": "none",
                    "last_breach_at": None, "last_recovery_at": None,
                    "last_good_at": None, "last_size_bytes": None,
                    "last_anomaly": ""}
        return {"job_id": row["job_id"],
                "last_alert_level": row["last_alert_level"] or "none",
                "last_breach_at": row["last_breach_at"],
                "last_recovery_at": row["last_recovery_at"],
                "last_good_at": row["last_good_at"],
                "last_size_bytes": row["last_size_bytes"],
                "last_anomaly": row["last_anomaly"] or ""}
    finally:
        conn.close()


def _set_job_state(conn, job_id, level, last_good_at, last_size, anomaly,
                   breach_at=None, recovery_at=None):
    conn.execute(
        "INSERT INTO backup_job_state"
        " (job_id, last_alert_level, last_breach_at, last_recovery_at,"
        "  last_good_at, last_size_bytes, last_anomaly)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)"
        " ON CONFLICT(job_id) DO UPDATE SET"
        " last_alert_level=excluded.last_alert_level,"
        " last_breach_at=COALESCE(excluded.last_breach_at, backup_job_state.last_breach_at),"
        " last_recovery_at=COALESCE(excluded.last_recovery_at, backup_job_state.last_recovery_at),"
        " last_good_at=excluded.last_good_at,"
        " last_size_bytes=excluded.last_size_bytes,"
        " last_anomaly=excluded.last_anomaly,"
        " updated_at=datetime('now', 'localtime')",
        (job_id, level, breach_at, recovery_at, last_good_at, last_size, anomaly or ""))


def list_samples(job_id, limit=50):
    conn = _conn()
    try:
        rows = conn.execute(
            "SELECT * FROM backup_job_samples WHERE job_id=?"
            " ORDER BY observed_at DESC, id DESC LIMIT ?",
            (job_id, int(limit))).fetchall()
        return [{
            "id": r["id"], "job_id": r["job_id"],
            "observed_at": r["observed_at"], "last_good_at": r["last_good_at"],
            "size_bytes": r["size_bytes"], "status": r["status"],
            "error": r["error"] or "", "anomaly": r["anomaly"] or "",
        } for r in rows]
    finally:
        conn.close()


def _prior_good_sizes(conn, job_id):
    rows = conn.execute(
        "SELECT size_bytes FROM backup_job_samples"
        " WHERE job_id=? AND status='ok' AND size_bytes IS NOT NULL"
        " ORDER BY observed_at DESC, id DESC LIMIT ?",
        (job_id, SIZE_ANOMALY_BASELINE_WINDOW)).fetchall()
    return [r[0] for r in rows]


def _fail_in_last_24h(conn, job_id, now):
    since = (now - datetime.timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    row = conn.execute(
        "SELECT COUNT(*) FROM backup_job_samples"
        " WHERE job_id=? AND status IN ('fail', 'error')"
        " AND observed_at >= ?",
        (job_id, since)).fetchone()
    return int(row[0]) > 0 if row else False


def job_status(job, now=None):
    """Full status of one job: RPO state, age, last sample, anomaly.

    Returns a dict the API and the scorecard both use, so the two
    surfaces can never disagree about a job.
    """
    now = now or datetime.datetime.now()
    conn = _conn()
    try:
        sample = conn.execute(
            "SELECT * FROM backup_job_samples WHERE job_id=?"
            " ORDER BY observed_at DESC, id DESC LIMIT 1",
            (job["id"],)).fetchone()
        state = conn.execute(
            "SELECT last_alert_level, last_breach_at, last_recovery_at,"
            " last_anomaly FROM backup_job_state WHERE job_id=?",
            (job["id"],)).fetchone()
        fail_24h = _fail_in_last_24h(conn, job["id"], now)
    finally:
        conn.close()
    last_good_at = None
    last_size = None
    last_status = None
    last_error = ""
    last_anomaly = ""
    observed_at = None
    if sample:
        last_good_at = sample["last_good_at"]
        last_size = sample["size_bytes"]
        last_status = sample["status"]
        last_error = sample["error"] or ""
        last_anomaly = sample["anomaly"] or ""
        observed_at = sample["observed_at"]
    rpo_status, age_hours = evaluate_rpo(job["rpo_hours"], last_good_at, now=now)
    # An agent-reported failure outranks the RPO clock: a job whose
    # backup tool reported failure is "fail" even if the previous
    # good backup is still inside its RPO window.
    status = rpo_status
    if last_status == "fail":
        status = "fail"
    elif last_status == "error" and rpo_status == "no_data":
        status = "error"
    # Level 2: a failed backup run or a failed restore test in the
    # last 24 hours is an error the scorecard must see, and a borg
    # append-only repo the agent recorded as enforced upgrades the
    # offline/immutable line from declared to engine-enforced.
    # Read defensively: the L2 tables may not exist on a database
    # created before this phase (ensure_* creates them on first use,
    # but a read must never break the L1 status path).
    l2_failed_24h = False
    l2_failure_reason = ""
    append_only_enforced = False
    try:
        from app.core import backup_l2 as _l2
        since = now - datetime.timedelta(hours=24)
        run = _l2.last_run(job["id"])
        if run and run.get("status") == "fail":
            try:
                run_at = datetime.datetime.fromisoformat(
                    str(run.get("finished_at") or run.get("started_at") or ""))
                if run_at >= since:
                    l2_failed_24h = True
                    l2_failure_reason = "a backup run failed"
            except ValueError:
                pass
        if run and run.get("append_only_enforced"):
            append_only_enforced = True
        test = _l2.last_restore_test(job["id"])
        if test and test.get("status") == "fail":
            try:
                test_at = datetime.datetime.fromisoformat(str(test.get("run_at") or ""))
                if test_at >= since:
                    l2_failed_24h = True
                    l2_failure_reason = "a restore test failed"
            except ValueError:
                pass
    except Exception:
        pass
    return {
        "job_id": job["id"], "node_id": job["node_id"], "name": job["name"],
        "type": job["type"], "observation_mode": job["observation_mode"],
        "target_path": job["target_path"], "rpo_hours": job["rpo_hours"],
        "offsite": bool(job["offsite"]), "media": job["media"] or "",
        "status": status, "rpo_status": rpo_status,
        "last_good_at": last_good_at,
        "last_good_age_hours": (round(age_hours, 1) if age_hours is not None else None),
        "last_size_bytes": last_size,
        "last_observed_at": observed_at,
        "last_error": last_error,
        "size_anomaly": last_anomaly,
        "anomaly_detail": describe_anomaly(last_anomaly),
        "fail_24h": fail_24h,
        "l2_failed_24h": l2_failed_24h,
        "l2_failure_reason": l2_failure_reason,
        "append_only_enforced": append_only_enforced,
        "alert_level": (state["last_alert_level"] if state else "none"),
        "last_breach_at": (state["last_breach_at"] if state else None),
        "last_recovery_at": (state["last_recovery_at"] if state else None),
    }


def node_status(node_id, now=None):
    """Jobs + scorecard for one node (the single read the API uses)."""
    now = now or datetime.datetime.now()
    jobs = list_jobs(node_id=node_id, active_only=True)
    statuses = [job_status(job, now=now) for job in jobs]
    declaration = get_declaration(node_id)
    scorecard = compute_scorecard(statuses, declaration)
    return {"node_id": node_id, "jobs": statuses,
            "declaration": declaration, "scorecard": scorecard}


def jobs_version(node_id):
    """Fingerprint of a node's active job definitions AND their Level
    2 policies, so the Master only sends the job list down the
    heartbeat when it changed (the same idea as the Phase 1
    rules_sync version). A policy edit bumps the version exactly
    like a job edit, so the agent learns it on its next heartbeat."""
    from app.core import backup_l2 as _l2
    jobs = list_jobs(node_id=node_id, active_only=True)
    payload = json.dumps(
        [{k: jobs[i][k] for k in ("id", "name", "type", "observation_mode",
                                  "target_path", "status_file_path",
                                  "success_marker", "failure_marker",
                                  "rpo_hours")}
          for i in range(len(jobs))],
        sort_keys=True)
    job_hash = int(hashlib.md5(payload.encode("utf-8")).hexdigest()[:8], 16)
    try:
        policy_hash = _l2.policy_fingerprint(node_id)
    except Exception:
        policy_hash = 0
    return job_hash ^ policy_hash


def jobs_for_agent(node_id):
    """The job definitions the agent needs, in the shape its collector
    expects. Only active jobs; an empty list means no backup work.
    Each job carries its Level 2 ``policy`` (or null when
    orchestration is not enabled for the job) — the agent runs an
    engine only for jobs that carry a policy with a repository."""
    from app.core import backup_l2 as _l2
    jobs = list_jobs(node_id=node_id, active_only=True)
    out = []
    for job in jobs:
        try:
            policy = _l2.policy_for_agent(job["id"])
        except Exception:
            policy = None
        out.append({
            "job_id": job["id"], "name": job["name"], "type": job["type"],
            "observation_mode": job["observation_mode"],
            "target_path": job["target_path"],
            "status_file_path": job["status_file_path"],
            "success_marker": job["success_marker"],
            "failure_marker": job["failure_marker"],
            "rpo_hours": job["rpo_hours"],
            "policy": policy,
        })
    return out


def record_agent_report(job_id, report, now=None):
    """Store one agent observation and evaluate it.

    report: {"last_good_at": epoch or None, "size_bytes": int or None,
    "status": "ok"/"stale"/"fail"/"unknown"/"error", "error": str}.
    Returns the stored sample dict, or None when the job does not
    exist (unknown job ids are ignored, never created). RPO breach /
    recovery transitions are returned as ``events`` so the caller
    (the API layer) can fire the Phase 4 alert + incident; this
    module itself never sends an alert.
    """
    now = now or datetime.datetime.now()
    job = get_job(job_id)
    if not job:
        return None
    last_good_at = None
    raw_good = report.get("last_good_at")
    if raw_good is not None:
        try:
            last_good_at = datetime.datetime.fromtimestamp(float(raw_good)).strftime("%Y-%m-%d %H:%M:%S")
        except (TypeError, ValueError, OverflowError, OSError):
            last_good_at = None
    try:
        size = int(report["size_bytes"]) if report.get("size_bytes") is not None else None
    except (TypeError, ValueError):
        size = None
    if size is not None and size < 0:
        size = None
    status = str(report.get("status") or "unknown").lower()
    if status not in ("ok", "stale", "fail", "unknown", "error"):
        status = "unknown"
    error = str(report.get("error") or "")[:500]

    conn = _conn()
    try:
        prior_sizes = _prior_good_sizes(conn, job_id)
        anomaly = ""
        if status in ("ok", "stale") and size is not None:
            anomaly = size_anomaly(size, prior_sizes)
        observed_at = now.strftime("%Y-%m-%d %H:%M:%S")
        conn.execute(
            "INSERT INTO backup_job_samples"
            " (job_id, observed_at, last_good_at, size_bytes, status, error, anomaly)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (job_id, observed_at, last_good_at, size, status, error, anomaly))
        # Prune: drop samples older than the retention window and
        # anything beyond the per-job cap, so the table stays bounded.
        cutoff = (now - datetime.timedelta(days=SAMPLE_RETENTION_DAYS)).strftime("%Y-%m-%d %H:%M:%S")
        conn.execute(
            "DELETE FROM backup_job_samples WHERE job_id=? AND observed_at < ?",
            (job_id, cutoff))
        conn.execute(
            "DELETE FROM backup_job_samples WHERE id IN ("
            " SELECT id FROM backup_job_samples WHERE job_id=?"
            " ORDER BY observed_at DESC, id DESC LIMIT -1 OFFSET ?)",
            (job_id, SAMPLES_PER_JOB_CAP))
        conn.commit()

        prev = conn.execute(
            "SELECT last_alert_level, last_anomaly FROM backup_job_state"
            " WHERE job_id=?", (job_id,)).fetchone()
        prev_level = prev["last_alert_level"] if prev else "none"
        prev_anomaly = prev["last_anomaly"] if prev else ""
    finally:
        conn.close()

    rpo_status, age_hours = evaluate_rpo(job["rpo_hours"], last_good_at, now=now)
    events = []
    new_level = prev_level
    breach_at = None
    recovery_at = None
    if rpo_status == "breach" and prev_level != "breach":
        new_level = "breach"
        breach_at = now.strftime("%Y-%m-%d %H:%M:%S")
        events.append({"event": "breach", "age_hours": age_hours})
    elif rpo_status == "ok" and prev_level == "breach":
        new_level = "none"
        recovery_at = now.strftime("%Y-%m-%d %H:%M:%S")
        events.append({"event": "recovered", "age_hours": age_hours})
    # A new size anomaly (appearing, or changing kind) is an incident
    # event; the caller logs it. It never queues an alert on its own.
    if anomaly and anomaly != (prev_anomaly or ""):
        events.append({"event": "anomaly", "anomaly": anomaly})

    conn = _conn()
    try:
        _set_job_state(conn, job_id, new_level, last_good_at, size,
                       anomaly, breach_at=breach_at, recovery_at=recovery_at)
        conn.commit()
    finally:
        conn.close()
    return {"job_id": job_id, "observed_at": observed_at,
            "last_good_at": last_good_at, "size_bytes": size,
            "status": status, "error": error, "anomaly": anomaly,
            "rpo_status": rpo_status,
            "age_hours": (round(age_hours, 1) if age_hours is not None else None),
            "events": events}
