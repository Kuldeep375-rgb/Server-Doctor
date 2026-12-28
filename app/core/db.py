import sqlite3
import datetime
import json
import os
import base64
from app.core.state import LIVE_GRAPHS_CACHE, FLEET_LIVE_CACHE

DB_PATH = os.environ.get("SERVER_DOCTOR_DB_PATH", "/root/server-doctor/sentinel_graphs.db")

# To add a new module or permission, add its key here
ALL_FEATURES = [
    "dashboard", "servers", "servers_control", "service_manager", "telemetry", "analytics",
    "network", "healing", "terminal", "alerts", "license", "settings",
    "report_dashboard", "report_node", "report_telemetry", "report_audit"
]

def maintenance_active(node_id: str) -> bool:
    """Check if node is under an active maintenance window (master clock).
    Union suppression: node scope OR tag scope OR fleet scope. Any match = suppressed."""
    try:
        conn = get_safe_conn()
        # Get node's tag
        _tr = conn.execute("SELECT tag FROM node_tags WHERE node_id=?", (node_id,)).fetchone()
        _tag = _tr[0] if _tr and _tr[0] else ""
        _row = conn.execute("""
            SELECT 1 FROM maintenance_windows
            WHERE starts_at <= datetime('now', 'localtime')
              AND ends_at >= datetime('now', 'localtime')
              AND (
                scope_type = 'fleet'
                OR (scope_type = 'node' AND scope_value = ?)
                OR (scope_type = 'tag' AND scope_value = ? AND ? != '')
              )
            LIMIT 1
        """, (node_id, _tag, _tag)).fetchone()
        conn.close()
        return bool(_row)
    except Exception:
        return False

def get_safe_conn():
    conn = sqlite3.connect(DB_PATH, timeout=20)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.row_factory = sqlite3.Row
    return conn

def _encode_val(val: str) -> str:
    if not val: return ""
    return base64.b64encode(val.encode('utf-8')).decode('utf-8')

def _decode_val(val: str) -> str:
    if not val: return ""
    try:
        return base64.b64decode(val.encode('utf-8')).decode('utf-8')
    except:
        return val


def _encrypt_stored_secret(value: str) -> str:
    """Fernet-encrypt a stored secret (Security Round). Plain values
    stay encrypted on the next save; empty stays empty. A failure
    here must never silently store a plain secret, so it raises."""
    if not value:
        return ""
    from app.core.secrets import encrypt_secret
    return encrypt_secret(value)


def _decrypt_stored_secret(value: str) -> str:
    """Decrypt a stored secret; plain pre-round values pass through.
    A corrupt encrypted value fails closed (raises) — callers that
    must not break the whole read path catch it themselves."""
    if not value:
        return ""
    from app.core.secrets import decrypt_secret
    return decrypt_secret(value)


# --- Security settings (Security Round, 2026-11-18) -------------------
# One JSON row in system_settings, channel "security":
#   {"ip_allowlist": ["192.168.1.0/24", ...],
#    "idle_timeout_minutes": 30}
# Neither field is a secret, so the row is stored in clear text.

SECURITY_SETTINGS_CHANNEL = "security"
DEFAULT_IDLE_TIMEOUT_MINUTES = 30
# Hard cap (owner order 2026-12-20): a client must not be able to
# stretch the idle timeout to keep a session alive past a licence
# Inactive/expired lock. 5-120 min, absolute session max stays 12h
# (JWT_EXPIRY_HOURS, not configurable).
MIN_IDLE_TIMEOUT_MINUTES = 5
MAX_IDLE_TIMEOUT_MINUTES = 120


def get_security_settings() -> dict:
    try:
        conn = get_safe_conn()
        cur = conn.execute(
            "SELECT config FROM system_settings WHERE channel=?",
            (SECURITY_SETTINGS_CHANNEL,))
        row = cur.fetchone()
        conn.close()
        if row and row[0]:
            cfg = json.loads(row[0])
            if isinstance(cfg, dict):
                return cfg
    except Exception:
        pass
    return {}


def save_security_settings(cfg: dict) -> bool:
    try:
        conn = get_safe_conn()
        conn.execute(
            "INSERT INTO system_settings (channel, config) VALUES (?, ?) "
            "ON CONFLICT(channel) DO UPDATE SET config=excluded.config",
            (SECURITY_SETTINGS_CHANNEL, json.dumps(cfg)),
        )
        conn.commit()
        conn.close()
        return True
    except Exception:
        return False


def get_ip_allowlist() -> list:
    cfg = get_security_settings()
    raw = cfg.get("ip_allowlist") or []
    return [str(item).strip() for item in raw if str(item).strip()]


def get_idle_timeout_minutes() -> int:
    cfg = get_security_settings()
    try:
        minutes = int(cfg.get("idle_timeout_minutes") or DEFAULT_IDLE_TIMEOUT_MINUTES)
    except Exception:
        minutes = DEFAULT_IDLE_TIMEOUT_MINUTES
    return max(MIN_IDLE_TIMEOUT_MINUTES,
               min(MAX_IDLE_TIMEOUT_MINUTES, minutes))

def _clean_node_name(node_id, hostname=None):
    if hostname:
        return hostname
    clean = node_id or "Unknown"
    for prefix in ("NODE-LINUX-", "NODE-WIN-"):
        if clean.startswith(prefix):
            return clean[len(prefix):]
    return clean

def _init_db_schema():
    """Create every table/index/column the product reads (NB-B3).

    Raises RuntimeError on ANY failure: a half-built schema must fail
    boot loudly, never start the backend as if the database were fine.
    The failure is printed to stdout and stderr so it is visible in
    both the service log and a manual run.
    """
    import sys as _sys
    conn = None
    try:
        # Integration (2026-11-16): a fresh install points SERVER_DOCTOR_DB_PATH
        # at its own data directory, which may not exist yet. Create it here so
        # first boot never fails on a missing parent directory.
        _data_dir = os.path.dirname(os.path.abspath(DB_PATH))
        if _data_dir:
            os.makedirs(_data_dir, exist_ok=True)
        conn = get_safe_conn()
        conn.execute('''CREATE TABLE IF NOT EXISTS node_metrics
                        (timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                         node_id TEXT, hostname TEXT, cpu REAL, ram REAL, disk REAL)''')
        conn.execute("CREATE INDEX IF NOT EXISTS idx_node_metrics_time ON node_metrics(timestamp)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_node_metrics_node ON node_metrics(node_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_node_metrics_node_time ON node_metrics(node_id, timestamp)")
        conn.execute('''CREATE TABLE IF NOT EXISTS incident_logs
                        (timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                         node_id TEXT, hostname TEXT, service TEXT,
                         incident_type TEXT, message TEXT, status TEXT)''')
        # Phase 1 bootstrap: tables referenced by code but never created by
        # init_db(). Without these, a fresh install silently loses incidents,
        # maintenance suppression, legacy delete bans and installer records.
        conn.execute('''CREATE TABLE IF NOT EXISTS maintenance_windows
                        (id INTEGER PRIMARY KEY AUTOINCREMENT,
                         scope_type TEXT NOT NULL DEFAULT 'fleet',
                         scope_value TEXT DEFAULT '',
                         starts_at TEXT, ends_at TEXT, reason TEXT,
                         created_by TEXT,
                         created_at TEXT DEFAULT CURRENT_TIMESTAMP)''')
        conn.execute('''CREATE TABLE IF NOT EXISTS banned_nodes
                        (node_id TEXT PRIMARY KEY, ban_time DATETIME)''')
        conn.execute('''CREATE TABLE IF NOT EXISTS node_tags
                        (node_id TEXT PRIMARY KEY, tag TEXT NOT NULL DEFAULT '')''')
        conn.execute('''CREATE TABLE IF NOT EXISTS install_ids
                        (install_id TEXT PRIMARY KEY, created_at TEXT, token_used TEXT)''')
        conn.execute('''CREATE TABLE IF NOT EXISTS nodes
                        (id TEXT PRIMARY KEY, hostname TEXT)''')
        conn.execute('''CREATE TABLE IF NOT EXISTS node_services
                        (id INTEGER PRIMARY KEY AUTOINCREMENT,
                         node_id TEXT, name TEXT, type TEXT, status TEXT,
                         auto_start INTEGER, max_retries INTEGER, fallback TEXT,
                         channel TEXT DEFAULT 'TELEGRAM')''')
        # NB-B5 (Phase 1): agent_credentials was only created lazily by
        # enrollment.py, so delete_node's purge UPDATE threw "no such table"
        # on a fresh DB and the node_state DELETE rolled back silently.
        # Same schema as enrollment.py. migration_state (Roadmap Phase 0,
        # 2026-11-17): 'pending' while a per-agent secret has been issued
        # but the agent has not confirmed storing it yet (fleet token
        # still accepted), 'active' once it has (fleet token refused for
        # that node). Rows created before Phase 0 default to 'active':
        # they enrolled with a per-agent secret from the start.
        conn.execute('''CREATE TABLE IF NOT EXISTS agent_credentials
                        (node_id TEXT PRIMARY KEY, secret_hash TEXT,
                         created_at TEXT, revoked_at TEXT,
                         migration_state TEXT DEFAULT 'active')''')
        try:
            conn.execute("ALTER TABLE agent_credentials ADD COLUMN migration_state TEXT DEFAULT 'active'")
        except:
            pass
        conn.execute('''CREATE TABLE IF NOT EXISTS command_audit_logs
                        (timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                         admin TEXT, target TEXT, command TEXT, status TEXT)''')
        conn.execute('''CREATE TABLE IF NOT EXISTS resource_rules
                        (node_id TEXT, metric TEXT, threshold REAL, channel TEXT, duration INTEGER, warning_threshold REAL, is_active INTEGER DEFAULT 1, PRIMARY KEY (node_id, metric))''')
        conn.execute('''CREATE TABLE IF NOT EXISTS system_settings
                        (channel TEXT PRIMARY KEY, config TEXT)''')
        conn.execute('''CREATE TABLE IF NOT EXISTS license_vault
                        (hardware_key TEXT, license_key TEXT, company TEXT, expiry TEXT, status TEXT DEFAULT 'LOCKED')''')
        conn.execute("CREATE TABLE IF NOT EXISTS enrollment_codes (code TEXT PRIMARY KEY, created_at TEXT, expires_at TEXT, used_at TEXT, used_by_node_id TEXT)")
        conn.execute("CREATE TABLE IF NOT EXISTS installs (install_id TEXT PRIMARY KEY, node_id TEXT, status TEXT, created_at TEXT)")
        conn.execute("CREATE TABLE IF NOT EXISTS confirmed_installs (install_id TEXT PRIMARY KEY, node_id TEXT NOT NULL, first_seen TEXT NOT NULL)")
        conn.execute('''CREATE TABLE IF NOT EXISTS node_state
                        (node_id TEXT PRIMARY KEY, data TEXT, updated_at TEXT)''')
        # NB-SSL-3 (same class as NB-B5): command_queue was only created
        # lazily by nodes.py, so SSL install dispatch failed with
        # "no such table" on a fresh DB and was misreported as
        # node_offline. Create it here at boot. Exact schema from the
        # lazy CREATE in app/api/nodes.py; expires_at is added below
        # (it is the column _ssl_dispatch inserts).
        conn.execute('''CREATE TABLE IF NOT EXISTS command_queue (cmd_id TEXT PRIMARY KEY, node_id TEXT, action TEXT, payload TEXT, status TEXT, result TEXT, timestamp DATETIME DEFAULT CURRENT_TIMESTAMP, install_id TEXT)''')
        try:
            conn.execute("ALTER TABLE command_queue ADD COLUMN expires_at INTEGER")
        except:
            pass
        # Roadmap Phase 0 (2026-11-17): at most one live reboot/poweroff
        # per node. A second PENDING reboot for the same node is a
        # duplicate click, not a second reboot — the partial unique
        # index makes the database enforce what the code intends, so
        # two concurrent dispatches cannot both queue a reboot.
        # (Other actions are unaffected: only reboot/poweroff can
        # restart a machine, so only they get the constraint.)
        try:
            conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS "
                "idx_command_queue_one_live_power "
                "ON command_queue(node_id, action) "
                "WHERE status='PENDING' AND action IN ('reboot','poweroff')")
        except:
            pass
        # SSL Manager Phase A (2026-11-16, design SSL-MANAGER-DESIGN.md §5.1):
        # every table the SSL code references is created here at boot.
        conn.execute('''CREATE TABLE IF NOT EXISTS ssl_certificates
                        (id INTEGER PRIMARY KEY AUTOINCREMENT,
                         node_id TEXT NOT NULL,
                         hostname TEXT NOT NULL,
                         port INTEGER NOT NULL DEFAULT 443,
                         display_name TEXT,
                         source TEXT NOT NULL DEFAULT 'manual_upload',
                         managed INTEGER NOT NULL DEFAULT 0,
                         issuer TEXT,
                         subject TEXT,
                         san TEXT,
                         serial TEXT,
                         thumbprint TEXT,
                         not_before TEXT,
                         not_after TEXT,
                         last_checked_at TEXT,
                         live_ok INTEGER NOT NULL DEFAULT 0,
                         last_alert_level TEXT DEFAULT 'none',
                         target_type TEXT,
                         target_site TEXT,
                         created_by TEXT,
                         created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
                         updated_at TEXT)''')
        conn.execute('''CREATE TABLE IF NOT EXISTS ssl_installs
                        (id INTEGER PRIMARY KEY AUTOINCREMENT,
                         cert_id INTEGER REFERENCES ssl_certificates(id),
                         node_id TEXT NOT NULL,
                         action TEXT NOT NULL,
                         actor TEXT,
                         cmd_id TEXT,
                         status TEXT NOT NULL DEFAULT 'pending',
                         old_thumbprint TEXT,
                         new_thumbprint TEXT,
                         error TEXT,
                         created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
                         completed_at TEXT,
                         verified_at TEXT)''')
        # Staged upload metadata only (filenames, sha256, sizes) — never key
        # material. The files themselves live on the filesystem under
        # ~/server-doctor/ssl_staging/<staged_id>/ (see app/api/ssl.py).
        conn.execute('''CREATE TABLE IF NOT EXISTS ssl_staging
                        (staged_id TEXT PRIMARY KEY,
                         cert_id INTEGER REFERENCES ssl_certificates(id),
                         node_id TEXT NOT NULL,
                         format TEXT NOT NULL,
                         file_names TEXT,
                         sha256 TEXT,
                         created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
                         expires_at TEXT)''')
        # One-time download tokens (stored as SHA-256 hash, never the raw
        # token). Single-use, 24 h expiry, bound to one node install_id.
        conn.execute('''CREATE TABLE IF NOT EXISTS ssl_download_tokens
                        (token_hash TEXT PRIMARY KEY,
                         install_row_id INTEGER,
                         node_id TEXT NOT NULL,
                         install_id TEXT,
                         staged_id TEXT,
                         cert_id INTEGER,
                         created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
                         expires_at TEXT,
                         used_at TEXT)''')
        conn.execute("CREATE INDEX IF NOT EXISTS idx_ssl_certs_host ON ssl_certificates(hostname, port)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_ssl_certs_node ON ssl_certificates(node_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_ssl_installs_cert ON ssl_installs(cert_id)")
        # SSL Manager Phase B (2026-11-16, design §13): ACME auto-renew
        # state lives on the certificate row; the renewal method lives on
        # the operation row. All guarded ALTERs (idempotent on re-boot).
        # auto_renew is OPT-IN per certificate (never surprise-renew a
        # cert the owner manages elsewhere). csr_pem is PUBLIC data (a
        # CSR contains no private key); the private key itself is never
        # stored anywhere on the Master — it stays on the agent.
        for _sql in (
            "ALTER TABLE ssl_certificates ADD COLUMN auto_renew INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE ssl_certificates ADD COLUMN acme_directory TEXT",
            "ALTER TABLE ssl_certificates ADD COLUMN last_renewal_at TEXT",
            "ALTER TABLE ssl_certificates ADD COLUMN next_renewal_at TEXT",
            "ALTER TABLE ssl_certificates ADD COLUMN renewal_failures INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE ssl_certificates ADD COLUMN last_renewal_error TEXT",
            "ALTER TABLE ssl_certificates ADD COLUMN csr_pem TEXT",
            "ALTER TABLE ssl_certificates ADD COLUMN csr_created_at TEXT",
            "ALTER TABLE ssl_installs ADD COLUMN method TEXT NOT NULL DEFAULT 'manual'",
        ):
            try:
                conn.execute(_sql)
            except Exception:
                pass

        # Phase 4 (alert quality, blueprint section 10.5/10.6): every
        # alert delivery attempt is logged here with its outcome, so
        # the owner can see exactly what was sent, where, and whether
        # it arrived. Failed deliveries retry with backoff (status
        # pending_retry + next_retry_at) and, after the last attempt,
        # wait in the dead-letter queue (status dead_letter) for a
        # manual retry or discard. Suppressed (flap) and muted
        # (maintenance window) attempts are recorded here too — never
        # lost, never spammed. Schema lives in app/core/alerts.py
        # (CREATE_ALERT_DELIVERIES_SQL); this CREATE is the boot-time
        # copy so a fresh install has the table from minute one.
        conn.execute('''CREATE TABLE IF NOT EXISTS alert_deliveries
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
                         suppressed_reason TEXT)''')
        conn.execute("CREATE INDEX IF NOT EXISTS idx_alert_deliveries_status ON alert_deliveries(status, next_retry_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_alert_deliveries_created ON alert_deliveries(created_at)")

        # Channel fallback + escalation re-notify (2026-11-18,
        # blueprint 10.6): one row per open incident, keyed by
        # (node or hostname) + metric. Schema lives in
        # app/core/alerts.py (CREATE_ALERT_ESCALATIONS_SQL); this
        # CREATE is the boot-time copy so a fresh install has the
        # table from minute one.
        conn.execute('''CREATE TABLE IF NOT EXISTS alert_escalations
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
                         resolved_at TEXT)''')
        conn.execute("CREATE INDEX IF NOT EXISTS idx_alert_escalations_status ON alert_escalations(status, next_escalation_at)")

        conn.execute('''CREATE TABLE IF NOT EXISTS users
                        (id INTEGER PRIMARY KEY AUTOINCREMENT,
                         username TEXT UNIQUE NOT NULL,
                         password_hash TEXT NOT NULL,
                         full_name TEXT,
                         email TEXT,
                         role TEXT DEFAULT 'OPERATOR',
                         permissions TEXT DEFAULT '[]',
                         created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                         last_login DATETIME)''')

        try:
            conn.execute("ALTER TABLE license_vault ADD COLUMN reg_date TEXT")
        except:
            pass
        try:
            conn.execute("ALTER TABLE license_vault ADD COLUMN max_nodes TEXT")
        except:
            pass
        # Phase 3 (licence honesty, blueprint section 10.8): the new
        # columns are plain text, NOT base64 — they are read back as-is
        # by get_license_data(). tier/key_source describe what the stored
        # key is; signature_valid records whether a signed key verified;
        # last_validated_at records the last successful licence-server
        # sync; last_usage_warning records the highest usage-warning
        # level (80/95) already raised as an incident, so a status poll
        # cannot spam the incident log.
        for _lic_col in (
            "ALTER TABLE license_vault ADD COLUMN tier TEXT",
            "ALTER TABLE license_vault ADD COLUMN key_source TEXT",
            "ALTER TABLE license_vault ADD COLUMN signature_valid INTEGER",
            "ALTER TABLE license_vault ADD COLUMN last_validated_at TEXT",
            "ALTER TABLE license_vault ADD COLUMN last_usage_warning TEXT",
            # Workstream B (2026-11-18, client-side License Manager
            # activation): plan_tier / license_token come from the
            # Manager /api/verify response; manager_url is the
            # configured Manager address; manager_reachable and
            # last_reverify_at record the last background re-verify
            # attempt so the status endpoint can report them without
            # making a network call itself.
            "ALTER TABLE license_vault ADD COLUMN plan_tier TEXT",
            "ALTER TABLE license_vault ADD COLUMN license_token TEXT",
            "ALTER TABLE license_vault ADD COLUMN manager_url TEXT",
            "ALTER TABLE license_vault ADD COLUMN manager_reachable INTEGER",
            "ALTER TABLE license_vault ADD COLUMN last_reverify_at TEXT",
            # Offline expiry (2026-11-21, owner order): software_mode
            # ("Rental" / "Full") decides whether a Manager activation
            # expires on its valid_upto (Rental) or never auto-expires
            # (Full). Plain text, read back as-is like the other
            # licence columns. Empty on legacy rows.
            "ALTER TABLE license_vault ADD COLUMN software_mode TEXT",
            # Register redesign (2026-11-25, WS2): registration_type
            # ("New" / "Re-registration") stored with the activation.
            # Additive nullable column, same guarded-ALTER pattern as
            # the columns above; empty on legacy rows.
            "ALTER TABLE license_vault ADD COLUMN registration_type TEXT",
            # Offline expiry lock (2026-12-20): licence_record is the
            # LM-signed licence record (JSON: record + signature) —
            # the tamper-evident source of expiry/mode/status.
            # last_seen_date is the clock-rollback guard value
            # ("YYYY-MM-DD|hmac", see activation.py).
            "ALTER TABLE license_vault ADD COLUMN licence_record TEXT",
            "ALTER TABLE license_vault ADD COLUMN last_seen_date TEXT",
            # Licence lease (2026-12-20): last_checkin is the last
            # successful LM verify date, HMAC-bound (activation.py).
            "ALTER TABLE license_vault ADD COLUMN last_checkin TEXT",
        ):
            try:
                conn.execute(_lic_col)
            except Exception:
                pass
        # Register redesign (2026-11-25, WS2): the offline-saved
        # pending registration. One row at most (id = 1): the company,
        # Type, current hardware key, software key and mode the
        # operator entered with "Update Offline". It is a SEPARATE
        # table from license_vault on purpose — the pending record
        # must never overwrite or activate the stored licence, and
        # login stays BLOCKED while only a pending record exists
        # (activation_state reads license_vault only). The software
        # key is encrypted at rest exactly like the vault licence
        # key. The background re-verify (activation.reverify_once)
        # picks this row up and attempts a real Manager verify when
        # the Manager is reachable; a successful verify stores a
        # normal activation and clears this row. No offline key
        # validation is invented here — DS- keys are verified only
        # by the License Manager.
        conn.execute('''CREATE TABLE IF NOT EXISTS license_pending_registration
                        (id INTEGER PRIMARY KEY CHECK (id = 1),
                         company TEXT, registration_type TEXT,
                         hardware_key TEXT, software_key TEXT,
                         software_mode TEXT, manager_url TEXT,
                         saved_at TEXT, last_checked_at TEXT)''')
        try:
            conn.execute("ALTER TABLE users ADD COLUMN permissions TEXT DEFAULT '[]'")
        except:
            pass
        try:
            conn.execute("ALTER TABLE node_metrics ADD COLUMN hostname TEXT")
        except:
            pass
        # Phase 1 bootstrap: columns written by nodes.py log_lifecycle_event,
        # db.py save_incident / get_incident_audit_logs and api/audit.py
        # acknowledge, but missing from the incident_logs CREATE TABLE above.
        # Without these, every lifecycle/watchdog incident INSERT fails on a
        # fresh database and is silently dropped by bare except handlers.
        try:
            conn.execute("ALTER TABLE incident_logs ADD COLUMN node_ip TEXT")
        except:
            pass
        try:
            conn.execute("ALTER TABLE incident_logs ADD COLUMN occurrence_count INTEGER DEFAULT 1")
        except:
            pass
        try:
            conn.execute("ALTER TABLE incident_logs ADD COLUMN acknowledged_by TEXT")
        except:
            pass
        try:
            conn.execute("ALTER TABLE incident_logs ADD COLUMN acknowledged_at TEXT")
        except:
            pass
        try:
            conn.execute("ALTER TABLE incident_logs ADD COLUMN suppressed INTEGER DEFAULT 0")
        except:
            pass


        # Phase 5 (onboarding & ops, blueprint section 10.9 / client
        # problem #5): backup records, staged agent updates, Watchdog v2
        # restart/halt history. All master-side; no agent traffic.
        # The setup_state table is kept because backup scheduling stores
        # its schedule there (app/api/backup.py); the first-run wizard
        # that also used it was removed in changes batch 1 (2026-11-17).
        conn.execute("""CREATE TABLE IF NOT EXISTS setup_state
                        (key TEXT PRIMARY KEY, value TEXT,
                         updated_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
        conn.execute("""CREATE TABLE IF NOT EXISTS backup_records
                        (id INTEGER PRIMARY KEY AUTOINCREMENT,
                         filename TEXT NOT NULL, size_bytes INTEGER,
                         sha256 TEXT, created_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
                         created_by TEXT, verified INTEGER NOT NULL DEFAULT 0,
                         includes TEXT DEFAULT 'whole database file')""")
        conn.execute("""CREATE TABLE IF NOT EXISTS agent_updates
                        (id INTEGER PRIMARY KEY AUTOINCREMENT,
                         version TEXT NOT NULL, target TEXT NOT NULL DEFAULT 'agent',
                         status TEXT NOT NULL DEFAULT 'staged',
                         sha256 TEXT, previous_version TEXT,
                         cmd_ids TEXT DEFAULT '[]',
                         created_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
                         applied_at TEXT, verified_at TEXT,
                         rolled_back_at TEXT, created_by TEXT,
                         notes TEXT DEFAULT '',
                         linux_sha256 TEXT, windows_sha256 TEXT)""")
        # Phase 6 (2026-11-18): agent auto-update rollouts. Opt-in is
        # per node and defaults to OFF — a node that never opted in is
        # never offered an update. A rollout freezes its wave
        # membership at creation; the health gate (15 min healthy on
        # the new version) is evaluated from agent_rollout_nodes.
        conn.execute("""CREATE TABLE IF NOT EXISTS agent_update_opt_in
                        (node_id TEXT PRIMARY KEY, opted_in INTEGER NOT NULL DEFAULT 0,
                         updated_at TEXT, updated_by TEXT)""")
        conn.execute("""CREATE TABLE IF NOT EXISTS agent_rollouts
                        (id INTEGER PRIMARY KEY AUTOINCREMENT,
                         record_id INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'running',
                         current_wave INTEGER NOT NULL DEFAULT 1,
                         waves_json TEXT NOT NULL DEFAULT '[]',
                         started_at TEXT, updated_at TEXT, started_by TEXT,
                         halt_reason TEXT, notes TEXT DEFAULT '')""")
        conn.execute("""CREATE TABLE IF NOT EXISTS agent_rollout_nodes
                        (rollout_id INTEGER NOT NULL, node_id TEXT NOT NULL,
                         wave INTEGER NOT NULL, state TEXT NOT NULL DEFAULT 'pending',
                         cmd_id TEXT, offered_at INTEGER, updated_at INTEGER,
                         last_healthy_at INTEGER, fail_reason TEXT,
                         PRIMARY KEY (rollout_id, node_id))""")
        # Existing installs created agent_updates without the
        # per-platform hashes; add them idempotently.
        try:
            conn.execute("ALTER TABLE agent_updates ADD COLUMN linux_sha256 TEXT")
        except Exception:
            pass
        try:
            conn.execute("ALTER TABLE agent_updates ADD COLUMN windows_sha256 TEXT")
        except Exception:
            pass
        conn.execute("""CREATE TABLE IF NOT EXISTS watchdog_restarts
                        (id INTEGER PRIMARY KEY AUTOINCREMENT,
                         node_id TEXT NOT NULL, service TEXT NOT NULL,
                         event TEXT NOT NULL, detail TEXT DEFAULT '',
                         created_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')))""")
        conn.execute("""CREATE TABLE IF NOT EXISTS watchdog_halts
                        (node_id TEXT NOT NULL, service TEXT NOT NULL,
                         halted_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
                         expires_at TEXT NOT NULL, reason TEXT DEFAULT '',
                         resumed_at TEXT, resumed_by TEXT,
                         PRIMARY KEY (node_id, service))""")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_watchdog_restarts_node ON watchdog_restarts(node_id, service, created_at)")
        # Roadmap Phase 5 L1 (Backup Manager monitoring + scorecard,
        # 2026-11-17): per-node backup jobs defined by the admin,
        # agent observations of those jobs, per-job alert state, and
        # the admin's declarations for the scorecard lines observation
        # cannot prove. DDL lives in app/core/backup_monitor.py;
        # this CREATE is the boot-time copy so a fresh install has
        # the tables from minute one.
        conn.execute('''CREATE TABLE IF NOT EXISTS backup_jobs
                        (id INTEGER PRIMARY KEY AUTOINCREMENT,
                         node_id TEXT NOT NULL, name TEXT NOT NULL,
                         type TEXT NOT NULL DEFAULT 'generic_folder',
                         observation_mode TEXT NOT NULL DEFAULT 'newest_file',
                         target_path TEXT NOT NULL,
                         status_file_path TEXT DEFAULT '',
                         success_marker TEXT DEFAULT '',
                         failure_marker TEXT DEFAULT '',
                         rpo_hours REAL NOT NULL DEFAULT 24,
                         offsite INTEGER NOT NULL DEFAULT 0,
                         media TEXT DEFAULT '', notes TEXT DEFAULT '',
                         active INTEGER NOT NULL DEFAULT 1,
                         created_by TEXT DEFAULT '',
                         created_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
                         updated_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')))''')
        conn.execute('''CREATE TABLE IF NOT EXISTS backup_job_samples
                        (id INTEGER PRIMARY KEY AUTOINCREMENT,
                         job_id INTEGER NOT NULL,
                         observed_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
                         last_good_at TEXT, size_bytes INTEGER,
                         status TEXT NOT NULL DEFAULT 'unknown',
                         error TEXT DEFAULT '', anomaly TEXT DEFAULT '')''')
        conn.execute('''CREATE TABLE IF NOT EXISTS backup_job_state
                        (job_id INTEGER PRIMARY KEY,
                         last_alert_level TEXT NOT NULL DEFAULT 'none',
                         last_breach_at TEXT, last_recovery_at TEXT,
                         last_good_at TEXT, last_size_bytes INTEGER,
                         last_anomaly TEXT DEFAULT '',
                         updated_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')))''')
        conn.execute('''CREATE TABLE IF NOT EXISTS backup_node_declarations
                        (node_id TEXT PRIMARY KEY,
                         copies_declared INTEGER NOT NULL DEFAULT 0,
                         offline_immutable INTEGER NOT NULL DEFAULT 0,
                         offline_method TEXT DEFAULT '',
                         updated_by TEXT DEFAULT '',
                         updated_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')))''')
        conn.execute("CREATE INDEX IF NOT EXISTS idx_backup_jobs_node ON backup_jobs(node_id, active)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_backup_samples_job ON backup_job_samples(job_id, observed_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_backup_samples_observed ON backup_job_samples(observed_at)")
        # Roadmap Phase 5 L2 (Backup Manager orchestration, 2026-11-18):
        # central policy per job, recorded runs, restore tests and
        # wizard restores, plus the alert-transition state. DDL lives
        # in app/core/backup_l2.py; this CREATE is the boot-time copy
        # so a fresh install has the tables from minute one.
        conn.execute('''CREATE TABLE IF NOT EXISTS backup_policies
                        (job_id INTEGER PRIMARY KEY,
                         engine TEXT NOT NULL DEFAULT 'auto',
                         repo_path TEXT NOT NULL DEFAULT '',
                         schedule_hours INTEGER NOT NULL DEFAULT 24,
                         window_start TEXT NOT NULL DEFAULT '01:00',
                         window_end TEXT NOT NULL DEFAULT '05:00',
                         keep_last INTEGER NOT NULL DEFAULT 7,
                         keep_daily INTEGER NOT NULL DEFAULT 7,
                         keep_weekly INTEGER NOT NULL DEFAULT 4,
                         keep_monthly INTEGER NOT NULL DEFAULT 6,
                         upload_kbps INTEGER NOT NULL DEFAULT 0,
                         download_kbps INTEGER NOT NULL DEFAULT 0,
                         append_only INTEGER NOT NULL DEFAULT 0,
                         restore_test_hours INTEGER NOT NULL DEFAULT 168,
                         restore_test_enabled INTEGER NOT NULL DEFAULT 1,
                         max_restore_bytes INTEGER NOT NULL DEFAULT 10737418240,
                         max_backup_bytes INTEGER NOT NULL DEFAULT 0,
                         canary_rel_path TEXT NOT NULL DEFAULT '',
                         updated_by TEXT DEFAULT '',
                         updated_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')))''')
        conn.execute('''CREATE TABLE IF NOT EXISTS backup_runs
                        (id INTEGER PRIMARY KEY AUTOINCREMENT,
                         job_id INTEGER NOT NULL,
                         started_at TEXT NOT NULL,
                         finished_at TEXT, status TEXT NOT NULL DEFAULT 'running',
                         engine TEXT NOT NULL DEFAULT '',
                         engine_requested TEXT NOT NULL DEFAULT '',
                         snapshot_id TEXT DEFAULT '', size_bytes INTEGER,
                         files_new INTEGER, files_changed INTEGER,
                         duration_seconds REAL, error TEXT DEFAULT '',
                         append_only_enforced INTEGER NOT NULL DEFAULT 0,
                         append_only_note TEXT DEFAULT '',
                         report_id TEXT NOT NULL DEFAULT '')''')
        conn.execute('''CREATE TABLE IF NOT EXISTS backup_restore_tests
                        (id INTEGER PRIMARY KEY AUTOINCREMENT,
                         job_id INTEGER NOT NULL, run_at TEXT NOT NULL,
                         status TEXT NOT NULL DEFAULT 'skipped',
                         snapshot_id TEXT DEFAULT '',
                         canary_rel_path TEXT DEFAULT '',
                         expected_hash TEXT DEFAULT '',
                         actual_hash TEXT DEFAULT '',
                         duration_seconds REAL, error TEXT DEFAULT '',
                         report_id TEXT NOT NULL DEFAULT '')''')
        conn.execute('''CREATE TABLE IF NOT EXISTS backup_restores
                        (id INTEGER PRIMARY KEY AUTOINCREMENT,
                         job_id INTEGER NOT NULL, snapshot_id TEXT NOT NULL,
                         files_json TEXT NOT NULL DEFAULT '[]',
                         destination TEXT NOT NULL,
                         requested_by TEXT DEFAULT '',
                         status TEXT NOT NULL DEFAULT 'pending',
                         result TEXT DEFAULT '', cmd_id TEXT DEFAULT '',
                         created_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
                         updated_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')))''')
        conn.execute('''CREATE TABLE IF NOT EXISTS backup_l2_state
                        (job_id INTEGER PRIMARY KEY,
                         last_run_level TEXT NOT NULL DEFAULT 'none',
                         last_test_level TEXT NOT NULL DEFAULT 'none',
                         last_run_at TEXT, last_test_at TEXT,
                         updated_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')))''')
        conn.execute("CREATE INDEX IF NOT EXISTS idx_backup_runs_job ON backup_runs(job_id, started_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_backup_tests_job ON backup_restore_tests(job_id, run_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_backup_restores_job ON backup_restores(job_id, created_at)")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_backup_runs_report"
                     " ON backup_runs(report_id) WHERE report_id != ''")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_backup_tests_report"
                     " ON backup_restore_tests(report_id) WHERE report_id != ''")
        # Phase 5 (maintenance windows phases 2+): break-glass audit —
        # ending a window early records who did it and when, so the
        # audit log can tell an early end from a natural expiry.
        for _mw_col in (
            "ALTER TABLE maintenance_windows ADD COLUMN ended_early INTEGER DEFAULT 0",
            "ALTER TABLE maintenance_windows ADD COLUMN ended_by TEXT",
            "ALTER TABLE maintenance_windows ADD COLUMN ended_at TEXT",
        ):
            try:
                conn.execute(_mw_col)
            except Exception:
                pass

        # Security Round (2026-11-18): MFA, jti session blocklist +
        # sessions (idle timeout), per-agent sealing public keys.
        conn.execute('''CREATE TABLE IF NOT EXISTS user_mfa
                        (user_id INTEGER PRIMARY KEY,
                         secret_enc TEXT NOT NULL DEFAULT '',
                         enabled INTEGER NOT NULL DEFAULT 0,
                         created_at TEXT,
                         last_used_counter INTEGER NOT NULL DEFAULT -1,
                         verified_at TEXT)''')
        conn.execute('''CREATE TABLE IF NOT EXISTS mfa_backup_codes
                        (user_id INTEGER NOT NULL,
                         code_hash TEXT NOT NULL,
                         used_at TEXT,
                         PRIMARY KEY (user_id, code_hash))''')
        conn.execute('''CREATE TABLE IF NOT EXISTS revoked_tokens
                        (jti TEXT PRIMARY KEY,
                         user_id TEXT,
                         expires_at INTEGER NOT NULL,
                         reason TEXT,
                         revoked_at TEXT NOT NULL DEFAULT (datetime('now','localtime')))''')
        conn.execute("CREATE INDEX IF NOT EXISTS idx_revoked_tokens_expiry ON revoked_tokens(expires_at)")
        conn.execute('''CREATE TABLE IF NOT EXISTS token_sessions
                        (jti TEXT PRIMARY KEY,
                         user_id TEXT NOT NULL,
                         last_activity INTEGER NOT NULL,
                         expires_at INTEGER NOT NULL)''')
        conn.execute("CREATE INDEX IF NOT EXISTS idx_token_sessions_user ON token_sessions(user_id)")
        conn.execute('''CREATE TABLE IF NOT EXISTS agent_public_keys
                        (node_id TEXT PRIMARY KEY,
                         public_key TEXT NOT NULL,
                         key_format TEXT NOT NULL DEFAULT 'raw-point',
                         algorithm TEXT NOT NULL DEFAULT '',
                         created_at TEXT)''')
        # Phase 7 (2026-11-18): patching + runbook/script libraries.
        # Tables live in app/core/phase7.py (single source); init_db
        # creates them here so a fresh install has them from first boot.
        try:
            from app.core.phase7 import ensure_phase7_tables as _p7_tables
            _p7_tables(conn)
        except Exception:
            pass
        try:
            conn.execute("ALTER TABLE command_queue ADD COLUMN sealed INTEGER NOT NULL DEFAULT 0")
        except Exception:
            pass
        try:
            conn.execute("ALTER TABLE users ADD COLUMN mfa_required INTEGER NOT NULL DEFAULT 0")
        except Exception:
            pass

        conn.commit()
    except Exception as e:
        try:
            conn.close()
        except Exception:
            pass
        print("DB INIT FAILED during schema creation: %s" % e, flush=True)
        print("DB INIT FAILED during schema creation: %s" % e, file=_sys.stderr, flush=True)
        raise RuntimeError("Database schema creation failed: %s" % e) from e
    conn.close()


def _init_db_seed():
    """Seed defaults and run boot self-healing (NB-B3).

    Raises RuntimeError on ANY failure: the old code printed one line
    and booted with zero users (nobody could log in) while the log
    claimed only that DB init had failed. A seed failure is a boot
    failure now.
    """
    import sys as _sys
    conn = None
    try:
        conn = get_safe_conn()
        conn.execute(
            "UPDATE users SET permissions = ? WHERE role = 'ADMINISTRATOR'",
            (json.dumps(ALL_FEATURES),)
        )
        conn.commit()

        # DEFAULT_GLOBAL_THRESHOLDS_SEEDED: keep backend incident rules synced with frontend/src/lib/thresholds.ts
        try:
            _rcnt = conn.execute("SELECT COUNT(*) as cnt FROM resource_rules").fetchone()["cnt"]
            if _rcnt == 0:
                _defaults = [
                    ("GLOBAL", "CPU", 90.0, "TELEGRAM", 1, 75.0, 1),
                    ("GLOBAL", "RAM", 90.0, "TELEGRAM", 1, 85.0, 1),
                    ("GLOBAL", "DISK", 90.0, "TELEGRAM", 1, 85.0, 1),
                ]
                conn.executemany(
                    "INSERT OR IGNORE INTO resource_rules (node_id, metric, threshold, channel, duration, warning_threshold, is_active) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    _defaults
                )
                conn.commit()
        except Exception:
            pass

        cur = conn.execute("SELECT COUNT(*) as cnt FROM users")
        if cur.fetchone()["cnt"] == 0:
            from app.core.auth import hash_password
            default_hash = hash_password("admin@123")
            conn.execute(
                "INSERT INTO users (username, password_hash, full_name, email, role, permissions) VALUES (?, ?, ?, ?, ?, ?)",
                ("admin", default_hash, "Super Admin", "admin@server-doctor.io", "ADMINISTRATOR", json.dumps(ALL_FEATURES))
            )
            conn.commit()
            print("Default user created: admin / admin@123")
    except Exception as e:
        try:
            conn.close()
        except Exception:
            pass
        print("DB INIT FAILED during seeding: %s" % e, flush=True)
        print("DB INIT FAILED during seeding: %s" % e, file=_sys.stderr, flush=True)
        raise RuntimeError("Database seeding failed: %s" % e) from e
    conn.close()


def init_db():
    """Build the database: schema first, then defaults (NB-B3).

    The two phases fail independently and loudly. Schema creation runs
    before seeding, so a seeding problem can never be misreported as a
    schema problem (and vice versa).
    """
    _init_db_schema()
    _init_db_seed()


def _row_to_user_dict(row):
    d = dict(row)
    try:
        d["permissions"] = json.loads(d.get("permissions") or "[]")
    except:
        d["permissions"] = []
    d.pop("password_hash", None)
    return d

def get_user_by_username(username: str):
    try:
        conn = get_safe_conn()
        cur = conn.execute("SELECT * FROM users WHERE username = ?", (username,))
        row = cur.fetchone()
        conn.close()
        if row:
            return dict(row)
        return None
    except Exception as e:
        print(f"get_user_by_username Error: {e}")
        return None

def update_last_login(user_id):
    try:
        conn = get_safe_conn()
        conn.execute("UPDATE users SET last_login = ? WHERE id = ?",
                     (datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), user_id))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"update_last_login Error: {e}")

def get_user_by_id(user_id):
    try:
        conn = get_safe_conn()
        cur = conn.execute("SELECT id, username, full_name, email, role, permissions, created_at, last_login FROM users WHERE id = ?", (user_id,))
        row = cur.fetchone()
        conn.close()
        if row:
            return _row_to_user_dict(row)
        return None
    except Exception as e:
        print(f"get_user_by_id Error: {e}")
        return None

def get_all_users():
    try:
        conn = get_safe_conn()
        cur = conn.execute("SELECT id, username, full_name, email, role, permissions, created_at, last_login FROM users ORDER BY id ASC")
        rows = cur.fetchall()
        conn.close()
        return [_row_to_user_dict(r) for r in rows]
    except Exception as e:
        print(f"get_all_users Error: {e}")
        return []

def create_user(username, password_hash, full_name, email, role, permissions_list):
    try:
        conn = get_safe_conn()
        conn.execute(
            "INSERT INTO users (username, password_hash, full_name, email, role, permissions) VALUES (?, ?, ?, ?, ?, ?)",
            (username, password_hash, full_name, email, role, json.dumps(permissions_list))
        )
        conn.commit()
        new_id = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()["id"]
        conn.close()
        return new_id
    except sqlite3.IntegrityError:
        return None
    except Exception as e:
        print(f"create_user Error: {e}")
        return None

def update_user(user_id, full_name, email, role, permissions_list, username=None):
    try:
        conn = get_safe_conn()
        if username:
            conn.execute(
                "UPDATE users SET username = ?, full_name = ?, email = ?, role = ?, permissions = ? WHERE id = ?",
                (username, full_name, email, role, json.dumps(permissions_list), user_id)
            )
        else:
            conn.execute(
                "UPDATE users SET full_name = ?, email = ?, role = ?, permissions = ? WHERE id = ?",
                (full_name, email, role, json.dumps(permissions_list), user_id)
            )
        conn.commit()
        conn.close()
        return True
    except sqlite3.IntegrityError:
        return False
    except Exception as e:
        print(f"update_user Error: {e}")
        return False

def delete_user(user_id):
    try:
        conn = get_safe_conn()
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        print(f"delete_user Error: {e}")
        return False

def count_admins():
    try:
        conn = get_safe_conn()
        cur = conn.execute("SELECT COUNT(*) as cnt FROM users WHERE role = 'ADMINISTRATOR'")
        cnt = cur.fetchone()["cnt"]
        conn.close()
        return cnt
    except Exception as e:
        return 0

def admin_set_password(user_id, new_password_hash):
    try:
        conn = get_safe_conn()
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_password_hash, user_id))
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        print(f"admin_set_password Error: {e}")
        return False

def update_user_password(user_id, new_password_hash):
    return admin_set_password(user_id, new_password_hash)

def save_metric(node_id, hostname, cpu, ram, disk):
    try:
        conn = get_safe_conn()
        conn.execute("INSERT INTO node_metrics (node_id, hostname, cpu, ram, disk) VALUES (?, ?, ?, ?, ?)", (node_id, hostname, cpu, ram, disk))
        conn.commit()
        conn.close()
    except Exception as e:
        pass

def save_incident(node_id, hostname, service, incident_type, message, status="RESOLVED"):
    try:
        conn = get_safe_conn()
        current_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        _supp = 1 if maintenance_active(node_id) else 0
        conn.execute("""
            INSERT INTO incident_logs (timestamp, node_id, hostname, service, incident_type, message, status, suppressed)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (current_time, node_id, hostname, service, incident_type, message, status, _supp))
        conn.commit()
        conn.close()
    except Exception as e:
        pass

def get_node_hostname(node_id):
    try:
        conn = get_safe_conn()
        cur = conn.execute(
            "SELECT hostname FROM node_metrics WHERE node_id=? AND hostname IS NOT NULL AND hostname != '' ORDER BY timestamp DESC LIMIT 1",
            (node_id,)
        )
        row = cur.fetchone()
        conn.close()
        if row and row["hostname"]:
            return row["hostname"]
    except Exception:
        pass
    return _clean_node_name(node_id)

def get_node_graph_data(node_id, time_range="live"):
    try:
        if time_range == "live":
            return list(LIVE_GRAPHS_CACHE.get(node_id, []))
        conn = get_safe_conn()
        fmt = "%Y-%m-%d %H:00" if time_range == "24h" else "%Y-%m-%d"
        hours = "-24 hours" if time_range == "24h" else "-7 days" if time_range == "7d" else "-30 days"
        query = f"""
            SELECT strftime('{fmt}', timestamp, 'localtime') as t,
                   ROUND(AVG(cpu),1) as cpu, ROUND(AVG(ram),1) as ram, ROUND(AVG(disk),1) as disk
            FROM node_metrics
            WHERE node_id=? AND timestamp >= datetime('now', '{hours}')
            GROUP BY t ORDER BY t ASC
        """
        cur = conn.execute(query, (node_id,))
        rows = cur.fetchall()
        conn.close()
        return [{"time": r["t"], "cpu": r["cpu"], "ram": r["ram"], "disk": r["disk"]} for r in rows]
    except Exception as e:
        return []

def get_aggregated_fleet_data(time_range="live"):
    try:
        if time_range == "live":
            return list(FLEET_LIVE_CACHE)
        conn = get_safe_conn()
        fmt = "%Y-%m-%d %H:00" if time_range == "24h" else "%Y-%m-%d"
        hours = "-24 hours" if time_range == "24h" else "-7 days" if time_range == "7d" else "-30 days"
        query = f"""
            SELECT strftime('{fmt}', timestamp, 'localtime') as t,
                   ROUND(AVG(cpu),1) as cpu, ROUND(AVG(ram),1) as ram, ROUND(AVG(disk),1) as disk
            FROM node_metrics
            WHERE timestamp >= datetime('now', '{hours}')
            GROUP BY t ORDER BY t ASC
        """
        cur = conn.execute(query)
        rows = cur.fetchall()
        conn.close()
        return [{"time": r["t"], "cpu": r["cpu"], "ram": r["ram"], "disk": r["disk"]} for r in rows]
    except Exception as e:
        return []

# Matches heartbeat-offline detection threshold in app/api/nodes.py (_refresh_node_status)
# SD-027: shared liveness unreachable threshold.
from app.core.liveness import UNREACHABLE_AFTER_SEC as OFFLINE_GAP_THRESHOLD_SEC  # noqa: E402

def get_node_uptime(node_id, time_range="30d"):
    """Uptime % derived from node_metrics row continuity (gap-detection).
    A gap between consecutive metric rows larger than OFFLINE_GAP_THRESHOLD_SEC
    counts as downtime. Returns None when there is no metric data for this
    node in the window - caller must show 'No data', never fabricate a number."""
    try:
        days_map = {"24h": "-24 hours", "7d": "-7 days", "30d": "-30 days", "90d": "-90 days"}
        window = days_map.get(time_range, "-30 days")
        conn = get_safe_conn()
        cur = conn.execute(
            "SELECT timestamp FROM node_metrics WHERE node_id=? AND timestamp >= datetime('now', ?) ORDER BY timestamp ASC",
            (node_id, window)
        )
        rows = cur.fetchall()
        conn.close()
        if not rows:
            return None

        timestamps = [datetime.datetime.strptime(r["timestamp"], "%Y-%m-%d %H:%M:%S") for r in rows]
        window_start = timestamps[0]
        window_end = datetime.datetime.utcnow()
        total_sec = (window_end - window_start).total_seconds()
        if total_sec <= 0:
            return None

        downtime_sec = 0.0
        for i in range(1, len(timestamps)):
            gap = (timestamps[i] - timestamps[i - 1]).total_seconds()
            if gap > OFFLINE_GAP_THRESHOLD_SEC:
                downtime_sec += gap - OFFLINE_GAP_THRESHOLD_SEC

        trailing_gap = (window_end - timestamps[-1]).total_seconds()
        if trailing_gap > OFFLINE_GAP_THRESHOLD_SEC:
            downtime_sec += trailing_gap - OFFLINE_GAP_THRESHOLD_SEC

        pct = (total_sec - downtime_sec) / total_sec * 100
        return round(max(0.0, min(100.0, pct)), 2)
    except Exception:
        return None

def get_report_summary(time_range="live"):
    try:
        data = get_aggregated_fleet_data(time_range)
        if not data:
            return {"records": 0, "avg_cpu": 0, "avg_ram": 0, "avg_disk": 0, "peak_cpu": 0, "peak_ram": 0, "peak_disk": 0}
        cpus = [d["cpu"] for d in data if d.get("cpu") is not None]
        rams = [d["ram"] for d in data if d.get("ram") is not None]
        disks = [d["disk"] for d in data if d.get("disk") is not None]
        return {
            "records": len(data),
            "avg_cpu": round(sum(cpus)/len(cpus), 1) if cpus else 0,
            "avg_ram": round(sum(rams)/len(rams), 1) if rams else 0,
            "avg_disk": round(sum(disks)/len(disks), 1) if disks else 0,
            "peak_cpu": round(max(cpus), 1) if cpus else 0,
            "peak_ram": round(max(rams), 1) if rams else 0,
            "peak_disk": round(max(disks), 1) if disks else 0,
        }
    except Exception:
        return {"records": 0, "avg_cpu": 0, "avg_ram": 0, "avg_disk": 0, "peak_cpu": 0, "peak_ram": 0, "peak_disk": 0}

def get_incident_audit_logs():
    try:
        conn = get_safe_conn()
        cur = conn.execute("SELECT rowid, timestamp, node_id, hostname, node_ip, service, incident_type, message, status, occurrence_count, acknowledged_by, acknowledged_at FROM incident_logs ORDER BY timestamp DESC LIMIT 200")
        rows = cur.fetchall()
        conn.close()
        return [{
            "rowid": r[0], "timestamp": r[1], "node_id": r[2], "hostname": r[3],
            "node_ip": r[4], "service": r[5], "type": r[6], "message": r[7],
            "status": r[8], "occurrence_count": r[9] or 1,
            "acknowledged_by": r[10] or "", "acknowledged_at": r[11] or ""
        } for r in rows]
    except Exception as e:
        return []

def get_enterprise_report_data(time_range="live"):
    try:
        conn = get_safe_conn()
        if time_range == "live":
            time_expr = "substr(strftime('%H:%M:%S', timestamp, 'localtime'), 1, 7) || '0'"
            hours = "-1 hour"
        else:
            fmt = "%Y-%m-%d %H:00" if time_range == "24h" else "%Y-%m-%d"
            time_expr = f"strftime('{fmt}', timestamp, 'localtime')"
            hours = "-24 hours" if time_range == "24h" else "-7 days" if time_range == "7d" else "-30 days"

        query = f"""
            SELECT {time_expr} as t, node_id, MAX(hostname) as hostname,
                   ROUND(AVG(cpu),1) as cpu, ROUND(AVG(ram),1) as ram, ROUND(AVG(disk),1) as disk
            FROM node_metrics
            WHERE timestamp >= datetime('now', '{hours}')
            GROUP BY t, node_id
            ORDER BY t ASC, node_id ASC
        """
        cur = conn.execute(query)
        rows = cur.fetchall()
        report_data = []
        timestamps = {}
        for r in rows:
            t, n_id, hostname, cpu, ram, disk = r["t"], r["node_id"], r["hostname"], r["cpu"], r["ram"], r["disk"]
            display_name = _clean_node_name(n_id, hostname)
            if t not in timestamps: timestamps[t] = []
            timestamps[t].append({"node": n_id, "display_name": display_name, "cpu": cpu, "ram": ram, "disk": disk})
        for t in sorted(timestamps.keys()):
            nodes = timestamps[t]
            c_cpu = [n['cpu'] for n in nodes]
            c_ram = [n['ram'] for n in nodes]
            c_disk = [n['disk'] for n in nodes]
            fleet_cpu = round(sum(c_cpu)/len(c_cpu), 1) if c_cpu else 0
            fleet_ram = round(sum(c_ram)/len(c_ram), 1) if c_ram else 0
            fleet_disk = round(sum(c_disk)/len(c_disk), 1) if c_disk else 0
            report_data.append({"t": t, "scope": "FLEET", "display_name": "All Nodes (Average)", "type": "AVERAGE", "cpu": fleet_cpu, "ram": fleet_ram, "disk": fleet_disk})
            for n in nodes:
                report_data.append({"t": t, "scope": n['node'], "display_name": n['display_name'], "type": "RAW", "cpu": n['cpu'], "ram": n['ram'], "disk": n['disk']})
        conn.close()
        return report_data
    except Exception as e:
        return []

def get_license_data():
    try:
        conn = get_safe_conn()
        cur = conn.execute("SELECT * FROM license_vault LIMIT 1")
        row = cur.fetchone()
        conn.close()
        if row:
            keys = row.keys()
            # Phase 3: the new licence columns are plain text (see
            # init_db), so they are read back as-is — never base64-decoded.
            _sig = row["signature_valid"] if "signature_valid" in keys else None
            # Workstream B: the Manager activation token is Fernet-
            # encrypted at rest, like the licence key; pre-round plain
            # values pass through decrypt_secret unchanged.
            _token = ""
            if "license_token" in keys and row["license_token"]:
                try:
                    _token = _decrypt_stored_secret(_decode_val(row["license_token"]))
                except Exception:
                    _token = ""
            return {
                "hw_key": _decode_val(row["hardware_key"]),
                # Security Round (2026-11-18): the licence key is
                # Fernet-encrypted at rest; decrypt_secret passes
                # pre-round plain values through unchanged.
                "lic_key": _decrypt_stored_secret(_decode_val(row["license_key"])),
                "company": _decode_val(row["company"]),
                "expiry": _decode_val(row["expiry"]),
                "status": row["status"],
                "reg_date": _decode_val(row["reg_date"]) if "reg_date" in keys else "",
                "max_nodes": _decode_val(row["max_nodes"]) if "max_nodes" in keys else "1",
                "tier": row["tier"] if "tier" in keys else "",
                "key_source": row["key_source"] if "key_source" in keys else "",
                "signature_valid": (int(_sig) if _sig is not None and str(_sig) != "" else None),
                "last_validated_at": row["last_validated_at"] if "last_validated_at" in keys else "",
                "last_usage_warning": row["last_usage_warning"] if "last_usage_warning" in keys else "",
                "plan_tier": row["plan_tier"] if "plan_tier" in keys else "",
                "license_token": _token,
                "manager_url": _decode_val(row["manager_url"]) if "manager_url" in keys else "",
                "manager_reachable": row["manager_reachable"] if "manager_reachable" in keys else None,
                "last_reverify_at": row["last_reverify_at"] if "last_reverify_at" in keys else "",
                "software_mode": row["software_mode"] if "software_mode" in keys else "",
                # Register redesign (2026-11-25, WS2): Type stored
                # with the activation ("New" / "Re-registration").
                "registration_type": row["registration_type"] if "registration_type" in keys else "",
                "licence_record": row["licence_record"] if "licence_record" in keys else "",
                "last_seen_date": row["last_seen_date"] if "last_seen_date" in keys else "",
                "last_checkin": row["last_checkin"] if "last_checkin" in keys else "",
            }
        return None
    except Exception as e:
        print(f"Fetch License Error: {e}")
        return None

def save_license_data(hw_key, lic_key, company, reg_date, expiry, max_nodes="1", status="ACTIVE",
                     tier=None, key_source=None, signature_valid=None,
                     last_validated_at=None, last_usage_warning=None,
                     plan_tier=None, license_token=None, manager_url=None,
                     manager_reachable=None, last_reverify_at=None,
                     software_mode=None, registration_type=None,
                     licence_record=None, last_seen_date=None, last_checkin=None):
    """Save the single license_vault row.

    Phase 3: the new keyword arguments are optional and sticky — when a
    caller does not pass one, the value already stored is kept (the old
    DELETE + INSERT wiped them otherwise, which would have lost the
    usage-warning dedupe level on every sync). Existing callers pass
    only the original seven arguments and are unaffected.
    """
    try:
        _prev = get_license_data() or {}
        if tier is None:
            tier = _prev.get("tier") or ""
        if key_source is None:
            key_source = _prev.get("key_source") or ""
        if signature_valid is None:
            signature_valid = _prev.get("signature_valid")
        if last_validated_at is None:
            last_validated_at = _prev.get("last_validated_at") or ""
        if last_usage_warning is None:
            last_usage_warning = _prev.get("last_usage_warning") or ""
        # Workstream B: same sticky rule for the Manager activation
        # fields. manager_reachable is tri-state (True/False/None for
        # "never probed") so None means "keep the stored value"; pass
        # an explicit True/False to change it.
        if plan_tier is None:
            plan_tier = _prev.get("plan_tier") or ""
        if license_token is None:
            license_token = _prev.get("license_token") or ""
        if manager_url is None:
            manager_url = _prev.get("manager_url") or ""
        if manager_reachable is None:
            manager_reachable = _prev.get("manager_reachable")
        if last_reverify_at is None:
            last_reverify_at = _prev.get("last_reverify_at") or ""
        # Offline expiry (2026-11-21): same sticky rule — a caller
        # that does not pass a mode keeps the stored one, so a verify
        # response that omits software_mode never blanks it.
        if software_mode is None:
            software_mode = _prev.get("software_mode") or ""
        # Register redesign (2026-11-25, WS2): same sticky rule for
        # the registration Type ("New" / "Re-registration").
        if registration_type is None:
            registration_type = _prev.get("registration_type") or ""
        # Offline expiry lock (2026-12-20): sticky like the rest, so
        # a caller that does not pass them never wipes the signed
        # record or the clock-rollback guard.
        if licence_record is None:
            licence_record = _prev.get("licence_record") or ""
        if last_seen_date is None:
            last_seen_date = _prev.get("last_seen_date") or ""
        if last_checkin is None:
            last_checkin = _prev.get("last_checkin") or ""
        conn = get_safe_conn()
        conn.execute("DELETE FROM license_vault")
        conn.execute("""
            INSERT INTO license_vault
            (hardware_key, license_key, company, reg_date, expiry, max_nodes, status,
             tier, key_source, signature_valid, last_validated_at, last_usage_warning,
             plan_tier, license_token, manager_url, manager_reachable, last_reverify_at,
             software_mode, registration_type, licence_record, last_seen_date, last_checkin)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            _encode_val(str(hw_key or "")),
            # Security Round (2026-11-18): encrypt the licence key at
            # rest (Fernet, enc:v1: prefix, base64-wrapped as before).
            _encode_val(_encrypt_stored_secret(str(lic_key or ""))),
            _encode_val(str(company or "")),
            _encode_val(str(reg_date or "")),
            _encode_val(str(expiry or "")),
            _encode_val(str(max_nodes or "1")),
            status,
            str(tier or ""),
            str(key_source or ""),
            signature_valid,
            str(last_validated_at or ""),
            str(last_usage_warning or ""),
            str(plan_tier or ""),
            # The Manager token is a credential: encrypt it at rest
            # exactly like the licence key.
            _encode_val(_encrypt_stored_secret(str(license_token or ""))),
            _encode_val(str(manager_url or "")),
            (1 if manager_reachable else 0) if manager_reachable is not None else None,
            str(last_reverify_at or ""),
            str(software_mode or ""),
            str(registration_type or ""),
            str(licence_record or ""),
            str(last_seen_date or ""),
            str(last_checkin or "")
        ))
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        print(f"CRITICAL ERROR SAVING LICENSE: {e}")
        return False


def get_pending_registration():
    """Read the offline-saved pending registration, or None.

    Register redesign (2026-11-25, WS2): the "Update Offline" record
    — company, Type, hardware key, software key (FULL, decrypted),
    mode, Manager URL, saved/checked timestamps. A pending record is
    NOT an activation: nothing here is read by activation_state().
    """
    try:
        conn = get_safe_conn()
        cur = conn.execute(
            "SELECT * FROM license_pending_registration WHERE id = 1")
        row = cur.fetchone()
        conn.close()
        if not row:
            return None
        keys = row.keys()
        return {
            "company": _decode_val(row["company"]) if "company" in keys else "",
            "registration_type": row["registration_type"] if "registration_type" in keys else "",
            "hardware_key": _decode_val(row["hardware_key"]) if "hardware_key" in keys else "",
            "software_key": _decrypt_stored_secret(_decode_val(row["software_key"])) if "software_key" in keys and row["software_key"] else "",
            "software_mode": row["software_mode"] if "software_mode" in keys else "",
            "manager_url": _decode_val(row["manager_url"]) if "manager_url" in keys else "",
            "saved_at": row["saved_at"] if "saved_at" in keys else "",
            "last_checked_at": row["last_checked_at"] if "last_checked_at" in keys else "",
        }
    except Exception as e:
        print(f"Fetch Pending Registration Error: {e}")
        return None


def save_pending_registration(hw_key, software_key, company, manager_url="",
                              software_mode="Rental", registration_type="New",
                              saved_at=None, last_checked_at=None):
    """Store (or replace) the single pending registration row.

    No verification happens here — the key is stored exactly as
    entered and only the License Manager can verify it, on the next
    online check-in. The software key is encrypted at rest exactly
    like the vault licence key. Returns True on success.
    """
    try:
        import datetime as _dt
        now = _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        conn = get_safe_conn()
        conn.execute(
            "INSERT INTO license_pending_registration"
            " (id, company, registration_type, hardware_key, software_key,"
            "  software_mode, manager_url, saved_at, last_checked_at)"
            " VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(id) DO UPDATE SET company=excluded.company,"
            " registration_type=excluded.registration_type,"
            " hardware_key=excluded.hardware_key,"
            " software_key=excluded.software_key,"
            " software_mode=excluded.software_mode,"
            " manager_url=excluded.manager_url,"
            " saved_at=excluded.saved_at,"
            " last_checked_at=excluded.last_checked_at",
            (_encode_val(str(company or "")),
             str(registration_type or "New"),
             _encode_val(str(hw_key or "")),
             _encode_val(_encrypt_stored_secret(str(software_key or ""))),
             str(software_mode or "Rental"),
             _encode_val(str(manager_url or "")),
             str(saved_at or now),
             str(last_checked_at or "")))
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        print(f"CRITICAL ERROR SAVING PENDING REGISTRATION: {e}")
        return False


def clear_pending_registration():
    """Delete the pending registration row (after a successful online
    activation, which supersedes it). Returns True on success."""
    try:
        conn = get_safe_conn()
        conn.execute("DELETE FROM license_pending_registration WHERE id = 1")
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        print(f"Clear Pending Registration Error: {e}")
        return False


def save_hardware_key(hw_key):
    """Persist only the hardware fingerprint in license_vault,
    creating the row when none exists yet. Used by
    app/core/hardware.py so first boot can store the fingerprint
    before any licence is activated. Returns True on success."""
    try:
        prev = get_license_data() or {}
        if prev:
            return save_license_data(
                hw_key=str(hw_key or ""),
                lic_key=prev.get("lic_key", ""),
                company=prev.get("company", ""),
                reg_date=prev.get("reg_date", ""),
                expiry=prev.get("expiry", ""),
                max_nodes=prev.get("max_nodes", "1"),
                status=prev.get("status") or "UNLICENSED",
            )
        conn = get_safe_conn()
        conn.execute(
            "INSERT INTO license_vault (hardware_key, license_key, company, "
            "reg_date, expiry, max_nodes, status) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (_encode_val(str(hw_key or "")), _encode_val(""),
             _encode_val(""), _encode_val(""), _encode_val(""),
             _encode_val("1"), "UNLICENSED"),
        )
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        print(f"CRITICAL ERROR SAVING HARDWARE KEY: {e}")
        return False
