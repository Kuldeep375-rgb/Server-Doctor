#!/usr/bin/env python3
"""Auto-migration simplification verification (temp DB only).

Covers: known legacy node auto-issued a per-agent secret, unknown
node refused, pending dedup, stale pending re-issue, active node
left alone, fresh token install refused, upgrade download allowed,
migrated node refuses the shared token.

Run: ~/workspace/.sd-test-venv/bin/python tests/test_auto_migration.py
"""
import os
import sys
import tempfile
import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_TEMP_DIR = tempfile.mkdtemp(prefix="sd-automig-tests-")
_TEMP_DB = os.path.join(_TEMP_DIR, "test.db")
import app.core.db as _db
_db.DB_PATH = _TEMP_DB
_db.init_db()
import app.api.settings as _settings
_settings.DB_PATH = _TEMP_DB

from app.api.settings import get_db
from app.api.fleet_auth import maybe_auto_migrate_sync, _last_attempt
from app.api.installers import (
    get_agent_token, installer_download_allowed)
from app.core.agent_auth import authenticate_agent_sync

PASSED, FAILED = [], []


def check(name, cond, extra=""):
    (PASSED if cond else FAILED).append(name)
    print("%s: %s %s" % ("PASS" if cond else "FAIL", name, extra))


conn = get_db()
conn.execute("INSERT INTO node_state (node_id, data, updated_at) "
             "VALUES ('NODE-KNOWN', '{}', '2026-12-01')")
conn.execute("CREATE TABLE IF NOT EXISTS installs (install_id TEXT "
             "PRIMARY KEY, node_id TEXT, status TEXT, created_at TEXT)")
conn.execute("INSERT INTO installs VALUES ('iid1','NODE-KNOWN','active',"
             "'2026-12-01')")
conn.commit()
conn.close()

token = get_agent_token()

# Unknown node: refused, no credential created.
check("unknown node refused",
      maybe_auto_migrate_sync("NODE-STRANGER") == "unknown")
conn = get_db()
check("no credential for stranger",
      conn.execute("SELECT COUNT(*) FROM agent_credentials "
                   "WHERE node_id='NODE-STRANGER'").fetchone()[0] == 0)
conn.close()

# Known legacy node: secret issued automatically.
check("known node issued",
      maybe_auto_migrate_sync("NODE-KNOWN") == "issued")
conn = get_db()
row = conn.execute("SELECT migration_state FROM agent_credentials "
                   "WHERE node_id='NODE-KNOWN'").fetchone()
check("credential pending", row and row[0] == "pending", str(row))
cmd = conn.execute("SELECT status, install_id FROM command_queue "
                   "WHERE node_id='NODE-KNOWN' AND "
                   "action='rotate_secret'").fetchall()
check("rotate_secret queued once", len(cmd) == 1 and cmd[0][0] == "PENDING",
      str(cmd))
check("command carries install_id", cmd and cmd[0][1] == "iid1")
conn.close()

# Immediate retry: throttled, then pending (no duplicate issue).
check("retry throttled",
      maybe_auto_migrate_sync("NODE-KNOWN") == "throttled")
_last_attempt.clear()
check("retry while pending is a no-op",
      maybe_auto_migrate_sync("NODE-KNOWN") == "pending")
conn = get_db()
check("still one command",
      conn.execute("SELECT COUNT(*) FROM command_queue WHERE "
                   "node_id='NODE-KNOWN' AND action='rotate_secret' "
                   "AND status='PENDING'").fetchone()[0] == 1)
conn.close()

# Dual-accept while pending: fleet token still authenticates.
ok, method, _ = authenticate_agent_sync("NODE-KNOWN", "", token)
check("pending dual-accepts fleet token", ok and method == "fleet_token")

# Stale pending (command expired, issued long ago): re-issued.
conn = get_db()
old = (datetime.datetime.now()
       - datetime.timedelta(hours=2)).isoformat()
conn.execute("UPDATE agent_credentials SET created_at=? "
             "WHERE node_id='NODE-KNOWN'", (old,))
conn.execute("UPDATE command_queue SET status='EXPIRED' "
             "WHERE node_id='NODE-KNOWN'")
conn.commit()
conn.close()
_last_attempt.clear()
check("stale pending re-issued",
      maybe_auto_migrate_sync("NODE-KNOWN") == "issued")

# Active: left alone, fleet token refused for the node.
conn = get_db()
conn.execute("UPDATE agent_credentials SET migration_state='active' "
             "WHERE node_id='NODE-KNOWN'")
conn.commit()
conn.close()
_last_attempt.clear()
check("active node untouched",
      maybe_auto_migrate_sync("NODE-KNOWN") == "active")
ok, _, reason = authenticate_agent_sync("NODE-KNOWN", "", token)
check("migrated node refuses fleet token",
      not ok and reason == "legacy_token_refused_migrated", reason)

# Installer downloads: fresh token install refused, code ok,
# upgrade with valid token ok, upgrade with bad token refused.
ok, reason = installer_download_allowed(token, False, False)
check("fresh token install refused", not ok and "one-time" in reason,
      reason)
check("fresh code install allowed",
      installer_download_allowed("", True, False)[0])
check("upgrade with valid token allowed",
      installer_download_allowed(token, False, True)[0])
check("upgrade with bad token refused",
      not installer_download_allowed("bogus", False, True)[0])

print("\n%d passed, %d failed" % (len(PASSED), len(FAILED)))
sys.exit(1 if FAILED else 0)
