#!/usr/bin/env python3
"""Infrastructure Assets update flow (22 Dec 2026): staging a newer
agent version from the Assets page makes it the update target for
the nodes the admin selects there. The admin's explicit selection
replaces the old per-node opt-in step; checksum verification,
rollback, offline queueing and same-version skip are unchanged.

Covers, on a throwaway temp DB only (never the live DB):
 A. No staged record -> target is the live agent version.
 B. Staged older/equal version -> target stays the live version.
 C. Staged newer version -> target is the staged version and the
    queued payload carries record_id + both platform hashes.
 D. Same-version node is skipped (up_to_date, nothing queued).
 E. Offline node queues as pending_offline (runs on reconnect).
 F. Dedup: a second queue for the same node is already_queued.
 G. Staged record with missing hashes -> refused (fail-safe).
 H. latest_staged_record ignores non-staged statuses and picks
    the newest staged record.

Run: ~/workspace/.sd-test-venv/bin/python tests/test_assets_update_flow.py
"""
import sys
import os
import json
import sqlite3
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_TEMP_DIR = tempfile.mkdtemp(prefix="sd-assetsupd-tests-")
_TEMP_DB = os.path.join(_TEMP_DIR, "test.db")
import app.core.db as _db
_db.DB_PATH = _TEMP_DB
import app.api.settings as _settings
_settings.DB_PATH = _TEMP_DB
_db.init_db()

from app.core import agent_updates as au
from app.api.installers import AGENT_VERSION
from app.api import nodes as nodes_api

au.ensure_tables()

PASSED = []
FAILED = []


def check(name, cond, extra=""):
    if cond:
        PASSED.append(name)
        print("PASS: %s" % name)
    else:
        FAILED.append(name)
        print("FAIL: %s %s" % (name, extra))


def _conn():
    conn = sqlite3.connect(_TEMP_DB, timeout=20)
    conn.row_factory = sqlite3.Row
    return conn


def _seed(version, status="staged", linux="a" * 64, windows="b" * 64,
          created="2026-12-22 10:00:00"):
    conn = _conn()
    cur = conn.execute(
        "INSERT INTO agent_updates"
        " (version, target, status, sha256, previous_version, cmd_ids,"
        "  created_at, created_by, notes, linux_sha256, windows_sha256)"
        " VALUES (?, 'agent', ?, 'x', '', '[]', ?, 'test', '', ?, ?)",
        (version, status, created, linux, windows))
    conn.commit()
    rid = cur.lastrowid
    conn.close()
    return rid


def _clear_records():
    conn = _conn()
    conn.execute("DELETE FROM agent_updates")
    conn.execute("DELETE FROM command_queue")
    conn.commit()
    conn.close()


def _node(version, online=True):
    return {"agent_version": version, "is_online": online,
            "install_id": "INST-TEST"}


# A. No staged record
_clear_records()
target, rec = nodes_api._update_target()
check("A no staged record -> live version target",
      target == AGENT_VERSION and rec is None,
      "target=%r rec=%r" % (target, rec))

# B. Staged older and equal versions never lower the target
_seed("0.1")
target, rec = nodes_api._update_target()
check("B staged older -> live version target",
      target == AGENT_VERSION and rec is None, "target=%r" % target)
_clear_records()
_seed(AGENT_VERSION)
target, rec = nodes_api._update_target()
check("B staged equal -> live version target",
      target == AGENT_VERSION and rec is None, "target=%r" % target)

# C. Staged newer version becomes the target; payload is the pin
_clear_records()
rid = _seed("99.0")
target, rec = nodes_api._update_target()
check("C staged newer -> staged target",
      target == "99.0" and rec and rec["id"] == rid,
      "target=%r rec=%r" % (target, rec))
conn = _conn()
res = nodes_api._queue_upgrade(conn, "NODE-C", _node(AGENT_VERSION))
conn.commit()
check("C online old node queued", res["state"] == "queued", repr(res))
row = conn.execute(
    "SELECT payload FROM command_queue WHERE node_id='NODE-C'"
    " AND action='upgrade_agent'").fetchone()
payload = json.loads(row["payload"]) if row else {}
check("C payload carries record_id + hashes + version",
      payload.get("record_id") == rid
      and payload.get("version") == "99.0"
      and payload.get("linux_sha256") == "a" * 64
      and payload.get("windows_sha256") == "b" * 64,
      repr(payload))

# D. Same-version node skipped
res = nodes_api._queue_upgrade(conn, "NODE-D", _node("99.0"))
check("D node on target version skipped",
      res["state"] == "up_to_date", repr(res))
row = conn.execute(
    "SELECT COUNT(*) AS c FROM command_queue WHERE node_id='NODE-D'"
).fetchone()
check("D nothing queued for up-to-date node", row["c"] == 0)

# E. Offline node pending
res = nodes_api._queue_upgrade(conn, "NODE-E",
                               _node(AGENT_VERSION, online=False))
conn.commit()
check("E offline node pending_offline",
      res["state"] == "pending_offline", repr(res))

# F. Dedup
res = nodes_api._queue_upgrade(conn, "NODE-C", _node(AGENT_VERSION))
check("F second queue deduped", res["state"] == "already_queued",
      repr(res))
conn.close()

# G. Missing hashes -> fail-safe refusal
_clear_records()
_seed("99.0", linux="", windows="")
conn = _conn()
res = nodes_api._queue_upgrade(conn, "NODE-G", _node(AGENT_VERSION))
check("G missing checksum refused", res["state"] == "failed", repr(res))
row = conn.execute(
    "SELECT COUNT(*) AS c FROM command_queue WHERE node_id='NODE-G'"
).fetchone()
check("G nothing queued on refusal", row["c"] == 0)
conn.close()

# H. latest_staged_record: newest staged only
_clear_records()
_seed("98.0", created="2026-12-22 09:00:00")
_seed("97.0", status="rolled_back", created="2026-12-22 11:00:00")
newest = _seed("99.0", created="2026-12-22 10:00:00")
rec = au.latest_staged_record()
check("H newest staged record wins, rolled_back ignored",
      rec and rec["id"] == newest and rec["version"] == "99.0",
      repr(rec))

print("\n%d passed, %d failed" % (len(PASSED), len(FAILED)))
sys.exit(1 if FAILED else 0)
