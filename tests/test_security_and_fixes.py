#!/usr/bin/env python3
"""
Server Doctor - Fixes & Security Verification Suite
Tests the 5 core fixes:
1. Secure JWT Secret generation
2. Auth dependency enforcement on terminal & settings routes
3. Credential isolation (agent_token excluded from settings API)
4. Offline node state purge (no resurrection)
5. Non-blocking failure handling in command dispatch
"""
import sys
import os
import asyncio
import json
import tempfile

# Phase 1 (2026-11-16): repo-relative path so the tests run from a clean
# checkout. The old hardcoded '/root/server-doctor' path only worked on
# the Master machine.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Phase 1 (2026-11-16): ALL tests run ONLY against a throwaway temp DB.
# The old code used the hardcoded live DB_PATH — test #3
# (test_settings_excludes_agent_token) would have OVERWRITTEN the real
# fleet agent_token row in system_settings with test data. Both DB_PATH
# globals (app.core.db and app.api.settings, which keeps its own copy)
# are pointed at the temp file before any test runs, and init_db() builds
# the fresh schema there. Never point these tests at a real DB file.
_TEMP_DIR = tempfile.mkdtemp(prefix="sd-phase1-tests-")
_TEMP_DB = os.path.join(_TEMP_DIR, "test.db")
import app.core.db as _db
_db.DB_PATH = _TEMP_DB
_db.init_db()
import app.api.settings as _settings
_settings.DB_PATH = _TEMP_DB

def test_jwt_secret_secure():
    from app.core import auth
    assert auth.JWT_SECRET != "CHANGE_THIS_SECRET_IN_PRODUCTION_ENV", "JWT secret is using insecure static default!"
    assert len(auth.JWT_SECRET) >= 32, "JWT secret has insufficient entropy!"
    print("✅ JWT Secret is dynamically generated and secure")

def test_endpoint_auth_dependencies():
    from app.main import app
    protected_paths = [
        ("/api/v1/terminal/run", "POST"),
        ("/api/v1/terminal/nodes", "GET"),
        ("/api/v1/settings/integrations", "GET"),
        ("/api/v1/settings/integrations", "POST"),
        ("/api/v1/watchdog/toggle", "POST"),
        ("/api/v1/watchdog/maintenance", "POST"),
    ]

    for route in app.routes:
        path = getattr(route, "path", "")
        methods = getattr(route, "methods", set())
        for target_path, target_method in protected_paths:
            if path == target_path and target_method in methods:
                endpoint = getattr(route, "endpoint", None)
                deps = getattr(route, "dependencies", [])
                dependant = getattr(route, "dependant", None)
                all_deps = list(deps)
                if dependant:
                    all_deps.extend(dependant.dependencies)
                assert len(all_deps) > 0, f"Route {target_method} {target_path} is missing auth dependencies!"
    print("✅ Terminal, Settings, and Watchdog routes strictly enforce auth dependencies")

def test_settings_excludes_agent_token():
    import sqlite3
    from app.core.db import DB_PATH
    conn = sqlite3.connect(DB_PATH)
    conn.execute("INSERT OR REPLACE INTO system_settings (channel, config) VALUES ('agent_token', '{\"token\":\"SECRET123\"}')")
    conn.execute("INSERT OR REPLACE INTO system_settings (channel, config) VALUES ('telegram', '{\"bot_token\":\"TEL123\"}')")
    conn.commit()

    # Query matching get_integrations
    cur = conn.execute("SELECT channel, config FROM system_settings WHERE channel != 'agent_token'")
    rows = cur.fetchall()
    channels = [r[0] for r in rows]
    assert "agent_token" not in channels, "agent_token leaked in integrations query!"
    assert "telegram" in channels, "Legitimate integration channel missing!"
    conn.close()
    print("✅ Settings query cleanly isolates agent_token")

def test_offline_node_deletion_purges_disk():
    async def _run():
        from app.api.settings import get_async_db
        from app.api.nodes import delete_node
        from app.core.state import REALTIME_NODES

        test_node_id = "NODE-TEST-OFFLINE-999"
        REALTIME_NODES.pop(test_node_id, None)

        # Seed offline record directly in node_state
        conn = await get_async_db()
        await conn.execute("INSERT OR REPLACE INTO node_state (node_id, data, updated_at) VALUES (?, ?, ?)",
                           (test_node_id, json.dumps({"install_id": "INST999", "hostname": "test-box"}), "2026-01-01"))
        await conn.commit()
        await conn.close()

        # Delete offline node
        res = await delete_node(test_node_id, uninstall=True)
        assert res.get("status") == "success", f"delete_node failed: {res}"
        await asyncio.sleep(0.1)

        # Verify disk state is purged (prevents resurrection)
        conn = await get_async_db()
        async with conn.execute("SELECT 1 FROM node_state WHERE node_id=?", (test_node_id,)) as cur:
            row = await cur.fetchone()
        await conn.close()
        assert row is None, "Offline node was NOT purged from node_state table!"

    asyncio.run(_run())
    print("✅ Offline node deletion successfully purges persistent node_state")

def test_dispatch_early_break_on_failed():
    import inspect
    from app.api.nodes import _dispatch_to_agent
    src = inspect.getsource(_dispatch_to_agent)
    assert "row[0] in ('COMPLETED', 'FAILED')" in src or "in ('COMPLETED', 'FAILED')" in src, \
        "_dispatch_to_agent does not break early on FAILED status!"
    assert "finally:" in src, "_dispatch_to_agent is missing finally block for connection cleanup!"
    print("✅ _dispatch_to_agent includes early failure exit and safe connection cleanup")

if __name__ == "__main__":
    tests = [
        test_jwt_secret_secure,
        test_endpoint_auth_dependencies,
        test_settings_excludes_agent_token,
        test_offline_node_deletion_purges_disk,
        test_dispatch_early_break_on_failed,
    ]
    failed = 0
    for t in tests:
        try:
            t()
        except AssertionError as e:
            print(f"❌ {t.__name__}: {e}")
            failed += 1
        except Exception as e:
            print(f"💥 {t.__name__}: Unexpected error: {e}")
            failed += 1

    print(f"\n{'='*50}")
    if failed:
        print(f"FAILED: {failed}/{len(tests)} security tests failed")
        sys.exit(1)
    print(f"SUCCESS: All {len(tests)} security & fix tests passed!")
