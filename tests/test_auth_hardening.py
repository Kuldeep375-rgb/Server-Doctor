#!/usr/bin/env python3
"""
Server Doctor - Phase 2 Auth Hardening verification suite.

Covers B8 (JWT secret persistence + rotation), B9 (password policy —
the forced change was REMOVED 2026-11-17, changes batch 1, owner
order: the seeded admin signs in directly with admin@123 and no
account is ever refused for using an admin-assigned password), B11
(login rate limiting), CORS config and secret masking. ALL tests run
ONLY against a throwaway temp DB — the same pattern as
tests/test_security_and_fixes.py. Never point these tests at a real
DB file.
"""
import sys
import os
import asyncio
import importlib
import json
import sqlite3
import stat
import tempfile

# Repo-relative path so the tests run from a clean checkout.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Temp DB FIRST, before any app module that reads DB_PATH is imported.
_TEMP_DIR = tempfile.mkdtemp(prefix="sd-phase2-tests-")
_TEMP_DB = os.path.join(_TEMP_DIR, "test.db")
import app.core.db as _db
_db.DB_PATH = _TEMP_DB
_db.init_db()
import app.api.settings as _settings
_settings.DB_PATH = _TEMP_DB

_SECRET_FILE = os.path.join(_TEMP_DIR, "jwt_secret")


def test_jwt_secret_persisted_to_file():
    from app.core import auth
    assert os.path.exists(_SECRET_FILE), f"JWT secret file not created at {_SECRET_FILE}"
    mode = stat.S_IMODE(os.stat(_SECRET_FILE).st_mode)
    assert mode == 0o600, f"JWT secret file permissions are {oct(mode)}, expected 0o600"
    with open(_SECRET_FILE, "r") as handle:
        stored = handle.read().strip()
    assert len(stored) >= 32, "Persisted JWT secret is too short"
    assert stored == auth.JWT_SECRET, "In-memory JWT secret does not match the persisted file"
    assert auth.get_jwt_secret_info()["source"] == "file", "Secret source should be 'file'"
    assert auth.get_jwt_secret_info()["ephemeral"] is False, "File-backed secret must not be ephemeral"
    print("PASS JWT secret persisted to file with mode 0600 and matches the live secret")


def test_jwt_secret_survives_reimport():
    """Simulates a backend restart: re-importing the auth module must
    load the SAME secret from the file, so old tokens stay valid."""
    from app.core import auth
    before = auth.JWT_SECRET
    importlib.reload(auth)
    assert auth.JWT_SECRET == before, "JWT secret changed across re-import (restart would log everyone out)"
    print("PASS JWT secret survives module reload (restart keeps sessions valid)")


def test_jwt_secret_rotation_invalidates_old_token():
    from app.core import auth
    old_token = auth.create_access_token(1, "admin", "ADMINISTRATOR")
    assert auth.decode_access_token(old_token)["username"] == "admin"
    info = auth.rotate_jwt_secret()
    assert auth.JWT_SECRET != old_token and len(auth.JWT_SECRET) >= 32
    with open(_SECRET_FILE, "r") as handle:
        assert handle.read().strip() == auth.JWT_SECRET, "Rotated secret was not written to the file"
    try:
        auth.decode_access_token(old_token)
        raise AssertionError("Old token still verifies after rotation")
    except Exception as exc:
        assert "Invalid session" in str(exc) or "expired" in str(exc).lower(), f"Unexpected decode error: {exc}"
    new_token = auth.create_access_token(1, "admin", "ADMINISTRATOR")
    assert auth.decode_access_token(new_token)["username"] == "admin"
    print("PASS Rotation writes a new secret to the file, old tokens fail, new tokens work")


def test_jwt_secret_env_override():
    from app.core import auth
    env_secret = "e" * 64
    os.environ["SERVER_DOCTOR_JWT_SECRET"] = env_secret
    try:
        importlib.reload(auth)
        assert auth.JWT_SECRET == env_secret, "Environment secret did not take precedence"
        assert auth.get_jwt_secret_info()["source"] == "env"
    finally:
        del os.environ["SERVER_DOCTOR_JWT_SECRET"]
        importlib.reload(auth)
    assert auth.JWT_SECRET != env_secret, "Secret did not revert to the file after env removal"
    print("PASS Environment secret takes precedence; removing it reverts to the file secret")


def test_password_policy():
    from app.core.auth import validate_new_password
    assert validate_new_password("short") is not None, "Short password accepted"
    assert "12" in validate_new_password("short"), "Policy error does not state the 12-character rule"
    assert validate_new_password("") is not None, "Empty password accepted"
    assert validate_new_password("long-enough-password") is None, "Valid password rejected"
    assert validate_new_password("123456789012") is None, "Exactly-12 password rejected"
    print("PASS Password policy: minimum 12 characters, error states the rule")


def test_default_admin_logs_in_directly():
    """Changes batch 1 (2026-11-17): the seeded admin signs in with
    admin@123 and lands straight on the product — no forced password
    change, no flag, ever. The old default 'admin' no longer works."""
    from app.core.db import get_user_by_username
    from app.core.auth import verify_password
    user = get_user_by_username("admin")
    assert user is not None, "Seeded admin user missing"
    assert verify_password("admin@123", user["password_hash"]), "Seeded admin password is not admin@123"
    assert not verify_password("admin", user["password_hash"]), "Old default password 'admin' still works"
    print("PASS Seeded admin logs in directly with admin@123; old 'admin' rejected; no forced change")


def test_no_forced_change_choke_point():
    """Changes batch 1: get_current_user never refuses a valid token
    for a password reason — every protected endpoint is reachable
    with the token alone."""
    from app.core import auth
    from starlette.requests import Request
    from fastapi.security import HTTPAuthorizationCredentials

    token = auth.create_access_token(1, "admin", "ADMINISTRATOR")

    def _request(path):
        scope = {
            "type": "http", "http_version": "1.1", "method": "GET",
            "scheme": "http", "path": path, "query_string": b"",
            "headers": [(b"host", b"127.0.0.1:8001")],
            "client": ("127.0.0.1", 50000), "server": ("127.0.0.1", 8001),
        }
        return Request(scope)

    async def _run():
        creds = HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)
        me = await auth.get_current_user(_request("/api/v1/auth/me"), creds)
        assert me["username"] == "admin", "Valid token could not call /me"
        protected = await auth.get_current_user(_request("/api/v1/settings/integrations"), creds)
        assert protected["username"] == "admin", "Valid token refused on a protected endpoint"

    asyncio.run(_run())
    print("PASS Valid token reaches /me and protected endpoints; no password-change choke point")


def test_change_password_flow_and_policy():
    """Dedicated user (admin password untouched): wrong current -> 401,
    short new -> 400, good new -> success and the new password verifies.
    No flag is set or cleared anywhere — the change is the whole story."""
    from app.core.db import create_user, get_user_by_username
    from app.core.auth import hash_password, verify_password
    from app.api.auth import change_password, ChangePasswordPayload
    from fastapi import HTTPException

    user_id = create_user(
        "phase2-user", hash_password("initial-password-123"),
        "Phase2 User", "phase2@example.com", "OPERATOR", ["dashboard"],
    )
    assert user_id, "Could not create test user"
    current = {"id": str(user_id), "username": "phase2-user", "role": "OPERATOR"}

    async def _run():
        try:
            await change_password(
                ChangePasswordPayload(current_password="wrong-password", new_password="a-much-longer-password-1"),
                current,
            )
            raise AssertionError("Wrong current password accepted")
        except HTTPException as exc:
            assert exc.status_code == 401
        try:
            await change_password(
                ChangePasswordPayload(current_password="initial-password-123", new_password="short"),
                current,
            )
            raise AssertionError("Short new password accepted")
        except HTTPException as exc:
            assert exc.status_code == 400 and "12" in str(exc.detail)
        result = await change_password(
            ChangePasswordPayload(current_password="initial-password-123", new_password="a-much-longer-password-1"),
            current,
        )
        assert result["status"] == "success"

    asyncio.run(_run())
    assert verify_password("a-much-longer-password-1",
                           get_user_by_username("phase2-user")["password_hash"]), \
        "New password does not verify after the change"
    assert not verify_password("initial-password-123",
                               get_user_by_username("phase2-user")["password_hash"]), \
        "Old password still works after the change"
    print("PASS Change-password: 401 on wrong current, 400 on short new, success updates the password")


def test_login_rate_limit():
    """Direct endpoint calls with a fake request: 5 failures -> 401,
    6th -> 429 with Retry-After; casing shares one bucket; a success
    clears the bucket."""
    from starlette.requests import Request
    from app.api.auth import login, LoginPayload, _LOGIN_ATTEMPTS
    from fastapi import HTTPException

    _LOGIN_ATTEMPTS.clear()

    def _request():
        scope = {
            "type": "http", "http_version": "1.1", "method": "POST",
            "scheme": "http", "path": "/api/v1/auth/login", "query_string": b"",
            "headers": [(b"host", b"127.0.0.1:8001")],
            "client": ("127.0.0.1", 50001), "server": ("127.0.0.1", 8001),
        }
        return Request(scope)

    async def _run():
        # Casing shares one bucket: ADMIN, Admin, aDmIn all count together.
        for name in ["ADMIN", "Admin", "aDmIn", "admin", "ADMIN"]:
            try:
                await login(_request(), LoginPayload(username=name, password="wrong-password"))
                raise AssertionError(f"Wrong password accepted for {name}")
            except HTTPException as exc:
                assert exc.status_code == 401, f"Expected 401, got {exc.status_code}"
        try:
            await login(_request(), LoginPayload(username="admin", password="wrong-password"))
            raise AssertionError("6th failed login was not rate-limited")
        except HTTPException as exc:
            assert exc.status_code == 429, f"Expected 429, got {exc.status_code}"
            assert exc.headers and "Retry-After" in exc.headers, "429 response has no Retry-After header"
            assert int(exc.headers["Retry-After"]) > 0, "Retry-After must be positive"

        # A success clears the bucket: 4 failures, then the right
        # password works, then one more failure is 401 again (not 429).
        _LOGIN_ATTEMPTS.clear()
        for _ in range(4):
            try:
                await login(_request(), LoginPayload(username="admin", password="wrong-password"))
            except HTTPException as exc:
                assert exc.status_code == 401
        ok = await login(_request(), LoginPayload(username="admin", password="admin@123"))
        assert ok.get("access_token"), "Correct login failed after 4 failures"
        try:
            await login(_request(), LoginPayload(username="admin", password="wrong-password"))
            raise AssertionError("Wrong password accepted after bucket clear")
        except HTTPException as exc:
            assert exc.status_code == 401, f"Expected 401 after bucket clear, got {exc.status_code}"

    asyncio.run(_run())
    print("PASS Rate limit: 5 failures -> 429 + Retry-After, casing shares a bucket, success clears it")


def test_secret_masking_integrations():
    """GET masks every secret (top-level and inside webhook_url JSON);
    saving the masked form back keeps the stored secrets; a new value
    replaces the stored one; testing with the placeholder is refused."""
    import app.api.settings as settings_mod

    conn = sqlite3.connect(_TEMP_DB)
    conn.execute(
        "INSERT OR REPLACE INTO system_settings (channel, config) VALUES ('telegram', ?)",
        (json.dumps({"bot_token": "LIVE-TEL-SECRET-123", "chat_id": "999", "is_active": True}),),
    )
    conn.execute(
        "INSERT OR REPLACE INTO system_settings (channel, config) VALUES ('email', ?)",
        (json.dumps({"channel": "email", "is_active": True,
                     "webhook_url": json.dumps({"smtp_host": "smtp.example.com", "username": "ops@example.com",
                                                "password": "SMTP-PASS-456", "to_email": "me@example.com"})}),),
    )
    conn.execute(
        "INSERT OR REPLACE INTO system_settings (channel, config) VALUES ('whatsapp', ?)",
        (json.dumps({"channel": "whatsapp", "is_active": True,
                     "webhook_url": json.dumps({"twilio_sid": "AC123", "twilio_auth": "TWILIO-AUTH-789",
                                                "from_number": "+100", "to_number": "+200"})}),),
    )
    conn.commit()
    conn.close()

    async def _run():
        rows = await settings_mod.get_integrations(_auth={})
        # ensure_ascii=False: the placeholder is non-ASCII bullets, and
        # the live API sends them literally (Starlette JSONResponse).
        blob = json.dumps(rows, ensure_ascii=False)
        for secret in ("LIVE-TEL-SECRET-123", "SMTP-PASS-456", "TWILIO-AUTH-789"):
            assert secret not in blob, f"Secret {secret} leaked in GET /integrations response"
        assert settings_mod.MASKED_VALUE in blob, "Masked placeholder missing from response"
        assert "999" in blob and "smtp.example.com" in blob, "Non-secret fields must pass through unmasked"

        # Save the masked form back: stored secrets must survive.
        telegram_row = next(r for r in rows if r["channel"] == "telegram")
        await settings_mod.save_integration(
            {"channel": "telegram", "is_active": True,
             "bot_token": settings_mod.MASKED_VALUE, "chat_id": "999"}, _auth={})
        email_row = next(r for r in rows if r["channel"] == "email")
        await settings_mod.save_integration(
            {"channel": "email", "is_active": True, "webhook_url": email_row["webhook_url"]}, _auth={})

        conn = sqlite3.connect(_TEMP_DB)
        stored_tel = json.loads(conn.execute(
            "SELECT config FROM system_settings WHERE channel='telegram'").fetchone()[0])
        stored_mail = json.loads(conn.execute(
            "SELECT config FROM system_settings WHERE channel='email'").fetchone()[0])
        conn.close()
        # Security Round (2026-11-18): stored secrets are now
        # Fernet-encrypted at rest, so the raw row holds enc:v1:, not
        # the plaintext — compare after decrypting, which is what the
        # senders do at the point of use. The guarantee under test is
        # unchanged: a masked save must preserve the secret.
        assert stored_tel["bot_token"].startswith("enc:v1:"), \
            "Telegram token not encrypted at rest"
        assert settings_mod.decrypt_config_dict(stored_tel)["bot_token"] == "LIVE-TEL-SECRET-123", \
            "Masked save overwrote the Telegram token"
        assert json.loads(settings_mod.decrypt_config_dict(stored_mail)["webhook_url"])["password"] == "SMTP-PASS-456", \
            "Masked save overwrote the SMTP password"

        # A genuinely new value replaces the stored one.
        await settings_mod.save_integration(
            {"channel": "telegram", "is_active": True,
             "bot_token": "BRAND-NEW-TOKEN-1", "chat_id": "999"}, _auth={})
        conn = sqlite3.connect(_TEMP_DB)
        stored_tel = json.loads(conn.execute(
            "SELECT config FROM system_settings WHERE channel='telegram'").fetchone()[0])
        conn.close()
        # Security Round (2026-11-18): the new value is stored
        # encrypted at rest; decrypt to compare.
        assert settings_mod.decrypt_config_dict(stored_tel)["bot_token"] == "BRAND-NEW-TOKEN-1", \
            "New secret value was not saved"

        # Testing with the placeholder is refused honestly.
        refused = await settings_mod.test_integration(
            {"channel": "telegram", "bot_token": settings_mod.MASKED_VALUE, "chat_id": "999"}, _auth={})
        assert refused["status"] == "error" and "hidden" in refused["message"], \
            f"Masked test not refused: {refused}"

    asyncio.run(_run())
    print("PASS Secrets masked in GET, masked save keeps stored values, new value replaces, masked test refused")


def test_cors_config():
    import re
    from app.main import _cors_config
    old_origins = os.environ.pop("SERVER_DOCTOR_CORS_ORIGINS", None)
    old_all = os.environ.pop("SERVER_DOCTOR_CORS_ALLOW_ALL", None)
    try:
        cfg = _cors_config()
        assert cfg["allow_origins"] != ["*"], "Default CORS must never be '*'"
        assert cfg["allow_origin_regex"], "Default CORS must carry the LAN-scoped regex"
        # The default regex must match real LAN/dashboard origins and
        # refuse a public origin.
        assert re.match(cfg["allow_origin_regex"], "http://192.168.1.10:8081"), \
            "Default CORS regex does not match a LAN origin"
        assert re.match(cfg["allow_origin_regex"], "http://localhost:8081"), \
            "Default CORS regex does not match localhost"
        assert not re.match(cfg["allow_origin_regex"], "https://evil.example.com"), \
            "Default CORS regex allows a public origin"

        os.environ["SERVER_DOCTOR_CORS_ORIGINS"] = "http://192.168.1.10:8081, http://localhost:8081"
        cfg = _cors_config()
        assert cfg["allow_origins"] == ["http://192.168.1.10:8081", "http://localhost:8081"]
        assert cfg["allow_origin_regex"] is None

        del os.environ["SERVER_DOCTOR_CORS_ORIGINS"]
        os.environ["SERVER_DOCTOR_CORS_ALLOW_ALL"] = "1"
        cfg = _cors_config()
        assert cfg["allow_origins"] == ["*"], "Explicit dev allow-all must be the only path to '*'"
    finally:
        os.environ.pop("SERVER_DOCTOR_CORS_ORIGINS", None)
        os.environ.pop("SERVER_DOCTOR_CORS_ALLOW_ALL", None)
        if old_origins is not None:
            os.environ["SERVER_DOCTOR_CORS_ORIGINS"] = old_origins
        if old_all is not None:
            os.environ["SERVER_DOCTOR_CORS_ALLOW_ALL"] = old_all
    print("PASS CORS: default is LAN-scoped regex (never '*'), env allowlist is exact, '*' needs explicit dev flag")


if __name__ == "__main__":
    tests = [
        test_jwt_secret_persisted_to_file,
        test_jwt_secret_survives_reimport,
        test_jwt_secret_rotation_invalidates_old_token,
        test_jwt_secret_env_override,
        test_password_policy,
        test_default_admin_logs_in_directly,
        test_no_forced_change_choke_point,
        test_change_password_flow_and_policy,
        test_login_rate_limit,
        test_secret_masking_integrations,
        test_cors_config,
    ]
    failed = 0
    for t in tests:
        try:
            t()
        except AssertionError as e:
            print(f"FAIL {t.__name__}: {e}")
            failed += 1
        except Exception as e:
            print(f"ERROR {t.__name__}: Unexpected error: {type(e).__name__}: {e}")
            failed += 1

    print(f"\n{'='*50}")
    if failed:
        print(f"FAILED: {failed}/{len(tests)} auth hardening tests failed")
        sys.exit(1)
    print(f"SUCCESS: All {len(tests)} auth hardening tests passed!")
