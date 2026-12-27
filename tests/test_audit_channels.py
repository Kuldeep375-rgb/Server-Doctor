#!/usr/bin/env python3
"""Server Doctor - Audit + Notification Channels verification suite.

Audit workstream (2026-11-16), temp DB only. Never point these tests
at a real DB file.

Covers the fixes made in this workstream:
- NB-AUDIT-1 (HIGH): email/WhatsApp senders read the integration config
  flat, but Settings saves email/WhatsApp nested inside a JSON-encoded
  ``webhook_url`` string — so no real email or WhatsApp alert could ever
  deliver even though the Test button passed. The senders now unwrap
  the nesting (``_integration_config``).
- NB-AUDIT-2: an unknown channel used to fall through to Telegram
  silently. It now fails honestly and sends nowhere.
- NB-AUDIT-3: SMTP port 465 (implicit TLS, Gmail) used to get STARTTLS
  and always fail. Port 465 now uses SMTP_SSL, in the sender and in
  the Settings test endpoint.
- NB-AUDIT-4: the email test endpoint returned str(e) in its error,
  unlike the other channel tests. It now returns a generic message.
- NB-AUDIT-5: user create/edit accepted any role string and any
  permission string from the API. Only ADMINISTRATOR / OPERATOR /
  VIEWER and permissions from ALL_FEATURES are accepted now; blank
  usernames and display names are refused.
- Login flows: 5 failed logins -> 401, 6th -> 429 with Retry-After
  (Phase 2 behaviour, re-proven here through the real endpoint);
  a newly created user signs in directly with the password set for
  them (changes batch 1, 2026-11-17 — no forced change, ever) and
  reaches protected endpoints with the token at once.
"""
import sys
import os
import json
import sqlite3
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_TEMP_DIR = tempfile.mkdtemp(prefix="sd-audit-tests-")
_TEMP_DB = os.path.join(_TEMP_DIR, "test.db")

import app.core.db as _db
_db.DB_PATH = _TEMP_DB
_db.init_db()

import app.api.settings as _settings
_settings.DB_PATH = _TEMP_DB

# The receiver imports get_db from settings, so patching the settings
# module's DB_PATH steers every sender at the same time.
import app.api.receiver as receiver


def _seed_integrations():
    """Seed integration rows in the EXACT shape Settings.tsx saves:
    telegram flat, email/WhatsApp/webhook nested in webhook_url."""
    conn = sqlite3.connect(_TEMP_DB)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS system_settings "
        "(channel TEXT PRIMARY KEY, config TEXT)")
    conn.execute(
        "INSERT OR REPLACE INTO system_settings VALUES (?, ?)",
        ("telegram", json.dumps({
            "channel": "telegram", "is_active": True,
            "bot_token": "TESTBOTTOKEN", "chat_id": "111222333"})))
    conn.execute(
        "INSERT OR REPLACE INTO system_settings VALUES (?, ?)",
        ("email", json.dumps({
            "channel": "email", "is_active": True,
            "webhook_url": json.dumps({
                "smtp_host": "smtp.gmail.com", "smtp_port": "587",
                "username": "alerts@example.com",
                "password": "app-password-secret",
                "from_email": "alerts@example.com",
                "to_email": "owner@example.com",
                "is_active": True})})))
    conn.execute(
        "INSERT OR REPLACE INTO system_settings VALUES (?, ?)",
        ("whatsapp", json.dumps({
            "channel": "whatsapp", "is_active": True,
            "webhook_url": json.dumps({
                "twilio_sid": "ACtestSid123",
                "twilio_auth": "twilio-auth-secret",
                "from_number": "+14155238886",
                "to_number": "+919876543210",
                "is_active": True})})))
    conn.commit()
    conn.close()


class _FakeResponse:
    def __init__(self, status_code=200):
        self.status_code = status_code


class _FakeSMTP:
    """Records every SMTP call; stands in for smtplib.SMTP/SMTP_SSL."""
    instances = []

    def __init__(self, host, port):
        self.host = host
        self.port = port
        self.starttls_called = False
        self.logged_in = None
        self.sent = []
        _FakeSMTP.instances.append(self)

    def starttls(self):
        self.starttls_called = True

    def login(self, username, password):
        self.logged_in = (username, password)

    def send_message(self, msg):
        self.sent.append(msg)

    def quit(self):
        pass


def test_integration_config_unwraps_nested_rows():
    _seed_integrations()
    email = receiver._integration_config("email")
    assert email.get("smtp_host") == "smtp.gmail.com", email
    assert email.get("username") == "alerts@example.com", email
    assert email.get("to_email") == "owner@example.com", email
    wa = receiver._integration_config("whatsapp")
    assert wa.get("twilio_sid") == "ACtestSid123", wa
    assert wa.get("to_number") == "+919876543210", wa
    tg = receiver._integration_config("telegram")
    assert tg.get("bot_token") == "TESTBOTTOKEN", tg
    assert receiver._integration_config("nosuch") == {}
    print("PASS _integration_config unwraps nested email/WhatsApp rows and reads flat Telegram rows")


def test_email_sender_delivers_from_nested_config():
    _seed_integrations()
    calls = []
    real_smtp, real_ssl = receiver.smtplib.SMTP, receiver.smtplib.SMTP_SSL
    receiver.smtplib.SMTP = lambda h, p: calls.append(("SMTP", h, p)) or _FakeSMTP(h, p)
    receiver.smtplib.SMTP_SSL = lambda h, p: calls.append(("SSL", h, p)) or _FakeSMTP(h, p)
    try:
        ok, detail = receiver.send_direct_email(
            "node-1", "CPU", "CRITICAL", "Limit Exceeded", "cpu at 99%")
        assert ok, detail
        assert calls[0] == ("SMTP", "smtp.gmail.com", 587), calls
        inst = _FakeSMTP.instances[-1]
        assert inst.starttls_called, "STARTTLS must be used on port 587"
        assert inst.logged_in == ("alerts@example.com", "app-password-secret"), inst.logged_in
        assert len(inst.sent) == 1 and inst.sent[0]["To"] == "owner@example.com"
        assert "app-password-secret" not in detail, "Secret must never appear in the result detail"
    finally:
        receiver.smtplib.SMTP, receiver.smtplib.SMTP_SSL = real_smtp, real_ssl
    print("PASS Email sender delivers from the nested saved config (host, STARTTLS, login, recipient)")


def test_email_sender_port_465_uses_implicit_tls():
    _seed_integrations()
    conn = sqlite3.connect(_TEMP_DB)
    row = conn.execute(
        "SELECT config FROM system_settings WHERE channel='email'").fetchone()[0]
    conf = json.loads(row)
    inner = json.loads(conf["webhook_url"])
    inner["smtp_port"] = "465"
    conf["webhook_url"] = json.dumps(inner)
    conn.execute("UPDATE system_settings SET config=? WHERE channel='email'",
                 (json.dumps(conf),))
    conn.commit()
    conn.close()
    calls = []
    real_smtp, real_ssl = receiver.smtplib.SMTP, receiver.smtplib.SMTP_SSL
    receiver.smtplib.SMTP = lambda h, p: calls.append(("SMTP", h, p)) or _FakeSMTP(h, p)
    receiver.smtplib.SMTP_SSL = lambda h, p: calls.append(("SSL", h, p)) or _FakeSMTP(h, p)
    try:
        ok, detail = receiver.send_direct_email(
            "node-1", "CPU", "CRITICAL", "Limit Exceeded", "cpu at 99%")
        assert ok, detail
        assert calls[0] == ("SSL", "smtp.gmail.com", 465), calls
        assert not _FakeSMTP.instances[-1].starttls_called, "STARTTLS must not run on port 465"
    finally:
        receiver.smtplib.SMTP, receiver.smtplib.SMTP_SSL = real_smtp, real_ssl
    print("PASS Email sender uses SMTP_SSL (no STARTTLS) on port 465")


def test_whatsapp_sender_posts_to_correct_twilio_url():
    _seed_integrations()
    posted = []
    real_post = receiver.requests.post

    def fake_post(url, data=None, json=None, auth=None, timeout=None):
        posted.append({"url": url, "data": data, "auth": auth})
        return _FakeResponse(201)

    receiver.requests.post = fake_post
    try:
        ok, detail = receiver.send_direct_whatsapp(
            "node-1", "CPU", "CRITICAL", "Limit Exceeded", "cpu at 99%")
        assert ok, detail
        assert len(posted) == 1
        assert posted[0]["url"] == (
            "https://api.twilio.com/2010-04-01/Accounts/ACtestSid123/Messages.json"
        ), posted[0]["url"]
        assert "None" not in posted[0]["url"], "SID must come from the saved config, never None"
        assert posted[0]["data"]["From"] == "whatsapp:+14155238886"
        assert posted[0]["data"]["To"] == "whatsapp:+919876543210"
        assert posted[0]["auth"] == ("ACtestSid123", "twilio-auth-secret")
        assert "twilio-auth-secret" not in detail
    finally:
        receiver.requests.post = real_post
    print("PASS WhatsApp sender posts to the correct Twilio URL with the saved SID and numbers")


def test_telegram_sender_posts_with_saved_token():
    _seed_integrations()
    posted = []
    real_post = receiver.requests.post

    def fake_post(url, data=None, json=None, auth=None, timeout=None):
        posted.append({"url": url, "json": json})
        return _FakeResponse(200)

    receiver.requests.post = fake_post
    try:
        ok, detail = receiver.send_direct_telegram(
            "node-1", "CPU", "CRITICAL", "Limit Exceeded", "cpu at 99%")
        assert ok, detail
        assert posted[0]["url"] == (
            "https://api.telegram.org/botTESTBOTTOKEN/sendMessage"), posted[0]["url"]
        assert posted[0]["json"]["chat_id"] == "111222333"
    finally:
        receiver.requests.post = real_post
    print("PASS Telegram sender posts with the saved bot token and chat ID")


def test_unconfigured_channel_fails_honestly():
    conn = sqlite3.connect(_TEMP_DB)
    conn.execute("DELETE FROM system_settings")
    conn.commit()
    conn.close()
    ok, detail = receiver.send_direct_email("n", "CPU", "X", "A", "m")
    assert not ok and "not configured" in detail, detail
    ok, detail = receiver.send_direct_whatsapp("n", "CPU", "X", "A", "m")
    assert not ok and "not configured" in detail, detail
    ok, detail = receiver.send_direct_telegram("n", "CPU", "X", "A", "m")
    assert not ok and "not configured" in detail, detail
    print("PASS Unconfigured Telegram/email/WhatsApp senders fail honestly instead of pretending success")


def test_incomplete_nested_config_fails_before_calling_provider():
    conn = sqlite3.connect(_TEMP_DB)
    conn.execute(
        "INSERT OR REPLACE INTO system_settings VALUES (?, ?)",
        ("email", json.dumps({
            "channel": "email", "is_active": True,
            "webhook_url": json.dumps({
                "smtp_host": "smtp.gmail.com", "smtp_port": "587",
                "username": "alerts@example.com",
                "to_email": "owner@example.com",
                "is_active": True})})))  # password missing
    conn.commit()
    conn.close()
    called = []
    real_smtp = receiver.smtplib.SMTP
    receiver.smtplib.SMTP = lambda h, p: called.append((h, p)) or _FakeSMTP(h, p)
    try:
        ok, detail = receiver.send_direct_email("n", "CPU", "X", "A", "m")
        assert not ok and "incomplete" in detail, detail
        assert called == [], "No SMTP connection may be attempted with a missing password"
    finally:
        receiver.smtplib.SMTP = real_smtp
    print("PASS Incomplete saved email config fails honestly before any provider call")


def test_unknown_channel_sends_nowhere():
    _seed_integrations()
    posted = []
    real_post = receiver.requests.post
    receiver.requests.post = lambda *a, **k: posted.append(a) or _FakeResponse(200)
    try:
        ok, detail = receiver._send_by_channel(
            "PIGEON", "node-1", "CPU", "CRITICAL", "Limit Exceeded", "cpu at 99%")
        assert not ok and "Unknown notification channel" in detail, detail
        assert posted == [], "An unknown channel must not fall through to Telegram"
    finally:
        receiver.requests.post = real_post
    print("PASS Unknown channel fails honestly and sends to no channel (no silent Telegram fallback)")


def test_channel_targets_come_from_nested_rows():
    _seed_integrations()
    assert receiver._channel_target("EMAIL") == "owner@example.com"
    assert receiver._channel_target("WHATSAPP") == "+919876543210"
    assert receiver._channel_target("TELEGRAM") == "111222333"
    print("PASS Delivery-log targets (email address, phone, chat ID) read from the nested saved rows")


def test_email_test_endpoint_never_returns_provider_error_text():
    import asyncio
    from app.api.settings import test_integration

    class _BoomSMTP:
        def __init__(self, *a, **k):
            raise RuntimeError("SMTP AUTH FAILED [secret-marker-123]")

    real_smtp = _settings.smtplib.SMTP
    _settings.smtplib.SMTP = _BoomSMTP
    try:
        result = asyncio.run(test_integration({
            "channel": "email", "smtp_host": "smtp.gmail.com",
            "smtp_port": 587, "username": "alerts@example.com",
            "password": "app-password-secret",
            "to_email": "owner@example.com"}))
    finally:
        _settings.smtplib.SMTP = real_smtp
    assert result["status"] == "error", result
    assert "secret-marker-123" not in result["message"], result
    assert "app-password-secret" not in result["message"], result
    assert "SMTP" in result["message"] and "app password" in result["message"], result
    print("PASS Email test endpoint reports failure honestly without provider error text or secrets")


def _mini_app():
    """Small FastAPI app with only the auth + users routers, for the
    login/register flow tests (the full app is exercised live)."""
    from fastapi import FastAPI
    from app.api import auth as auth_api
    from app.api import users as users_api
    app = FastAPI()
    app.include_router(auth_api.router)
    app.include_router(users_api.router)
    return app


def test_login_rate_limit_429_and_user_validation():
    from fastapi.testclient import TestClient
    client = TestClient(_mini_app(), raise_server_exceptions=False)

    # Seeded admin signs in directly with the default password —
    # no forced change (changes batch 1, 2026-11-17).
    res = client.post("/api/v1/auth/login",
                      json={"username": "admin", "password": "admin@123"})
    assert res.status_code == 200, res.text
    assert "must_change_password" not in res.json(), res.text
    admin_headers = {"Authorization": f"Bearer {res.json()['access_token']}"}

    # NB-AUDIT-5: made-up roles, unknown permissions and blank names
    # are refused at the API, not just in the form.
    bad_role = client.post("/api/v1/users", json={
        "username": "mallory", "password": "mallory-password-12",
        "full_name": "Mallory", "email": "", "role": "SUPERUSER",
        "permissions": []}, headers=admin_headers)
    assert bad_role.status_code == 400 and "ADMINISTRATOR, OPERATOR or VIEWER" in bad_role.text, bad_role.text
    bad_perm = client.post("/api/v1/users", json={
        "username": "mallory", "password": "mallory-password-12",
        "full_name": "Mallory", "email": "", "role": "OPERATOR",
        "permissions": ["servers", "god_mode"]}, headers=admin_headers)
    assert bad_perm.status_code == 400 and "god_mode" in bad_perm.text, bad_perm.text
    blank = client.post("/api/v1/users", json={
        "username": "   ", "password": "blank-name-password-12",
        "full_name": "Blank", "email": "", "role": "OPERATOR",
        "permissions": []}, headers=admin_headers)
    assert blank.status_code == 400 and "Username is required" in blank.text, blank.text

    # Valid users: OPERATOR and VIEWER both create, and both sign in
    # directly with the password set for them — no forced change.
    for username, role in (("op-one", "OPERATOR"), ("view-one", "VIEWER")):
        res = client.post("/api/v1/users", json={
            "username": username, "password": f"{username}-password-12",
            "full_name": f"{username} User", "email": "", "role": role,
            "permissions": ["dashboard"]}, headers=admin_headers)
        assert res.status_code == 200, res.text
        login = client.post("/api/v1/auth/login", json={
            "username": username, "password": f"{username}-password-12"})
        assert login.status_code == 200, login.text
        assert "must_change_password" not in login.json(), login.text
        # New users reach protected endpoints with their token at once
        # (/me needs only a valid token; /users itself is admin-only).
        ok = client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {login.json()['access_token']}"})
        assert ok.status_code == 200, ok.text
        assert ok.json()["username"] == username, ok.text

    # Duplicate username is refused honestly.
    dup = client.post("/api/v1/users", json={
        "username": "op-one", "password": "another-password-12",
        "full_name": "Copy", "email": "", "role": "OPERATOR",
        "permissions": []}, headers=admin_headers)
    assert dup.status_code == 400 and "already exists" in dup.text, dup.text

    # Edit to a made-up role is refused too.
    users = client.get("/api/v1/users", headers=admin_headers).json()
    op = [u for u in users if u["username"] == "op-one"][0]
    edit = client.put(f"/api/v1/users/{op['id']}", json={
        "username": "op-one", "full_name": "Op One", "email": "",
        "role": "ROOT", "permissions": []}, headers=admin_headers)
    assert edit.status_code == 400, edit.text

    # Rate limit, through the real endpoint: 5 failures -> 401,
    # 6th -> 429 with Retry-After. A distinct username keeps this
    # bucket separate from the admin logins above.
    for i in range(5):
        res = client.post("/api/v1/auth/login", json={
            "username": "op-one", "password": "wrong-password"})
        assert res.status_code == 401, (i, res.text)
    res = client.post("/api/v1/auth/login", json={
        "username": "op-one", "password": "wrong-password"})
    assert res.status_code == 429, res.text
    assert "Retry-After" in res.headers, res.headers
    assert "Too many failed login attempts" in res.text, res.text
    print("PASS Login 429 after 5 failures (Retry-After present); user create/edit validation (roles, permissions, blank, duplicate); new users sign in directly and reach protected endpoints")


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_") and callable(v)]
    failed = 0
    for fn in tests:
        try:
            fn()
        except Exception as exc:
            failed += 1
            print(f"FAIL {fn.__name__}: {exc!r}")
    print(f"{len(tests) - failed}/{len(tests)} audit tests passed")
    sys.exit(1 if failed else 0)
