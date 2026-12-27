#!/usr/bin/env python3
"""
Server Doctor — Workstream B licence activation verification suite.

Covers the client-side License Manager activation (2026-11-18):
stable hardware fingerprint, Manager activation success/failure
paths, the hard gate (403 LICENSE_NOT_ACTIVATED), and the 30-day
offline grace window.

ALL tests run ONLY against a throwaway temp DB. Never point these
tests at a real DB file. The vendor License Manager is replaced by a
scripted fake installed on requests.post (the only call the activation
code makes to the Manager), so no network is ever used.
"""
import sys
import os
import datetime
import json
import sqlite3
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Temp DB FIRST, before any app module that reads DB_PATH is imported.
_TEMP_DIR = tempfile.mkdtemp(prefix="sd-licact-tests-")
_TEMP_DB = os.path.join(_TEMP_DIR, "test.db")
os.environ["SERVER_DOCTOR_DB_PATH"] = _TEMP_DB
import app.core.db as _db
_db.DB_PATH = _TEMP_DB
_db.init_db()
import app.api.settings as _settings
_settings.DB_PATH = _TEMP_DB

import requests as _requests

# ---------------------------------------------------------------------------
# Scripted fake License Manager (installed on requests.post before
# app.main is imported, so every Manager call in the app uses it).
# ---------------------------------------------------------------------------
FAKE = {"mode": "unreachable"}  # active | invalid | expired | revoked | unreachable | error500
FAKE_ACTIVE = {
    "status": "ACTIVE",
    "company": "Acme Corp",
    "expiry": (datetime.date.today() + datetime.timedelta(days=365)).isoformat(),
    "max_nodes": 25,
    "plan_tier": "professional",
    "amc_status": "active",
    "enabled_features": ["monitoring"],
    "token": "manager-token-abc123",
}


class _FakeResponse:
    def __init__(self, status_code, payload):
        self.status_code = status_code
        self._payload = payload
        self.content = json.dumps(payload).encode("utf-8")

    def json(self):
        return self._payload



# --- WS2 signed verify responses (2026-12-19) -----------------------
# The real License Manager signs every /api/verify response and echoes
# the request nonce inside the signed body; Server Doctor rejects
# unsigned/forged/replayed answers as "unreachable". This fake
# Manager therefore signs with a fixed TEST-ONLY keypair and the
# matching public key is handed to Server Doctor through its env
# override, exactly like a deployment against a throwaway Manager.
import hashlib as _hashlib
_TEST_MANAGER_SEED = _hashlib.sha256(
    b"SD TEST manager verify-signing seed - test only").digest()
from app.core import license as _license_core_for_fake
from app.core import activation as _activation_core_for_fake
os.environ["SERVER_DOCTOR_MANAGER_PUBLIC_KEY_HEX"] = \
    _license_core_for_fake._public_key_from_seed(
        _TEST_MANAGER_SEED).hex()


def _sign_fake_response(resp, request_json):
    import base64 as _base64
    payload = dict(resp._payload)
    nonce = (request_json or {}).get("nonce")
    if nonce:
        payload["nonce"] = nonce
    signature = _license_core_for_fake._sign_with_seed(
        _activation_core_for_fake.canonical_verify_message(
            resp.status_code, payload),
        _TEST_MANAGER_SEED)
    payload["signature"] = _base64.urlsafe_b64encode(
        signature).decode("ascii").rstrip("=")
    resp._payload = payload
    resp.content = json.dumps(payload).encode("utf-8")
    return resp


def _fake_post(url, json=None, timeout=None, **kwargs):
    return _sign_fake_response(
        _fake_post_unsigned(url, json=json, timeout=timeout, **kwargs),
        json)


def _fake_post_unsigned(url, json=None, timeout=None, **kwargs):
    assert "/api/verify" in url, "Unexpected Manager call: %s" % url
    mode = FAKE["mode"]
    if mode == "active":
        return _FakeResponse(200, dict(FAKE_ACTIVE))
    if mode == "invalid":
        return _FakeResponse(403, {"detail": "INVALID_KEY_OR_HARDWARE"})
    if mode == "expired":
        return _FakeResponse(403, {"detail": "LICENSE_EXPIRED"})
    if mode == "revoked":
        return _FakeResponse(403, {"detail": "LICENSE_REVOKED"})
    if mode == "error500":
        return _FakeResponse(500, {"detail": "boom"})
    raise _requests.exceptions.ConnectionError("fake manager unreachable")


_REAL_POST = _requests.post
_requests.post = _fake_post

from fastapi.testclient import TestClient
import app.main as _main
from app.core import hardware as _hw
from app.core import activation as _act
from app.core import license as _lic
from app.core.db import get_license_data, save_license_data

_TODAY = datetime.date.today()
_FUTURE = (_TODAY + datetime.timedelta(days=365)).isoformat()
_SHORT_KEY = "DS-AB12-CD34-EF56"


def _clear_vault():
    # Use a short busy timeout and few retries: with the lifespan
    # workers running, a plain DELETE can hit "database is locked"
    # (leaked app connections hold the file — see note on _client()).
    # This file therefore never starts the lifespan (no workers), so
    # a lock here would be a real bug, not worker contention.
    import time as _time
    last_exc = None
    for _attempt in range(3):
        try:
            conn = sqlite3.connect(_TEMP_DB, timeout=5)
            conn.execute("PRAGMA busy_timeout = 5000")
            conn.execute("DELETE FROM license_vault")
            conn.commit()
            conn.close()
            return
        except sqlite3.OperationalError as exc:
            last_exc = exc
            _time.sleep(0.5)
    raise last_exc


def _seed_activation(days_ago=0, status="ACTIVE", expiry=_FUTURE,
                     key_source="mothership"):
    """Seed a Manager activation verified ``days_ago`` days ago."""
    verified = (datetime.datetime.now()
                - datetime.timedelta(days=days_ago)).strftime("%Y-%m-%d %H:%M:%S")
    save_license_data(
        hw_key=_hw.get_hardware_key(),
        lic_key=_SHORT_KEY,
        company="Acme Corp",
        reg_date=_TODAY.isoformat(),
        expiry=expiry,
        max_nodes="25",
        status=status,
        tier="licensed",
        key_source=key_source,
        signature_valid=0,
        last_validated_at=verified,
        plan_tier="professional",
        license_token="manager-token-abc123",
        manager_url="http://192.168.56.20:9000",
        manager_reachable=True,
        last_reverify_at=verified,
    )


def _login_token(client):
    res = client.post("/api/v1/auth/login",
                      json={"username": "admin", "password": "admin@123"})
    assert res.status_code == 200, "Login failed: %s" % res.text
    return res.json()["access_token"]


def _client():
    # NOTE: tests use the client WITHOUT a `with` block on purpose, so
    # the app lifespan never runs. The lifespan starts background
    # workers (node-state flusher, SSL, backup scheduler, telephony,
    # network) that open SQLite connections and never close them —
    # after a few TestClient sessions the process holds dozens of open
    # connections to the temp DB and later writes fail with "database
    # is locked" (observed 2026-11-18: ~40 open FDs to test.db). The
    # licence paths under test need no workers, so skipping the
    # lifespan keeps the suite deterministic. The leaked-connection
    # behaviour is pre-existing app behaviour, not something this
    # workstream changes; it is recorded in WORKSTREAM-B-NOTES.md.
    return TestClient(_main.app, raise_server_exceptions=False)


# ---------------------------------------------------------------------------
# (a) Fingerprint stable across two calls, persisted, correct format.
# ---------------------------------------------------------------------------
def test_fingerprint_stable_across_calls():
    _clear_vault()
    first = _hw.get_hardware_key()
    second = _hw.get_hardware_key()
    assert first == second, "Fingerprint changed between calls"
    assert _hw.is_valid_fingerprint(first), "Bad fingerprint format: %s" % first
    stored = (get_license_data() or {}).get("hw_key")
    assert stored == first, "Fingerprint was not persisted in license_vault"
    print("PASS fingerprint stable + persisted: %s" % first)


# ---------------------------------------------------------------------------
# (b) Activate success stores the activation in license_vault.
# ---------------------------------------------------------------------------
def test_activate_success_stores_activation():
    _clear_vault()
    FAKE["mode"] = "active"
    client = _client()  # no `with`: lifespan workers stay off (see note below)
    res = client.post("/api/v1/license/activate", json={
        "company": "Acme Corp",
        "software_key": _SHORT_KEY,
        "manager_url": "",
    })
    assert res.status_code == 200, "Activate failed: %s" % res.text
    body = res.json()
    assert body.get("status") == "success", body
    data = get_license_data()
    assert data is not None, "No license_vault row after activation"
    assert data["status"] == "ACTIVE", data
    assert data["company"] == "Acme Corp", data
    assert data["max_nodes"] == "25", data
    assert data["plan_tier"] == "professional", data
    assert data["license_token"] == "manager-token-abc123", data
    assert data["manager_url"] == "http://192.168.56.20:9000", data
    assert data["last_validated_at"], "last_validated_at not stamped"
    # The token must not sit in clear text in the raw row.
    conn = _db.get_safe_conn()
    raw = conn.execute(
        "SELECT license_token FROM license_vault").fetchone()[0]
    conn.close()
    assert "manager-token-abc123" not in (raw or ""), \
        "Manager token stored in clear text"
    print("PASS activate success stores activation (token encrypted)")


# ---------------------------------------------------------------------------
# (c) Wrong / expired / revoked / unreachable keys rejected distinctly.
# ---------------------------------------------------------------------------
def test_activate_wrong_key_rejected():
    _clear_vault()
    FAKE["mode"] = "invalid"
    client = _client()  # no `with`: lifespan workers stay off (see note below)
    res = client.post("/api/v1/license/activate", json={
        "company": "Acme Corp", "software_key": "DS-FFFF-FFFF-FFFF",
        "manager_url": "",
    })
    assert res.status_code == 403, res.text
    assert res.json().get("error_code") == "INVALID_KEY_OR_HARDWARE", res.text
    # Round 4 (2026-11-21, owner order): the mismatch message is
    # exactly these plain words — the Register page shows them
    # verbatim and does not proceed.
    assert res.json().get("message") == "Software key not matching", res.text
    assert not (get_license_data() or {}).get("lic_key"), \
        "Failed activation stored a key"
    print("PASS wrong key rejected with INVALID_KEY_OR_HARDWARE")


def test_activate_expired_and_revoked():
    _clear_vault()
    FAKE["mode"] = "expired"
    client = _client()  # no `with`: lifespan workers stay off (see note below)
    res = client.post("/api/v1/license/activate", json={
        "company": "Acme Corp", "software_key": _SHORT_KEY, "manager_url": ""})
    assert res.status_code == 403, res.text
    assert res.json().get("error_code") == "LICENSE_EXPIRED", res.text
    FAKE["mode"] = "revoked"
    client = _client()  # no `with`: lifespan workers stay off (see note below)
    res = client.post("/api/v1/license/activate", json={
        "company": "Acme Corp", "software_key": _SHORT_KEY, "manager_url": ""})
    assert res.status_code == 403, res.text
    assert res.json().get("error_code") == "LICENSE_REVOKED", res.text
    assert not (get_license_data() or {}).get("lic_key")
    print("PASS expired + revoked rejected with distinct error codes")


def test_activate_manager_unreachable():
    _clear_vault()
    FAKE["mode"] = "unreachable"
    client = _client()  # no `with`: lifespan workers stay off (see note below)
    res = client.post("/api/v1/license/activate", json={
        "company": "Acme Corp", "software_key": _SHORT_KEY, "manager_url": ""})
    assert res.status_code == 503, res.text
    assert res.json().get("error_code") == "MANAGER_UNREACHABLE", res.text
    assert not (get_license_data() or {}).get("lic_key")
    print("PASS unreachable Manager rejected with MANAGER_UNREACHABLE (503)")


# ---------------------------------------------------------------------------
# (d) Hard gate blocks dashboard + login when unregistered, while
# register/status/health stay open.
# ---------------------------------------------------------------------------
def test_hard_gate_blocks_dashboard_and_login():
    _clear_vault()
    FAKE["mode"] = "unreachable"
    client = _client()  # no `with`: lifespan workers stay off (see note below)
    health = client.get("/api/health")
    assert health.status_code == 200, health.text
    status = client.get("/api/v1/license/status")
    assert status.status_code == 200, status.text
    assert status.json().get("activated") is False, status.text
    dash = client.get("/api/v1/dashboard/summary")
    assert dash.status_code == 403, dash.text
    assert dash.json().get("code") == "LICENSE_NOT_ACTIVATED", dash.text
    login = client.post("/api/v1/auth/login",
                        json={"username": "admin", "password": "admin@123"})
    assert login.status_code == 403, login.text
    assert login.json().get("code") == "LICENSE_NOT_ACTIVATED", login.text
    # The activate endpoint itself must stay open (503 = Manager
    # unreachable, not a gate 403).
    act = client.post("/api/v1/license/activate", json={
        "company": "Acme Corp", "software_key": _SHORT_KEY, "manager_url": ""})
    assert act.status_code == 503, act.text
    assert act.json().get("code") != "LICENSE_NOT_ACTIVATED", act.text
    # Agent ingestion stays open (a bad payload is a 4xx from the
    # receiver, never a gate 403).
    hb = client.post("/api/v1/agent/heartbeat", json={})
    assert hb.status_code != 403 or \
        hb.json().get("code") != "LICENSE_NOT_ACTIVATED", hb.text
    print("PASS hard gate: dashboard + login 403 LICENSE_NOT_ACTIVATED; "
          "health/status/activate/agent open")


# ---------------------------------------------------------------------------
# (e) Grace: 31-day-old activation + unreachable Manager -> gated.
# ---------------------------------------------------------------------------
def test_grace_exhausted_gates():
    _clear_vault()
    _seed_activation(days_ago=31)
    FAKE["mode"] = "unreachable"
    outcome = _act.reverify_once()
    assert outcome["outcome"] == "unreachable", outcome
    client = _client()  # no `with`: lifespan workers stay off (see note below)
    status = client.get("/api/v1/license/status").json()
    assert status.get("activated") is False, status
    assert status.get("grace_days_left") == 0, status
    dash = client.get("/api/v1/dashboard/summary")
    assert dash.status_code == 403, dash.text
    assert dash.json().get("code") == "LICENSE_CHECKIN_REQUIRED", dash.text
    print("PASS grace exhausted (31 days, Manager unreachable) -> gated")


# ---------------------------------------------------------------------------
# (f) Grace: 10-day-old activation + unreachable Manager -> allowed,
# status carries grace days left.
# ---------------------------------------------------------------------------
def test_grace_within_window_allowed():
    _clear_vault()
    _seed_activation(days_ago=10)
    FAKE["mode"] = "unreachable"
    outcome = _act.reverify_once()
    assert outcome["outcome"] == "unreachable", outcome
    client = _client()  # no `with`: lifespan workers stay off (see note below)
    status = client.get("/api/v1/license/status").json()
    assert status.get("activated") is True, status
    assert status.get("grace_days_left") == 20, status
    assert status.get("manager_reachable") is False, status
    assert status.get("software_key_masked") == "DS-AB12-...-EF56", status
    # Prove the gate passed with a real authenticated call. Use
    # /api/v1/auth/me, NOT the dashboard summary: the summary handler
    # fires a background incident-purge task that leaves an aiosqlite
    # connection un-closed under TestClient, and the next write then
    # fails with "database is locked" (pre-existing app behaviour,
    # not a licence bug).
    token = _login_token(client)
    me = client.get("/api/v1/auth/me",
                    headers={"Authorization": "Bearer " + token})
    assert me.status_code == 200, me.text
    print("PASS grace within window (10 days, Manager unreachable) -> "
          "allowed, grace_days_left=20, manager_reachable=false")


# ---------------------------------------------------------------------------
# Extra: expired / revoked per the last verify -> gated; signed key
# still opens the gate (kept offline path, see WORKSTREAM-B-NOTES.md).
# ---------------------------------------------------------------------------
def test_expired_and_revoked_rows_gate():
    _clear_vault()
    _seed_activation(days_ago=0, status="EXPIRED")
    client = _client()  # no `with`: lifespan workers stay off (see note below)
    assert client.get("/api/v1/dashboard/summary").status_code == 403
    _clear_vault()
    _seed_activation(days_ago=0, status="REVOKED")
    client = _client()  # no `with`: lifespan workers stay off (see note below)
    assert client.get("/api/v1/dashboard/summary").status_code == 403
    print("PASS expired + revoked stored rows -> gated")


def test_signed_key_still_opens_gate():
    _clear_vault()
    seed_hex, public_hex = _lic.generate_keypair()
    _lic.VENDOR_PUBLIC_KEY_HEX = public_hex
    _lic._VERIFY_CACHE.clear()
    payload = {"v": 1, "company": "Acme Corp", "tier": "standard",
               "max_nodes": 10, "expires": _FUTURE,
               "issued": _TODAY.isoformat()}
    signed = _lic.create_signed_key(payload, seed_hex)
    save_license_data(
        hw_key=_hw.get_hardware_key(), lic_key=signed, company="Acme Corp",
        reg_date=_TODAY.isoformat(), expiry=_FUTURE, max_nodes="10",
        status="ACTIVE", tier="standard", key_source="signed_key",
        signature_valid=1)
    client = _client()  # no `with`: lifespan workers stay off (see note below)
    status = client.get("/api/v1/license/status").json()
    assert status.get("activated") is True, status
    token = _login_token(client)
    me = client.get("/api/v1/auth/me",
                    headers={"Authorization": "Bearer " + token})
    assert me.status_code == 200, me.text
    print("PASS valid signed key still opens the gate (offline path kept)")


_TESTS = [
    ("fingerprint stable across calls", test_fingerprint_stable_across_calls),
    ("activate success stores activation", test_activate_success_stores_activation),
    ("activate wrong key rejected", test_activate_wrong_key_rejected),
    ("activate expired + revoked", test_activate_expired_and_revoked),
    ("activate manager unreachable", test_activate_manager_unreachable),
    ("hard gate blocks dashboard + login", test_hard_gate_blocks_dashboard_and_login),
    ("grace exhausted gates", test_grace_exhausted_gates),
    ("grace within window allowed", test_grace_within_window_allowed),
    ("expired + revoked rows gate", test_expired_and_revoked_rows_gate),
    ("signed key still opens gate", test_signed_key_still_opens_gate),
]


def main():
    failures = 0
    for name, fn in _TESTS:
        try:
            fn()
        except Exception as exc:
            failures += 1
            import traceback as _tb
            print("FAIL %s: %s\n%s" % (name, exc, _tb.format_exc()))
    print("\nLicence Activation: %d/%d passed"
          % (len(_TESTS) - failures, len(_TESTS)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
