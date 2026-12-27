#!/usr/bin/env python3
"""
Server Doctor — offline licence expiry verification suite
(owner order 2026-11-21).

Covers the daily 12:00-local offline expiry job and the software
mode (Rental/Full):

* Rental past valid_upto expires offline (stored row flips to
  EXPIRED) and blocks login with the plain-words "License expired".
* Full past valid_upto never auto-expires (row stays ACTIVE, gate
  stays open).
* A verify 403 LICENSE_REVOKED deactivates at once (reverify path).
* Unknown/empty mode is never flipped by the 12:00 job (legacy
  behaviour kept).
* Mode resolution: verify response > Register form > stored value.

ALL tests run ONLY against a throwaway temp DB. Never point these
tests at a real DB file. The vendor License Manager is replaced by a
scripted fake installed on requests.post, so no network is ever used.
The 12:00 job is invoked directly (check_daily_expiry with an
injected ``now``) — no test waits for noon.
"""
import sys
import os
import datetime
import json
import sqlite3
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Temp DB FIRST, before any app module that reads DB_PATH is imported.
_TEMP_DIR = tempfile.mkdtemp(prefix="sd-sdexpiry-tests-")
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
# FAKE["software_mode"]: None (response omits the mode) | "Rental" | "Full".
# ---------------------------------------------------------------------------
FAKE = {"mode": "unreachable", "software_mode": None}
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
        payload = dict(FAKE_ACTIVE)
        if FAKE["software_mode"] is not None:
            payload["software_mode"] = FAKE["software_mode"]
        return _FakeResponse(200, payload)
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
from app.core.db import get_license_data, save_license_data

_TODAY = datetime.date.today()
_FUTURE = (_TODAY + datetime.timedelta(days=365)).isoformat()
_PAST = (_TODAY - datetime.timedelta(days=1)).isoformat()
_SHORT_KEY = "DS-AB12-CD34-EF56"


def _clear_vault():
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
                     key_source="mothership", software_mode="Rental"):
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
        software_mode=software_mode,
    )


def _login_token(client):
    res = client.post("/api/v1/auth/login",
                      json={"username": "admin", "password": "admin@123"})
    assert res.status_code == 200, "Login failed: %s" % res.text
    return res.json()["access_token"]


def _client():
    # No `with` block on purpose, so the app lifespan never runs
    # (see test_license_activation.py): the lifespan starts background
    # workers that leak SQLite connections and later writes fail with
    # "database is locked". The licence paths under test need no
    # workers, so skipping the lifespan keeps the suite deterministic.
    return TestClient(_main.app, raise_server_exceptions=False)


# ---------------------------------------------------------------------------
# (a) Rental past valid_upto expires when the 12:00 check runs, the
# stored row flips to EXPIRED, and login is blocked with the
# plain-words "License expired".
# ---------------------------------------------------------------------------
def test_rental_past_valid_upto_expires_offline():
    _clear_vault()
    _seed_activation(days_ago=0, expiry=_PAST, software_mode="Rental")
    outcome = _act.check_daily_expiry(now=datetime.datetime.now())
    assert outcome["outcome"] == "expired", outcome
    data = get_license_data()
    assert data["status"] == "EXPIRED", data
    assert data["software_mode"] == "Rental", data
    client = _client()
    login = client.post("/api/v1/auth/login",
                        json={"username": "admin", "password": "admin@123"})
    assert login.status_code == 403, login.text
    assert login.json().get("code") == "LICENSE_EXPIRED", login.text
    assert "Licence expired. Please renew to continue." in login.json().get("message", ""), login.text
    print("PASS Rental past valid_upto: 12:00 check flips row to EXPIRED; "
          "login 403 LICENSE_EXPIRED 'License expired'")


# ---------------------------------------------------------------------------
# (b) Full past valid_upto does NOT expire: row stays ACTIVE, gate
# stays open, login still works.
# ---------------------------------------------------------------------------
def test_full_past_valid_upto_never_expires():
    _clear_vault()
    _seed_activation(days_ago=0, expiry=_PAST, software_mode="Full")
    outcome = _act.check_daily_expiry(now=datetime.datetime.now())
    assert outcome["outcome"] == "skipped", outcome
    data = get_license_data()
    assert data["status"] == "ACTIVE", data
    assert data["software_mode"] == "Full", data
    client = _client()
    status = client.get("/api/v1/license/status").json()
    assert status.get("activated") is True, status
    assert status.get("activation_reason") == "active", status
    token = _login_token(client)
    me = client.get("/api/v1/auth/me",
                    headers={"Authorization": "Bearer " + token})
    assert me.status_code == 200, me.text
    print("PASS Full past valid_upto: no flip, gate open, login works")


# ---------------------------------------------------------------------------
# (c) Verify 403 LICENSE_REVOKED deactivates at once (reverify path)
# and login is blocked with the expired/inactive message.
# ---------------------------------------------------------------------------
def test_revoked_deactivates_at_once():
    _clear_vault()
    _seed_activation(days_ago=0, expiry=_FUTURE, software_mode="Rental")
    FAKE["mode"] = "revoked"
    outcome = _act.reverify_once()
    assert outcome["outcome"] == "revoked", outcome
    data = get_license_data()
    assert data["status"] == "REVOKED", data
    client = _client()
    login = client.post("/api/v1/auth/login",
                        json={"username": "admin", "password": "admin@123"})
    assert login.status_code == 403, login.text
    assert login.json().get("code") == "LICENSE_INACTIVE", login.text
    assert "Licence inactive" in login.json().get("message", ""), login.text
    print("PASS 403 LICENSE_REVOKED: row flips to REVOKED at once; "
          "login 403 LICENSE_INACTIVE")


# ---------------------------------------------------------------------------
# (d) An expired licence blocks login (403 + "License expired"), while
# a never-activated server keeps the generic LICENSE_NOT_ACTIVATED.
# ---------------------------------------------------------------------------
def test_expired_blocks_login_never_activated_stays_generic():
    FAKE["mode"] = "unreachable"  # offline: stored expiry must block
    _clear_vault()
    _seed_activation(days_ago=0, status="EXPIRED", expiry=_PAST,
                     software_mode="Rental")
    client = _client()
    login = client.post("/api/v1/auth/login",
                        json={"username": "admin", "password": "admin@123"})
    assert login.status_code == 403, login.text
    assert login.json().get("code") == "LICENSE_EXPIRED", login.text
    assert "Licence expired. Please renew to continue." in login.json().get("message", ""), login.text
    # Transient case too: ACTIVE Rental row past expiry, never flipped
    # by the job — activation_state still blocks it, same message.
    _clear_vault()
    _seed_activation(days_ago=0, expiry=_PAST, software_mode="Rental")
    login = client.post("/api/v1/auth/login",
                        json={"username": "admin", "password": "admin@123"})
    assert login.status_code == 403, login.text
    assert login.json().get("code") == "LICENSE_EXPIRED", login.text
    # Never activated: generic code, no "License expired".
    _clear_vault()
    login = client.post("/api/v1/auth/login",
                        json={"username": "admin", "password": "admin@123"})
    assert login.status_code == 403, login.text
    assert login.json().get("code") == "LICENSE_NOT_ACTIVATED", login.text
    assert "Licence expired" not in login.json().get("message", ""), login.text
    print("PASS expired blocks login (stored + transient); never-activated "
          "keeps generic LICENSE_NOT_ACTIVATED")


# ---------------------------------------------------------------------------
# (e) Unknown/empty mode past expiry: the 12:00 job does NOT flip the
# row (legacy behaviour kept); the transient expiry enforcement in
# activation_state still applies.
# ---------------------------------------------------------------------------
def test_unknown_mode_never_flipped_by_job():
    _clear_vault()
    _seed_activation(days_ago=0, expiry=_PAST, software_mode="")
    outcome = _act.check_daily_expiry(now=datetime.datetime.now())
    assert outcome["outcome"] == "skipped", outcome
    data = get_license_data()
    assert data["status"] == "ACTIVE", data
    assert (data.get("software_mode") or "") == "", data
    state = _act.activation_state(lic_data=data)
    assert state["activated"] is False, state
    assert state["reason"] == "expired", state
    print("PASS unknown mode past expiry: job does not flip; legacy "
          "transient expiry still blocks (reason=expired)")


# ---------------------------------------------------------------------------
# (f) Mode resolution: verify response > Register form > stored value.
# ---------------------------------------------------------------------------
def test_mode_from_verify_response_wins_over_form():
    _clear_vault()
    FAKE["mode"] = "active"
    FAKE["software_mode"] = "Full"
    client = _client()
    res = client.post("/api/v1/license/activate", json={
        "company": "Acme Corp", "software_key": _SHORT_KEY,
        "manager_url": "", "software_mode": "Rental",
    })
    assert res.status_code == 200, res.text
    data = get_license_data()
    assert data["software_mode"] == "Full", data
    assert res.json().get("software_mode") == "Full", res.text
    print("PASS mode from verify response stored (Full beats form Rental)")


def test_mode_from_form_when_response_lacks_it():
    _clear_vault()
    FAKE["mode"] = "active"
    FAKE["software_mode"] = None  # response carries no mode
    client = _client()
    res = client.post("/api/v1/license/activate", json={
        "company": "Acme Corp", "software_key": _SHORT_KEY,
        "manager_url": "", "software_mode": "Full",
    })
    assert res.status_code == 200, res.text
    data = get_license_data()
    assert data["software_mode"] == "Full", data
    # Default: form omits the mode entirely -> backend defaults Rental.
    _clear_vault()
    res = client.post("/api/v1/license/activate", json={
        "company": "Acme Corp", "software_key": _SHORT_KEY,
        "manager_url": "",
    })
    assert res.status_code == 200, res.text
    data = get_license_data()
    assert data["software_mode"] == "Rental", data
    # The status endpoint reports the stored mode.
    status = client.get("/api/v1/license/status").json()
    assert status.get("software_mode") == "Rental", status
    print("PASS mode from Register form stored when response lacks it; "
          "omitted form mode defaults to Rental; status reports it")


def test_mode_kept_when_response_lacks_it_on_reverify():
    _clear_vault()
    _seed_activation(days_ago=0, expiry=_FUTURE, software_mode="Full")
    FAKE["mode"] = "active"
    FAKE["software_mode"] = None  # response carries no mode
    outcome = _act.reverify_once()
    assert outcome["outcome"] == "active", outcome
    data = get_license_data()
    assert data["software_mode"] == "Full", data
    print("PASS stored mode kept across a re-verify whose response "
          "carries no mode")


# ---------------------------------------------------------------------------
# (g) The 12:00 guard: not due before noon, due at/after noon once a
# day, not due again after it ran today.
# ---------------------------------------------------------------------------
def test_expiry_due_guard():
    _clear_vault()
    today = datetime.date.today()
    # Midnight check (2026-12-20): due from 00:00, once a day.
    morning = datetime.datetime.combine(today, datetime.time(0, 5))
    assert _act._expiry_due(morning) is True, "not due after midnight"
    noon = datetime.datetime.combine(today, datetime.time(12, 5))
    _act._expiry_mark_run(today.isoformat())
    assert _act._expiry_due(noon) is False, "due twice in one day"
    afternoon = datetime.datetime.combine(today, datetime.time(15, 0))
    assert _act._expiry_due(afternoon) is False, "due again in afternoon"
    print("PASS midnight guard: due after midnight, once a day")


_TESTS = [
    ("Rental past valid_upto expires offline", test_rental_past_valid_upto_expires_offline),
    ("Full past valid_upto never expires", test_full_past_valid_upto_never_expires),
    ("revoked deactivates at once", test_revoked_deactivates_at_once),
    ("expired blocks login; never-activated generic", test_expired_blocks_login_never_activated_stays_generic),
    ("unknown mode never flipped by job", test_unknown_mode_never_flipped_by_job),
    ("mode from verify response wins over form", test_mode_from_verify_response_wins_over_form),
    ("mode from form when response lacks it", test_mode_from_form_when_response_lacks_it),
    ("mode kept when reverify response lacks it", test_mode_kept_when_response_lacks_it_on_reverify),
    ("12:00 guard", test_expiry_due_guard),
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
    print("\nLicence Offline Expiry: %d/%d passed"
          % (len(_TESTS) - failures, len(_TESTS)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
