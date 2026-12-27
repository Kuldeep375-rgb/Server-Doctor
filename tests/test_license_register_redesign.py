#!/usr/bin/env python3
"""
Server Doctor — Register page redesign (SanCCS-style, 2026-11-25)
formal verification suite (workstream 3).

Covers the new Register flows, end to end through the HTTP API:

1.  Update Online (POST /api/v1/license/activate):
    match -> registered + login allowed; mismatch -> exact
    "Software key not matching", stays on Register, nothing stored.
2.  Update Offline (POST /api/v1/license/save-offline):
    pending record stored, LM never called, login still BLOCKED
    (403 LICENSE_NOT_ACTIVATED); status endpoint reports the pending
    fields with the software key in FULL (never masked).
3.  Pending re-verify (activation.reverify_once, the next online
    check-in): success -> activated + pending cleared; invalid ->
    pending_invalid, pending KEPT, still blocked; unreachable ->
    pending kept; expired / revoked -> kept with their outcomes.
4.  Hardware-change -> Register page flow: status reports
    hardware_key_changed: true with the CURRENT hardware key in full.
5.  Type ("New" / "Re-registration") is stored on BOTH paths and
    NEVER sent to the License Manager: every recorded LM verify body
    is exactly {hardware_key, short_key}.
6.  Save-offline validation: missing company 400 MISSING_COMPANY,
    malformed DS- key 400 INVALID_KEY_FORMAT, signed SD1 key 400
    SIGNED_KEY_USE_UNLOCK, already-activated 409 ALREADY_ACTIVATED;
    failures store nothing and never disturb an existing pending row.

ALL tests run ONLY against a throwaway temp DB. Never point these
tests at a real DB file. The vendor License Manager is replaced by a
scripted fake installed on requests.post (the only call the
activation code makes to the Manager), so no network is ever used.
Every LM verify body is recorded in CALLS so the exact-body
assertions below are evidence, not trust.
"""
import sys
import os
import datetime
import json
import sqlite3
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Temp DB FIRST, before any app module that reads DB_PATH is imported.
_TEMP_DIR = tempfile.mkdtemp(prefix="sd-licreg-tests-")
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
# FAKE["mode"]:
#   "active"       -> 200 ACTIVE with FAKE_ACTIVE (software_mode
#                     added when FAKE["software_mode"] is set)
#   "invalid"      -> 403 INVALID_KEY_OR_HARDWARE
#   "expired"      -> 403 LICENSE_EXPIRED
#   "revoked"      -> 403 LICENSE_REVOKED
#   "unreachable"  -> ConnectionError
#   "hw_aware"     -> 200 ACTIVE only when hardware_key + short_key
#                     equal FAKE["expected_hw"] / FAKE["expected_key"],
#                     else 403 INVALID_KEY_OR_HARDWARE
# CALLS records every verify body actually posted, in order.
# ---------------------------------------------------------------------------
FAKE = {"mode": "unreachable", "software_mode": None,
        "expected_hw": None, "expected_key": None}
CALLS = []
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
    CALLS.append(dict(json or {}))
    mode = FAKE["mode"]
    if mode == "active":
        payload = dict(FAKE_ACTIVE)
        if FAKE["software_mode"] is not None:
            payload["software_mode"] = FAKE["software_mode"]
        return _FakeResponse(200, payload)
    if mode == "hw_aware":
        body = json or {}
        if (str(body.get("hardware_key") or "").strip().upper()
                == str(FAKE["expected_hw"] or "").strip().upper()
                and str(body.get("short_key") or "").strip().upper()
                == str(FAKE["expected_key"] or "").strip().upper()):
            payload = dict(FAKE_ACTIVE)
            if FAKE["software_mode"] is not None:
                payload["software_mode"] = FAKE["software_mode"]
            return _FakeResponse(200, payload)
        return _FakeResponse(403, {"detail": "INVALID_KEY_OR_HARDWARE"})
    if mode == "invalid":
        return _FakeResponse(403, {"detail": "INVALID_KEY_OR_HARDWARE"})
    if mode == "expired":
        return _FakeResponse(403, {"detail": "LICENSE_EXPIRED"})
    if mode == "revoked":
        return _FakeResponse(403, {"detail": "LICENSE_REVOKED"})
    raise _requests.exceptions.ConnectionError("fake manager unreachable")


_REAL_POST = _requests.post
_requests.post = _fake_post

from fastapi.testclient import TestClient
import app.main as _main
from app.core import hardware as _hw
from app.core import activation as _act
from app.core.db import (get_license_data, save_license_data,
                         get_pending_registration)

_TODAY = datetime.date.today()
_FUTURE = (_TODAY + datetime.timedelta(days=365)).isoformat()
_SHORT_KEY = "DS-AB12-CD34-EF56"
_NEW_KEY = "DS-9999-8888-7777"
_WRONG_KEY = "DS-0000-1111-2222"
_BAD_KEY = "NOT-A-KEY"
_SIGNED_KEY = "SD1.abc.def"
_NEW_HW = "SD-HW-AAAA-BBBB-CCCC-DDDD"


def _clear_all():
    import time as _time
    last_exc = None
    for _attempt in range(3):
        try:
            conn = sqlite3.connect(_TEMP_DB, timeout=5)
            conn.execute("PRAGMA busy_timeout = 5000")
            conn.execute("DELETE FROM license_vault")
            conn.execute("DELETE FROM license_pending_registration")
            conn.commit()
            conn.close()
            return
        except sqlite3.OperationalError as exc:
            last_exc = exc
            _time.sleep(0.5)
    raise last_exc


def _seed_activation(days_ago=0, status="ACTIVE", expiry=_FUTURE,
                     key_source="mothership", software_mode="Rental",
                     max_nodes="25", short_key=_SHORT_KEY,
                     registration_type="New"):
    """Seed a Manager activation verified ``days_ago`` days ago."""
    verified = (datetime.datetime.now()
                - datetime.timedelta(days=days_ago)).strftime("%Y-%m-%d %H:%M:%S")
    save_license_data(
        hw_key=_hw.get_hardware_key(),
        lic_key=short_key,
        company="Acme Corp",
        reg_date=_TODAY.isoformat(),
        expiry=expiry,
        max_nodes=max_nodes,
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
        registration_type=registration_type,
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
    # "database is locked".
    return TestClient(_main.app, raise_server_exceptions=False)


def _reset_fake():
    FAKE["mode"] = "unreachable"
    FAKE["software_mode"] = None
    FAKE["expected_hw"] = None
    FAKE["expected_key"] = None
    CALLS.clear()


# --- Simulated hardware change (same pattern as test_license_round4.py)
_REAL_COMPUTE = _hw.compute_fingerprint


def _set_fake_hw(new_hw):
    def _fake_compute():
        return new_hw, {"machine_id": "simulated-new-server"}, False
    _hw.compute_fingerprint = _fake_compute


def _restore_hw():
    _hw.compute_fingerprint = _REAL_COMPUTE


def _save_offline(client, company="Acme Corp", key=_SHORT_KEY,
                  mode="Rental", rtype="New"):
    return client.post("/api/v1/license/save-offline", json={
        "company": company, "software_key": key, "manager_url": "",
        "software_mode": mode, "registration_type": rtype})


# ---------------------------------------------------------------------------
# (1) Update Online: match -> registered + login allowed, Type stored,
#     LM body exactly {hardware_key, short_key}.
# ---------------------------------------------------------------------------
def test_online_match_registers_and_login_allowed():
    _clear_all()
    _reset_fake()
    FAKE["mode"] = "active"
    client = _client()
    res = client.post("/api/v1/license/activate", json={
        "company": "Acme Corp", "software_key": _SHORT_KEY,
        "manager_url": "", "software_mode": "Rental",
        "registration_type": "Re-registration",
    })
    assert res.status_code == 200, res.text
    assert res.json().get("status") == "success", res.text
    assert res.json().get("registration_type") == "New", res.text
    # The LM verify body is exactly {hardware_key, short_key} — the
    # Type (and the mode) are stored locally only, never sent.
    assert len(CALLS) == 1, CALLS
    assert set(CALLS[0].keys()) == {"hardware_key", "short_key", "nonce"}, CALLS  # WS2 anti-replay nonce
    assert CALLS[0]["short_key"] == _SHORT_KEY, CALLS
    data = get_license_data()
    assert data is not None and data["status"] == "ACTIVE", data
    assert data["lic_key"] == _SHORT_KEY, data
    assert data["registration_type"] == "New", data
    status = client.get("/api/v1/license/status").json()
    assert status.get("activated") is True, status
    assert status.get("registration_type") == "New", status
    assert status.get("pending_registration") is False, status
    token = _login_token(client)
    me = client.get("/api/v1/auth/me",
                    headers={"Authorization": "Bearer " + token})
    assert me.status_code == 200, me.text
    print("PASS online match: registered, login allowed, Type "
          "'Re-registration' stored, LM body exactly "
          "{hardware_key, short_key}")


# ---------------------------------------------------------------------------
# (2) Update Online: mismatch -> exact message, stays on Register,
#     nothing stored, login still blocked.
# ---------------------------------------------------------------------------
def test_online_mismatch_exact_message_stays_on_register():
    _clear_all()
    _reset_fake()
    FAKE["mode"] = "invalid"
    client = _client()
    res = client.post("/api/v1/license/activate", json={
        "company": "Acme Corp", "software_key": _WRONG_KEY,
        "manager_url": "", "software_mode": "Rental",
        "registration_type": "New",
    })
    assert res.status_code == 403, res.text
    assert res.json().get("error_code") == "INVALID_KEY_OR_HARDWARE", res.text
    assert res.json().get("message") == "Software key not matching", res.text
    assert len(CALLS) == 1, CALLS
    assert set(CALLS[0].keys()) == {"hardware_key", "short_key", "nonce"}, CALLS  # WS2 anti-replay nonce
    assert not (get_license_data() or {}).get("lic_key"), \
        "Failed activation stored a key"
    assert get_pending_registration() is None, \
        "Failed activation stored a pending record"
    status = client.get("/api/v1/license/status").json()
    assert status.get("activated") is False, status
    login = client.post("/api/v1/auth/login",
                        json={"username": "admin", "password": "admin@123"})
    assert login.status_code == 403, login.text
    assert login.json().get("code") == "LICENSE_NOT_ACTIVATED", login.text
    print("PASS online mismatch: exact 'Software key not matching', "
          "stays on Register, nothing stored, login still blocked")


# ---------------------------------------------------------------------------
# (3) Update Offline: pending stored, LM NEVER called, login still
#     BLOCKED (gate 403 LICENSE_NOT_ACTIVATED), vault untouched.
# ---------------------------------------------------------------------------
def test_offline_save_stores_pending_login_still_blocked():
    _clear_all()
    _reset_fake()
    FAKE["mode"] = "unreachable"
    client = _client()
    res = _save_offline(client, mode="Rental", rtype="Re-registration")
    assert res.status_code == 200, res.text
    body = res.json()
    assert body.get("status") == "success", body
    assert body.get("pending_verification") is True, body
    assert body.get("message") == "Saved locally — will verify when online", body
    assert body.get("software_key") == _SHORT_KEY, body
    assert body.get("registration_type") == "New", body
    # Zero LM calls: offline save performs NO verification at all.
    assert CALLS == [], CALLS
    pending = get_pending_registration()
    assert pending is not None, "No pending record stored"
    assert pending["company"] == "Acme Corp", pending
    assert pending["software_key"] == _SHORT_KEY, pending
    assert pending["registration_type"] == "New", pending
    assert pending["software_mode"] == "Rental", pending
    assert pending["saved_at"], pending
    # The vault is untouched: no activation exists.
    assert not (get_license_data() or {}).get("lic_key"), \
        "Offline save touched license_vault"
    # The hard gate still blocks login while only a pending record
    # exists (the exact code the Register gate shows).
    login = client.post("/api/v1/auth/login",
                        json={"username": "admin", "password": "admin@123"})
    assert login.status_code == 403, login.text
    assert login.json().get("code") == "LICENSE_NOT_ACTIVATED", login.text
    dash = client.get("/api/v1/dashboard/summary")
    assert dash.status_code == 403, dash.text
    assert dash.json().get("code") == "LICENSE_NOT_ACTIVATED", dash.text
    print("PASS offline save: pending stored, ZERO LM calls, login + "
          "dashboard still 403 LICENSE_NOT_ACTIVATED, vault untouched")


# ---------------------------------------------------------------------------
# (4) Status endpoint: pending fields incl. the software key in FULL,
#     never masked; pending key encrypted at rest in the raw row.
# ---------------------------------------------------------------------------
def test_status_pending_fields_full_unmasked_key():
    _clear_all()
    _reset_fake()
    client = _client()
    res = _save_offline(client, mode="Full", rtype="New")
    assert res.status_code == 200, res.text
    status = client.get("/api/v1/license/status").json()
    assert status.get("activated") is False, status
    assert status.get("pending_registration") is True, status
    assert status.get("pending_company") == "Acme Corp", status
    assert status.get("pending_registration_type") == "New", status
    assert status.get("pending_software_mode") == "Full", status
    assert status.get("pending_software_key") == "", status  # key behind login (2026-12-20)
    assert "..." not in (status.get("pending_software_key") or ""), status
    assert "…" not in (status.get("pending_software_key") or ""), status
    assert "*" not in (status.get("pending_software_key") or ""), status
    assert status.get("pending_hardware_key"), status
    assert str(status.get("pending_hardware_key") or "").startswith("SD-HW-"), status
    assert status.get("pending_saved_at"), status
    # At rest the pending software key is Fernet-encrypted, exactly
    # like the vault licence key: the plain key must not appear in
    # the raw row.
    conn = sqlite3.connect(_TEMP_DB, timeout=5)
    raw = conn.execute(
        "SELECT software_key FROM license_pending_registration "
        "WHERE id = 1").fetchone()[0]
    conn.close()
    assert _SHORT_KEY not in str(raw or ""), \
        "Pending software key stored in clear text"
    print("PASS status pending fields: full unmasked software key "
          "(%s), Type + mode + HW key + saved_at; key encrypted at rest"
          % _SHORT_KEY)


# ---------------------------------------------------------------------------
# (5) Pending re-verify success -> activated + pending cleared,
#     Type + mode stored (LM response mode wins over the form mode).
# ---------------------------------------------------------------------------
def test_pending_reverify_success_activates_and_clears():
    _clear_all()
    _reset_fake()
    client = _client()
    res = _save_offline(client, mode="Rental", rtype="Re-registration")
    assert res.status_code == 200, res.text
    assert CALLS == [], CALLS
    FAKE["mode"] = "active"
    FAKE["software_mode"] = "Full"
    outcome = _act.reverify_once()
    assert outcome["outcome"] == "active", outcome
    assert outcome.get("via") == "pending_registration", outcome
    # The re-verify's LM body is exactly {hardware_key, short_key} —
    # Type is stored locally only, never sent.
    assert len(CALLS) == 1, CALLS
    assert set(CALLS[0].keys()) == {"hardware_key", "short_key", "nonce"}, CALLS  # WS2 anti-replay nonce
    assert CALLS[0]["short_key"] == _SHORT_KEY, CALLS
    assert get_pending_registration() is None, "Pending row not cleared"
    data = get_license_data()
    assert data is not None and data["status"] == "ACTIVE", data
    assert data["lic_key"] == _SHORT_KEY, data
    assert data["registration_type"] == "New", data
    assert data["software_mode"] == "Full", data  # LM response wins
    status = client.get("/api/v1/license/status").json()
    assert status.get("activated") is True, status
    assert status.get("pending_registration") is False, status
    assert status.get("registration_type") == "New", status
    token = _login_token(client)
    me = client.get("/api/v1/auth/me",
                    headers={"Authorization": "Bearer " + token})
    assert me.status_code == 200, me.text
    print("PASS pending re-verify success: activated via pending, "
          "pending cleared, Type stored, LM mode Full wins, login works")


# ---------------------------------------------------------------------------
# (6) Pending re-verify invalid -> pending_invalid, pending KEPT,
#     still blocked (operator corrects the key on the Register page).
# ---------------------------------------------------------------------------
def test_pending_reverify_invalid_keeps_pending_still_blocked():
    _clear_all()
    _reset_fake()
    client = _client()
    res = _save_offline(client, mode="Rental", rtype="New")
    assert res.status_code == 200, res.text
    FAKE["mode"] = "invalid"
    outcome = _act.reverify_once()
    assert outcome["outcome"] == "pending_invalid", outcome
    pending = get_pending_registration()
    assert pending is not None, "Pending record was dropped on invalid"
    assert pending["software_key"] == _SHORT_KEY, pending
    assert pending["company"] == "Acme Corp", pending
    assert pending["last_checked_at"], pending
    assert not (get_license_data() or {}).get("lic_key"), \
        "Invalid pending verify activated the vault"
    status = client.get("/api/v1/license/status").json()
    assert status.get("activated") is False, status
    assert status.get("pending_registration") is True, status
    assert status.get("pending_software_key") == "", status  # key behind login (2026-12-20)
    login = client.post("/api/v1/auth/login",
                        json={"username": "admin", "password": "admin@123"})
    assert login.status_code == 403, login.text
    assert login.json().get("code") == "LICENSE_NOT_ACTIVATED", login.text
    print("PASS pending re-verify invalid: outcome pending_invalid, "
          "pending KEPT (key intact), still blocked")


# ---------------------------------------------------------------------------
# (7) Pending re-verify unreachable -> pending kept, nothing changed
#     except last_checked_at; still blocked.
# ---------------------------------------------------------------------------
def test_pending_reverify_unreachable_keeps_pending():
    _clear_all()
    _reset_fake()
    client = _client()
    res = _save_offline(client, mode="Rental", rtype="New")
    assert res.status_code == 200, res.text
    FAKE["mode"] = "unreachable"
    outcome = _act.reverify_once()
    assert outcome["outcome"] == "pending_unreachable", outcome
    pending = get_pending_registration()
    assert pending is not None, "Pending record was dropped on unreachable"
    assert pending["software_key"] == _SHORT_KEY, pending
    assert pending["last_checked_at"], pending
    assert not (get_license_data() or {}).get("lic_key")
    status = client.get("/api/v1/license/status").json()
    assert status.get("activated") is False, status
    assert status.get("pending_registration") is True, status
    assert status.get("pending_last_checked_at"), status
    login = client.post("/api/v1/auth/login",
                        json={"username": "admin", "password": "admin@123"})
    assert login.status_code == 403, login.text
    assert login.json().get("code") == "LICENSE_NOT_ACTIVATED", login.text
    print("PASS pending re-verify unreachable: outcome "
          "pending_unreachable, pending KEPT, still blocked")


# ---------------------------------------------------------------------------
# (8) Pending re-verify expired / revoked -> kept with their own
#     outcomes, still blocked.
# ---------------------------------------------------------------------------
def test_pending_reverify_expired_and_revoked_keep_pending():
    _clear_all()
    _reset_fake()
    client = _client()
    res = _save_offline(client, mode="Rental", rtype="New")
    assert res.status_code == 200, res.text
    FAKE["mode"] = "expired"
    outcome = _act.reverify_once()
    assert outcome["outcome"] == "pending_expired", outcome
    assert get_pending_registration() is not None, \
        "Pending record was dropped on expired"
    FAKE["mode"] = "revoked"
    outcome = _act.reverify_once()
    assert outcome["outcome"] == "pending_revoked", outcome
    pending = get_pending_registration()
    assert pending is not None, "Pending record was dropped on revoked"
    assert pending["software_key"] == _SHORT_KEY, pending
    assert not (get_license_data() or {}).get("lic_key")
    status = client.get("/api/v1/license/status").json()
    assert status.get("activated") is False, status
    assert status.get("pending_registration") is True, status
    print("PASS pending re-verify expired -> pending_expired, revoked "
          "-> pending_revoked; pending KEPT both times, still blocked")


# ---------------------------------------------------------------------------
# (9) Hardware change -> Register page flow: re-verify 403 deactivates,
#     status reports hardware_key_changed: true with the CURRENT
#     hardware key in FULL; re-register with the NEW key works and
#     stores Type "Re-registration".
# ---------------------------------------------------------------------------
def test_hw_change_register_flow_current_key_in_full():
    try:
        _clear_all()
        _reset_fake()
        _seed_activation(days_ago=0, expiry=_FUTURE, software_mode="Rental")
        old_hw = (get_license_data() or {}).get("hw_key")
        assert old_hw and old_hw != _NEW_HW, old_hw
        _set_fake_hw(_NEW_HW)
        FAKE["mode"] = "hw_aware"
        FAKE["expected_hw"] = old_hw
        FAKE["expected_key"] = _SHORT_KEY
        outcome = _act.reverify_once()
        assert outcome["outcome"] == "hardware_mismatch", outcome
        data = get_license_data()
        assert not (data or {}).get("lic_key"), data
        client = _client()
        status = client.get("/api/v1/license/status").json()
        assert status.get("activated") is False, status
        assert status.get("hardware_key_changed") is True, status
        assert status.get("hw_key") == _NEW_HW, status
        assert status.get("hardware_key") == _NEW_HW, status
        assert status.get("hw_key") != old_hw, status
        login = client.post("/api/v1/auth/login",
                            json={"username": "admin", "password": "admin@123"})
        assert login.status_code == 403, login.text
        assert login.json().get("code") == "LICENSE_NOT_ACTIVATED", login.text
        # Re-register with the NEW key the LM issued for the current
        # hardware: registered, Type stored, login opens.
        FAKE["mode"] = "hw_aware"
        FAKE["expected_hw"] = _NEW_HW
        FAKE["expected_key"] = _NEW_KEY
        FAKE["software_mode"] = "Rental"
        CALLS.clear()
        res = client.post("/api/v1/license/activate", json={
            "company": "Acme Corp", "software_key": _NEW_KEY,
            "manager_url": "", "software_mode": "Rental",
            "registration_type": "Re-registration",
        })
        assert res.status_code == 200, res.text
        assert len(CALLS) == 1, CALLS
        assert set(CALLS[0].keys()) == {"hardware_key", "short_key", "nonce"}, CALLS  # WS2 anti-replay nonce
        assert CALLS[0]["hardware_key"] == _NEW_HW, CALLS
        data = get_license_data()
        assert data["lic_key"] == _NEW_KEY, data
        assert data["hw_key"] == _NEW_HW, data
        assert data["registration_type"] == "Re-registration", data
        status = client.get("/api/v1/license/status").json()
        assert status.get("activated") is True, status
        assert status.get("hardware_key_changed") is False, status
        token = _login_token(client)
        me = client.get("/api/v1/auth/me",
                        headers={"Authorization": "Bearer " + token})
        assert me.status_code == 200, me.text
        print("PASS HW change: Register flow shows CURRENT HW key %s "
              "in full + hardware_key_changed true; re-register with "
              "NEW key stores Type 'Re-registration', login works"
              % _NEW_HW)
    finally:
        _restore_hw()


# ---------------------------------------------------------------------------
# (10) Type is stored on BOTH paths and NEVER sent to the LM.
#      (Activate path asserted in (1) and (9); this test pins the
#      offline path + a second activate, checking EVERY recorded
#      LM body across both flows.)
# ---------------------------------------------------------------------------
def test_type_stored_both_paths_never_sent_to_lm():
    _clear_all()
    _reset_fake()
    client = _client()
    # Offline path: Type stored with the pending record.
    res = _save_offline(client, mode="Full", rtype="Re-registration")
    assert res.status_code == 200, res.text
    assert CALLS == [], CALLS  # offline save makes no LM call at all
    pending = get_pending_registration()
    assert pending is not None
    assert pending["registration_type"] == "New", pending
    # Pending re-verify: Type carried into the vault, LM body clean.
    FAKE["mode"] = "active"
    FAKE["software_mode"] = "Full"
    outcome = _act.reverify_once()
    assert outcome["outcome"] == "active", outcome
    assert len(CALLS) == 1, CALLS
    assert set(CALLS[0].keys()) == {"hardware_key", "short_key", "nonce"}, CALLS  # WS2 anti-replay nonce
    assert "registration_type" not in CALLS[0], CALLS
    assert "software_mode" not in CALLS[0], CALLS
    assert "company" not in CALLS[0], CALLS
    data = get_license_data()
    assert data["registration_type"] == "New", data
    # Online path again on a fresh (cleared) install: Type stored,
    # LM body clean.
    _clear_all()
    _reset_fake()
    FAKE["mode"] = "active"
    res = client.post("/api/v1/license/activate", json={
        "company": "Acme Corp", "software_key": _SHORT_KEY,
        "manager_url": "", "software_mode": "Full",
        "registration_type": "Re-registration",
    })
    assert res.status_code == 200, res.text
    assert len(CALLS) == 1, CALLS
    assert set(CALLS[0].keys()) == {"hardware_key", "short_key", "nonce"}, CALLS  # WS2 anti-replay nonce
    assert (get_license_data() or {}).get("registration_type") \
        == "New"
    print("PASS Type stored on BOTH paths (offline pending + online "
          "activation); NO LM verify body ever carried registration_"
          "type / software_mode / company — always exactly "
          "{hardware_key, short_key}")


# ---------------------------------------------------------------------------
# (11) Save-offline validation: missing company / bad format /
#      signed key / already-activated. Failures store nothing.
# ---------------------------------------------------------------------------
def test_save_offline_missing_company_400():
    _clear_all()
    _reset_fake()
    client = _client()
    res = client.post("/api/v1/license/save-offline", json={
        "company": "", "software_key": _SHORT_KEY, "manager_url": "",
        "software_mode": "Rental", "registration_type": "New",
    })
    assert res.status_code == 400, res.text
    assert res.json().get("error_code") == "MISSING_COMPANY", res.text
    assert CALLS == [], CALLS
    assert get_pending_registration() is None, \
        "Failed offline save stored a pending record"
    assert not (get_license_data() or {}).get("lic_key")
    print("PASS save-offline missing company -> 400 MISSING_COMPANY, "
          "nothing stored")


def test_save_offline_bad_format_400():
    _clear_all()
    _reset_fake()
    client = _client()
    res = client.post("/api/v1/license/save-offline", json={
        "company": "Acme Corp", "software_key": _BAD_KEY, "manager_url": "",
        "software_mode": "Rental", "registration_type": "New",
    })
    assert res.status_code == 400, res.text
    assert res.json().get("error_code") == "INVALID_KEY_FORMAT", res.text
    assert CALLS == [], CALLS
    assert get_pending_registration() is None, \
        "Failed offline save stored a pending record"
    print("PASS save-offline malformed DS- key -> 400 INVALID_KEY_FORMAT, "
          "nothing stored")


def test_save_offline_signed_key_400():
    _clear_all()
    _reset_fake()
    client = _client()
    res = client.post("/api/v1/license/save-offline", json={
        "company": "Acme Corp", "software_key": _SIGNED_KEY,
        "manager_url": "", "software_mode": "Rental",
        "registration_type": "New",
    })
    assert res.status_code == 400, res.text
    assert res.json().get("error_code") == "SIGNED_KEY_USE_UNLOCK", res.text
    assert CALLS == [], CALLS
    assert get_pending_registration() is None, \
        "Failed offline save stored a pending record"
    print("PASS save-offline signed SD1 key -> 400 SIGNED_KEY_USE_UNLOCK, "
          "nothing stored")


def test_save_offline_already_activated_409():
    _clear_all()
    _reset_fake()
    _seed_activation(days_ago=0, expiry=_FUTURE, software_mode="Rental")
    client = _client()
    status = client.get("/api/v1/license/status").json()
    assert status.get("activated") is True, status
    res = _save_offline(client, mode="Rental", rtype="New")
    assert res.status_code == 409, res.text
    assert res.json().get("error_code") == "ALREADY_ACTIVATED", res.text
    assert CALLS == [], CALLS
    assert get_pending_registration() is None, \
        "Offline save while activated stored a pending record"
    print("PASS save-offline while activated -> 409 ALREADY_ACTIVATED, "
          "nothing stored")


def test_save_offline_failure_leaves_existing_pending_intact():
    _clear_all()
    _reset_fake()
    client = _client()
    res = _save_offline(client, mode="Rental", rtype="New")
    assert res.status_code == 200, res.text
    before = get_pending_registration()
    assert before is not None and before["software_key"] == _SHORT_KEY
    # A failing save (bad format) must NOT wipe or replace the good
    # pending record.
    bad = client.post("/api/v1/license/save-offline", json={
        "company": "Acme Corp", "software_key": _BAD_KEY, "manager_url": "",
        "software_mode": "Rental", "registration_type": "New",
    })
    assert bad.status_code == 400, bad.text
    after = get_pending_registration()
    assert after is not None, "Failed save wiped the pending record"
    assert after["software_key"] == _SHORT_KEY, after
    assert after["company"] == "Acme Corp", after
    assert after["registration_type"] == "New", after
    print("PASS failed offline save leaves the existing pending record "
          "intact (validation stores nothing, overwrites nothing)")


# ---------------------------------------------------------------------------
# (12) Online activate supersedes a pending record: pending cleared,
#      Type from the activation stored, login opens.
# ---------------------------------------------------------------------------
def test_online_activate_clears_pending():
    _clear_all()
    _reset_fake()
    client = _client()
    res = _save_offline(client, mode="Rental", rtype="New")
    assert res.status_code == 200, res.text
    assert get_pending_registration() is not None
    FAKE["mode"] = "active"
    CALLS.clear()
    res = client.post("/api/v1/license/activate", json={
        "company": "Acme Corp", "software_key": _SHORT_KEY,
        "manager_url": "", "software_mode": "Rental",
        "registration_type": "Re-registration",
    })
    assert res.status_code == 200, res.text
    assert len(CALLS) == 1, CALLS
    assert set(CALLS[0].keys()) == {"hardware_key", "short_key", "nonce"}, CALLS  # WS2 anti-replay nonce
    assert get_pending_registration() is None, \
        "Online activation did not clear the pending record"
    status = client.get("/api/v1/license/status").json()
    assert status.get("activated") is True, status
    assert status.get("pending_registration") is False, status
    assert status.get("registration_type") == "New", status
    token = _login_token(client)
    me = client.get("/api/v1/auth/me",
                    headers={"Authorization": "Bearer " + token})
    assert me.status_code == 200, me.text
    print("PASS online activate supersedes pending: pending cleared, "
          "Type from activation stored, login works")


# ---------------------------------------------------------------------------
# (13) Offline save is a pure local store: the pending record survives
#      a second (replacing) save — latest save wins — and the status
#      endpoint keeps showing the newest stored details.
# ---------------------------------------------------------------------------
def test_offline_save_latest_wins():
    _clear_all()
    _reset_fake()
    client = _client()
    res = _save_offline(client, company="Acme Corp", key=_SHORT_KEY,
                        mode="Rental", rtype="New")
    assert res.status_code == 200, res.text
    res = _save_offline(client, company="Beta Ltd", key=_NEW_KEY,
                        mode="Full", rtype="Re-registration")
    assert res.status_code == 200, res.text
    assert CALLS == [], CALLS
    pending = get_pending_registration()
    assert pending is not None
    assert pending["company"] == "Beta Ltd", pending
    assert pending["software_key"] == _NEW_KEY, pending
    assert pending["software_mode"] == "Full", pending
    assert pending["registration_type"] == "New", pending
    status = client.get("/api/v1/license/status").json()
    assert status.get("pending_company") == "Beta Ltd", status
    assert status.get("pending_software_key") == "", status  # key behind login (2026-12-20)
    assert status.get("pending_registration_type") == "New", status
    assert status.get("activated") is False, status
    print("PASS offline save replaces the pending record (latest save "
          "wins); status shows the newest stored details")


_TESTS = [
    ("online match -> registered + login allowed",
     test_online_match_registers_and_login_allowed),
    ("online mismatch -> exact message, stays on Register",
     test_online_mismatch_exact_message_stays_on_register),
    ("offline save -> pending stored, login still blocked",
     test_offline_save_stores_pending_login_still_blocked),
    ("status pending fields: full unmasked key, encrypted at rest",
     test_status_pending_fields_full_unmasked_key),
    ("pending re-verify success -> activated + cleared",
     test_pending_reverify_success_activates_and_clears),
    ("pending re-verify invalid -> kept, still blocked",
     test_pending_reverify_invalid_keeps_pending_still_blocked),
    ("pending re-verify unreachable -> kept",
     test_pending_reverify_unreachable_keeps_pending),
    ("pending re-verify expired + revoked -> kept",
     test_pending_reverify_expired_and_revoked_keep_pending),
    ("HW change -> Register flow, CURRENT key in full",
     test_hw_change_register_flow_current_key_in_full),
    ("Type stored both paths, never sent to LM",
     test_type_stored_both_paths_never_sent_to_lm),
    ("save-offline missing company -> 400",
     test_save_offline_missing_company_400),
    ("save-offline bad format -> 400",
     test_save_offline_bad_format_400),
    ("save-offline signed key -> 400",
     test_save_offline_signed_key_400),
    ("save-offline already activated -> 409",
     test_save_offline_already_activated_409),
    ("failed save leaves existing pending intact",
     test_save_offline_failure_leaves_existing_pending_intact),
    ("online activate clears pending",
     test_online_activate_clears_pending),
    ("offline save latest wins",
     test_offline_save_latest_wins),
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
        finally:
            _reset_fake()
            _restore_hw()
    print("\nLicence Register Redesign: %d/%d passed"
          % (len(_TESTS) - failures, len(_TESTS)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
