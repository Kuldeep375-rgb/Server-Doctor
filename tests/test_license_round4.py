#!/usr/bin/env python3
"""
Server Doctor — License Manager + Server Doctor REBUILD ROUND 4
(workstream 3) verification suite (owner order 2026-11-21).

Covers, in task order:

1. Licence page mirrors the License Manager client form: the status
   endpoint returns the software key and hardware key in FULL
   (unmasked), plus software ("Server Doctor"), mode, no. of
   licenses, installation date, valid upto and status.
2. LM updates sync to the SD: a re-verify whose faked response
   changes expiry / mode / max nodes refreshes the stored row AND
   what the status endpoint (the Licence page data) reports. The
   manual /api/v1/license/sync refreshes them the same way.
3. Full display fix: a Full licence past valid_upto DISPLAYS Active
   (gate and display agree); a Rental past valid_upto still displays
   EXPIRED. The Full lease grace is 90 days (2026-12-20).
4. Re-registration flow on hardware change (kuldeep's logic):
   the SD sends the CURRENT machine fingerprint on verify/activate;
   a 403 INVALID_KEY_OR_HARDWARE deactivates at once and the
   Register page is shown (with the CURRENT hardware key in full);
   the correct NEW software key registers and the login page opens;
   a wrong key — or the OLD key after the LM regenerated it — is
   refused with exactly "Software key not matching" and the server
   stays on Register.

ALL tests run ONLY against a throwaway temp DB. Never point these
tests at a real DB file. The vendor License Manager is replaced by a
scripted fake installed on requests.post, so no network is ever used.
A hardware change is simulated by patching
app.core.hardware.compute_fingerprint to return a different
fingerprint (a new server / replaced LAN card); the patch is always
restored at the end of the test that set it.
"""
import sys
import os
import datetime
import json
import sqlite3
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Temp DB FIRST, before any app module that reads DB_PATH is imported.
_TEMP_DIR = tempfile.mkdtemp(prefix="sd-licr4-tests-")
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
#   "active"         -> 200 ACTIVE with FAKE_ACTIVE (mode optional)
#   "active_refresh" -> 200 ACTIVE with CHANGED expiry/mode/nodes
#   "hw_aware"       -> 200 ACTIVE only when hardware_key + short_key
#                       equal FAKE["expected_hw"] / FAKE["expected_key"],
#                       else 403 INVALID_KEY_OR_HARDWARE (this is how
#                       the LM behaves after a hardware change / a key
#                       regeneration: the old pair no longer matches)
#   "invalid"        -> 403 INVALID_KEY_OR_HARDWARE, always
#   "unreachable"    -> ConnectionError
# ---------------------------------------------------------------------------
FAKE = {"mode": "unreachable", "software_mode": None,
        "expected_hw": None, "expected_key": None}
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
FAKE_REFRESH = {
    "status": "ACTIVE",
    "company": "Acme Corp",
    "expiry": (datetime.date.today() + datetime.timedelta(days=730)).isoformat(),
    "max_nodes": 50,
    "software_mode": "Full",
    "plan_tier": "professional",
    "token": "manager-token-refreshed",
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
    if mode == "active_refresh":
        return _FakeResponse(200, dict(FAKE_REFRESH))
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
_NEW_KEY = "DS-9999-8888-7777"
_WRONG_KEY = "DS-0000-1111-2222"
_NEW_HW = "SD-HW-AAAA-BBBB-CCCC-DDDD"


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
                     key_source="mothership", software_mode="Rental",
                     max_nodes="25", short_key=_SHORT_KEY):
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


# --- Simulated hardware change -------------------------------------------
# Patch compute_fingerprint so the CURRENT machine fingerprint is a
# different value (new server / replaced LAN card) while the STORED
# fingerprint stays the old one. The real get_current_hardware_key()
# and hardware_key_changed() both read compute_fingerprint, so this
# one patch drives the whole flow exactly like a real change.
_REAL_COMPUTE = _hw.compute_fingerprint


def _set_fake_hw(new_hw):
    def _fake_compute():
        return new_hw, {"machine_id": "simulated-new-server"}, False
    _hw.compute_fingerprint = _fake_compute


def _restore_hw():
    _hw.compute_fingerprint = _REAL_COMPUTE


def _deactivate_by_hw_change():
    """Seed an activation, change the hardware, run one re-verify:
    the Manager must 403 and the installation must deactivate.
    Returns (client, old_hw). Leaves the fake-HW patch IN PLACE
    (the machine really does have the new hardware now); the caller
    must restore it in a finally block."""
    _clear_vault()
    _seed_activation(days_ago=0, expiry=_FUTURE, software_mode="Rental")
    old_hw = (get_license_data() or {}).get("hw_key")
    assert old_hw and old_hw != _NEW_HW, old_hw
    _set_fake_hw(_NEW_HW)
    FAKE["mode"] = "hw_aware"
    FAKE["expected_hw"] = old_hw
    FAKE["expected_key"] = _SHORT_KEY
    outcome = _act.reverify_once()
    assert outcome["outcome"] == "hardware_mismatch", outcome
    return _client(), old_hw


# ---------------------------------------------------------------------------
# (1) Re-verify refreshes expiry / mode / max nodes from the response,
#     and the Licence page data (status endpoint) shows the new values.
# ---------------------------------------------------------------------------
def test_reverify_refreshes_expiry_mode_nodes():
    _clear_vault()
    _seed_activation(days_ago=0, expiry=_FUTURE, software_mode="Rental",
                     max_nodes="25")
    FAKE["mode"] = "active_refresh"
    outcome = _act.reverify_once()
    assert outcome["outcome"] == "active", outcome
    data = get_license_data()
    assert data["expiry"] == FAKE_REFRESH["expiry"], data
    assert data["software_mode"] == "Full", data
    assert data["max_nodes"] == "50", data
    assert data["status"] == "ACTIVE", data
    client = _client()
    status = client.get("/api/v1/license/status").json()
    assert status.get("expiry") == FAKE_REFRESH["expiry"], status
    assert status.get("software_mode") == "Full", status
    assert status.get("node_limit") == 50, status
    assert status.get("no_of_licenses") == 50, status
    assert status.get("valid_upto") == FAKE_REFRESH["expiry"], status
    print("PASS re-verify refresh: expiry/mode/nodes updated in the "
          "stored row AND on the status endpoint (Licence page data)")


def test_sync_refreshes_expiry_mode_nodes():
    _clear_vault()
    _seed_activation(days_ago=0, expiry=_FUTURE, software_mode="Rental",
                     max_nodes="25")
    FAKE["mode"] = "active_refresh"
    client = _client()
    res = client.post("/api/v1/license/sync")
    assert res.status_code == 200, res.text
    assert res.json().get("status") == "ACTIVE", res.text
    data = get_license_data()
    assert data["expiry"] == FAKE_REFRESH["expiry"], data
    assert data["software_mode"] == "Full", data
    assert data["max_nodes"] == "50", data
    print("PASS manual sync refreshes expiry/mode/nodes the same way "
          "as a re-verify")


# ---------------------------------------------------------------------------
# (2) Full past valid_upto DISPLAYS Active; Rental still EXPIRED.
# ---------------------------------------------------------------------------
def test_full_past_valid_upto_displays_active():
    _clear_vault()
    _seed_activation(days_ago=0, expiry=_PAST, software_mode="Full")
    client = _client()
    status = client.get("/api/v1/license/status").json()
    assert status.get("status") == "ACTIVE", status
    assert status.get("activated") is True, status
    assert status.get("activation_reason") == "active", status
    assert "Full" in (status.get("message") or ""), status
    token = _login_token(client)
    me = client.get("/api/v1/auth/me",
                    headers={"Authorization": "Bearer " + token})
    assert me.status_code == 200, me.text
    print("PASS Full past valid_upto: Licence page shows ACTIVE "
          "(gate and display agree), login works")


def test_rental_past_valid_upto_still_displays_expired():
    _clear_vault()
    # 40 days past valid_upto: past the 30-day grace, so the computed
    # status is EXPIRED (1 day past would be GRACE — that is the
    # pre-existing grace behaviour, unchanged by the Full fix).
    _expired = (_TODAY - datetime.timedelta(days=40)).isoformat()
    _seed_activation(days_ago=0, expiry=_expired, software_mode="Rental")
    client = _client()
    status = client.get("/api/v1/license/status").json()
    assert status.get("status") == "EXPIRED", status
    assert status.get("activated") is False, status
    login = client.post("/api/v1/auth/login",
                        json={"username": "admin", "password": "admin@123"})
    assert login.status_code == 403, login.text
    assert login.json().get("code") == "LICENSE_EXPIRED", login.text
    print("PASS Rental past valid_upto still displays EXPIRED and "
          "blocks login (control for the Full fix)")


# ---------------------------------------------------------------------------
# (3) Licence page data: the LM client-form fields, keys in full.
# ---------------------------------------------------------------------------
def test_license_page_data_full_keys_and_form_fields():
    _clear_vault()
    _seed_activation(days_ago=0, expiry=_FUTURE, software_mode="Rental",
                     max_nodes="25")
    client = _client()
    # Owner order 2026-12-20: full key only behind login.
    status = client.get("/api/v1/license/status").json()
    assert status.get("software_key") == "DS-AB12-...-EF56", status
    _tok = client.post("/api/v1/auth/login",
                       json={"username": "admin",
                             "password": "admin@123"}).json()["access_token"]
    status = client.get("/api/v1/license/status",
                        headers={"Authorization": "Bearer " + _tok}).json()
    assert status.get("software_key") == _SHORT_KEY, status
    assert "…" not in (status.get("software_key") or ""), status
    assert "..." not in (status.get("software_key") or ""), status
    assert status.get("hardware_key") == (get_license_data() or {}).get("hw_key"), status
    assert str(status.get("hardware_key") or "").startswith("SD-HW-"), status
    assert status.get("hw_key") == status.get("hardware_key"), status
    assert status.get("software") == "Server Doctor", status
    assert status.get("software_mode") == "Rental", status
    assert status.get("no_of_licenses") == 25, status
    assert status.get("installation_date") == _TODAY.isoformat(), status
    assert status.get("valid_upto") == _FUTURE, status
    assert status.get("status") == "ACTIVE", status
    assert status.get("activated") is True, status
    # Backwards compatibility: the masked form is still present.
    assert status.get("software_key_masked") == "DS-AB12-...-EF56", status
    print("PASS Licence page data: full unmasked software + hardware "
          "keys, software/mode/no. of licenses/installation date/"
          "valid upto/status (LM form fields)")


# ---------------------------------------------------------------------------
# (4) Hardware change -> re-verify 403 -> deactivated, Register page
#     shown, CURRENT hardware key displayed in full.
# ---------------------------------------------------------------------------
def test_hw_change_reverify_deactivates_to_register():
    try:
        client, old_hw = _deactivate_by_hw_change()
        data = get_license_data()
        assert not (data or {}).get("lic_key"), data
        assert data["status"] == "UNLICENSED", data
        assert data["license_token"] == "", data
        status = client.get("/api/v1/license/status").json()
        assert status.get("activated") is False, status
        # The Register page data: the CURRENT hardware key, in full.
        assert status.get("hw_key") == _NEW_HW, status
        assert status.get("hardware_key") == _NEW_HW, status
        assert status.get("hardware_key_changed") is True, status
        # Login is gated as never-activated (Register page, not the
        # expired message — this is a re-registration, not an expiry).
        login = client.post("/api/v1/auth/login",
                            json={"username": "admin", "password": "admin@123"})
        assert login.status_code == 403, login.text
        assert login.json().get("code") == "LICENSE_NOT_ACTIVATED", login.text
        print("PASS HW change: re-verify 403 INVALID_KEY_OR_HARDWARE -> "
              "deactivated (key cleared), Register shown, CURRENT "
              "hardware key %s displayed in full" % _NEW_HW)
    finally:
        _restore_hw()


# ---------------------------------------------------------------------------
# (5) Re-registration with the correct NEW software key: registered,
#     login page opens.
# ---------------------------------------------------------------------------
def test_reregister_correct_new_key_logs_in():
    try:
        client, old_hw = _deactivate_by_hw_change()
        # kuldeep updates the HW key in the LM; the LM issues a NEW
        # software key (old key revoked at once).
        FAKE["mode"] = "hw_aware"
        FAKE["expected_hw"] = _NEW_HW
        FAKE["expected_key"] = _NEW_KEY
        FAKE["software_mode"] = "Rental"
        res = client.post("/api/v1/license/activate", json={
            "company": "Acme Corp", "software_key": _NEW_KEY,
            "manager_url": "", "software_mode": "Rental",
        })
        assert res.status_code == 200, res.text
        assert res.json().get("status") == "success", res.text
        data = get_license_data()
        assert data["lic_key"] == _NEW_KEY, data
        assert data["hw_key"] == _NEW_HW, data
        assert data["status"] == "ACTIVE", data
        status = client.get("/api/v1/license/status").json()
        assert status.get("activated") is True, status
        assert status.get("software_key") != _NEW_KEY, status
        token = _login_token(client)
        me = client.get("/api/v1/auth/me",
                        headers={"Authorization": "Bearer " + token})
        assert me.status_code == 200, me.text
        print("PASS re-registration: correct NEW software key -> "
              "registered for the CURRENT hardware key, login works")
    finally:
        FAKE["software_mode"] = None
        _restore_hw()


# ---------------------------------------------------------------------------
# (6) Wrong software key: exactly "Software key not matching",
#     stays on Register (never activated, nothing stored).
# ---------------------------------------------------------------------------
def test_reregister_wrong_key_exact_message_stays_on_register():
    try:
        client, old_hw = _deactivate_by_hw_change()
        FAKE["mode"] = "hw_aware"
        FAKE["expected_hw"] = _NEW_HW
        FAKE["expected_key"] = _NEW_KEY
        res = client.post("/api/v1/license/activate", json={
            "company": "Acme Corp", "software_key": _WRONG_KEY,
            "manager_url": "", "software_mode": "Rental",
        })
        assert res.status_code == 403, res.text
        assert res.json().get("error_code") == "INVALID_KEY_OR_HARDWARE", res.text
        assert res.json().get("message") == "Software key not matching", res.text
        data = get_license_data()
        assert not (data or {}).get("lic_key"), data
        status = client.get("/api/v1/license/status").json()
        assert status.get("activated") is False, status
        login = client.post("/api/v1/auth/login",
                            json={"username": "admin", "password": "admin@123"})
        assert login.status_code == 403, login.text
        assert login.json().get("code") == "LICENSE_NOT_ACTIVATED", login.text
        print("PASS wrong key: exactly 'Software key not matching', "
              "stays on Register, nothing stored")
    finally:
        _restore_hw()


# ---------------------------------------------------------------------------
# (7) OLD software key after the LM regenerated it: rejected the same
#     way (the old key was revoked the moment the new one was issued).
# ---------------------------------------------------------------------------
def test_reregister_old_key_after_regenerate_rejected():
    try:
        client, old_hw = _deactivate_by_hw_change()
        FAKE["mode"] = "hw_aware"
        FAKE["expected_hw"] = _NEW_HW
        FAKE["expected_key"] = _NEW_KEY
        res = client.post("/api/v1/license/activate", json={
            "company": "Acme Corp", "software_key": _SHORT_KEY,
            "manager_url": "", "software_mode": "Rental",
        })
        assert res.status_code == 403, res.text
        assert res.json().get("error_code") == "INVALID_KEY_OR_HARDWARE", res.text
        assert res.json().get("message") == "Software key not matching", res.text
        data = get_license_data()
        assert not (data or {}).get("lic_key"), data
        status = client.get("/api/v1/license/status").json()
        assert status.get("activated") is False, status
        print("PASS old software key after regenerate: rejected with "
              "'Software key not matching', stays on Register")
    finally:
        _restore_hw()


# ---------------------------------------------------------------------------
# (8) Full lease/check-in (kuldeep 2026-12-20): 90-day offline
#     grace — 91 days unreachable gates; 31 and 10 days still pass.
# ---------------------------------------------------------------------------
def test_full_30day_offline_grace_unchanged():
    _clear_vault()
    _seed_activation(days_ago=91, expiry=_FUTURE, software_mode="Full")
    FAKE["mode"] = "unreachable"
    outcome = _act.reverify_once()
    assert outcome["outcome"] == "unreachable", outcome
    client = _client()
    status = client.get("/api/v1/license/status").json()
    assert status.get("activated") is False, status
    assert status.get("grace_days_left") == 0, status
    _clear_vault()
    _seed_activation(days_ago=31, expiry=_FUTURE, software_mode="Full")
    outcome = _act.reverify_once()
    assert outcome["outcome"] == "unreachable", outcome
    status = client.get("/api/v1/license/status").json()
    assert status.get("activated") is True, status
    assert status.get("grace_days_left") == 59, status
    _clear_vault()
    _seed_activation(days_ago=10, expiry=_FUTURE, software_mode="Full")
    outcome = _act.reverify_once()
    assert outcome["outcome"] == "unreachable", outcome
    status = client.get("/api/v1/license/status").json()
    assert status.get("activated") is True, status
    assert status.get("grace_days_left") == 80, status
    print("PASS Full 90-day lease grace: 91 days unreachable gates, "
          "31/10 days pass with 59/80 days left")


# ---------------------------------------------------------------------------
# (9) The Register page shows the CURRENT hardware key in full even
#     before any deactivation (operator reads it off for the vendor).
# ---------------------------------------------------------------------------
def test_register_page_shows_current_hw_key_in_full():
    try:
        _clear_vault()
        _seed_activation(days_ago=0, expiry=_FUTURE, software_mode="Rental")
        stored_hw = (get_license_data() or {}).get("hw_key")
        _set_fake_hw(_NEW_HW)
        client = _client()
        status = client.get("/api/v1/license/status").json()
        assert status.get("hw_key") == _NEW_HW, status
        assert status.get("hardware_key") == _NEW_HW, status
        assert status.get("hw_key") != stored_hw, status
        assert status.get("hardware_key_changed") is True, status
        print("PASS Register page data: CURRENT hardware key %s shown "
              "in full (stored key was %s)" % (_NEW_HW, stored_hw))
    finally:
        _restore_hw()


_TESTS = [
    ("re-verify refreshes expiry/mode/nodes", test_reverify_refreshes_expiry_mode_nodes),
    ("sync refreshes expiry/mode/nodes", test_sync_refreshes_expiry_mode_nodes),
    ("Full past valid_upto displays Active", test_full_past_valid_upto_displays_active),
    ("Rental past valid_upto still displays EXPIRED", test_rental_past_valid_upto_still_displays_expired),
    ("Licence page data: full keys + LM form fields", test_license_page_data_full_keys_and_form_fields),
    ("HW change -> deactivated, Register shown", test_hw_change_reverify_deactivates_to_register),
    ("re-register with correct NEW key -> login works", test_reregister_correct_new_key_logs_in),
    ("wrong key -> 'Software key not matching', stays on Register", test_reregister_wrong_key_exact_message_stays_on_register),
    ("old key after regenerate -> rejected", test_reregister_old_key_after_regenerate_rejected),
    ("Full 90-day lease grace", test_full_30day_offline_grace_unchanged),
    ("Register page shows CURRENT HW key in full", test_register_page_shows_current_hw_key_in_full),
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
            FAKE["mode"] = "unreachable"
            FAKE["software_mode"] = None
            _restore_hw()
    print("\nLicence Round 4: %d/%d passed"
          % (len(_TESTS) - failures, len(_TESTS)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
