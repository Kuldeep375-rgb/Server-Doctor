#!/usr/bin/env python3
"""Regression 2026-12-20: LM Inactive -> SD Update Online -> login must block."""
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
    if mode in ("expired", "revoked"):
        import base64 as _b64
        rec = {"company": "Kuldeep Test", "hardware_key": "HW",
               "software_key": "DS-AAAA-BBBB-CCCC-DDDD-EEEE",
               "valid_upto": "2027-12-20", "software_mode": "Rental",
               "max_nodes": "5",
               "status": "EXPIRED" if mode == "expired" else "REVOKED"}
        sig = _license_core_for_fake._sign_with_seed(
            _activation_core_for_fake.canonical_licence_record_message(rec),
            _TEST_MANAGER_SEED)
        return _FakeResponse(403, {
            "detail": "LICENSE_EXPIRED" if mode == "expired" else "LICENSE_REVOKED",
            "licence_record": rec,
            "licence_signature": _b64.urlsafe_b64encode(sig).decode().rstrip("=")})
    if mode == "error500":
        return _FakeResponse(500, {"detail": "boom"})
    raise _requests.exceptions.ConnectionError("fake manager unreachable")


_REAL_POST = _requests.post
_requests.post = _fake_post

from fastapi.testclient import TestClient
from fastapi.testclient import TestClient
import app.main as _main
from app.core.db import get_license_data

KEY = "DS-AAAA-BBBB-CCCC-DDDD-EEEE"
PASS = FAIL = 0
def check(name, cond, extra=""):
    global PASS, FAIL
    print(("PASS " if cond else "FAIL ") + name, extra if not cond else "")
    PASS, FAIL = PASS + bool(cond), FAIL + (not cond)

client = TestClient(_main.app, raise_server_exceptions=False)
def activate():
    return client.post("/api/v1/license/activate", json={
        "company": "Kuldeep Test", "software_key": KEY, "manager_url": ""})
def login():
    return client.post("/api/v1/auth/login",
                       json={"username": "admin", "password": "admin@123"})

# 1. Register active -> login allowed
FAKE["mode"] = "active"
r = activate(); check("register active", r.status_code == 200, r.text)
check("stored ACTIVE", (get_license_data() or {}).get("status") == "ACTIVE")
r=login(); check("login allowed when active", r.status_code == 200)
TOKEN=r.json().get("access_token","")

# 2. LM Inactive -> Update Online -> login BLOCKED (live bug 2026-12-20)
FAKE["mode"] = "revoked"
r = activate()
check("update online revoked 403", r.status_code == 403, r.text)
check("stored REVOKED after update", (get_license_data() or {}).get("status") == "REVOKED",
      str(get_license_data()))
r = login()
check("login blocked inactive", r.status_code == 403, r.text)
check("inactive message", "inactive" in r.text.lower(), r.text)
r = client.get("/api/v1/auth/me")
check("protected API blocked without session", r.status_code == 403, r.text)
r = client.get("/api/v1/auth/me", headers={"Authorization": "Bearer "+TOKEN})
check("live session keeps running until natural expiry", r.status_code != 403, r.text)

# 3. LM Active again -> Update Online -> login allowed
FAKE["mode"] = "active"
r = activate(); check("re-activate", r.status_code == 200, r.text)
check("login allowed after re-active", login().status_code == 200)

# 4. Expired Rental verdict -> login blocked with renew message
FAKE["mode"] = "expired"
r = activate(); check("update online expired 403", r.status_code == 403, r.text)
check("stored EXPIRED", (get_license_data() or {}).get("status") == "EXPIRED")
r = login()
check("login blocked expired", r.status_code == 403 and "expired" in r.text.lower(), r.text)

# 5. Sync path lock also persists
FAKE["mode"] = "active"; activate()
FAKE["mode"] = "revoked"
r = client.post("/api/v1/license/sync")
check("sync revoked stored", (get_license_data() or {}).get("status") == "REVOKED", r.text)
check("login blocked after sync lock", login().status_code == 403)

# 6. Inactive + OFFLINE login still blocked (saved signed lock)
FAKE["mode"] = "unreachable"
check("inactive+offline login blocked", login().status_code == 403)
# 7. Tamper: flip DB status to ACTIVE, signed record still locks
from app.core.db import save_license_data as _save
_d = get_license_data()
_save(_d["hw_key"], _d["lic_key"], _d["company"], _d["reg_date"],
      _d["expiry"], max_nodes=_d["max_nodes"], status="ACTIVE")
check("tampered DB status still locked (offline)", login().status_code == 403)
# 8. LM Active again + online login unlocks (login ping)
FAKE["mode"] = "active"
check("active again+online login allowed", login().status_code == 200)
# 9. LM Inactive again: online login ping locks without Update Online
FAKE["mode"] = "revoked"
r = login()
check("inactive+online login blocked by ping", r.status_code == 403, r.text)

# 10. Gate 403 must carry CORS header, else browser shows
# "Server unreachable" instead of the licence message (2026-12-20).
r = client.post("/api/v1/auth/login",
                json={"username": "admin", "password": "admin@123"},
                headers={"Origin": "http://192.168.56.20:18081"})
check("blocked login 403 has CORS header",
      r.status_code == 403
      and r.headers.get("access-control-allow-origin")
      == "http://192.168.56.20:18081", str(dict(r.headers)))
# 11. Software key behind login (owner order 2026-12-20): unauth
# status masked, no pending key; authenticated status full key.
FAKE["mode"] = "active"; activate()
_st = client.get("/api/v1/license/status").json()
check("unauth status key masked",
      _st.get("software_key") != (get_license_data() or {}).get("lic_key")
      and "..." in (_st.get("software_key") or ""), str(_st.get("software_key")))
check("unauth pending key empty", _st.get("pending_software_key") == "")
_tok = login().json()["access_token"]
_st2 = client.get("/api/v1/license/status",
                  headers={"Authorization": "Bearer " + _tok}).json()
check("auth status full key",
      _st2.get("software_key") == (get_license_data() or {}).get("lic_key"))

print(f"\n{PASS} passed, {FAIL} failed")
raise SystemExit(1 if FAIL else 0)
