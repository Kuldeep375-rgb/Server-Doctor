#!/usr/bin/env python3
"""
Server Doctor — WS1 (public-ready round, 2026-12-19): License
Manager URL single source of truth.

The Manager ("Mothership") address is defined ONCE, in
app/core/activation.py (DEFAULT_MANAGER_URL), and every Manager call
— activation, background re-verify, licence status, legacy unlock
and sync in app/main.py — resolves it through
activation.get_manager_url() at call time. Precedence:
SERVER_DOCTOR_MOTHERSHIP env override > stored manager_url >
DEFAULT_MANAGER_URL (local address for now; one-line flip to
https://license.deepsoftwares.in at final-build time).

Covers:
* default used when the env var is absent (stored value next),
* env override wins over both the default and a stored value,
* activation + re-verify (+ sync + legacy unlock) all call the
  SAME Manager URL, with the env override set and with it absent,
* app.main carries no second copy of the address (no MOTHERSHIP_URL).

ALL tests run ONLY against a throwaway temp DB. The vendor License
Manager is replaced by a scripted fake on requests.post that records
every URL it is called with, so no network is ever used.
"""
import sys
import os
import datetime
import json
import sqlite3
import tempfile
from contextlib import contextmanager

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Temp DB FIRST, before any app module that reads DB_PATH is imported.
_TEMP_DIR = tempfile.mkdtemp(prefix="sd-mgrurl-tests-")
_TEMP_DB = os.path.join(_TEMP_DIR, "test.db")
os.environ["SERVER_DOCTOR_DB_PATH"] = _TEMP_DB
# The resolver tests control this variable explicitly; make sure no
# ambient value from the shell leaks into app import or the tests.
os.environ.pop("SERVER_DOCTOR_MOTHERSHIP", None)
import app.core.db as _db
_db.DB_PATH = _TEMP_DB
_db.init_db()
import app.api.settings as _settings
_settings.DB_PATH = _TEMP_DB

import requests as _requests

# ---------------------------------------------------------------------------
# Scripted fake License Manager: always ACTIVE, records called URLs.
# Installed on requests.post before app.main is imported, so every
# Manager call in the app (activation, re-verify, sync, unlock) uses it.
# ---------------------------------------------------------------------------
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
    CALLS.append(url)
    assert url.endswith("/api/verify"), "Unexpected Manager call: %s" % url
    return _FakeResponse(200, dict(FAKE_ACTIVE))


_requests.post = _fake_post

from fastapi.testclient import TestClient
import app.main as _main
from app.core import activation as _act
from app.core.db import get_license_data, clear_pending_registration

_SHORT_KEY = "DS-AB12-CD34-EF56"
_ENV_URL = "https://license.example.test"
_STORED_URL = "http://stored-manager.example.test:9000"


@contextmanager
def _mothership_env(value):
    """Set (or, with None, remove) SERVER_DOCTOR_MOTHERSHIP, restoring
    the previous value afterwards."""
    previous = os.environ.get("SERVER_DOCTOR_MOTHERSHIP")
    if value is None:
        os.environ.pop("SERVER_DOCTOR_MOTHERSHIP", None)
    else:
        os.environ["SERVER_DOCTOR_MOTHERSHIP"] = value
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop("SERVER_DOCTOR_MOTHERSHIP", None)
        else:
            os.environ["SERVER_DOCTOR_MOTHERSHIP"] = previous


def _clear_state():
    conn = sqlite3.connect(_TEMP_DB, timeout=5)
    conn.execute("PRAGMA busy_timeout = 5000")
    conn.execute("DELETE FROM license_vault")
    conn.commit()
    conn.close()
    clear_pending_registration()
    del CALLS[:]


def _client():
    # No `with` block: the app lifespan (background workers) stays
    # off, exactly as in test_license_activation.py.
    return TestClient(_main.app, raise_server_exceptions=False)


# ---------------------------------------------------------------------------
# (a) Env absent -> stored value, else the single local default.
# ---------------------------------------------------------------------------
def test_manager_url_default_when_env_absent():
    with _mothership_env(None):
        assert _act.DEFAULT_MANAGER_URL == "http://192.168.56.20:9000", \
            _act.DEFAULT_MANAGER_URL
        # No stored value -> the default.
        assert _act.get_manager_url({}) == _act.DEFAULT_MANAGER_URL
        assert _act.get_manager_url({"manager_url": ""}) == \
            _act.DEFAULT_MANAGER_URL
        # Stored value (from an earlier activation) beats the default;
        # a trailing slash is normalised away.
        assert _act.get_manager_url(
            {"manager_url": _STORED_URL + "/"}) == _STORED_URL
        # Blank/whitespace env is not an override.
        with _mothership_env("   "):
            assert _act.get_manager_url({}) == _act.DEFAULT_MANAGER_URL
    # app.main must not carry a second, import-time copy of the
    # address that could drift from activation.py (the WS1 bug).
    assert not hasattr(_main, "MOTHERSHIP_URL"), \
        "app.main still defines its own MOTHERSHIP_URL copy"
    print("PASS default Manager URL when env absent; stored beats "
          "default; no MOTHERSHIP_URL copy in app.main")


# ---------------------------------------------------------------------------
# (b) Env override wins over default AND stored value.
# ---------------------------------------------------------------------------
def test_manager_url_env_override_wins():
    # Trailing slash on the env value is normalised away.
    with _mothership_env(_ENV_URL + "/"):
        assert _act.get_manager_url({}) == _ENV_URL
        assert _act.get_manager_url(
            {"manager_url": _STORED_URL}) == _ENV_URL, \
            "env override must win over the stored manager_url"
        # Resolved at call time, not frozen at import: changing the
        # env changes the very next resolution in the same process.
        with _mothership_env("https://other.example.test"):
            assert _act.get_manager_url({}) == "https://other.example.test"
    print("PASS SERVER_DOCTOR_MOTHERSHIP env override wins over "
          "default and stored value, resolved at call time")


# ---------------------------------------------------------------------------
# (c) Activation + re-verify + sync + legacy unlock: same URL (env set).
# ---------------------------------------------------------------------------
def test_activation_and_reverify_use_same_url_with_env_override():
    _clear_state()
    with _mothership_env(_ENV_URL):
        client = _client()
        # Activation with a blank manager_url must use the env
        # override (previously it read DEFAULT_MANAGER_URL directly
        # and ignored the env).
        res = client.post("/api/v1/license/activate", json={
            "company": "Acme Corp", "software_key": _SHORT_KEY,
            "manager_url": ""})
        assert res.status_code == 200, res.text
        assert CALLS[-1] == _ENV_URL + "/api/verify", CALLS
        assert (get_license_data() or {}).get("manager_url") == _ENV_URL
        # Licence status reports the same URL (Register page source).
        status = client.get("/api/v1/license/status").json()
        assert status.get("manager_url") == _ENV_URL, status
        # Background re-verify calls the same Manager.
        outcome = _act.reverify_once()
        assert outcome["outcome"] == "active", outcome
        assert CALLS[-1] == _ENV_URL + "/api/verify", CALLS
        # Licence sync (app/main.py) calls the same Manager.
        res = client.post("/api/v1/license/sync")
        assert res.status_code == 200, res.text
        assert res.json().get("status") == "ACTIVE", res.text
        assert CALLS[-1] == _ENV_URL + "/api/verify", CALLS
        # Legacy unlock (app/main.py) calls the same Manager.
        res = client.post("/api/v1/license/unlock", json={
            "client_name": "Acme Corp", "license_key": _SHORT_KEY})
        assert res.status_code == 200, res.text
        assert CALLS[-1] == _ENV_URL + "/api/verify", CALLS
        assert set(CALLS) == {_ENV_URL + "/api/verify"}, CALLS
    print("PASS activation + re-verify + sync + unlock all use the "
          "env-override Manager URL: %s" % _ENV_URL)


# ---------------------------------------------------------------------------
# (d) Activation + re-verify: same URL (env absent -> local default).
# ---------------------------------------------------------------------------
def test_activation_and_reverify_use_same_url_by_default():
    _clear_state()
    with _mothership_env(None):
        client = _client()
        res = client.post("/api/v1/license/activate", json={
            "company": "Acme Corp", "software_key": _SHORT_KEY,
            "manager_url": ""})
        assert res.status_code == 200, res.text
        assert CALLS[-1] == _act.DEFAULT_MANAGER_URL + "/api/verify", CALLS
        assert (get_license_data() or {}).get("manager_url") == \
            _act.DEFAULT_MANAGER_URL
        outcome = _act.reverify_once()
        assert outcome["outcome"] == "active", outcome
        assert CALLS[-1] == _act.DEFAULT_MANAGER_URL + "/api/verify", CALLS
        assert set(CALLS) == {_act.DEFAULT_MANAGER_URL + "/api/verify"}, CALLS
    print("PASS activation + re-verify both use the default Manager "
          "URL when env absent: %s" % _act.DEFAULT_MANAGER_URL)


# ---------------------------------------------------------------------------
# (e) Pending (offline-saved) registration re-verify: env override
#     wins over the URL saved with the pending record.
# ---------------------------------------------------------------------------
def test_pending_reverify_env_override_wins_over_saved_url():
    _clear_state()
    client = _client()
    # Save offline while the env points at _ENV_URL: the pending
    # record stores that URL.
    with _mothership_env(_ENV_URL):
        res = client.post("/api/v1/license/save-offline", json={
            "company": "Acme Corp", "software_key": _SHORT_KEY,
            "manager_url": ""})
        assert res.status_code == 200, res.text
        assert res.json().get("manager_url") == _ENV_URL, res.text
    # The deployment is then repointed by env alone; the background
    # re-verify of the pending record must follow the env, not the
    # saved URL.
    with _mothership_env("https://repointed.example.test"):
        outcome = _act.reverify_once()
        assert outcome["outcome"] == "active", outcome
        assert CALLS[-1] == "https://repointed.example.test/api/verify", CALLS
        assert (get_license_data() or {}).get("manager_url") == \
            "https://repointed.example.test"
    print("PASS pending-registration re-verify follows the env "
          "override over the saved pending URL")


_TESTS = [
    ("manager URL default when env absent",
     test_manager_url_default_when_env_absent),
    ("manager URL env override wins",
     test_manager_url_env_override_wins),
    ("activation + re-verify same URL (env override)",
     test_activation_and_reverify_use_same_url_with_env_override),
    ("activation + re-verify same URL (default)",
     test_activation_and_reverify_use_same_url_by_default),
    ("pending re-verify env override wins over saved URL",
     test_pending_reverify_env_override_wins_over_saved_url),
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
    print("\nLicence Manager URL (WS1): %d/%d passed"
          % (len(_TESTS) - failures, len(_TESTS)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
