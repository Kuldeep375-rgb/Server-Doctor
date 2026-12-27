#!/usr/bin/env python3
"""
Server Doctor — WS2 (public-ready round, 2026-12-19): signed License
Manager verify responses.

The Manager signs every /api/verify response (Ed25519) and echoes the
fresh random nonce Server Doctor sends, inside the signed body.
Server Doctor verifies signature + nonce before believing ANY answer:
missing/invalid signature or mismatched nonce = MANAGER_UNREACHABLE
(offline grace), NEVER revoked/expired — a fake Manager cannot kill a
licence, and a captured old "ACTIVE" answer cannot be replayed after
a real revocation. A genuine signed 403 still deactivates.

Covers: valid signed accepted; tampered body rejected; wrong nonce
rejected; replayed old response rejected; unsigned answer from an
https Manager treated as unreachable (grace, activation kept), not
revoked; genuine signed 403 revocation still deactivates; genuine
signed INVALID_KEY_OR_HARDWARE still deactivates for re-registration;
env public-key override; embedded key present.

ALL tests run ONLY against a throwaway temp DB. The Manager is a
scripted fake signing with a fixed TEST-ONLY keypair (public half
handed over via SERVER_DOCTOR_MANAGER_PUBLIC_KEY_HEX); no network.
"""
import sys
import os
import base64
import datetime
import hashlib
import json
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_TEMP_DIR = tempfile.mkdtemp(prefix="sd-verifysig-tests-")
_TEMP_DB = os.path.join(_TEMP_DIR, "test.db")
os.environ["SERVER_DOCTOR_DB_PATH"] = _TEMP_DB
os.environ.pop("SERVER_DOCTOR_MOTHERSHIP", None)

# Fixed TEST-ONLY Manager signing keypair.
_TEST_SEED = hashlib.sha256(
    b"SD TEST manager verify-signing seed - test only").digest()
_WRONG_SEED = hashlib.sha256(b"SD TEST wrong manager seed").digest()

import app.core.db as _db
_db.DB_PATH = _TEMP_DB
_db.init_db()
import app.api.settings as _settings
_settings.DB_PATH = _TEMP_DB

from app.core import activation as _act
from app.core import license as _lic
from app.core.db import get_license_data, save_license_data

os.environ["SERVER_DOCTOR_MANAGER_PUBLIC_KEY_HEX"] = \
    _lic._public_key_from_seed(_TEST_SEED).hex()

_TODAY = datetime.date.today()
_FUTURE = (_TODAY + datetime.timedelta(days=365)).isoformat()
_SHORT_KEY = "DS-AB12-CD34-EF56"
_HTTPS_URL = "https://license.example.test"
_ACTIVE_BODY = {
    "status": "ACTIVE",
    "company": "Acme Corp",
    "expiry": _FUTURE,
    "max_nodes": "25",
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


def _signed(status_code, body, nonce, seed=_TEST_SEED):
    payload = dict(body)
    if nonce is not None:
        payload["nonce"] = nonce
    signature = _lic._sign_with_seed(
        _act.canonical_verify_message(status_code, payload), seed)
    payload["signature"] = base64.urlsafe_b64encode(
        signature).decode("ascii").rstrip("=")
    return _FakeResponse(status_code, payload)


def _post_returning(make_response):
    """A _post fake: make_response(request_json) -> _FakeResponse."""
    def _post(url, json=None, timeout=None, **kwargs):
        assert url.endswith("/api/verify"), url
        return make_response(json or {})
    return _post


def _verify(make_response, url=_HTTPS_URL):
    return _act.verify_with_manager(
        url, "SD-HW-TEST", _SHORT_KEY, _post=_post_returning(make_response))


def _seed_activation():
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    save_license_data(
        hw_key="SD-HW-TEST", lic_key=_SHORT_KEY, company="Acme Corp",
        reg_date=_TODAY.isoformat(), expiry=_FUTURE, max_nodes="25",
        status="ACTIVE", tier="licensed", key_source="mothership",
        signature_valid=0, last_validated_at=now,
        plan_tier="professional", license_token="tok",
        manager_url=_HTTPS_URL, manager_reachable=True,
        last_reverify_at=now, software_mode="Rental")


# ---------------------------------------------------------------------------

def test_valid_signed_active_accepted():
    data, error, _msg = _verify(
        lambda req: _signed(200, _ACTIVE_BODY, req.get("nonce")))
    assert error is None and data["status"] == "ACTIVE", (data, error)
    print("PASS valid signed ACTIVE accepted")


def test_tampered_body_rejected_unreachable():
    def make(req):
        resp = _signed(200, _ACTIVE_BODY, req.get("nonce"))
        resp._payload = dict(resp._payload, expiry="2099-01-01")
        resp.content = json.dumps(resp._payload).encode("utf-8")
        return resp
    data, error, _msg = _verify(make)
    assert data is None and error == "MANAGER_UNREACHABLE", (data, error)
    print("PASS tampered signed body rejected as unreachable")


def test_wrong_nonce_rejected():
    data, error, _msg = _verify(
        lambda req: _signed(200, _ACTIVE_BODY, "some-other-nonce"))
    assert data is None and error == "MANAGER_UNREACHABLE", (data, error)
    print("PASS wrong nonce echo rejected as unreachable")


def test_replayed_old_response_rejected():
    captured = {}

    def first(req):
        resp = _signed(200, _ACTIVE_BODY, req.get("nonce"))
        captured["resp"] = resp
        return resp

    data, error, _msg = _verify(first)
    assert error is None, (data, error)
    # Replay the captured genuine response to a fresh request (new
    # nonce): signature is real but the nonce echo is stale.
    data, error, _msg = _verify(lambda req: captured["resp"])
    assert data is None and error == "MANAGER_UNREACHABLE", (data, error)
    print("PASS replayed old signed response rejected (nonce mismatch)")


def test_unsigned_https_manager_unreachable_not_revoked():
    # A fake https Manager answering an unsigned revocation must not
    # kill the licence: unreachable/grace, never LICENSE_REVOKED, and
    # never the Register mismatch words.
    data, error, msg = _verify(lambda req: _FakeResponse(
        403, {"detail": "LICENSE_REVOKED"}))
    assert data is None and error == "MANAGER_UNREACHABLE", (data, error)
    assert msg != "Software key not matching", msg
    data, error, _msg = _verify(lambda req: _FakeResponse(
        200, dict(_ACTIVE_BODY)))
    assert data is None and error == "MANAGER_UNREACHABLE", (data, error)
    print("PASS unsigned https answers (200 and 403) = unreachable, "
          "never revoked")


def test_wrong_signing_key_rejected():
    data, error, _msg = _verify(
        lambda req: _signed(403, {"detail": "LICENSE_REVOKED"},
                            req.get("nonce"), seed=_WRONG_SEED))
    assert data is None and error == "MANAGER_UNREACHABLE", (data, error)
    print("PASS response signed with the wrong key rejected")


def test_genuine_signed_revocation_deactivates():
    _seed_activation()
    result = _act.reverify_once(_post=_post_returning(
        lambda req: _signed(403, {"detail": "LICENSE_REVOKED"},
                            req.get("nonce"))))
    assert result["outcome"] == "revoked", result
    stored = get_license_data()
    assert stored["status"] == "REVOKED", stored
    assert not _act.is_activated(stored)
    print("PASS genuine signed 403 revocation still deactivates")


def test_genuine_signed_invalid_key_deactivates():
    _seed_activation()
    result = _act.reverify_once(_post=_post_returning(
        lambda req: _signed(403, {"detail": "INVALID_KEY_OR_HARDWARE"},
                            req.get("nonce"))))
    assert result["outcome"] == "hardware_mismatch", result
    stored = get_license_data()
    assert not (stored.get("lic_key") or "").strip(), stored
    print("PASS genuine signed INVALID_KEY_OR_HARDWARE still "
          "deactivates for re-registration")


def test_unsigned_revocation_keeps_activation_grace():
    _seed_activation()
    result = _act.reverify_once(_post=_post_returning(
        lambda req: _FakeResponse(403, {"detail": "LICENSE_REVOKED"})))
    assert result["outcome"] == "unreachable", result
    stored = get_license_data()
    assert stored["status"] == "ACTIVE", stored
    assert _act.is_activated(stored), stored
    print("PASS unsigned revocation at re-verify: unreachable, "
          "activation + grace kept")


def test_signed_rate_limit_is_manager_error_not_unreachable():
    data, error, _msg = _verify(lambda req: _signed(
        429, {"detail": "Too many verification requests"},
        req.get("nonce")))
    assert data is None and error == "MANAGER_ERROR", (data, error)
    print("PASS genuine signed 429 surfaces as MANAGER_ERROR")


def test_embedded_key_and_env_override():
    # Embedded production key: exactly one 32-byte hex key today.
    assert len(_act.MANAGER_PUBLIC_KEYS_HEX) >= 1
    for hex_key in _act.MANAGER_PUBLIC_KEYS_HEX:
        assert len(bytes.fromhex(hex_key)) == 32
    # Env override wins (the test key is in force right now).
    assert _act.get_manager_public_keys() == [
        _lic._public_key_from_seed(_TEST_SEED)]
    # A malformed override trusts nothing (unreachable, never trust).
    os.environ["SERVER_DOCTOR_MANAGER_PUBLIC_KEY_HEX"] = "not-hex"
    try:
        assert _act.get_manager_public_keys() == []
        data, error, _msg = _verify(
            lambda req: _signed(200, _ACTIVE_BODY, req.get("nonce")))
        assert error == "MANAGER_UNREACHABLE", (data, error)
    finally:
        os.environ["SERVER_DOCTOR_MANAGER_PUBLIC_KEY_HEX"] = \
            _lic._public_key_from_seed(_TEST_SEED).hex()
    print("PASS embedded Manager public key present; env override "
          "wins; malformed override trusts nothing")


_TESTS = [
    test_valid_signed_active_accepted,
    test_tampered_body_rejected_unreachable,
    test_wrong_nonce_rejected,
    test_replayed_old_response_rejected,
    test_unsigned_https_manager_unreachable_not_revoked,
    test_wrong_signing_key_rejected,
    test_genuine_signed_revocation_deactivates,
    test_genuine_signed_invalid_key_deactivates,
    test_unsigned_revocation_keeps_activation_grace,
    test_signed_rate_limit_is_manager_error_not_unreachable,
    test_embedded_key_and_env_override,
]


def main():
    failures = 0
    for fn in _TESTS:
        try:
            fn()
        except Exception as exc:
            failures += 1
            import traceback as _tb
            print("FAIL %s: %s\n%s" % (fn.__name__, exc,
                                       _tb.format_exc()))
    print("\nLicence Verify Signature (WS2): %d/%d passed"
          % (len(_TESTS) - failures, len(_TESTS)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
