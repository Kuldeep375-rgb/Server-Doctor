#!/usr/bin/env python3
"""
Server Doctor - Phase 3 Licence Honesty verification suite.

Covers blueprint section 10.8 / review bug B10: expiry never locks
monitoring, local Ed25519 signed-key validation, 30-day offline grace,
80%/95% usage warnings, the 5-node free tier, and the honest status
endpoint shape. ALL tests run ONLY against a throwaway temp DB — the
same pattern as tests/test_auth_hardening.py. Never point these tests
at a real DB file.

Signed-key tests use an EPHEMERAL keypair (generated in-process, the
module's VENDOR_PUBLIC_KEY_HEX is monkeypatched for the test) so the
suite is self-contained and the real vendor private key never appears
in a test file. The live-boot test proves the REAL embedded vendor key
separately, using tools/make_license_key.py.
"""
import datetime
import os
import sqlite3
import sys
import tempfile

# Repo-relative path so the tests run from a clean checkout.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Temp DB FIRST, before any app module that reads DB_PATH is imported.
_TEMP_DIR = tempfile.mkdtemp(prefix="sd-phase3-tests-")
_TEMP_DB = os.path.join(_TEMP_DIR, "test.db")
import app.core.db as _db
_db.DB_PATH = _TEMP_DB
_db.init_db()
import app.api.settings as _settings
_settings.DB_PATH = _TEMP_DB

from app.core import license as lic

_TODAY = datetime.date.today()
_FUTURE = (_TODAY + datetime.timedelta(days=365)).isoformat()
_YESTERDAY = (_TODAY - datetime.timedelta(days=1)).isoformat()
_40_DAYS_AGO = (_TODAY - datetime.timedelta(days=40)).isoformat()
_30_DAYS_AGO = (_TODAY - datetime.timedelta(days=30)).isoformat()
_31_DAYS_AGO = (_TODAY - datetime.timedelta(days=31)).isoformat()

_EPHEMERAL_SEED = None


def _use_ephemeral_vendor_key():
    """Point signature verification at a throwaway keypair so tests can
    issue keys without the real vendor private key. Returns the seed."""
    global _EPHEMERAL_SEED
    if _EPHEMERAL_SEED is None:
        seed_hex, public_hex = lic.generate_keypair()
        lic.VENDOR_PUBLIC_KEY_HEX = public_hex
        lic._VERIFY_CACHE.clear()
        _EPHEMERAL_SEED = seed_hex
    return _EPHEMERAL_SEED


def _make_signed_key(company="Test Company", tier="standard", max_nodes=10,
                     expires=_FUTURE):
    seed = _use_ephemeral_vendor_key()
    payload = {"v": 1, "company": company, "tier": tier,
               "max_nodes": max_nodes, "expires": expires,
               "issued": _TODAY.isoformat()}
    return lic.create_signed_key(payload, seed)


def _clear_vault():
    conn = sqlite3.connect(_TEMP_DB)
    conn.execute("DELETE FROM license_vault")
    conn.execute("DELETE FROM incident_logs")
    conn.commit()
    conn.close()
    lic._VERIFY_CACHE.clear()


def _incident_count():
    conn = sqlite3.connect(_TEMP_DB)
    try:
        return conn.execute(
            "SELECT COUNT(*) FROM incident_logs WHERE incident_type='LICENSE_USAGE'"
        ).fetchone()[0]
    finally:
        conn.close()


def _save_row(key, company="Test Company", expiry=_FUTURE, max_nodes="10",
              status="ACTIVE", **kwargs):
    _db.save_license_data("TEST-HW-KEY", key, company, _TODAY.isoformat(),
                          expiry, max_nodes, status, **kwargs)


# ---------------------------------------------------------------------------
# 1. Ed25519: cross-checked against the `cryptography` package + RFC 8032
# ---------------------------------------------------------------------------

def test_ed25519_crosscheck_cryptography_and_rfc8032():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey)
    seed_hex, public_hex = lic.generate_keypair()
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))
    assert priv.public_key().public_bytes_raw().hex() == public_hex, \
        "public key does not match cryptography package"
    msg = b"SD1.cross-check"
    my_sig = lic._sign_with_seed(msg, bytes.fromhex(seed_hex))
    priv.public_key().verify(my_sig, msg)  # raises on failure
    their_sig = priv.sign(msg)
    assert lic.ed25519_verify(their_sig, msg, bytes.fromhex(public_hex)), \
        "own verify rejected a cryptography signature"
    assert not lic.ed25519_verify(
        my_sig[:-1] + bytes([my_sig[-1] ^ 1]), msg, bytes.fromhex(public_hex)), \
        "tampered signature accepted"
    assert not lic.ed25519_verify(my_sig, b"different message",
                                  bytes.fromhex(public_hex)), \
        "signature accepted for a different message"
    # RFC 8032 test vector 2 (exact bytes from the RFC).
    seed2 = bytes.fromhex(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    pub2 = lic._public_key_from_seed(seed2)
    assert pub2.hex() == \
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", \
        "RFC 8032 test vector 2 public key mismatch"
    sig2 = lic._sign_with_seed(bytes([0x72]), seed2)
    assert sig2.hex() == \
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00", \
        "RFC 8032 test vector 2 signature mismatch"
    print("PASS Ed25519 matches cryptography both ways, rejects tampering, "
          "and reproduces RFC 8032 test vector 2 exactly")


# ---------------------------------------------------------------------------
# 2. Signed keys: round-trip, tamper rejection, garbage rejection
# ---------------------------------------------------------------------------

def test_signed_key_roundtrip_and_tamper():
    key = _make_signed_key(max_nodes=10, expires=_FUTURE)
    payload, error = lic.verify_signed_key(key)
    assert error is None, f"valid signed key rejected: {error}"
    assert payload["max_nodes"] == 10 and payload["company"] == "Test Company"
    assert payload["expires"] == _FUTURE and payload["tier"] == "standard"
    parts = key.split(".")
    # One changed character in the MIDDLE of the payload segment (the
    # last base64 character carries padding bits only, so changing it
    # may not change the decoded bytes at all).
    mid = len(parts[1]) // 2
    tampered_payload = (parts[1][:mid]
                        + ("A" if parts[1][mid] != "A" else "B")
                        + parts[1][mid + 1:])
    _, err1 = lic.verify_signed_key("SD1.%s.%s" % (tampered_payload, parts[2]))
    assert err1 is not None, "tampered payload segment accepted"
    # One changed character in the MIDDLE of the signature segment.
    mid = len(parts[2]) // 2
    tampered_sig = (parts[2][:mid]
                    + ("A" if parts[2][mid] != "A" else "B")
                    + parts[2][mid + 1:])
    _, err2 = lic.verify_signed_key("SD1.%s.%s" % (parts[1], tampered_sig))
    assert err2 is not None, "tampered signature accepted"
    # A key signed with a different vendor key.
    other_seed, _ = lic.generate_keypair()
    other_key = lic.create_signed_key(
        {"v": 1, "company": "Someone Else", "tier": "standard",
         "max_nodes": 10, "expires": _FUTURE, "issued": _TODAY.isoformat()},
        other_seed)
    _, err3 = lic.verify_signed_key(other_key)
    assert err3 is not None, "key from another vendor key accepted"
    print("PASS signed key verifies; tampered payload, tampered signature "
          "and foreign-vendor key are all rejected")


def test_parse_rejects_garbage():
    for bad in ("", "hello", "SD1.x", "SD1.@@@.@@@", "SD-12345"):
        payload, error = lic.parse_signed_key(bad)
        assert payload is None and error, f"garbage key accepted: {bad!r}"
    # Valid shape but no expiry date.
    seed = _use_ephemeral_vendor_key()
    no_expiry = lic.create_signed_key(
        {"v": 1, "company": "X", "tier": "standard", "max_nodes": 5,
         "issued": _TODAY.isoformat()}, seed)
    _, error = lic.parse_signed_key(no_expiry)
    assert error is not None, "key without expiry accepted"
    # Valid shape but node limit 0.
    zero_nodes = lic.create_signed_key(
        {"v": 1, "company": "X", "tier": "standard", "max_nodes": 0,
         "expires": _FUTURE, "issued": _TODAY.isoformat()}, seed)
    _, error = lic.parse_signed_key(zero_nodes)
    assert error is not None, "key with node limit 0 accepted"
    assert lic.parse_date("2099-01-01") == datetime.date(2099, 1, 1)
    assert lic.parse_date("01-01-2099") == datetime.date(2099, 1, 1)
    assert lic.parse_date("-") is None
    assert lic.parse_date("garbage") is None
    print("PASS garbage, missing-expiry and zero-node keys rejected; "
          "date parsing handles ISO, DD-MM-YYYY, '-' and garbage")


# ---------------------------------------------------------------------------
# 3. Free tier: unlicensed is genuinely usable, 5 nodes OK, 6th refused
# ---------------------------------------------------------------------------

def test_unlicensed_free_tier():
    _clear_vault()
    status = lic.get_license_status()
    assert status["status"] == "UNLICENSED", status
    assert status["tier"] == "community"
    assert status["node_limit"] == 5 and status["enrollment_limit"] == 5
    assert status["free_tier_limit"] == 5
    assert status["monitoring"] == "running"
    assert status["monitoring_blocked"] is False
    assert status["restricted_features"] == []
    allowed, _ = lic.can_enroll_new_node(nodes_used=5)
    assert allowed is False, "6th node on the free tier must be refused"
    allowed, reason = lic.can_enroll_new_node(nodes_used=5)
    assert "Free tier" in reason and "keep being monitored" in reason, reason
    allowed, _ = lic.can_enroll_new_node(nodes_used=4)
    assert allowed is True, "5th node on the free tier must be allowed"
    print("PASS unlicensed = free tier, 5 nodes usable, 6th refused with an "
          "honest reason (monitoring of existing nodes unaffected)")


def test_free_tier_boundary_message_never_blocks_monitoring():
    _clear_vault()
    status = lic.get_license_status(nodes_used=5)
    assert status["limit_reached"] is True
    assert len(status["restricted_features"]) == 1
    assert status["restricted_features"][0]["feature"] == "new_node_enrollment"
    assert status["monitoring_blocked"] is False
    print("PASS at the free-tier boundary only new-node enrolment is "
          "restricted; monitoring stays unblocked")


# ---------------------------------------------------------------------------
# 4. Active signed licence
# ---------------------------------------------------------------------------

def test_active_signed_licence():
    _clear_vault()
    key = _make_signed_key(max_nodes=10, expires=_FUTURE)
    _save_row(key, max_nodes="10")
    status = lic.get_license_status()
    assert status["status"] == "ACTIVE", status
    assert status["tier"] == "standard"
    assert status["key_source"] == "signed_key"
    assert status["signature_valid"] is True
    assert status["node_limit"] == 10 and status["enrollment_limit"] == 10
    assert status["days_to_expiry"] == 365
    assert status["restricted_features"] == []
    assert status["warnings"] == []
    allowed, _ = lic.can_enroll_new_node(nodes_used=9)
    assert allowed is True
    allowed, reason = lic.can_enroll_new_node(nodes_used=10)
    assert allowed is False and "10 nodes" in reason, reason
    print("PASS active signed licence: 10 nodes, signature valid, "
          "enrolment allowed below the limit and refused at it")


# ---------------------------------------------------------------------------
# 5. Expiry: grace first, then expired — monitoring never stops
# ---------------------------------------------------------------------------

def test_expiry_grace_then_expired():
    _clear_vault()
    # Expired yesterday: inside the 30-day grace period.
    key = _make_signed_key(max_nodes=10, expires=_YESTERDAY)
    _save_row(key, expiry=_YESTERDAY, max_nodes="10")
    status = lic.get_license_status(nodes_used=9)
    assert status["status"] == "GRACE", status
    assert status["enrollment_limit"] == 10, "grace must keep the full limit"
    assert status["restricted_features"] == [], "grace must restrict nothing"
    assert status["monitoring_blocked"] is False
    assert status["grace_days_remaining"] == 29, status["grace_days_remaining"]
    allowed, _ = lic.can_enroll_new_node(nodes_used=10)
    assert allowed is False, "at the licensed limit even in grace"
    allowed, _ = lic.can_enroll_new_node(nodes_used=9)
    assert allowed is True, "below the limit enrolment works in grace"

    # Expired 40 days ago: grace over, degraded to the free tier.
    _clear_vault()
    key = _make_signed_key(max_nodes=10, expires=_40_DAYS_AGO)
    _save_row(key, expiry=_40_DAYS_AGO, max_nodes="10")
    status = lic.get_license_status(nodes_used=3)
    assert status["status"] == "EXPIRED", status
    assert status["enrollment_limit"] == 5, "expired degrades to free tier"
    assert status["monitoring_blocked"] is False
    assert status["monitoring"] == "running"
    assert status["restricted_features"] == [], \
        "3 nodes is below the free tier, so nothing is restricted"
    allowed, _ = lic.can_enroll_new_node(nodes_used=3)
    assert allowed is True, "expired licence can still enrol up to 5 nodes"
    allowed, reason = lic.can_enroll_new_node(nodes_used=5)
    assert allowed is False and "free tier" in reason.lower(), reason
    status = lic.get_license_status(nodes_used=8)
    assert len(status["restricted_features"]) == 1
    assert "new_node_enrollment" in status["restricted_features"][0]["feature"]
    print("PASS expired yesterday = GRACE with no restrictions; expired 40 "
          "days ago = EXPIRED, free-tier enrolment only, monitoring running")


def test_grace_boundary_30_days():
    _clear_vault()
    key = _make_signed_key(max_nodes=10, expires=_30_DAYS_AGO)
    _save_row(key, expiry=_30_DAYS_AGO, max_nodes="10")
    assert lic.get_license_status()["status"] == "GRACE", \
        "exactly 30 days past expiry is still inside grace"
    _clear_vault()
    key = _make_signed_key(max_nodes=10, expires=_31_DAYS_AGO)
    _save_row(key, expiry=_31_DAYS_AGO, max_nodes="10")
    assert lic.get_license_status()["status"] == "EXPIRED", \
        "31 days past expiry is outside grace"
    print("PASS grace boundary is exactly 30 days past expiry")


# ---------------------------------------------------------------------------
# 6. Revocation and legacy rows never block monitoring
# ---------------------------------------------------------------------------

def test_revoked_never_blocks_monitoring():
    _clear_vault()
    key = _make_signed_key(max_nodes=10, expires=_FUTURE)
    _save_row(key, expiry=_FUTURE, max_nodes="10", status="REVOKED")
    status = lic.get_license_status(nodes_used=4)
    assert status["status"] == "REVOKED", status
    assert status["monitoring_blocked"] is False
    assert status["enrollment_limit"] == 5
    allowed, _ = lic.can_enroll_new_node(nodes_used=4)
    assert allowed is True, "revoked licence still enrols up to the free tier"
    print("PASS revoked licence: monitoring runs, enrolment limited to the "
          "free tier")


def test_legacy_mothership_key_and_locked_row():
    _clear_vault()
    _save_row("SD-12345", expiry=_FUTURE, max_nodes="10", status="ACTIVE")
    status = lic.get_license_status()
    assert status["status"] == "ACTIVE", status
    assert status["key_source"] == "mothership", status
    assert status["signature_valid"] is False, \
        "legacy key must not claim a valid signature"
    assert status["tier"] == "licensed"
    assert status["node_limit"] == 10
    # The old stored LOCKED state maps to REVOKED, never to a UI lock.
    _clear_vault()
    _save_row("SD-12345", expiry=_FUTURE, max_nodes="10", status="LOCKED")
    status = lic.get_license_status(nodes_used=2)
    assert status["status"] == "REVOKED", status
    assert status["monitoring_blocked"] is False
    print("PASS legacy portal key stays ACTIVE and honestly reports "
          "mothership source / no signature; old LOCKED row = REVOKED, "
          "monitoring still runs")


# ---------------------------------------------------------------------------
# 7. Warnings at 80% / 95% + incident dedupe
# ---------------------------------------------------------------------------

def test_warnings_80_95_and_incident_dedupe():
    _clear_vault()
    key = _make_signed_key(max_nodes=20, expires=_FUTURE)
    _save_row(key, expiry=_FUTURE, max_nodes="20")
    assert lic.get_license_status(nodes_used=15)["warnings"] == [], \
        "75% must not warn"
    status = lic.get_license_status(nodes_used=16)
    assert len(status["warnings"]) == 1 and status["warnings"][0]["level"] == 80
    recorded = lic.record_usage_warning(status)
    assert recorded is not None and recorded["level"] == 80
    assert _incident_count() == 1, "80% warning must write one incident"
    # Same level again: no second incident.
    assert lic.record_usage_warning(status) is None
    assert _incident_count() == 1, "repeated 80% poll must not spam incidents"
    # Climbing to 95%: a second incident, once.
    status = lic.get_license_status(nodes_used=19)
    assert len(status["warnings"]) == 1 and status["warnings"][0]["level"] == 95
    recorded = lic.record_usage_warning(status)
    assert recorded is not None and recorded["level"] == 95
    assert _incident_count() == 2, "95% crossing must write a second incident"
    assert lic.record_usage_warning(status) is None
    assert _incident_count() == 2
    print("PASS 80% warning at 16/20, 95% at 19/20, one incident per "
          "threshold crossing, no spam on repeat polls")


# ---------------------------------------------------------------------------
# 8. Status truthfulness: no full key, monitoring never blocked
# ---------------------------------------------------------------------------

def test_status_never_contains_full_key():
    _clear_vault()
    key = _make_signed_key(max_nodes=10, expires=_FUTURE)
    _save_row(key, expiry=_FUTURE, max_nodes="10")
    status = lic.get_license_status()
    blob = repr(status)
    assert key not in blob, "full licence key leaked into the status response"
    assert status["key_masked"].startswith(key[:6])
    assert status["key_masked"].endswith(key[-4:])
    assert len(status["key_masked"]) < len(key)
    assert "lic_key" not in status, "status must not carry a lic_key field"
    assert lic.mask_key("") == ""
    assert lic.mask_key("short") == "••••"
    print("PASS status response carries only a masked key, never the full key")


def test_monitoring_never_blocked_in_any_state():
    cases = [
        ("UNLICENSED", None, "ACTIVE"),
        ("ACTIVE", _make_signed_key(max_nodes=10, expires=_FUTURE), "ACTIVE"),
        ("GRACE", _make_signed_key(max_nodes=10, expires=_YESTERDAY), "ACTIVE"),
        ("EXPIRED", _make_signed_key(max_nodes=10, expires=_40_DAYS_AGO), "ACTIVE"),
        ("REVOKED", _make_signed_key(max_nodes=10, expires=_FUTURE), "REVOKED"),
    ]
    for expected, key, stored in cases:
        _clear_vault()
        if key is not None:
            _save_row(key, expiry=_YESTERDAY if expected == "GRACE"
                      else _40_DAYS_AGO if expected == "EXPIRED" else _FUTURE,
                      max_nodes="10", status=stored)
        status = lic.get_license_status(nodes_used=12)
        assert status["status"] == expected, (expected, status)
        assert status["monitoring"] == "running", (expected, status)
        assert status["monitoring_blocked"] is False, (expected, status)
    print("PASS monitoring is 'running' and never blocked in UNLICENSED, "
          "ACTIVE, GRACE, EXPIRED and REVOKED states")


def test_save_preserves_licence_columns():
    _clear_vault()
    key = _make_signed_key(max_nodes=10, expires=_FUTURE)
    _db.save_license_data("HW", key, "Co", "2026-01-01", _FUTURE, "10",
                          "ACTIVE", tier="standard", key_source="signed_key",
                          signature_valid=1, last_validated_at="2026-11-16 10:00:00",
                          last_usage_warning="80")
    row = _db.get_license_data()
    assert row["tier"] == "standard" and row["key_source"] == "signed_key"
    assert row["signature_valid"] == 1
    assert row["last_validated_at"] == "2026-11-16 10:00:00"
    assert row["last_usage_warning"] == "80"
    # A later save that does not mention the new columns keeps them.
    _db.save_license_data("HW", key, "Co", "2026-01-01", _FUTURE, "10", "ACTIVE")
    row = _db.get_license_data()
    assert row["tier"] == "standard", "plain save wiped the tier"
    assert row["last_usage_warning"] == "80", "plain save wiped the warning level"
    assert row["signature_valid"] == 1
    print("PASS new licence columns round-trip and survive a plain save "
          "(sticky kwargs)")


if __name__ == "__main__":
    tests = [
        test_ed25519_crosscheck_cryptography_and_rfc8032,
        test_signed_key_roundtrip_and_tamper,
        test_parse_rejects_garbage,
        test_unlicensed_free_tier,
        test_free_tier_boundary_message_never_blocks_monitoring,
        test_active_signed_licence,
        test_expiry_grace_then_expired,
        test_grace_boundary_30_days,
        test_revoked_never_blocks_monitoring,
        test_legacy_mothership_key_and_locked_row,
        test_warnings_80_95_and_incident_dedupe,
        test_status_never_contains_full_key,
        test_monitoring_never_blocked_in_any_state,
        test_save_preserves_licence_columns,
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
        print(f"FAILED: {failed}/{len(tests)} licence honesty tests failed")
        sys.exit(1)
    print(f"SUCCESS: All {len(tests)} licence honesty tests passed!")
