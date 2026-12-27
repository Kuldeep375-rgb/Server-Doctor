#!/usr/bin/env python3
"""Server Doctor — Security Round verification suite (2026-11-18).

Covers MFA (TOTP enrol/verify/wrong-code/replay/backup codes + the
login challenge flow), idle timeout, IP allowlist (allow/deny/
unconfigured state + bypass token + console disable-file), sealed
payloads (round-trip + tamper rejection + unsealed fallback + the
real openssl-CLI agent path), secrets-at-rest encryption (settings,
licence, AMI + missing-key fail-closed + rotation), and session
invalidation (logout / password change / admin reset / jti blocklist).

ALL tests run ONLY against throwaway temp DBs. Never point these
tests at a real DB file.
"""
import sys
import os
import json
import sqlite3
import stat
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_TEMP_DIR = tempfile.mkdtemp(prefix="sd-secround-tests-")
_TEMP_DB = os.path.join(_TEMP_DIR, "test.db")
os.environ["SERVER_DOCTOR_DB_PATH"] = _TEMP_DB

import app.core.db as _db
_db.DB_PATH = _TEMP_DB
_db.init_db()
import app.api.settings as _settings
_settings.DB_PATH = _TEMP_DB

# Workstream B (2026-11-18): the hard licence gate is owner-ordered
# behaviour — login and the panel APIs return 403 LICENSE_NOT_ACTIVATED
# on a fresh, unactivated database. This suite's HTTP tests assume a
# working login, so the temp DB is seeded with a valid Manager
# activation (fixture only; no assertion in this file changed). The
# licence-encryption test below overwrites the vault row with its own
# test key, so the activation is re-seeded at the start of
# test_logout_invalidates_token, the first HTTP test after it.
def _seed_test_activation():
    import datetime as _dt
    from app.core.db import save_license_data as _save
    _now = _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    _future = (_dt.date.today() + _dt.timedelta(days=365)).isoformat()
    _save("SD-HW-TEST-0000-0000-0000", "DS-TEST-TEST-TEST", "Test Co",
          _dt.date.today().isoformat(), _future, "25", "ACTIVE",
          tier="licensed", key_source="mothership", signature_valid=0,
          last_validated_at=_now, plan_tier="professional",
          license_token="test-token", manager_url="http://192.168.56.20:9000",
          manager_reachable=True, last_reverify_at=_now)


_seed_test_activation()

from fastapi.testclient import TestClient
import app.main as _main

PASSED = []


def check(name, fn):
    fn()
    PASSED.append(name)
    print("PASS " + name)


# ---------------------------------------------------------------- TOTP
def test_totp_verify_and_replay():
    from app.core import mfa
    secret = mfa.generate_secret()
    assert len(secret) >= 26, "TOTP secret too short"
    now = time.time()
    code = mfa._hotp(secret, mfa.current_counter(now))
    counter = mfa.verify_code(secret, code, last_used_counter=-1, now=now)
    assert counter is not None, "A fresh code must verify"
    # Replay: the same code (same counter) is refused once used.
    assert mfa.verify_code(secret, code, last_used_counter=counter, now=now) is None, \
        "Replayed TOTP code accepted"
    # Wrong code refused; non-numeric refused.
    assert mfa.verify_code(secret, "000000", now=now) is None or \
        mfa._hotp(secret, mfa.current_counter(now)) == "000000", "Wrong code accepted"
    assert mfa.verify_code(secret, "abcdef", now=now) is None, "Non-numeric code accepted"
    assert mfa.verify_code(secret, "12345", now=now) is None, "Short code accepted"


def test_totp_window():
    from app.core import mfa
    secret = mfa.generate_secret()
    now = time.time()
    # A code from the previous step is inside the +-1 window.
    prev = mfa._hotp(secret, mfa.current_counter(now) - 1)
    assert mfa.verify_code(secret, prev, last_used_counter=-1, now=now) is not None, \
        "Previous-step code outside window"
    # A code two steps back is outside the window.
    old = mfa._hotp(secret, mfa.current_counter(now) - 2)
    assert mfa.verify_code(secret, old, last_used_counter=-1, now=now) is None, \
        "Two-steps-old code accepted"


def test_mfa_enrol_activate_backup_codes():
    from app.core import mfa
    from app.core.db import get_user_by_username
    user = get_user_by_username("admin")
    secret = mfa.begin_enrolment(user["id"])
    assert secret, "Enrolment did not return a secret"
    assert mfa.otpauth_url(secret, "admin").startswith("otpauth://totp/"), "Bad otpauth URL"
    status = mfa.get_mfa_status(user["id"])
    assert status["enrolled"] and not status["enabled"], "Pending enrolment must not be enabled"
    # Wrong code cannot activate.
    assert mfa.activate_enrolment(user["id"], "000000") is None or \
        mfa._hotp(secret, mfa.current_counter()) == "000000", "Wrong code activated MFA"
    code = mfa._hotp(secret, mfa.current_counter())
    codes = mfa.activate_enrolment(user["id"], code)
    assert codes and len(codes) == 8, "Activation must return 8 backup codes"
    status = mfa.get_mfa_status(user["id"])
    assert status["enabled"] and status["backup_codes_remaining"] == 8, "MFA not active after verify"
    # A backup code works exactly once.
    assert mfa.verify_user_code(user["id"], codes[0]) is not None, "Backup code rejected"
    assert mfa.verify_user_code(user["id"], codes[0]) is None, "Backup code reused"
    status = mfa.get_mfa_status(user["id"])
    assert status["backup_codes_remaining"] == 7, "Used backup code not consumed"
    # The TOTP secret is encrypted at rest, never plain in the DB.
    conn = sqlite3.connect(_TEMP_DB)
    row = conn.execute("SELECT secret_enc FROM user_mfa WHERE user_id=?", (user["id"],)).fetchone()
    conn.close()
    assert row and row[0].startswith("enc:v1:"), "MFA secret stored in clear text"


def _login(client, username="admin", password="admin@123"):
    res = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    return res


def test_mfa_login_flow():
    from app.core import mfa
    from app.core.db import get_user_by_username
    user = get_user_by_username("admin")
    assert mfa.get_mfa_status(user["id"])["enabled"], "MFA must be active for the login-flow test"
    with TestClient(_main.app, raise_server_exceptions=False) as client:
        res = _login(client)
        assert res.status_code == 200, "Login failed: %s" % res.text
        assert res.json().get("mfa_required") is True, "MFA login did not ask for a code"
        assert not res.json().get("access_token"), "Full token issued before MFA"
        challenge = res.json()["mfa_token"]
        # Wrong code: 401, no token.
        bad = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": challenge, "code": "123456"})
        assert bad.status_code == 401, "Wrong MFA code accepted: %s" % bad.text
        # Right code: full session token that works. The enrolment
        # step just consumed a code in this same 30 s step, so use a
        # code from the NEXT step (inside the +-1 verify window) —
        # reusing the activation step's code would be a replay.
        secret_row = mfa.get_mfa_row(user["id"])
        from app.core.secrets import decrypt_secret
        secret = decrypt_secret(secret_row["secret_enc"])
        code = mfa._hotp(secret, mfa.current_counter() + 1)
        good = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": challenge, "code": code})
        assert good.status_code == 200, "Correct MFA code rejected: %s" % good.text
        token = good.json()["access_token"]
        me = client.get("/api/v1/auth/me", headers={"Authorization": "Bearer " + token})
        assert me.status_code == 200, "MFA session token does not work: %s" % me.text
        # A backup code also completes login.
        res2 = _login(client)
        challenge2 = res2.json()["mfa_token"]
        status = mfa.get_mfa_status(user["id"])
        conn = sqlite3.connect(_TEMP_DB)
        # Fetch one unused backup code hash is impossible (hashed) —
        # use a fresh code from a re-activation instead: disable and
        # re-enrol is covered elsewhere; here verify the rate limit
        # path instead (5 failures -> 429).
        conn.close()
        for _ in range(5):
            client.post("/api/v1/auth/mfa/verify", json={"mfa_token": challenge2, "code": "999999"})
        limited = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": challenge2, "code": "999999"})
        assert limited.status_code == 429, "MFA code rate limit missing: %s" % limited.status_code
        # Clear the rate-limit bucket so later tests are unaffected.
        import app.api.auth as _auth_api
        _auth_api._MFA_ATTEMPTS.clear()


def test_mfa_disable_restores_plain_login():
    from app.core import mfa
    from app.core.db import get_user_by_username
    user = get_user_by_username("admin")
    assert mfa.disable_mfa(user["id"]), "MFA disable failed"
    assert not mfa.get_mfa_status(user["id"])["enabled"], "MFA still enabled after disable"
    with TestClient(_main.app, raise_server_exceptions=False) as client:
        res = _login(client)
        assert res.status_code == 200 and res.json().get("access_token"), \
            "Plain login broken after MFA disable: %s" % res.text


# ------------------------------------------------------- idle timeout
def test_idle_timeout():
    from app.core import auth
    from app.core.db import get_user_by_username
    user = get_user_by_username("admin")
    token = auth.create_access_token(user["id"], user["username"], user["role"])
    payload = auth.decode_access_token(token)
    jti = payload["jti"]
    assert jti, "New tokens must carry a jti claim"
    with TestClient(_main.app, raise_server_exceptions=False) as client:
        me = client.get("/api/v1/auth/me", headers={"Authorization": "Bearer " + token})
        assert me.status_code == 200, "Fresh token rejected: %s" % me.text
        conn = sqlite3.connect(_TEMP_DB)
        conn.execute("UPDATE token_sessions SET last_activity=? WHERE jti=?",
                     (int(time.time()) - 3600, jti))
        conn.commit()
        conn.close()
        idle = client.get("/api/v1/auth/me", headers={"Authorization": "Bearer " + token})
        assert idle.status_code == 401, "Idle session not expired: %s" % idle.status_code
        assert "inactivity" in idle.json().get("detail", ""), "Idle 401 does not say inactivity"


# --------------------------------------------------------- allowlist
def test_allowlist_units():
    from app.api.security import ip_allowed, validate_allowlist
    assert ip_allowed("127.0.0.1", ["10.0.0.0/8"]), "Localhost must always be allowed"
    assert ip_allowed("::1", ["10.0.0.0/8"]), "IPv6 localhost must always be allowed"
    assert ip_allowed("10.1.2.3", ["10.0.0.0/8"]), "CIDR member denied"
    assert not ip_allowed("192.168.1.5", ["10.0.0.0/8"]), "Outside-CIDR address allowed"
    assert ip_allowed("192.168.1.5", []), "Empty allowlist must not enforce"
    assert validate_allowlist(["192.168.1.0/24", "10.0.0.5"]) == ["192.168.1.0/24", "10.0.0.5/32"], \
        "CIDR normalisation wrong"
    try:
        validate_allowlist(["not-an-ip"])
        raise AssertionError("Invalid CIDR accepted")
    except Exception as exc:
        assert "Invalid IP" in str(exc), "Bad CIDR error does not name the entry"


def test_allowlist_middleware_and_escape_hatches():
    from app.core.db import save_security_settings, get_security_settings
    from app.api.security import create_bypass_token, delete_bypass_token, disable_file_path
    cfg = get_security_settings()
    cfg["ip_allowlist"] = ["10.0.0.0/8"]
    assert save_security_settings(cfg), "Could not save allowlist"
    try:
        with TestClient(_main.app, raise_server_exceptions=False) as client:
            # TestClient's peer is "testclient" (not an IP) -> denied.
            denied = client.get("/api/v1/security/status",
                                headers={"Authorization": "Bearer x"})
            assert denied.status_code == 403, "Outside address not denied: %s" % denied.status_code
            assert "allowlist" in denied.json().get("message", ""), "403 does not name the allowlist"
            # Inside the CIDR via X-Forwarded-For -> allowed through
            # to auth (401: bad token proves the middleware passed).
            inside = client.get("/api/v1/security/status",
                                headers={"Authorization": "Bearer x",
                                         "X-Forwarded-For": "10.1.2.3"})
            assert inside.status_code == 401, "Inside-CIDR request blocked: %s" % inside.status_code
            # Localhost via X-Forwarded-For -> allowed.
            local = client.get("/api/v1/security/status",
                               headers={"Authorization": "Bearer x",
                                        "X-Forwarded-For": "127.0.0.1"})
            assert local.status_code == 401, "Localhost blocked: %s" % local.status_code
            # Bypass token -> allowed from anywhere.
            token = create_bypass_token()
            bypassed = client.get("/api/v1/security/status",
                                  headers={"Authorization": "Bearer x",
                                           "X-Forwarded-For": "203.0.113.9",
                                           "X-Allowlist-Bypass": token})
            assert bypassed.status_code == 401, "Bypass token did not work: %s" % bypassed.status_code
            # Wrong bypass token -> still denied.
            wrong = client.get("/api/v1/security/status",
                               headers={"Authorization": "Bearer x",
                                        "X-Forwarded-For": "203.0.113.9",
                                        "X-Allowlist-Bypass": "wrong-token"})
            assert wrong.status_code == 403, "Wrong bypass token allowed through"
            delete_bypass_token()
            # Console disable-file -> allowed from anywhere.
            with open(disable_file_path(), "w") as fh:
                fh.write("")
            disabled = client.get("/api/v1/security/status",
                                  headers={"Authorization": "Bearer x",
                                           "X-Forwarded-For": "203.0.113.9"})
            assert disabled.status_code == 401, "Disable-file escape hatch failed: %s" % disabled.status_code
            os.remove(disable_file_path())
            # Agent traffic is exempt by path even from outside.
            hb = client.post("/api/v1/heartbeat", json={},
                             headers={"X-Forwarded-For": "203.0.113.9"})
            assert hb.status_code != 403, "Heartbeat blocked by the allowlist: %s" % hb.status_code
    finally:
        cfg = get_security_settings()
        cfg["ip_allowlist"] = []
        save_security_settings(cfg)
        delete_bypass_token()
        try:
            os.remove(disable_file_path())
        except Exception:
            pass


def test_allowlist_unconfigured_state():
    with TestClient(_main.app, raise_server_exceptions=False) as client:
        res = _login(client)
        token = res.json()["access_token"]
        st = client.get("/api/v1/security/status", headers={"Authorization": "Bearer " + token})
        assert st.status_code == 200, "Security status failed: %s" % st.text
        allow = st.json()["ip_allowlist"]
        assert allow["configured"] is False, "Empty allowlist reported as configured"
        assert allow["state"] == "not_configured", "Unconfigured state not stated"
        assert "not configured" in allow["message"].lower(), "Unconfigured message missing"


# ---------------------------------------------------- sealed payloads
def _make_keypair():
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import serialization
    priv = ec.generate_private_key(ec.SECP256R1())
    pem = priv.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return priv, pem, pub_pem


def test_sealed_round_trip_and_tamper():
    from app.core import sealing
    priv, priv_pem, pub_pem = _make_keypair()
    node = "NODE-TEST-SEAL-1"
    assert sealing.store_agent_public_key(node, pub_pem.decode()), "PEM public key refused"
    assert node in sealing.list_sealed_nodes(), "Node missing from sealed list"
    payload = {"command": "systemctl restart nginx", "secret_note": "do-not-leak"}
    sealed_str, sealed = sealing.seal_payload_for_node(node, payload)
    assert sealed == 1, "Sealed flag not set for a keyed node"
    envelope = json.loads(sealed_str)
    assert envelope["alg"] == sealing.ALGORITHM, "Wrong seal algorithm"
    assert "command" not in sealed_str, "Plaintext command leaked into the sealed envelope"
    plain = sealing.unseal_with_private_key(priv_pem, envelope)
    assert json.loads(plain) == payload, "Seal/unseal round-trip mismatch"
    # Tamper: flip one ciphertext byte -> authentication must fail.
    import base64
    ct = bytearray(base64.b64decode(envelope["ct"]))
    ct[0] ^= 1
    tampered = dict(envelope)
    tampered["ct"] = base64.b64encode(bytes(ct)).decode()
    try:
        sealing.unseal_with_private_key(priv_pem, tampered)
        raise AssertionError("Tampered sealed payload decrypted")
    except ValueError as exc:
        assert "authentication failed" in str(exc).lower() or "tamper" in str(exc).lower(), \
            "Tamper error unclear: %s" % exc
    # Raw-point form of the same key is accepted too; an empty one is refused.
    assert sealing.store_agent_public_key("NODE-TEST-SEAL-2", {"format": "raw", "x": "", "y": ""}) is False, \
        "Empty raw key accepted"
    raw = sealing.canonicalise_public_key(pub_pem.decode())
    import base64 as _b64
    raw_bytes = _b64.b64decode(raw)
    assert sealing.store_agent_public_key(
        "NODE-TEST-SEAL-2",
        {"format": "raw",
         "x": _b64.b64encode(raw_bytes[1:33]).decode(),
         "y": _b64.b64encode(raw_bytes[33:65]).decode()}), "Raw-point key refused"
    # A node with no key falls back unsealed, honestly labelled.
    plain_str, sealed_flag = sealing.seal_payload_for_node("NODE-NO-KEY", payload)
    assert sealed_flag == 0 and json.loads(plain_str) == payload, "Unsealed fallback wrong"


def test_linux_agent_openssl_unseal_path():
    """Prove the exact steps the Linux agent runs (openssl CLI +
    stdlib HKDF/HMAC) decrypt a master-sealed envelope, and that a
    flipped byte fails. This is the agent-side proof for the
    construction — the template itself is rendered by
    test_installers.py."""
    import base64
    import hashlib
    import hmac as _hmac
    import subprocess
    from app.core import sealing
    priv, priv_pem, pub_pem = _make_keypair()
    node = "NODE-TEST-SEAL-3"
    sealing.store_agent_public_key(node, pub_pem.decode())
    payload = {"command": "echo sealed-ok"}
    sealed_str, sealed = sealing.seal_payload_for_node(node, payload)
    assert sealed == 1
    env = json.loads(sealed_str)
    work = tempfile.mkdtemp(prefix="sd-seal-agent-")
    priv_path = os.path.join(work, "priv.pem")
    eph_path = os.path.join(work, "eph.pem")
    with open(priv_path, "wb") as fh:
        fh.write(priv_pem)
    with open(eph_path, "w") as fh:
        fh.write(sealing.raw_point_to_pem_spki(env["eph_pub"]))
    # openssl must accept the rebuilt SPKI PEM.
    chk = subprocess.run(["openssl", "pkey", "-pubin", "-in", eph_path, "-text", "-noout"],
                         capture_output=True, timeout=30)
    assert chk.returncode == 0, "Rebuilt SPKI PEM rejected by openssl: %s" % chk.stderr.decode()[:200]
    shared = subprocess.run(["openssl", "pkeyutl", "-derive", "-inkey", priv_path,
                             "-peerkey", eph_path], capture_output=True, timeout=30)
    assert shared.returncode == 0 and shared.stdout, "openssl derive failed"
    # HKDF-SHA256 exactly as the agent implements it (stdlib).
    salt = b"\x00" * 32
    prk = _hmac.new(salt, shared.stdout, hashlib.sha256).digest()
    out, block, ctr = b"", b"", 1
    while len(out) < 64:
        block = _hmac.new(prk, block + b"server-doctor-sealed-v1" + bytes([ctr]), hashlib.sha256).digest()
        out += block
        ctr += 1
    enc_key, mac_key = out[:32], out[32:]
    iv = base64.b64decode(env["iv"])
    ct = base64.b64decode(env["ct"])
    tag = base64.b64decode(env["tag"])
    assert _hmac.compare_digest(_hmac.new(mac_key, iv + ct, hashlib.sha256).digest(), tag), \
        "Agent-side HMAC verification failed"
    dec = subprocess.run(["openssl", "enc", "-d", "-aes-256-cbc",
                          "-K", enc_key.hex(), "-iv", iv.hex()],
                         input=ct, capture_output=True, timeout=30)
    assert dec.returncode == 0, "openssl AES-CBC decrypt failed"
    assert json.loads(dec.stdout.decode()) == payload, "Agent-path plaintext mismatch"
    # Tamper fails the agent-side HMAC before any decrypt is attempted.
    bad_ct = bytearray(ct)
    bad_ct[-1] ^= 1
    assert not _hmac.compare_digest(
        _hmac.new(mac_key, iv + bytes(bad_ct), hashlib.sha256).digest(), tag), \
        "Tampered ciphertext passed the agent-side HMAC"


def test_agent_templates_carry_sealing():
    with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "app/templates/linux_agent.sh"), encoding="utf-8") as fh:
        linux = fh.read()
    with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "app/templates/windows_agent.ps1"), encoding="utf-8") as fh:
        windows = fh.read()
    for needle in ("_unseal_command", "pkeyutl", "agent_public_key", "SEALED_COMMAND_REJECTED"):
        assert needle in linux, "Linux agent template missing %s" % needle
    for needle in ("Unseal-SealedCommand", "Get-SealingPublicKey", "agent_public_key",
                   "SEALED_COMMAND_REJECTED"):
        assert needle in windows, "Windows agent template missing %s" % needle


# ------------------------------------------------- secrets at rest
def test_settings_secrets_encrypted_at_rest():
    from app.api.settings import encrypt_config_dict, decrypt_config_dict
    cfg = {"channel": "telegram", "bot_token": "SECRET-BOT-TOKEN-123", "chat_id": "12345",
           "is_active": True}
    stored = encrypt_config_dict(cfg)
    assert stored["bot_token"].startswith("enc:v1:"), "Telegram token not encrypted on save"
    assert stored["chat_id"] == "12345", "Non-secret field changed by encryption"
    assert decrypt_config_dict(stored)["bot_token"] == "SECRET-BOT-TOKEN-123", "Decrypt mismatch"
    # The raw DB file must not contain the plaintext secret.
    conn = sqlite3.connect(_TEMP_DB)
    conn.execute("INSERT OR REPLACE INTO system_settings (channel, config) VALUES (?, ?)",
                 ("telegram", json.dumps(stored)))
    conn.commit()
    conn.close()
    with open(_TEMP_DB, "rb") as fh:
        raw = fh.read()
    assert b"SECRET-BOT-TOKEN-123" not in raw, "Plaintext secret found in the DB file"
    # ...but the API still masks it (decrypt -> mask, never clear).
    from app.api.settings import _mask_config_dict
    assert _mask_config_dict(decrypt_config_dict(stored))["bot_token"] == "••••••••", \
        "Masking broken by encryption"


def test_licence_key_encrypted_at_rest():
    from app.core.db import save_license_data, get_license_data
    assert save_license_data("HW-TEST", "SD1-TEST-KEY-123", "Test Co", "2026-01-01",
                             "2027-01-01", "5", "ACTIVE"), "Licence save failed"
    conn = sqlite3.connect(_TEMP_DB)
    row = conn.execute("SELECT license_key FROM license_vault LIMIT 1").fetchone()
    conn.close()
    import base64
    decoded = base64.b64decode(row[0]).decode()
    assert decoded.startswith("enc:v1:"), "Licence key stored in clear text"
    assert get_license_data()["lic_key"] == "SD1-TEST-KEY-123", "Licence decrypt mismatch"
    with open(_TEMP_DB, "rb") as fh:
        assert b"SD1-TEST-KEY-123" not in fh.read(), "Plaintext licence key in the DB file"


def test_ami_secret_encrypted_at_rest():
    from app.core import telephony as _tel
    from app.core.db import get_safe_conn
    # service_rules is created lazily by the Service Manager
    # (nodes._svc_ensure_tables); the profile apply writes rules.
    from app.api.nodes import _svc_ensure_tables
    _svc_ensure_tables()
    conn = get_safe_conn()
    try:
        _tel.ensure_telephony_tables(conn)
        conn.execute("INSERT OR REPLACE INTO node_tags (node_id, tag) VALUES (?, ?)",
                     ("NODE-AMI-1", "pbx"))
        conn.commit()
    finally:
        conn.close()
    conn = get_safe_conn()
    try:
        _tel.apply_profile_to_tag(conn, "freepbx_asterisk", "pbx", int(time.time()),
                                  actor="test", ami_user="admin", ami_secret="AMI-SECRET-123")
        conn.commit()
    finally:
        conn.close()
    conn = sqlite3.connect(_TEMP_DB)
    try:
        row = conn.execute("SELECT ami_secret FROM telephony_node_profiles WHERE node_id=?",
                           ("NODE-AMI-1",)).fetchone()
    finally:
        conn.close()
    assert row and row[0].startswith("enc:v1:"), "AMI secret stored in clear text"
    conn = get_safe_conn()
    try:
        user, secret = _tel.node_ami_credentials(conn, "NODE-AMI-1")
    finally:
        conn.close()
    assert (user, secret) == ("admin", "AMI-SECRET-123"), "AMI credential decrypt mismatch"


def test_master_key_rotation():
    from app.core import secrets as _sec
    from app.core.db import get_license_data
    before = get_license_data()["lic_key"]
    assert before == "SD1-TEST-KEY-123", "Licence key changed before rotation test"
    counts = _sec.rotate_master_key()
    assert counts["licence"] >= 1, "Rotation did not re-encrypt the licence key: %s" % counts
    assert get_license_data()["lic_key"] == "SD1-TEST-KEY-123", \
        "Licence key unreadable after rotation"
    info = _sec.get_master_key_info()
    assert info["key_file_exists"], "Master key file missing after rotation"


def test_missing_key_fails_closed():
    """A database holding encrypted values + a missing master key
    must refuse to boot, never silently run unencrypted."""
    from app.core import secrets as _sec
    dir2 = tempfile.mkdtemp(prefix="sd-secround-nokey-")
    db2 = os.path.join(dir2, "test2.db")
    old_db = _db.DB_PATH
    try:
        _db.DB_PATH = db2
        _settings.DB_PATH = db2
        _db.init_db()
        # Encrypt one value (creates the key file in dir2).
        from app.api.settings import encrypt_config_dict
        stored = encrypt_config_dict({"channel": "telegram", "bot_token": "K", "is_active": True})
        conn = sqlite3.connect(db2)
        conn.execute("INSERT OR REPLACE INTO system_settings (channel, config) VALUES (?, ?)",
                     ("telegram", json.dumps(stored)))
        conn.commit()
        conn.close()
        assert os.path.exists(os.path.join(dir2, "master_key")), "Key file not created"
        # Lose the key file: boot must fail closed.
        os.remove(os.path.join(dir2, "master_key"))
        try:
            _sec.verify_master_key_or_fail_closed()
            raise AssertionError("Boot did not fail closed with a missing master key")
        except RuntimeError as exc:
            assert "Refusing to start" in str(exc) or "missing" in str(exc).lower(), \
                "Fail-closed error unclear: %s" % exc
    finally:
        _db.DB_PATH = old_db
        _settings.DB_PATH = old_db


# -------------------------------------------- session invalidation
def test_logout_invalidates_token():
    # Workstream B: the licence-encryption test above replaced the
    # vault row with its own test key, and the rotation test verified
    # that key — re-seed the valid test activation here so the
    # session tests below can sign in through the hard gate.
    _seed_test_activation()
    from app.core import auth
    from app.core.db import get_user_by_username
    user = get_user_by_username("admin")
    token = auth.create_access_token(user["id"], user["username"], user["role"])
    with TestClient(_main.app, raise_server_exceptions=False) as client:
        ok = client.get("/api/v1/auth/me", headers={"Authorization": "Bearer " + token})
        assert ok.status_code == 200, "Token rejected before logout"
        out = client.post("/api/v1/auth/logout", headers={"Authorization": "Bearer " + token})
        assert out.status_code == 200, "Logout failed: %s" % out.text
        dead = client.get("/api/v1/auth/me", headers={"Authorization": "Bearer " + token})
        assert dead.status_code == 401, "Logged-out token still works"
        # A fresh login still works.
        res = _login(client)
        assert res.status_code == 200 and res.json().get("access_token"), "Login broken after logout"


def test_password_change_invalidates_all_sessions():
    from app.core import auth
    from app.core.db import get_user_by_username
    user = get_user_by_username("admin")
    token_a = auth.create_access_token(user["id"], user["username"], user["role"])
    token_b = auth.create_access_token(user["id"], user["username"], user["role"])
    with TestClient(_main.app, raise_server_exceptions=False) as client:
        res = client.post("/api/v1/auth/change-password",
                          json={"current_password": "admin@123",
                                "new_password": "new-admin-password-123"},
                          headers={"Authorization": "Bearer " + token_a})
        assert res.status_code == 200, "Password change failed: %s" % res.text
        assert "log in again" in res.json().get("message", ""), "Change response does not warn about sessions"
        for dead_token in (token_a, token_b):
            dead = client.get("/api/v1/auth/me", headers={"Authorization": "Bearer " + dead_token})
            assert dead.status_code == 401, "Pre-change token still works after password change"
        good = _login(client, password="new-admin-password-123")
        assert good.status_code == 200 and good.json().get("access_token"), \
            "Login with the new password failed: %s" % good.text
        # Restore the seeded password directly in the DB: the API
        # policy (12 characters) rightly refuses "admin@123" as a NEW
        # password, but the seeded value itself is out of scope here.
        from app.core.db import admin_set_password
        from app.core.auth import hash_password as _hash_pw
        assert admin_set_password(user["id"], _hash_pw("admin@123")), "Password restore failed"
        check_login = _login(client, password="admin@123")
        assert check_login.status_code == 200 and check_login.json().get("access_token"), \
            "Seeded password no longer works after restore: %s" % check_login.text


def test_admin_reset_invalidates_sessions_and_jti_blocklist_purges():
    from app.core import auth
    from app.core.db import get_user_by_username, create_user
    from app.core.auth import hash_password
    import json as _json
    operator_id = create_user("opsec", hash_password("operator-password-123"),
                              "Op Sec", "", "OPERATOR", ["servers"])
    assert operator_id, "Could not create operator user"
    op_token = auth.create_access_token(operator_id, "opsec", "OPERATOR")
    with TestClient(_main.app, raise_server_exceptions=False) as client:
        admin = _login(client)
        admin_token = admin.json()["access_token"]
        ok = client.get("/api/v1/auth/me", headers={"Authorization": "Bearer " + op_token})
        assert ok.status_code == 200, "Operator token rejected before reset"
        res = client.post("/api/v1/users/%d/reset-password" % operator_id,
                          json={"new_password": "operator-password-456"},
                          headers={"Authorization": "Bearer " + admin_token})
        assert res.status_code == 200, "Admin reset failed: %s" % res.text
        dead = client.get("/api/v1/auth/me", headers={"Authorization": "Bearer " + op_token})
        assert dead.status_code == 401, "Operator token survived an admin password reset"
    # Blocklist rows purge with their expiry (no unbounded growth).
    conn = sqlite3.connect(_TEMP_DB)
    conn.execute("INSERT OR IGNORE INTO revoked_tokens (jti, user_id, expires_at, reason) "
                 "VALUES (?, ?, ?, ?)", ("jti-expired-test", "1", int(time.time()) - 10, "test"))
    conn.commit()
    from app.core.auth import revoke_token
    revoke_token("jti-live-test", "1", int(time.time()) + 3600, reason="test")
    row = conn.execute("SELECT 1 FROM revoked_tokens WHERE jti=?", ("jti-expired-test",)).fetchone()
    conn.close()
    assert row is None, "Expired blocklist row was not purged"
    assert auth.is_token_revoked("jti-live-test"), "Live revoked jti not blocklisted"


def main():
    tests = [
        ("TOTP verify + replay rejection", test_totp_verify_and_replay),
        ("TOTP +-1 step window", test_totp_window),
        ("MFA enrol/activate/backup codes (secret encrypted at rest)", test_mfa_enrol_activate_backup_codes),
        ("MFA login challenge flow + wrong code + rate limit", test_mfa_login_flow),
        ("MFA disable restores plain login", test_mfa_disable_restores_plain_login),
        ("Idle timeout (30 min default)", test_idle_timeout),
        ("IP allowlist unit rules", test_allowlist_units),
        ("IP allowlist middleware + bypass token + disable file + agent exemption", test_allowlist_middleware_and_escape_hatches),
        ("IP allowlist unconfigured state stated honestly", test_allowlist_unconfigured_state),
        ("Sealed payload round-trip + tamper rejection + unsealed fallback", test_sealed_round_trip_and_tamper),
        ("Linux agent openssl-CLI unseal path", test_linux_agent_openssl_unseal_path),
        ("Agent templates carry sealing code", test_agent_templates_carry_sealing),
        ("Settings secrets encrypted at rest + masked in API", test_settings_secrets_encrypted_at_rest),
        ("Licence key encrypted at rest", test_licence_key_encrypted_at_rest),
        ("AMI secret encrypted at rest", test_ami_secret_encrypted_at_rest),
        ("Master key rotation re-encrypts", test_master_key_rotation),
        ("Missing master key fails closed at boot", test_missing_key_fails_closed),
        ("Logout invalidates the token", test_logout_invalidates_token),
        ("Password change invalidates all sessions", test_password_change_invalidates_all_sessions),
        ("Admin reset invalidates sessions + blocklist purges expired rows", test_admin_reset_invalidates_sessions_and_jti_blocklist_purges),
    ]
    failures = 0
    for name, fn in tests:
        try:
            check(name, fn)
        except Exception as exc:
            failures += 1
            # Format (do not keep the traceback object): a traceback
            # holds frames — and their locals, including open sqlite
            # connections — alive, which locked the temp DB for later
            # tests in an earlier run of this suite.
            import traceback as _tb
            print("FAIL %s: %s\n%s" % (name, exc, _tb.format_exc()))
            del exc
    print("\nSecurity Round: %d/%d passed" % (len(PASSED), len(tests)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
