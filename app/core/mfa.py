"""TOTP multi-factor authentication (Security Round, 2026-11-18).

RFC 6238 TOTP with the standard library only (hmac / hashlib /
base64 / struct / time) — no new dependency for the verifier, the
same discipline as the JWT secret handling. 30-second step, 6 digits,
SHA-1, verification window of +-1 step. Replay is blocked by storing
the last accepted counter: a code is accepted only for a strictly
newer counter than the last one used.

Storage (tables created in app/core/db.py init_db):
  user_mfa(user_id PK, secret_enc, enabled, created_at,
           last_used_counter, verified_at)
    — the TOTP secret is Fernet-encrypted at rest (see
    app/core/secrets.py); it is shown to the user exactly once, at
    enrolment, as an otpauth:// URL plus the manual base32 secret.
  mfa_backup_codes(user_id, code_hash, used_at)
    — 8 one-time backup codes, stored as SHA-256 hashes only.
  users.mfa_required — an admin can require MFA per user. A required
    but not-yet-enrolled user still logs in and is told to enrol;
    enrolment can never lock the admin out of their own install.
"""
import base64
import hashlib
import hmac
import secrets
import struct
import time

STEP_SECONDS = 30
CODE_DIGITS = 6
VERIFY_WINDOW = 1  # steps either side of the current step
BACKUP_CODE_COUNT = 8


def generate_secret() -> str:
    """A fresh 160-bit TOTP secret, base32-encoded (no padding)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def otpauth_url(secret: str, username: str, issuer: str = "Server Doctor") -> str:
    label = "%s:%s" % (issuer, username)
    return (
        "otpauth://totp/%s?secret=%s&issuer=%s&algorithm=SHA1"
        "&digits=%d&period=%d" % (label, secret, issuer, CODE_DIGITS, STEP_SECONDS)
    )


def _hotp(secret: str, counter: int) -> str:
    padded = secret.upper() + "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(padded)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** CODE_DIGITS)
    return str(code).zfill(CODE_DIGITS)


def current_counter(now: float | None = None) -> int:
    return int((now if now is not None else time.time()) // STEP_SECONDS)


def verify_code(secret: str, code: str, last_used_counter: int = -1,
                now: float | None = None):
    """Verify a TOTP code. Returns the accepted counter, or None.

    The accepted counter must be strictly newer than
    ``last_used_counter`` — a code already used (same step, or an
    older step inside the window) is a replay and is refused.
    """
    code = (code or "").strip().replace(" ", "")
    if not code.isdigit() or len(code) != CODE_DIGITS:
        return None
    step = current_counter(now)
    for delta in range(-VERIFY_WINDOW, VERIFY_WINDOW + 1):
        counter = step + delta
        if counter <= last_used_counter:
            continue
        if hmac.compare_digest(_hotp(secret, counter), code):
            return counter
    return None


def generate_backup_codes():
    """8 human-typable one-time codes (XXXX-XXXX)."""
    codes = []
    for _ in range(BACKUP_CODE_COUNT):
        codes.append("%s-%s" % (secrets.token_hex(2).upper(), secrets.token_hex(2).upper()))
    return codes


def hash_backup_code(code: str) -> str:
    return hashlib.sha256((code or "").strip().upper().encode("utf-8")).hexdigest()


# --- DB helpers (sync sqlite, same pattern as app/core/db.py) --------

def _conn():
    from app.core.db import get_safe_conn
    return get_safe_conn()


def get_mfa_row(user_id):
    try:
        conn = _conn()
        cur = conn.execute(
            "SELECT user_id, secret_enc, enabled, created_at, "
            "last_used_counter, verified_at FROM user_mfa WHERE user_id=?",
            (int(user_id),))
        row = cur.fetchone()
        conn.close()
        if not row:
            return None
        return {
            "user_id": row[0], "secret_enc": row[1], "enabled": int(row[2] or 0),
            "created_at": row[3], "last_used_counter": int(row[4] or -1),
            "verified_at": row[5],
        }
    except Exception:
        return None


def get_mfa_status(user_id):
    """Public status: never returns the secret."""
    row = get_mfa_row(user_id)
    if not row:
        return {"enrolled": False, "enabled": False, "backup_codes_remaining": 0}
    try:
        conn = _conn()
        cur = conn.execute(
            "SELECT COUNT(*) FROM mfa_backup_codes WHERE user_id=? AND used_at IS NULL",
            (int(user_id),))
        remaining = int(cur.fetchone()[0])
        conn.close()
    except Exception:
        remaining = 0
    return {"enrolled": True, "enabled": bool(row["enabled"]),
            "backup_codes_remaining": remaining}


def is_mfa_required(user_id) -> bool:
    try:
        conn = _conn()
        cur = conn.execute("SELECT mfa_required FROM users WHERE id=?", (int(user_id),))
        row = cur.fetchone()
        conn.close()
        return bool(row and row[0])
    except Exception:
        return False


def set_mfa_required(user_id, required: bool) -> bool:
    try:
        conn = _conn()
        conn.execute("UPDATE users SET mfa_required=? WHERE id=?",
                     (1 if required else 0, int(user_id)))
        conn.commit()
        conn.close()
        return True
    except Exception:
        return False


def begin_enrolment(user_id):
    """Create (or replace) a pending enrolment. Returns the secret in
    clear text exactly once — the caller shows it to the user and
    never stores it elsewhere."""
    from app.core.secrets import encrypt_secret
    secret = generate_secret()
    try:
        conn = _conn()
        conn.execute(
            "INSERT INTO user_mfa (user_id, secret_enc, enabled, created_at, "
            "last_used_counter) VALUES (?, ?, 0, datetime('now','localtime'), -1) "
            "ON CONFLICT(user_id) DO UPDATE SET secret_enc=excluded.secret_enc, "
            "enabled=0, last_used_counter=-1, verified_at=NULL",
            (int(user_id), encrypt_secret(secret)),
        )
        conn.execute("DELETE FROM mfa_backup_codes WHERE user_id=?", (int(user_id),))
        conn.commit()
        conn.close()
    except Exception as exc:
        raise RuntimeError("Could not start MFA enrolment: %s" % exc)
    return secret


def activate_enrolment(user_id, code: str):
    """Verify the first live code and activate MFA. Returns the new
    backup codes (shown once), or None when the code is wrong."""
    from app.core.secrets import decrypt_secret
    row = get_mfa_row(user_id)
    if not row or row["enabled"]:
        return None
    try:
        secret = decrypt_secret(row["secret_enc"])
    except ValueError:
        return None
    counter = verify_code(secret, code, last_used_counter=row["last_used_counter"])
    if counter is None:
        return None
    codes = generate_backup_codes()
    try:
        conn = _conn()
        conn.execute(
            "UPDATE user_mfa SET enabled=1, last_used_counter=?, "
            "verified_at=datetime('now','localtime') WHERE user_id=?",
            (counter, int(user_id)),
        )
        for code_value in codes:
            conn.execute(
                "INSERT INTO mfa_backup_codes (user_id, code_hash) VALUES (?, ?)",
                (int(user_id), hash_backup_code(code_value)),
            )
        conn.commit()
        conn.close()
    except Exception:
        return None
    return codes


def verify_user_code(user_id, code: str):
    """Verify a TOTP code OR a backup code for an enrolled user.
    Returns ("totp", counter) / ("backup", None) / None. A used backup
    code is consumed at once and can never be reused."""
    from app.core.secrets import decrypt_secret
    row = get_mfa_row(user_id)
    if not row or not row["enabled"]:
        return None
    try:
        secret = decrypt_secret(row["secret_enc"])
    except ValueError:
        return None
    counter = verify_code(secret, code, last_used_counter=row["last_used_counter"])
    if counter is not None:
        try:
            conn = _conn()
            conn.execute(
                "UPDATE user_mfa SET last_used_counter=? WHERE user_id=?",
                (counter, int(user_id)),
            )
            conn.commit()
            conn.close()
        except Exception:
            pass
        return ("totp", counter)
    # Backup code path (only for non-6-digit input, so a TOTP-shaped
    # string is never mistaken for a backup code).
    code_norm = (code or "").strip()
    if code_norm and not (code_norm.isdigit() and len(code_norm) == CODE_DIGITS):
        digest = hash_backup_code(code_norm)
        try:
            conn = _conn()
            cur = conn.execute(
                "SELECT 1 FROM mfa_backup_codes WHERE user_id=? AND "
                "code_hash=? AND used_at IS NULL", (int(user_id), digest))
            if cur.fetchone():
                conn.execute(
                    "UPDATE mfa_backup_codes SET used_at=datetime('now','localtime') "
                    "WHERE user_id=? AND code_hash=?", (int(user_id), digest))
                conn.commit()
                conn.close()
                return ("backup", None)
            conn.close()
        except Exception:
            pass
    return None


def disable_mfa(user_id) -> bool:
    try:
        conn = _conn()
        conn.execute("DELETE FROM user_mfa WHERE user_id=?", (int(user_id),))
        conn.execute("DELETE FROM mfa_backup_codes WHERE user_id=?", (int(user_id),))
        conn.commit()
        conn.close()
        return True
    except Exception:
        return False
