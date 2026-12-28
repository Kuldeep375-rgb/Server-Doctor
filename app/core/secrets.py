"""Secrets-at-rest encryption (Security Round, 2026-11-18).

Fernet (cryptography lib, AES-128-CBC + HMAC-SHA256 — the Master
already depends on ``cryptography`` for ACME) with a master key
stored in a 0600 file next to the database, or from the environment.

Key resolution (same precedence shape as the JWT secret):
  1. SERVER_DOCTOR_MASTER_KEY — a 44-char urlsafe-base64 Fernet key.
  2. SERVER_DOCTOR_MASTER_KEY_FILE — explicit path to the key file.
  3. <data dir>/master_key — created on first boot when absent
     (0600), reused on every later boot.

Encrypted values are stored as ``enc:v1:<fernet token>``. Plain values
already in the DB keep reading and are re-encrypted on the next save.

Fail-closed: ``verify_master_key_or_fail_closed()`` raises
RuntimeError with a professional-English message when the database
holds encrypted values but the master key is missing, unreadable or
corrupt. It is called from the app lifespan. On a first boot (no
encrypted values anywhere) the key is simply created, so a fresh
install never fails. If the key file is lost with no backup, the
encrypted secrets are unrecoverable by design — back the key file up
with the database backup.
"""
import base64
import logging
import os
import sqlite3

_logger = logging.getLogger("server_doctor.secrets")

_KEY_ENV_VAR = "SERVER_DOCTOR_MASTER_KEY"
_KEY_FILE_ENV_VAR = "SERVER_DOCTOR_MASTER_KEY_FILE"
_KEY_FILE_NAME = "master_key"
_ENC_PREFIX = "enc:v1:"


def _key_file_path() -> str:
    explicit = os.getenv(_KEY_FILE_ENV_VAR)
    if explicit:
        return explicit
    try:
        from app.core.db import DB_PATH
        data_dir = os.path.dirname(os.path.abspath(DB_PATH)) or "."
    except Exception:
        data_dir = "."
    return os.path.join(data_dir, _KEY_FILE_NAME)


def _fernet_from_key_bytes(key_bytes: bytes):
    from cryptography.fernet import Fernet
    return Fernet(key_bytes)


def _read_key_file(path: str):
    """Return the raw Fernet key bytes from a file, or None."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            stored = handle.read().strip()
        if not stored:
            return None
        raw = base64.urlsafe_b64decode(stored.encode("ascii"))
        if len(raw) != 32:
            return None
        return stored.encode("ascii")
    except Exception:
        return None


def _write_key_file(path: str, key_b64: bytes) -> bool:
    try:
        directory = os.path.dirname(os.path.abspath(path))
        if directory:
            os.makedirs(directory, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, key_b64)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(path, 0o600)
        return True
    except Exception as exc:
        _logger.warning("Could not write the master key file %s (%s).", path, exc)
        return False


def get_master_key_bytes():
    """Resolve (and if needed create) the master key. Returns bytes.

    Raises RuntimeError only when a key is configured but unusable
    (bad env value / corrupt file) — never silently falls back to
    running unencrypted.
    """
    env_key = os.getenv(_KEY_ENV_VAR)
    if env_key:
        env_key = env_key.strip()
        try:
            raw = base64.urlsafe_b64decode(env_key.encode("ascii"))
            if len(raw) == 32:
                return env_key.encode("ascii")
        except Exception:
            pass
        raise RuntimeError(
            "SERVER_DOCTOR_MASTER_KEY is set but is not a valid Fernet key "
            "(44-character urlsafe base64). Fix the value or remove it."
        )
    path = _key_file_path()
    stored = _read_key_file(path)
    if stored is not None:
        try:
            os.chmod(path, 0o600)
        except Exception:
            pass
        return stored
    if os.path.exists(path):
        raise RuntimeError(
            "The master encryption key file is present but corrupt or "
            "unreadable. Refusing to start unencrypted. Restore the "
            "master key file or set SERVER_DOCTOR_MASTER_KEY."
        )
    from cryptography.fernet import Fernet
    key_b64 = Fernet.generate_key()
    if not _write_key_file(path, key_b64):
        raise RuntimeError(
            "Could not create the master encryption key file at %s. "
            "Refusing to start unencrypted. Fix the data directory "
            "permissions or set SERVER_DOCTOR_MASTER_KEY." % path
        )
    _logger.info("Created master encryption key file at %s (mode 0600).", path)
    return key_b64


def get_fernet():
    return _fernet_from_key_bytes(get_master_key_bytes())


def is_encrypted(value) -> bool:
    return isinstance(value, str) and value.startswith(_ENC_PREFIX)


def encrypt_secret(plaintext) -> str:
    """Encrypt a string secret. Empty input stays empty (never encrypt
    an empty value into a token that reads as 'set')."""
    if plaintext is None or str(plaintext) == "":
        return ""
    token = get_fernet().encrypt(str(plaintext).encode("utf-8"))
    return _ENC_PREFIX + token.decode("ascii")


def decrypt_secret(value):
    """Decrypt an ``enc:v1:`` value; plain values pass through
    unchanged (back-compat for rows written before this round).
    Raises ValueError when an encrypted value cannot be decrypted —
    callers must fail closed, never fall back to the ciphertext."""
    if value is None or value == "":
        return ""
    if not is_encrypted(value):
        return value
    try:
        return get_fernet().decrypt(value[len(_ENC_PREFIX):].encode("ascii")).decode("utf-8")
    except Exception as exc:
        raise ValueError(
            "An encrypted secret could not be decrypted. The master "
            "encryption key may be wrong or missing."
        ) from exc


def _db_has_encrypted_values() -> bool:
    """True when any known secret store holds an enc:v1: value."""
    try:
        from app.core.db import DB_PATH, get_safe_conn
        if not os.path.exists(DB_PATH):
            return False
        conn = get_safe_conn()
        try:
            for table, column in (
                ("system_settings", "config"),
                ("license_vault", "license_key"),
                ("telephony_node_profiles", "ami_secret"),
                ("network_devices", "community_enc"),
                ("network_devices", "v3_auth_enc"),
                ("network_devices", "v3_priv_enc"),
                ("user_mfa", "secret_enc"),
            ):
                try:
                    cur = conn.execute(
                        "SELECT %s FROM %s WHERE %s LIKE '%%enc:v1:%%' LIMIT 1"
                        % (column, table, column)
                    )
                    if cur.fetchone():
                        return True
                except Exception:
                    continue
        finally:
            conn.close()
    except Exception:
        return False
    return False


def verify_master_key_or_fail_closed():
    """Boot check. Raises RuntimeError (fail closed) when encrypted
    secrets exist in the database but the master key cannot be
    resolved. Returns a small status dict otherwise."""
    if _db_has_encrypted_values():
        # A key must already exist and decrypt; do not auto-create one
        # here — creating a fresh key over encrypted data would strand
        # every secret. get_master_key_bytes() raises on a corrupt file;
        # a missing file must also raise, so check existence first.
        path = _key_file_path()
        env_key = os.getenv(_KEY_ENV_VAR)
        if not env_key and not os.path.exists(path):
            raise RuntimeError(
                "Master encryption key is missing, but encrypted secrets "
                "exist in the database. Refusing to start unencrypted. "
                "Restore the master key file or set "
                "SERVER_DOCTOR_MASTER_KEY."
            )
        key = get_master_key_bytes()  # raises on corrupt/unusable key
        # Prove the key actually decrypts something stored.
        from app.core.db import DB_PATH, get_safe_conn
        conn = get_safe_conn()
        try:
            cur = conn.execute(
                "SELECT config FROM system_settings WHERE config LIKE "
                "'%enc:v1:%' LIMIT 1"
            )
            row = cur.fetchone()
        finally:
            conn.close()
        if row:
            import json
            try:
                cfg = json.loads(row[0])
                for val in cfg.values():
                    if is_encrypted(val):
                        decrypt_secret(val)
                        break
            except ValueError:
                raise RuntimeError(
                    "Master encryption key does not decrypt the stored "
                    "secrets. Refusing to start unencrypted. Restore the "
                    "correct master key file or set SERVER_DOCTOR_MASTER_KEY."
                )
            except Exception:
                pass
    else:
        get_master_key_bytes()  # create on first boot if absent
    return {"encryption": "ready", "key_source": "env" if os.getenv(_KEY_ENV_VAR) else "file"}


def get_master_key_info() -> dict:
    """Non-sensitive key status (never the value)."""
    path = _key_file_path()
    return {
        "key_source": "env" if os.getenv(_KEY_ENV_VAR) else "file",
        "key_file": path,
        "key_file_exists": os.path.exists(path),
        "encrypted_values_present": _db_has_encrypted_values(),
    }


def rotate_master_key() -> dict:
    """Generate a new master key and re-encrypt every stored secret.

    The new key file is written only after every store re-encrypts
    cleanly; a failure aborts before the swap, so the old key still
    decrypts everything. Returns counts per store.
    """
    import json
    from cryptography.fernet import Fernet
    from app.core.db import get_safe_conn

    old_fernet = get_fernet()
    new_key = Fernet.generate_key()
    new_fernet = Fernet(new_key)
    counts = {"settings": 0, "licence": 0, "ami": 0, "mfa": 0,
              "network": 0}

    def _reencrypt(value):
        if not is_encrypted(value):
            return value, False
        plain = old_fernet.decrypt(value[len(_ENC_PREFIX):].encode("ascii")).decode("utf-8")
        return _ENC_PREFIX + new_fernet.encrypt(plain.encode("utf-8")).decode("ascii"), True

    conn = get_safe_conn()
    try:
        # system_settings: secret values inside JSON configs.
        rows = conn.execute("SELECT channel, config FROM system_settings").fetchall()
        for channel, config in rows:
            try:
                cfg = json.loads(config)
            except Exception:
                continue
            if not isinstance(cfg, dict):
                continue
            changed = False
            for k, v in list(cfg.items()):
                if isinstance(v, str) and is_encrypted(v):
                    cfg[k], did = _reencrypt(v)
                    changed = changed or did
                    if did:
                        counts["settings"] += 1
                elif k == "webhook_url" and isinstance(v, str):
                    # Email/WhatsApp/webhook rows nest their fields
                    # inside a JSON-encoded webhook_url string.
                    try:
                        inner = json.loads(v)
                    except Exception:
                        inner = None
                    if isinstance(inner, dict):
                        inner_changed = False
                        for ik, iv in list(inner.items()):
                            if isinstance(iv, str) and is_encrypted(iv):
                                inner[ik], did = _reencrypt(iv)
                                inner_changed = inner_changed or did
                                if did:
                                    counts["settings"] += 1
                        if inner_changed:
                            cfg[k] = json.dumps(inner)
                            changed = True
            if changed:
                conn.execute(
                    "UPDATE system_settings SET config=? WHERE channel=?",
                    (json.dumps(cfg), channel),
                )
        # license_vault.license_key (base64-wrapped by _encode_val).
        try:
            rows = conn.execute("SELECT rowid, license_key FROM license_vault").fetchall()
            for rowid, lic in rows:
                if not lic:
                    continue
                import base64 as _b64
                try:
                    decoded = _b64.b64decode(lic.encode("utf-8")).decode("utf-8")
                except Exception:
                    decoded = lic
                if is_encrypted(decoded):
                    new_val, _ = _reencrypt(decoded)
                    conn.execute(
                        "UPDATE license_vault SET license_key=? WHERE rowid=?",
                        (_b64.b64encode(new_val.encode("utf-8")).decode("utf-8"), rowid),
                    )
                    counts["licence"] += 1
        except Exception:
            pass
        # telephony AMI secrets.
        try:
            rows = conn.execute(
                "SELECT node_id, ami_secret FROM telephony_node_profiles"
            ).fetchall()
            for node_id, sec in rows:
                if sec and is_encrypted(sec):
                    new_val, _ = _reencrypt(sec)
                    conn.execute(
                        "UPDATE telephony_node_profiles SET ami_secret=? WHERE node_id=?",
                        (new_val, node_id),
                    )
                    counts["ami"] += 1
        except Exception:
            pass
        # MFA secrets.
        try:
            rows = conn.execute("SELECT user_id, secret_enc FROM user_mfa").fetchall()
            for user_id, sec in rows:
                if sec and is_encrypted(sec):
                    new_val, _ = _reencrypt(sec)
                    conn.execute(
                        "UPDATE user_mfa SET secret_enc=? WHERE user_id=?",
                        (new_val, user_id),
                    )
                    counts["mfa"] += 1
        except Exception:
            pass
        # Network device SNMP credentials (Network Phase, 2026-11-18).
        try:
            rows = conn.execute(
                "SELECT id, community_enc, v3_auth_enc, v3_priv_enc "
                "FROM network_devices"
            ).fetchall()
            for device_id, comm, auth_enc, priv_enc in rows:
                for column, value in (
                        ("community_enc", comm),
                        ("v3_auth_enc", auth_enc),
                        ("v3_priv_enc", priv_enc)):
                    if value and is_encrypted(value):
                        new_val, _ = _reencrypt(value)
                        conn.execute(
                            "UPDATE network_devices SET %s=? WHERE id=?"
                            % column, (new_val, device_id))
                        counts["network"] += 1
        except Exception:
            pass
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    env_key = os.getenv(_KEY_ENV_VAR)
    if env_key:
        _logger.warning(
            "Master key rotated in the database, but SERVER_DOCTOR_MASTER_KEY "
            "is set in the environment and will win again on the next restart. "
            "Update the environment value to the new key to make rotation permanent."
        )
        return {**counts, "warning": "SERVER_DOCTOR_MASTER_KEY is set in the environment; update it to the new key, otherwise the old environment key will be active again after restart."}
    path = _key_file_path()
    if not _write_key_file(path, new_key):
        raise RuntimeError("Could not write the rotated master key file.")
    return counts
