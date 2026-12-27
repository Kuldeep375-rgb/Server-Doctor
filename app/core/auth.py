"""Authentication core: JWT sessions, password hashing, RBAC, password policy.

Phase 2 (2026-11-16) — B8 JWT secret persistence:
The signing secret is resolved in this order:
  1. Environment variable SERVER_DOCTOR_JWT_SECRET (32+ characters).
     Takes precedence; documented for deployments that already inject a
     secret. If it is set to the placeholder value or is too short, it is
     ignored with a warning and the file path below is used instead.
  2. A secret file (SERVER_DOCTOR_JWT_SECRET_FILE, or
     <data dir>/jwt_secret next to the database file). Created on first
     boot when absent (256-bit random, written with mode 0600) and reused
     on every later boot, so sessions survive backend restarts.
  3. Ephemeral fallback: a random secret generated in memory, used ONLY
     when the file cannot be read or written. This is logged loudly at
     WARNING level every time it happens — a restart then invalidates
     all sessions, and the log says so instead of failing silently.

Rotation: POST /api/v1/auth/rotate-secret (ADMINISTRATOR only) writes a
new secret to the file and switches the live secret at once. Every token
signed with the old secret stops verifying immediately — rotation
invalidates all sessions, by design. If the environment variable is set,
rotation warns that the variable will win again on the next restart.
Manual rotation procedure: stop the backend, delete the secret file,
start the backend — a fresh secret is created on boot (all sessions end).

Password policy (Phase 2, B9): new passwords must be at least 12
characters. The rule is enforced in one place — validate_new_password()
— and every password-setting endpoint calls it.
"""
import logging
import os
import secrets

import jwt
import bcrypt
import datetime
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

_logger = logging.getLogger("server_doctor.auth")

JWT_ALGORITHM = "HS256"
JWT_EXPIRY_HOURS = 12

# Password policy (Phase 2, B9): minimum length for every new password.
# The rule is stated in the UI wherever a password is set, and enforced
# by validate_new_password() on every password-setting endpoint.
MIN_PASSWORD_LENGTH = 12

_SECRET_ENV_VAR = "SERVER_DOCTOR_JWT_SECRET"
_SECRET_FILE_ENV_VAR = "SERVER_DOCTOR_JWT_SECRET_FILE"
_SECRET_FILE_NAME = "jwt_secret"
_SECRET_PLACEHOLDER = "CHANGE_THIS_SECRET_IN_PRODUCTION_ENV"
_MIN_SECRET_LENGTH = 32

security_scheme = HTTPBearer()


def _secret_file_path() -> str:
    """Location of the persisted JWT secret file.

    Read lazily (not at import time) so tests and boot harnesses that
    point DB_PATH at a temporary database get a secret file next to that
    database instead of next to the production one.
    """
    explicit = os.getenv(_SECRET_FILE_ENV_VAR)
    if explicit:
        return explicit
    try:
        from app.core.db import DB_PATH
        data_dir = os.path.dirname(os.path.abspath(DB_PATH)) or "."
    except Exception:
        data_dir = "."
    return os.path.join(data_dir, _SECRET_FILE_NAME)


def _load_or_create_secret():
    """Resolve the JWT signing secret. Returns (secret, source, ephemeral).

    source is one of "env", "file", "ephemeral". ephemeral is True only
    for the in-memory fallback, which never survives a restart.
    """
    env_secret = os.getenv(_SECRET_ENV_VAR)
    if env_secret and env_secret != _SECRET_PLACEHOLDER:
        if len(env_secret) >= _MIN_SECRET_LENGTH:
            return env_secret, "env", False
        _logger.warning(
            "SERVER_DOCTOR_JWT_SECRET is set but shorter than %d characters; "
            "ignoring it and using the persisted secret file instead.",
            _MIN_SECRET_LENGTH,
        )
    elif env_secret == _SECRET_PLACEHOLDER:
        _logger.warning(
            "SERVER_DOCTOR_JWT_SECRET is still the placeholder value; "
            "ignoring it and using the persisted secret file instead."
        )

    path = _secret_file_path()
    try:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as handle:
                stored = handle.read().strip()
            if len(stored) >= _MIN_SECRET_LENGTH:
                try:
                    os.chmod(path, 0o600)
                except Exception:
                    pass
                return stored, "file", False
            _logger.warning(
                "JWT secret file %s holds a secret shorter than %d characters; "
                "generating a new secret.",
                path, _MIN_SECRET_LENGTH,
            )
        secret = secrets.token_hex(32)
        directory = os.path.dirname(os.path.abspath(path))
        if directory:
            os.makedirs(directory, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, secret.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(path, 0o600)
        _logger.info("Created persisted JWT secret file at %s (mode 0600).", path)
        return secret, "file", False
    except Exception as exc:
        _logger.warning(
            "Could not persist the JWT secret to %s (%s). Using an ephemeral "
            "in-memory secret instead: ALL sessions will be lost on restart. "
            "Fix the data directory permissions or set SERVER_DOCTOR_JWT_SECRET.",
            path, exc,
        )
        return secrets.token_hex(32), "ephemeral", True


# Module state. JWT_SECRET is kept as a plain module attribute for
# backwards compatibility (existing tests and code read it); the live
# value is always _SECRET_STATE["secret"] — rotate_jwt_secret() updates
# both, so they can never disagree.
_SECRET_STATE = {"secret": None, "source": "ephemeral", "ephemeral": True}


def _init_secret_state():
    secret, source, ephemeral = _load_or_create_secret()
    _SECRET_STATE["secret"] = secret
    _SECRET_STATE["source"] = source
    _SECRET_STATE["ephemeral"] = ephemeral
    return secret


JWT_SECRET = _init_secret_state()


def get_jwt_secret() -> str:
    """The currently active JWT signing secret."""
    return _SECRET_STATE["secret"]


def get_jwt_secret_info() -> dict:
    """Non-sensitive status of the signing secret (never the value)."""
    return {
        "source": _SECRET_STATE["source"],
        "ephemeral": _SECRET_STATE["ephemeral"],
        "secret_length": len(_SECRET_STATE["secret"] or ""),
        "rotation_supported": _SECRET_STATE["source"] != "env",
    }


def rotate_jwt_secret() -> dict:
    """Generate a new signing secret, persist it, and switch to it at once.

    Every token signed with the old secret stops verifying immediately,
    so rotation ends all sessions by design. Returns status info; the
    secret value itself is never returned. When the secret comes from the
    environment variable, the file is still updated but the caller is
    warned that the variable will win again on the next restart.
    """
    new_secret = secrets.token_hex(32)
    warning = None
    path = _secret_file_path()
    try:
        directory = os.path.dirname(os.path.abspath(path))
        if directory:
            os.makedirs(directory, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, new_secret.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(path, 0o600)
        source = "file"
    except Exception as exc:
        _logger.warning(
            "Could not persist the rotated JWT secret to %s (%s). The new "
            "secret is active in memory only and will be lost on restart.",
            path, exc,
        )
        source = "ephemeral"
        warning = "Rotated secret could not be written to the secret file; it is active in memory only and will be lost on restart."
    if os.getenv(_SECRET_ENV_VAR):
        warning = (
            "SERVER_DOCTOR_JWT_SECRET is set in the environment and takes "
            "precedence over the secret file: the old environment secret "
            "will be active again after the next restart. Remove the "
            "environment variable to make file-based rotation permanent."
        )
    _SECRET_STATE["secret"] = new_secret
    _SECRET_STATE["source"] = source
    _SECRET_STATE["ephemeral"] = source == "ephemeral"
    global JWT_SECRET
    JWT_SECRET = new_secret
    _logger.warning(
        "JWT secret rotated (source=%s). All existing sessions are now invalid.",
        source,
    )
    info = get_jwt_secret_info()
    if warning:
        info["warning"] = warning
    return info


def validate_new_password(password) -> str | None:
    """Check a proposed new password against the policy.

    Returns an error message string, or None when the password is
    acceptable. The rule is deliberately simple and stated verbatim in
    the UI: at least 12 characters.
    """
    if not password or len(str(password)) < MIN_PASSWORD_LENGTH:
        return f"Password must be at least {MIN_PASSWORD_LENGTH} characters long."
    return None


def hash_password(plain_password: str) -> str:
    return bcrypt.hashpw(plain_password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(plain_password.encode('utf-8'), hashed_password.encode('utf-8'))
    except Exception:
        return False

def create_access_token(user_id, username: str, role: str) -> str:
    """Issue a JWT. Security Round (2026-11-18): every token carries
    a ``jti`` claim and registers a row in ``token_sessions`` so
    logout / password change can invalidate it and the idle timeout
    can be enforced master-side. A session-row failure never blocks
    login — the token itself is still valid until expiry; the row is
    best-effort bookkeeping, and get_current_user treats a missing
    row as a pre-round token (honoured, idle check skipped)."""
    import uuid
    jti = str(uuid.uuid4())
    now = datetime.datetime.utcnow()
    payload = {
        "sub": str(user_id),
        "username": username,
        "role": role,
        "jti": jti,
        "exp": now + datetime.timedelta(hours=JWT_EXPIRY_HOURS),
        "iat": now
    }
    token = jwt.encode(payload, get_jwt_secret(), algorithm=JWT_ALGORITHM)
    try:
        from app.core.db import get_safe_conn
        conn = get_safe_conn()
        conn.execute(
            "INSERT OR REPLACE INTO token_sessions "
            "(jti, user_id, last_activity, expires_at) VALUES (?, ?, ?, ?)",
            (jti, str(user_id), int(now.timestamp()),
             int((now + datetime.timedelta(hours=JWT_EXPIRY_HOURS)).timestamp())),
        )
        conn.commit()
        conn.close()
    except Exception:
        pass
    return token


def _purge_expired_revocations(conn):
    """Delete blocklist rows past their token expiry (no unbounded
    growth). Best-effort; a failure here never blocks auth."""
    try:
        conn.execute("DELETE FROM revoked_tokens WHERE expires_at < ?",
                     (int(datetime.datetime.utcnow().timestamp()),))
        conn.execute("DELETE FROM token_sessions WHERE expires_at < ?",
                     (int(datetime.datetime.utcnow().timestamp()),))
        conn.commit()
    except Exception:
        pass


def is_token_revoked(jti: str) -> bool:
    if not jti:
        return False
    try:
        from app.core.db import get_safe_conn
        conn = get_safe_conn()
        cur = conn.execute("SELECT 1 FROM revoked_tokens WHERE jti=?", (jti,))
        revoked = cur.fetchone() is not None
        conn.close()
        return revoked
    except Exception:
        return False


def revoke_token(jti: str, user_id, expires_at: int, reason: str = "logout"):
    """Blocklist one jti until its expiry, and drop its session row."""
    if not jti:
        return
    try:
        from app.core.db import get_safe_conn
        conn = get_safe_conn()
        conn.execute(
            "INSERT OR IGNORE INTO revoked_tokens (jti, user_id, expires_at, reason) "
            "VALUES (?, ?, ?, ?)", (jti, str(user_id), int(expires_at), reason))
        conn.execute("DELETE FROM token_sessions WHERE jti=?", (jti,))
        _purge_expired_revocations(conn)
        conn.commit()
        conn.close()
    except Exception:
        pass


def revoke_all_user_tokens(user_id, reason: str = "password_change"):
    """Invalidate every session of one user (password change / admin
    reset). Every live jti is blocklisted until its own expiry."""
    try:
        from app.core.db import get_safe_conn
        conn = get_safe_conn()
        cur = conn.execute(
            "SELECT jti, expires_at FROM token_sessions WHERE user_id=?",
            (str(user_id),))
        rows = cur.fetchall()
        for jti, expires_at in rows:
            conn.execute(
                "INSERT OR IGNORE INTO revoked_tokens (jti, user_id, expires_at, reason) "
                "VALUES (?, ?, ?, ?)", (jti, str(user_id), int(expires_at), reason))
        conn.execute("DELETE FROM token_sessions WHERE user_id=?", (str(user_id),))
        _purge_expired_revocations(conn)
        conn.commit()
        conn.close()
        return len(rows)
    except Exception:
        return 0


def _check_idle_timeout(jti: str, user_id):
    """Enforce the idle timeout from token_sessions.last_activity.
    Returns an error string, or None when the session is live.
    A missing session row (pre-round token, or a row lost to a DB
    restore) is honoured — the token's own 12 h expiry still binds
    it. last_activity is refreshed at most once per 60 s so the
    5 s dashboard poll is not a write per poll."""
    if not jti:
        return None
    try:
        from app.core.db import get_safe_conn, get_idle_timeout_minutes
        conn = get_safe_conn()
        cur = conn.execute(
            "SELECT last_activity, expires_at FROM token_sessions WHERE jti=?",
            (jti,))
        row = cur.fetchone()
        if not row:
            conn.close()
            return None
        now = int(datetime.datetime.utcnow().timestamp())
        idle_limit = get_idle_timeout_minutes() * 60
        if now - int(row[0]) > idle_limit:
            conn.execute("DELETE FROM token_sessions WHERE jti=?", (jti,))
            conn.commit()
            conn.close()
            return "Session expired due to inactivity. Please log in again."
        if now - int(row[0]) >= 60:
            conn.execute(
                "UPDATE token_sessions SET last_activity=? WHERE jti=?", (now, jti))
            conn.commit()
        conn.close()
    except Exception:
        return None
    return None

def decode_access_token(token: str) -> dict:
    try:
        return jwt.decode(token, get_jwt_secret(), algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired. Please login again.")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid session token.")

async def get_current_user(request: Request, credentials: HTTPAuthorizationCredentials = Depends(security_scheme)) -> dict:
    # Changes batch 1 (2026-11-17): the forced password change is gone
    # by owner order — no account is ever refused for using an
    # admin-assigned or default password. A valid token is enough.
    # Security Round (2026-11-18): a revoked jti (logout / password
    # change) is refused, and an idle session past the configured
    # timeout is refused. Pre-round tokens carry no jti and are
    # honoured until their 12 h expiry.
    payload = decode_access_token(credentials.credentials)
    jti = payload.get("jti")
    if jti and is_token_revoked(jti):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session has been signed out. Please log in again.")
    idle_error = _check_idle_timeout(jti, payload.get("sub"))
    if idle_error:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=idle_error)
    return {"id": payload["sub"], "username": payload["username"], "role": payload["role"], "jti": jti, "exp": payload.get("exp")}

async def require_admin(current_user: dict = Depends(get_current_user)) -> dict:
    if current_user.get("role") != "ADMINISTRATOR":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin access required for this action.")
    return current_user

def require_permission(permission_key: str):
    """
    Reusable dependency factory. To protect a new report or module,
    add Depends(require_permission("report_xyz")) to the route and
    permission enforcement applies automatically.
    """
    async def _checker(current_user: dict = Depends(get_current_user)) -> dict:
        from app.core.db import get_user_by_id
        user = get_user_by_id(current_user["id"])
        if not user:
            raise HTTPException(status_code=401, detail="Invalid session")
        if user.get("role") == "ADMINISTRATOR":
            return current_user
        if permission_key not in (user.get("permissions") or []):
            raise HTTPException(status_code=403, detail="You do not have permission to perform this action.")
        return current_user
    return _checker
