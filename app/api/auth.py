"""Login / profile / password endpoints.

Phase 2 (2026-11-16):
- B11 login rate limiting: 5 failed attempts per 15 minutes per
  IP + username (username lowercased, so Admin/ADMIN/admin share one
  bucket and casing cannot bypass the limit). The 6th failed attempt
  returns HTTP 429 with a Retry-After header. The lockout is never
  permanent: the window expires after 15 minutes, and any successful
  login clears the bucket at once. Restarting the backend also clears
  the in-memory buckets — that is the documented unlock path if the
  window itself cannot be waited out. Failed attempts are logged with
  username + IP only; passwords are never logged.
- B9 (removed 2026-11-17, changes batch 1, owner order): the forced
  password change is gone. Login never reports must_change_password
  and no account is refused for using an admin-assigned or default
  password. Password changes happen only from User Management /
  User Profile, through /change-password (policy-enforced).
- Password policy: every new password must be at least 12 characters
  (app.core.auth.validate_new_password, single source of truth).
- B8 rotation: POST /rotate-secret (ADMINISTRATOR) rotates the JWT
  signing secret; GET /secret-status reports the secret source without
  ever returning the value.
"""
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from app.core.db import (
    get_user_by_username, get_user_by_id, update_last_login,
    update_user_password,
)
from app.core.auth import (
    verify_password, create_access_token, get_current_user, hash_password,
    require_admin, validate_new_password, rotate_jwt_secret,
    get_jwt_secret_info, revoke_token, revoke_all_user_tokens,
    JWT_ALGORITHM, get_jwt_secret,
)
import jwt as _jwt
import datetime as _datetime
import json
import time

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])

# B11 — login rate limiting (Phase 2). In-memory by design: the bucket
# must never lock anyone out permanently, and a backend restart is the
# documented unlock path. Master-side only; monitored nodes are not
# involved at all (zero new node load).
_LOGIN_MAX_ATTEMPTS = 5
_LOGIN_WINDOW_SECONDS = 15 * 60
_LOGIN_ATTEMPTS = {}  # key "ip|username-lowercased" -> [unix timestamps]

# A bcrypt hash used only to keep login timing uniform when the username
# does not exist, so an attacker cannot tell valid from invalid usernames
# by measuring response time. It is a hash of a random value, generated
# once per process; it is never a real credential.
_DUMMY_PASSWORD_HASH = hash_password("no-such-user-" + str(time.time()))


def _login_client_ip(request: Request) -> str:
    """Client IP for rate limiting. X-Forwarded-For is honoured only as
    a first hop (same convention as enrollment), otherwise the direct
    peer address is used."""
    if request is not None:
        fwd = request.headers.get("x-forwarded-for")
        if fwd:
            return fwd.split(",")[0].strip() or "unknown"
        if request.client:
            return request.client.host or "unknown"
    return "unknown"


def _login_rate_key(ip: str, username: str) -> str:
    # Lowercased username: Admin, ADMIN and admin share one bucket, so
    # the limit cannot be bypassed by changing the casing.
    return f"{ip}|{(username or '').strip().lower()}"


def _prune_login_attempts(key: str, now: float):
    attempts = [t for t in _LOGIN_ATTEMPTS.get(key, []) if now - t < _LOGIN_WINDOW_SECONDS]
    if attempts:
        _LOGIN_ATTEMPTS[key] = attempts
    else:
        _LOGIN_ATTEMPTS.pop(key, None)
    return attempts


def _login_retry_after_seconds(key: str, now: float) -> int:
    attempts = _LOGIN_ATTEMPTS.get(key, [])
    if not attempts:
        return 0
    return max(1, int(_LOGIN_WINDOW_SECONDS - (now - min(attempts))) + 1)


class LoginPayload(BaseModel):
    username: str
    password: str

class ChangePasswordPayload(BaseModel):
    current_password: str
    new_password: str

@router.post("/login")
async def login(request: Request, payload: LoginPayload):
    username = (payload.username or "").strip()
    ip = _login_client_ip(request)
    key = _login_rate_key(ip, username)
    now = time.time()

    attempts = _prune_login_attempts(key, now)
    if len(attempts) >= _LOGIN_MAX_ATTEMPTS:
        retry_after = _login_retry_after_seconds(key, now)
        print(f"Login rate-limited for user '{username}' from {ip} ({len(attempts)} failed attempts in 15 min)")
        raise HTTPException(
            status_code=429,
            detail=f"Too many failed login attempts. Try again in {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)},
        )

    user = get_user_by_username(username)
    # Verify against a dummy hash when the user does not exist, so the
    # response time does not reveal whether the username is valid.
    stored_hash = user["password_hash"] if user else _DUMMY_PASSWORD_HASH
    if not user or not verify_password(payload.password, stored_hash):
        attempts.append(now)
        _LOGIN_ATTEMPTS[key] = attempts
        print(f"Login failed for user '{username}' from {ip} ({len(attempts)}/{_LOGIN_MAX_ATTEMPTS} failed attempts)")
        raise HTTPException(status_code=401, detail="Invalid username or password")

    # Success clears the bucket, so a real admin who mistypes a few times
    # and then gets the password right is never locked out.
    _LOGIN_ATTEMPTS.pop(key, None)
    update_last_login(user["id"])
    # Security Round (2026-11-18): MFA. An enrolled user does not get
    # a session token here — they get a 5-minute purpose-bound
    # challenge token and must present a TOTP/backup code to
    # /auth/mfa/verify. A user whose MFA is required by an admin but
    # who has not enrolled yet still logs in, and is told to enrol —
    # enrolment can never lock the admin out of their own install.
    from app.core import mfa as _mfa
    _mfa_status = _mfa.get_mfa_status(user["id"])
    if _mfa_status.get("enabled"):
        challenge = _jwt.encode({
            "sub": str(user["id"]),
            "username": user["username"],
            "role": user["role"],
            "purpose": "mfa_challenge",
            "exp": _datetime.datetime.utcnow() + _datetime.timedelta(minutes=5),
            "iat": _datetime.datetime.utcnow(),
        }, get_jwt_secret(), algorithm=JWT_ALGORITHM)
        return {"mfa_required": True, "mfa_token": challenge,
                "username": user["username"]}
    token = create_access_token(user["id"], user["username"], user["role"])

    try:
        perms = json.loads(user.get("permissions") or "[]")
    except:
        perms = []

    result = {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": user["id"],
            "username": user["username"],
            "full_name": user["full_name"],
            "email": user["email"],
            "role": user["role"],
            "permissions": perms,
        }
    }
    if _mfa.is_mfa_required(user["id"]):
        result["mfa_setup_required"] = True
        result["message"] = "Multi-factor authentication is required for your account. Please enrol from the Security page."
    return result


# --- MFA challenge verification (Security Round, 2026-11-18) ---------
_MFA_MAX_ATTEMPTS = 5
_MFA_WINDOW_SECONDS = 15 * 60
_MFA_ATTEMPTS = {}  # key "ip|user-id" -> [unix timestamps]


def _mfa_rate_key(ip: str, user_id) -> str:
    return f"{ip}|{user_id}"


class MfaVerifyPayload(BaseModel):
    mfa_token: str
    code: str


@router.post("/mfa/verify")
async def mfa_verify(request: Request, payload: MfaVerifyPayload):
    """Complete a login after the password step: exchange the
    5-minute challenge token + a TOTP (or backup) code for a real
    session token. Failed codes are rate-limited exactly like failed
    logins (5 / 15 min per IP + user)."""
    ip = _login_client_ip(request)
    try:
        challenge = _jwt.decode(payload.mfa_token, get_jwt_secret(),
                                algorithms=[JWT_ALGORITHM])
    except _jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="The verification code has expired. Please log in again.")
    except _jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid verification request. Please log in again.")
    if challenge.get("purpose") != "mfa_challenge":
        raise HTTPException(status_code=401, detail="Invalid verification request. Please log in again.")
    user_id = challenge.get("sub")
    key = _mfa_rate_key(ip, user_id)
    now = time.time()
    attempts = [t for t in _MFA_ATTEMPTS.get(key, []) if now - t < _MFA_WINDOW_SECONDS]
    if len(attempts) >= _MFA_MAX_ATTEMPTS:
        retry_after = max(1, int(_MFA_WINDOW_SECONDS - (now - min(attempts))) + 1)
        raise HTTPException(
            status_code=429,
            detail=f"Too many failed verification attempts. Try again in {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)},
        )
    from app.core import mfa as _mfa
    verified = _mfa.verify_user_code(user_id, payload.code)
    if not verified:
        attempts.append(now)
        _MFA_ATTEMPTS[key] = attempts
        raise HTTPException(status_code=401, detail="Invalid verification code")
    _MFA_ATTEMPTS.pop(key, None)
    user = get_user_by_id(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    update_last_login(user["id"])
    token = create_access_token(user["id"], user["username"], user["role"])
    try:
        perms = json.loads(user.get("permissions") or "[]")
    except:
        perms = []
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": user["id"],
            "username": user["username"],
            "full_name": user["full_name"],
            "email": user["email"],
            "role": user["role"],
            "permissions": perms,
        }
    }


@router.post("/logout")
async def logout(current_user: dict = Depends(get_current_user)):
    """Sign out: the current JWT is blocklisted, so it stops working
    at once instead of staying valid until its 12-hour expiry."""
    jti = current_user.get("jti")
    exp = current_user.get("exp") or int(time.time())
    if jti:
        revoke_token(jti, current_user["id"], int(exp), reason="logout")
    return {"status": "success", "message": "Signed out. This session is now invalid."}


@router.post("/revoke-all-sessions")
async def revoke_all_sessions(current_user: dict = Depends(get_current_user)):
    """Sign out everywhere: invalidate every session of the signed-in
    user (all devices and browsers)."""
    count = revoke_all_user_tokens(current_user["id"], reason="revoke_all_sessions")
    return {"status": "success", "sessions_revoked": count,
            "message": "All sessions for your account are now invalid. Please log in again."}


# --- MFA enrolment (self-service, Security Round) ---------------------

class MfaActivatePayload(BaseModel):
    code: str


class MfaDisablePayload(BaseModel):
    password: str


@router.get("/mfa/status")
async def mfa_status(current_user: dict = Depends(get_current_user)):
    from app.core import mfa as _mfa
    status_info = _mfa.get_mfa_status(current_user["id"])
    status_info["required"] = _mfa.is_mfa_required(current_user["id"])
    return status_info


@router.post("/mfa/enroll")
async def mfa_enroll(current_user: dict = Depends(get_current_user)):
    """Begin enrolment: generate a TOTP secret and return the
    otpauth:// URL + the manual secret. The secret is shown exactly
    once — the user scans it into an authenticator app now, then
    calls /mfa/activate with a live code. The previous enrolment
    (if any) is replaced and disabled until verified."""
    from app.core import mfa as _mfa
    secret = _mfa.begin_enrolment(current_user["id"])
    return {
        "status": "success",
        "otpauth_url": _mfa.otpauth_url(secret, current_user["username"]),
        "manual_secret": secret,
        "message": "Scan the QR code or enter the secret manually in your authenticator app, then verify with a live code.",
    }


@router.post("/mfa/activate")
async def mfa_activate(payload: MfaActivatePayload, current_user: dict = Depends(get_current_user)):
    """Verify the first live code to activate MFA. Returns the 8
    backup codes — shown exactly once, stored only as hashes."""
    from app.core import mfa as _mfa
    codes = _mfa.activate_enrolment(current_user["id"], payload.code)
    if codes is None:
        raise HTTPException(status_code=401, detail="Invalid verification code. MFA was not activated.")
    return {
        "status": "success",
        "message": "Multi-factor authentication is now active for your account.",
        "backup_codes": codes,
        "backup_codes_note": "Save these backup codes somewhere safe. Each code works once, and only when you cannot use your authenticator app.",
    }


@router.post("/mfa/disable")
async def mfa_disable(payload: MfaDisablePayload, current_user: dict = Depends(get_current_user)):
    """Disable MFA for the signed-in user (password confirmation).
    An admin can also disable another user's MFA from User
    Management; disabling never needs a TOTP code, or a lost phone
    would lock the account forever."""
    user = get_user_by_username(current_user["username"])
    if not user or not verify_password(payload.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Current password is incorrect")
    from app.core import mfa as _mfa
    _mfa.disable_mfa(current_user["id"])
    return {"status": "success", "message": "Multi-factor authentication is disabled for your account."}

@router.get("/me")
async def get_me(current_user: dict = Depends(get_current_user)):
    user = get_user_by_id(current_user["id"])
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return user

@router.post("/change-password")
async def change_password(payload: ChangePasswordPayload, current_user: dict = Depends(get_current_user)):
    user = get_user_by_username(current_user["username"])
    if not user or not verify_password(payload.current_password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Current password is incorrect")

    policy_error = validate_new_password(payload.new_password)
    if policy_error:
        raise HTTPException(status_code=400, detail=policy_error)
    if payload.new_password == payload.current_password:
        raise HTTPException(status_code=400, detail="New password must be different from the current password.")

    new_hash = hash_password(payload.new_password)
    success = update_user_password(user["id"], new_hash)
    if not success:
        raise HTTPException(status_code=500, detail="Failed to update password")
    # Security Round (2026-11-18): a password change invalidates ALL
    # of this user's sessions — including the session that made this
    # request — so a stolen token cannot survive a password change.
    revoke_all_user_tokens(user["id"], reason="password_change")
    return {"status": "success", "message": "Password updated successfully. All sessions for your account are now invalid; please log in again."}

@router.get("/secret-status")
async def secret_status(admin: dict = Depends(require_admin)):
    """Non-sensitive JWT secret status (source, ephemeral flag, length).

    The secret value itself is never returned by any endpoint.
    """
    return {"status": "success", **get_jwt_secret_info()}

@router.post("/rotate-secret")
async def rotate_secret(admin: dict = Depends(require_admin)):
    """Rotate the JWT signing secret (B8).

    Writes a new secret to the secret file and switches to it at once.
    Every existing session stops working immediately — all users must
    log in again. Use after a suspected secret leak, or when moving a
    deployment to file-based secrets.
    """
    info = rotate_jwt_secret()
    return {
        "status": "success",
        "message": "JWT secret rotated. All existing sessions are now invalid; every user must log in again.",
        **info,
    }
