from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from typing import List, Optional
from app.core.db import (
    get_all_users, create_user, update_user, delete_user,
    admin_set_password, get_user_by_id, count_admins, ALL_FEATURES,
)
from app.core.auth import (
    require_admin, hash_password, validate_new_password,
    revoke_all_user_tokens,
)

router = APIRouter(prefix="/api/v1/users", tags=["User Management"])

# Audit fix NB-AUDIT-5 (2026-11-16): the only roles that exist are the
# three the User Management page offers. The endpoints used to accept
# ANY role string and ANY permission string from the API, so a caller
# could store a made-up role (which require_permission treats as a
# non-admin role carrying whatever permissions were listed — including
# all of them). Roles and permissions are now validated server-side;
# the frontend dropdowns only ever send valid values, so this rejects
# API-level misuse, not normal use.
VALID_ROLES = {"ADMINISTRATOR", "OPERATOR", "VIEWER"}


def _validate_role_and_permissions(role, permissions):
    """Return (role, permissions) or raise 400. Role must be one of the
    three real roles; every permission must exist in ALL_FEATURES."""
    clean_role = (role or "").strip().upper()
    if clean_role not in VALID_ROLES:
        raise HTTPException(
            status_code=400,
            detail="Role must be ADMINISTRATOR, OPERATOR or VIEWER.")
    clean_perms = list(permissions or [])
    unknown = [p for p in clean_perms if p not in ALL_FEATURES]
    if unknown:
        raise HTTPException(
            status_code=400,
            detail="Unknown permission(s): %s." % ", ".join(sorted(unknown)))
    return clean_role, clean_perms


def _validate_user_text(username, full_name):
    """Usernames and display names must not be blank — the old code
    stored an empty username happily (UNIQUE allows one empty row)."""
    if not (username or "").strip():
        raise HTTPException(status_code=400, detail="Username is required.")
    if not (full_name or "").strip():
        raise HTTPException(status_code=400, detail="Full name is required.")

class CreateUserPayload(BaseModel):
    username: str
    password: str
    full_name: str
    email: Optional[str] = ""
    role: str = "OPERATOR"
    permissions: List[str] = []

class UpdateUserPayload(BaseModel):
    username: Optional[str] = None
    full_name: str
    email: Optional[str] = ""
    role: str
    permissions: List[str] = []

class ResetPasswordPayload(BaseModel):
    new_password: str

@router.get("")
async def list_users(admin: dict = Depends(require_admin)):
    # Security Round (2026-11-18): each row carries MFA state so the
    # admin can see who has MFA on and who is required to enrol.
    from app.core import mfa as _mfa
    users = get_all_users()
    for user in users:
        status_info = _mfa.get_mfa_status(user["id"])
        user["mfa_enabled"] = status_info["enabled"]
        user["mfa_required"] = _mfa.is_mfa_required(user["id"])
    return users

@router.get("/features")
async def list_features(admin: dict = Depends(require_admin)):
    return {"features": ALL_FEATURES}

@router.post("")
async def add_user(payload: CreateUserPayload, admin: dict = Depends(require_admin)):
    # Phase 2 (B9): one shared password policy (at least 12 characters).
    policy_error = validate_new_password(payload.password)
    if policy_error:
        raise HTTPException(status_code=400, detail=policy_error)
    # Audit fix NB-AUDIT-5: reject blank names, made-up roles and
    # unknown permissions at the API, not just in the form.
    _validate_user_text(payload.username, payload.full_name)
    clean_role, clean_perms = _validate_role_and_permissions(payload.role, payload.permissions)

    pw_hash = hash_password(payload.password)
    new_id = create_user(
        payload.username.strip(), pw_hash, payload.full_name.strip(),
        payload.email.strip(), clean_role, clean_perms
    )
    if not new_id:
        raise HTTPException(status_code=400, detail="Username already exists")
    # Changes batch 1 (2026-11-17): the new account signs in with the
    # password set here — no forced change on first login, ever.
    return {"status": "success", "id": new_id}

@router.put("/{user_id}")
async def edit_user(user_id: int, payload: UpdateUserPayload, admin: dict = Depends(require_admin)):
    existing = get_user_by_id(user_id)
    if not existing:
        raise HTTPException(status_code=404, detail="User not found")

    # Audit fix NB-AUDIT-5: same role/permission/name validation as
    # create — an edit must not be a back door to a made-up role.
    new_username = payload.username.strip() if payload.username else None
    if new_username is not None:
        _validate_user_text(new_username, payload.full_name)
    else:
        _validate_user_text(existing["username"], payload.full_name)
    clean_role, clean_perms = _validate_role_and_permissions(payload.role, payload.permissions)

    if existing["role"] == "ADMINISTRATOR" and clean_role != "ADMINISTRATOR" and count_admins() <= 1:
        raise HTTPException(status_code=400, detail="Cannot demote the last remaining Administrator")

    success = update_user(user_id, payload.full_name.strip(), payload.email.strip(), clean_role, clean_perms, username=new_username)
    if not success:
        raise HTTPException(status_code=400, detail="Update failed - username may already be taken")
    return {"status": "success"}

@router.post("/{user_id}/reset-password")
async def reset_password(user_id: int, payload: ResetPasswordPayload, admin: dict = Depends(require_admin)):
    # Phase 2 (B9): one shared password policy (at least 12 characters).
    policy_error = validate_new_password(payload.new_password)
    if policy_error:
        raise HTTPException(status_code=400, detail=policy_error)
    existing = get_user_by_id(user_id)
    if not existing:
        raise HTTPException(status_code=404, detail="User not found")

    new_hash = hash_password(payload.new_password)
    success = admin_set_password(user_id, new_hash)
    if not success:
        raise HTTPException(status_code=500, detail="Failed to reset password")
    # Changes batch 1 (2026-11-17): the account signs in with the new
    # password — no forced change on next login, ever.
    # Security Round (2026-11-18): an admin password reset invalidates
    # ALL of that user's sessions, so a stolen token cannot survive it.
    revoke_all_user_tokens(user_id, reason="admin_password_reset")
    return {"status": "success", "message": "Password reset successfully. All sessions for this user are now invalid."}


class MfaRequirePayload(BaseModel):
    required: bool


@router.post("/{user_id}/mfa-require")
async def set_mfa_required(user_id: int, payload: MfaRequirePayload, admin: dict = Depends(require_admin)):
    """Admin: require (or stop requiring) MFA for a user. Requiring
    MFA never locks the user out — they log in normally until they
    enrol, and are told to enrol from the Security page."""
    from app.core import mfa as _mfa
    existing = get_user_by_id(user_id)
    if not existing:
        raise HTTPException(status_code=404, detail="User not found")
    if not _mfa.set_mfa_required(user_id, bool(payload.required)):
        raise HTTPException(status_code=500, detail="Failed to update MFA requirement")
    return {"status": "success", "mfa_required": bool(payload.required)}


@router.post("/{user_id}/mfa-disable")
async def admin_disable_mfa(user_id: int, admin: dict = Depends(require_admin)):
    """Admin: disable MFA for a user (lost phone / recovery). The
    user must enrol again from scratch to re-enable it."""
    from app.core import mfa as _mfa
    existing = get_user_by_id(user_id)
    if not existing:
        raise HTTPException(status_code=404, detail="User not found")
    _mfa.disable_mfa(user_id)
    return {"status": "success", "message": "Multi-factor authentication is disabled for this user."}

@router.delete("/{user_id}")
async def remove_user(user_id: int, admin: dict = Depends(require_admin)):
    existing = get_user_by_id(user_id)
    if not existing:
        raise HTTPException(status_code=404, detail="User not found")

    if str(admin["id"]) == str(user_id):
        raise HTTPException(status_code=400, detail="You cannot delete your own account")

    if existing["role"] == "ADMINISTRATOR" and count_admins() <= 1:
        raise HTTPException(status_code=400, detail="Cannot delete the last remaining Administrator")

    success = delete_user(user_id)
    if not success:
        raise HTTPException(status_code=500, detail="Failed to delete user")
    return {"status": "success"}
