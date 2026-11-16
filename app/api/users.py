from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from typing import List, Optional
from app.core.db import (
    get_all_users, create_user, update_user, delete_user,
    admin_set_password, get_user_by_id, count_admins, ALL_FEATURES
)
from app.core.auth import require_admin, hash_password

router = APIRouter(prefix="/api/v1/users", tags=["User Management"])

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
    return get_all_users()

@router.get("/features")
async def list_features(admin: dict = Depends(require_admin)):
    return {"features": ALL_FEATURES}

@router.post("")
async def add_user(payload: CreateUserPayload, admin: dict = Depends(require_admin)):
    if len(payload.password) < 4:
        raise HTTPException(status_code=400, detail="Password must be at least 4 characters")

    pw_hash = hash_password(payload.password)
    new_id = create_user(
        payload.username.strip(), pw_hash, payload.full_name.strip(),
        payload.email.strip(), payload.role.upper(), payload.permissions
    )
    if not new_id:
        raise HTTPException(status_code=400, detail="Username already exists")
    return {"status": "success", "id": new_id}

@router.put("/{user_id}")
async def edit_user(user_id: int, payload: UpdateUserPayload, admin: dict = Depends(require_admin)):
    existing = get_user_by_id(user_id)
    if not existing:
        raise HTTPException(status_code=404, detail="User not found")

    if existing["role"] == "ADMINISTRATOR" and payload.role != "ADMINISTRATOR" and count_admins() <= 1:
        raise HTTPException(status_code=400, detail="Cannot demote the last remaining Administrator")

    new_username = payload.username.strip() if payload.username else None
    success = update_user(user_id, payload.full_name.strip(), payload.email.strip(), payload.role.upper(), payload.permissions, username=new_username)
    if not success:
        raise HTTPException(status_code=400, detail="Update failed - username may already be taken")
    return {"status": "success"}

@router.post("/{user_id}/reset-password")
async def reset_password(user_id: int, payload: ResetPasswordPayload, admin: dict = Depends(require_admin)):
    if len(payload.new_password) < 4:
        raise HTTPException(status_code=400, detail="Password must be at least 4 characters")
    existing = get_user_by_id(user_id)
    if not existing:
        raise HTTPException(status_code=404, detail="User not found")

    new_hash = hash_password(payload.new_password)
    success = admin_set_password(user_id, new_hash)
    if not success:
        raise HTTPException(status_code=500, detail="Failed to reset password")
    return {"status": "success", "message": "Password reset successfully"}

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
