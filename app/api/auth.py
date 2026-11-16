from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from app.core.db import get_user_by_username, get_user_by_id, update_last_login, update_user_password
from app.core.auth import verify_password, create_access_token, get_current_user, hash_password
import json

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])

class LoginPayload(BaseModel):
    username: str
    password: str

class ChangePasswordPayload(BaseModel):
    current_password: str
    new_password: str

@router.post("/login")
async def login(payload: LoginPayload):
    user = get_user_by_username(payload.username.strip())

    if not user or not verify_password(payload.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid username or password")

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
            "permissions": perms
        }
    }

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

    new_hash = hash_password(payload.new_password)
    success = update_user_password(user["id"], new_hash)
    if not success:
        raise HTTPException(status_code=500, detail="Failed to update password")
    return {"status": "success", "message": "Password updated successfully"}
