import os
import secrets
import jwt
import bcrypt
import datetime
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

_env_secret = os.getenv("SERVER_DOCTOR_JWT_SECRET")
JWT_SECRET = _env_secret if _env_secret and _env_secret != "CHANGE_THIS_SECRET_IN_PRODUCTION_ENV" else secrets.token_hex(32)
JWT_ALGORITHM = "HS256"
JWT_EXPIRY_HOURS = 12

security_scheme = HTTPBearer()

def hash_password(plain_password: str) -> str:
    return bcrypt.hashpw(plain_password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(plain_password.encode('utf-8'), hashed_password.encode('utf-8'))
    except Exception:
        return False

def create_access_token(user_id, username: str, role: str) -> str:
    payload = {
        "sub": str(user_id),
        "username": username,
        "role": role,
        "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=JWT_EXPIRY_HOURS),
        "iat": datetime.datetime.utcnow()
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

def decode_access_token(token: str) -> dict:
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired. Please login again.")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid session token.")

async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security_scheme)) -> dict:
    payload = decode_access_token(credentials.credentials)
    return {"id": payload["sub"], "username": payload["username"], "role": payload["role"]}

async def require_admin(current_user: dict = Depends(get_current_user)) -> dict:
    if current_user.get("role") != "ADMINISTRATOR":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin access required for this action.")
    return current_user

def require_permission(permission_key: str):
    """
    🟢 Reusable dependency factory. Naye report/module ke liye bas:
       Depends(require_permission("report_xyz"))
       route pe laga do - permission enforcement automatic ho jayega.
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
