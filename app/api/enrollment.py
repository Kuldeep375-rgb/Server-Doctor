from fastapi import APIRouter, Depends, Request
from app.core.auth import require_permission
from app.api.settings import get_async_db
import datetime
import secrets
import hashlib
import hmac
import time

router = APIRouter(prefix="/api/v1", tags=["Enrollment"])

# PBKDF2-HMAC-SHA256, 600k iterations (NIST-approved, stdlib). Format: pbkdf2$<iters>$<salt_hex>$<hash_hex>
_PBKDF2_ITERS = 600_000

def hash_agent_secret(secret: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", secret.encode(), salt, _PBKDF2_ITERS)
    return f"pbkdf2${_PBKDF2_ITERS}${salt.hex()}${dk.hex()}"

# Bounded cache of derived PBKDF2 hex digests keyed by sha256(secret + salt + iters)
# Avoids burning 600k PBKDF2 iterations on the main event loop every 15s per node
# while still running hmac.compare_digest against the live DB hash on every check.
_DERIVED_CACHE = {}

def verify_agent_secret_hash(secret: str, stored: str) -> bool:
    try:
        if stored.startswith("pbkdf2$"):
            _, iters, salt_hex, hash_hex = stored.split("$")
            ck = hashlib.sha256(f"{secret}:{iters}:{salt_hex}".encode()).hexdigest()
            dk_hex = _DERIVED_CACHE.get(ck)
            if dk_hex is None:
                dk = hashlib.pbkdf2_hmac("sha256", secret.encode(), bytes.fromhex(salt_hex), int(iters))
                dk_hex = dk.hex()
                if len(_DERIVED_CACHE) > 1024:
                    _DERIVED_CACHE.clear()
                _DERIVED_CACHE[ck] = dk_hex
            return hmac.compare_digest(dk_hex, hash_hex)
        # Legacy SHA-256 fallback (migration period)
        if len(stored) == 64 and all(c in "0123456789abcdef" for c in stored.lower()):
            return hmac.compare_digest(stored.lower(), hashlib.sha256(secret.encode()).hexdigest())
        return False
    except Exception:
        return False

def _now_iso():
    return datetime.datetime.now().isoformat()

# Simple in-memory rate limiter: 10 enroll attempts per IP per minute
_ENROLL_ATTEMPTS = {}

def _enroll_rate_ok(ip: str) -> bool:
    now = time.time()
    arr = [t for t in _ENROLL_ATTEMPTS.get(ip, []) if now - t < 60]
    if len(arr) >= 10:
        return False
    arr.append(now)
    _ENROLL_ATTEMPTS[ip] = arr
    return True

async def _audit_enrollment(conn, code, node_id, hostname, ok, reason):
    try:
        await conn.execute(
            "CREATE TABLE IF NOT EXISTS enrollment_audit (ts TEXT, code_prefix TEXT, node_id TEXT, hostname TEXT, ok INTEGER, reason TEXT)"
        )
        await conn.execute(
            "INSERT INTO enrollment_audit (ts, code_prefix, node_id, hostname, ok, reason) VALUES (?, ?, ?, ?, ?, ?)",
            (_now_iso(), (code or "")[:8], node_id, hostname, 1 if ok else 0, reason),
        )
    except Exception:
        pass

@router.post("/enrollment/code")
async def create_enrollment_code(user=Depends(require_permission("servers_control"))):
    code = secrets.token_urlsafe(24)
    now = datetime.datetime.now()
    expires = (now + datetime.timedelta(minutes=10)).isoformat()
    try:
        conn = await get_async_db()
        await conn.execute(
            "CREATE TABLE IF NOT EXISTS enrollment_codes (code TEXT PRIMARY KEY, created_at TEXT, expires_at TEXT, used_at TEXT, used_by_node_id TEXT)"
        )
        await conn.execute(
            "INSERT INTO enrollment_codes (code, created_at, expires_at, used_at, used_by_node_id) VALUES (?, ?, ?, NULL, NULL)",
            (code, _now_iso(), expires),
        )
        await conn.commit()
        await conn.close()
    except Exception:
        return {"status": "error", "message": "Failed to create code"}
    return {"status": "success", "code": code, "expires_at": expires}

@router.post("/enroll")
async def enroll_agent(request: Request):
    fwd = request.headers.get("x-forwarded-for")
    ip = fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else "unknown")
    if not _enroll_rate_ok(ip):
        return {"status": "rejected", "reason": "rate_limited"}
    try:
        data = await request.json()
    except Exception:
        return {"status": "rejected", "reason": "invalid_json"}
    code = data.get("code", "")
    hostname = data.get("hostname", "unknown")
    os_type = data.get("os_type", "unknown")
    if not code:
        return {"status": "rejected", "reason": "missing_code"}
    try:
        conn = await get_async_db()
        if conn is None:
            return {"status": "error", "message": "enrollment_failed"}
        await conn.execute(
            "CREATE TABLE IF NOT EXISTS enrollment_codes (code TEXT PRIMARY KEY, created_at TEXT, expires_at TEXT, used_at TEXT, used_by_node_id TEXT)"
        )
        await conn.execute(
            "CREATE TABLE IF NOT EXISTS agent_credentials (node_id TEXT PRIMARY KEY, secret_hash TEXT, created_at TEXT, revoked_at TEXT)"
        )
        # Validate code exists and not expired (atomic claim happens below)
        row = None
        async with conn.execute("SELECT expires_at, used_at FROM enrollment_codes WHERE code=?", (code,)) as cur:
            row = await cur.fetchone()
        if not row:
            await _audit_enrollment(conn, code, "", hostname, False, "invalid_code")
            await conn.commit()
            await conn.close()
            return {"status": "rejected", "reason": "invalid_code"}
        expires_at, used_at = row
        if used_at or expires_at < _now_iso():
            await _audit_enrollment(conn, code, "", hostname, False, "used_or_expired")
            await conn.commit()
            await conn.close()
            return {"status": "rejected", "reason": "code_used" if used_at else "code_expired"}

        # Enforce license node limit at enrollment time
        try:
            import asyncio as _aio_enr
            from app.core.state import REALTIME_NODES as _RN_ENR
            from app.core.db import get_license_data as _glic_enr
            _lic_enr = await _aio_enr.to_thread(_glic_enr)
            _max_n = int(str((_lic_enr or {}).get("max_nodes", "1")).strip() or 1)
            if len(_RN_ENR) >= _max_n:
                await _audit_enrollment(conn, code, "", hostname, False, "license_limit")
                await conn.commit()
                await conn.close()
                return {"status": "rejected", "reason": "license_limit"}
        except Exception:
            pass

        import asyncio as _aio_enr2
        node_id = f"NODE-{os_type[:3].upper()}-{hostname[:20].upper()}-{secrets.token_hex(3).upper()}"
        secret = secrets.token_urlsafe(32)
        secret_hash = await _aio_enr2.to_thread(hash_agent_secret, secret)

        # Atomic claim: only one agent can consume the code
        await conn.execute(
            "INSERT INTO agent_credentials (node_id, secret_hash, created_at, revoked_at) VALUES (?, ?, ?, NULL)",
            (node_id, secret_hash, _now_iso()),
        )
        cur = await conn.execute(
            "UPDATE enrollment_codes SET used_at=?, used_by_node_id=? WHERE code=? AND used_at IS NULL",
            (_now_iso(), node_id, code),
        )
        if cur.rowcount == 0:
            await conn.rollback()
            await conn.close()
            return {"status": "rejected", "reason": "code_used"}
        await _audit_enrollment(conn, code, node_id, hostname, True, "ok")
        await conn.commit()
        await conn.close()
    except Exception:
        return {"status": "error", "message": "enrollment_failed"}
    return {"status": "success", "node_id": node_id, "secret": secret}

@router.get("/enrollment/legacy-count")
async def legacy_token_count(user=Depends(require_permission("servers_control"))):
    from app.core.state import REALTIME_NODES
    try:
        conn = await get_async_db()
        _rows = set()
        async with conn.execute("SELECT node_id FROM agent_credentials WHERE revoked_at IS NULL") as _cur:
            async for _r in _cur:
                _rows.add(_r[0])
        await conn.close()
    except Exception:
        _rows = set()
    _legacy = [nid for nid in REALTIME_NODES if nid not in _rows]
    return {"status": "success", "legacy_count": len(_legacy), "total_count": len(REALTIME_NODES), "legacy_nodes": _legacy}
