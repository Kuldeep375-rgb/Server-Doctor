from fastapi import APIRouter, Depends, Request
from app.core.auth import require_permission
from app.api.settings import get_async_db
import asyncio
import datetime
import secrets
import hashlib
import hmac
import time
import os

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

def _code_hash(code: str) -> str:
    return hashlib.sha256((code or "").encode()).hexdigest()

async def _ensure_code_table(conn):
    await conn.execute(
        "CREATE TABLE IF NOT EXISTS enrollment_codes (code TEXT PRIMARY KEY, created_at TEXT, expires_at TEXT, used_at TEXT, used_by_node_id TEXT)"
    )
    # migrate any legacy plain-text codes to hashes (idempotent: hashes are 64-hex)
    try:
        rows=[]
        async with conn.execute("SELECT code FROM enrollment_codes") as cur:
            async for r in cur: rows.append(r[0])
        for c in rows:
            if c and not (len(c)==64 and all(ch in "0123456789abcdef" for ch in c)):
                await conn.execute("UPDATE OR IGNORE enrollment_codes SET code=? WHERE code=?", (_code_hash(c), c))
    except Exception:
        pass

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

async def _audit_enrollment(conn, node_id, hostname, ok, reason):
    await conn.execute(
        "CREATE TABLE IF NOT EXISTS enrollment_audit (ts TEXT, code_prefix TEXT, node_id TEXT, hostname TEXT, ok INTEGER, reason TEXT)"
    )
    await conn.execute(
        "INSERT INTO enrollment_audit (ts, code_prefix, node_id, hostname, ok, reason) VALUES (?, ?, ?, ?, ?, ?)",
        (_now_iso(), "", node_id, hostname, int(ok), reason),
    )


@router.post("/enrollment/code")
async def create_enrollment_code(user=Depends(require_permission("servers_control"))):
    code = secrets.token_urlsafe(24)
    now = datetime.datetime.now()
    conn = None
    expires = (now + datetime.timedelta(minutes=10)).isoformat()
    try:
        conn = await get_async_db()
        await _ensure_code_table(conn)
        await _audit_enrollment(conn, "", "", True, "issued")
        await conn.execute(
            "INSERT INTO enrollment_codes (code, created_at, expires_at, used_at, used_by_node_id) VALUES (?, ?, ?, NULL, NULL)",
            (_code_hash(code), _now_iso(), expires),
        )
        await conn.commit()
    except Exception:
        return {"status": "error", "message": "Failed to create code"}
    finally:
        if conn is not None:
            await conn.close()
    return {"status": "success", "code": code, "expires_at": expires, "expires_at_epoch": int((now + datetime.timedelta(minutes=10)).timestamp())}

@router.post("/enroll")
async def enroll_agent(request: Request):
    fwd = request.headers.get("x-forwarded-for") if os.environ.get("SD_TRUST_PROXY") == "1" else None
    ip = fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else "unknown")
    if not _enroll_rate_ok(ip):
        return {"status": "rejected", "reason": "rate_limited"}
    try:
        data = await request.json()
    except Exception:
        return {"status": "rejected", "reason": "invalid_json"}
    if not isinstance(data, dict):
        return {"status": "rejected", "reason": "invalid_json"}
    code = data.get("code", "")
    hostname = str(data.get("hostname") or "unknown")[:255]
    os_type = str(data.get("os_type") or "unknown")[:32]
    if not isinstance(code, str) or not code:
        return {"status": "rejected", "reason": "missing_code"}
    conn = None
    try:
        conn = await get_async_db()
        if conn is None:
            return {"status": "error", "message": "enrollment_failed"}
        # Serialize capacity reservations, including agents still waiting for a heartbeat.
        await conn.execute("BEGIN IMMEDIATE")
        await _ensure_code_table(conn)
        await conn.execute(
            "CREATE TABLE IF NOT EXISTS agent_credentials (node_id TEXT PRIMARY KEY, secret_hash TEXT, created_at TEXT, revoked_at TEXT, migration_state TEXT DEFAULT 'active')"
        )
        # Validate code exists and not expired (atomic claim happens below)
        row = None
        async with conn.execute("SELECT expires_at, used_at FROM enrollment_codes WHERE code=?", (_code_hash(code),)) as cur:
            row = await cur.fetchone()
        if not row:
            await _audit_enrollment(conn, "", hostname, False, "invalid_code")
            await conn.commit()
            return {"status": "rejected", "reason": "invalid_code"}
        expires_at, used_at = row
        if used_at or expires_at <= _now_iso():
            await _audit_enrollment(conn, "", hostname, False, "used_or_expired")
            await conn.commit()
            return {"status": "rejected", "reason": "code_used" if used_at else "code_expired"}

        try:
            from app.core.state import REALTIME_NODES
            from app.core.license import can_enroll_new_node
            from app.core.activation import activation_state
            from app.core.db import get_license_data

            # /enroll is public. Recheck activation under the same writer
            # lock as capacity and consumption, even for an already issued code.
            licence = await asyncio.to_thread(get_license_data)
            if not activation_state(lic_data=licence or {})["activated"]:
                await _audit_enrollment(conn, "", hostname, False, "license_inactive")
                await conn.commit()
                return {"status": "rejected", "reason": "license_inactive"}
            occupied = set(REALTIME_NODES)
            async with conn.execute(
                "SELECT node_id FROM agent_credentials WHERE revoked_at IS NULL "
                "UNION SELECT node_id FROM node_state"
            ) as cur:
                occupied.update([row[0] async for row in cur])
            _allowed_enr, _reason_enr = await asyncio.to_thread(
                can_enroll_new_node, len(occupied), lic_data=licence)
            if not _allowed_enr:
                await _audit_enrollment(conn, "", hostname, False, "license_limit")
                await conn.commit()
                return {"status": "rejected", "reason": "license_limit",
                        "message": _reason_enr}
        except Exception:
            await _audit_enrollment(conn, "", hostname, False, "license_check_unavailable")
            await conn.commit()
            return {"status": "rejected", "reason": "license_check_unavailable",
                    "message": "Licence check unavailable. New node enrollment is paused; existing nodes keep being monitored."}

        node_id = f"NODE-{os_type[:3].upper()}-{hostname[:20].upper()}-{secrets.token_hex(3).upper()}"
        secret = secrets.token_urlsafe(32)
        secret_hash = await asyncio.to_thread(hash_agent_secret, secret)

        # Atomic claim: only one agent can consume the code
        await conn.execute(
            "INSERT INTO agent_credentials (node_id, secret_hash, created_at, revoked_at) VALUES (?, ?, ?, NULL)",
            (node_id, secret_hash, _now_iso()),
        )
        cur = await conn.execute(
            "UPDATE enrollment_codes SET used_at=?, used_by_node_id=? WHERE code=? AND used_at IS NULL AND expires_at > ?",
            (_now_iso(), node_id, _code_hash(code), _now_iso()),
        )
        if cur.rowcount == 0:
            await conn.rollback()
            await _audit_enrollment(conn, "", hostname, False, "code_expired")
            await conn.commit()
            return {"status": "rejected", "reason": "code_expired"}
        await _audit_enrollment(conn, node_id, hostname, True, "ok")
        await conn.commit()
    except Exception:
        return {"status": "error", "message": "enrollment_failed"}
    finally:
        if conn is not None:
            await conn.close()
    # Security Round (2026-11-18): the agent generates its sealing
    # keypair on the node at enrolment and sends only the public key.
    # The private key never leaves the node. A node that sends no key
    # enrols normally and stays unsealed (labelled as such).
    _pubkey = data.get("agent_public_key")
    _sealed = False
    if _pubkey:
        try:
            from app.core.sealing import store_agent_public_key as _store_key
            _sealed = bool(_store_key(node_id, _pubkey))
        except Exception:
            _sealed = False
    return {"status": "success", "node_id": node_id, "secret": secret,
            "sealed_commands": _sealed}


@router.post("/enroll/public-key")
async def register_public_key(request: Request):
    """Register (or replace) a sealing public key for an already
    enrolled node, without re-enrolling. Authenticated with the
    node's own per-agent secret (or the fleet token, pre-sunset),
    exactly like a heartbeat — a key can only be registered for the
    node the caller authenticates as."""
    try:
        data = await request.json()
    except Exception:
        return {"status": "rejected", "reason": "invalid_json"}
    node_id = str(data.get("node_id") or "")
    if not node_id:
        return {"status": "rejected", "reason": "missing_node_id"}
    from app.core.agent_auth import authenticate_agent_sync
    ok = authenticate_agent_sync(
        node_id, data.get("agent_secret") or "", data.get("agent_token") or "")
    if not ok:
        return {"status": "rejected", "reason": "unauthorized"}
    pubkey = data.get("agent_public_key")
    if not pubkey:
        return {"status": "rejected", "reason": "missing_public_key"}
    from app.core.sealing import store_agent_public_key as _store_key
    if not _store_key(node_id, pubkey):
        return {"status": "rejected", "reason": "invalid_public_key"}
    return {"status": "success", "sealed_commands": True}

@router.post("/enrollment/verify")
async def verify_enrollment(request: Request, user=Depends(require_permission("servers_control"))):
    """Verify by the one-time code itself: claimed only if THIS code
    was consumed; returns the node/install it created."""
    try:
        data = await request.json()
    except Exception:
        data = {}
    code = data.get("code") if isinstance(data, dict) else None
    if not isinstance(code, str) or not code:
        return {"claimed": False, "connected": False, "reason": "missing_code"}
    conn = await get_async_db()
    try:
        async with conn.execute(
            "SELECT e.expires_at,e.used_at,e.used_by_node_id,i.install_id "
            "FROM enrollment_codes e LEFT JOIN confirmed_installs c ON c.node_id=e.used_by_node_id "
            "LEFT JOIN installs i ON i.install_id=c.install_id AND i.node_id=c.node_id AND i.status='active' "
            "WHERE e.code=? ORDER BY i.created_at DESC LIMIT 1", (_code_hash(code),)
        ) as cur:
            row = await cur.fetchone()
    except Exception:
        return {"claimed": False, "connected": False, "reason": "error"}
    finally:
        if conn is not None:
            await conn.close()
    if not row:
        return {"claimed": False, "connected": False, "reason": "invalid_code"}
    expires_at, used_at, node_id, install_id = row
    if not node_id:
        expired = used_at or expires_at <= _now_iso()
        return {"claimed": False, "connected": False, "reason": "expired" if expired else "waiting",
                "expires_at": expires_at}
    from app.core.state import REALTIME_NODES
    from app.core.liveness import classify
    node = REALTIME_NODES.get(node_id) or {}
    online = bool(install_id) and classify(node.get("last_heartbeat")) == "online"
    return {"claimed": True, "connected": online, "node_id": node_id,
            "install_id": install_id, "online": online, "used_at": used_at,
            "hostname": node.get("hostname") or node_id}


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
