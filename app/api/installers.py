from fastapi import APIRouter, Request, Depends
from fastapi.responses import PlainTextResponse
from app.api.settings import get_db
from app.core.auth import require_permission
import os as _os

def _load_template(name):
    p = _os.path.join(_os.path.dirname(_os.path.dirname(__file__)), "templates", name)
    with open(p, "r") as f:
        return f.read()
import secrets
import json
import re
import uuid

router = APIRouter(tags=["Smart Installers"])
AGENT_VERSION = "1.0"

# =====================================================================
# AGENT TOKEN MANAGEMENT
# =====================================================================
# Purane tokens rotation ke 7 din baad auto-expire (Datadog-style graceful rotation)
TOKEN_GRACE_SECONDS = 7 * 24 * 3600

def _token_now() -> int:
    import time as _t
    return int(_t.time())

def _token_now_str() -> str:
    import datetime as _dt
    return _dt.datetime.now().isoformat()

def _read_token_row():
    conn = get_db()
    try:
        cur = conn.execute("SELECT config FROM system_settings WHERE channel='agent_token'")
        row = cur.fetchone()
        if not row:
            return [], "", 0
        try:
            data = json.loads(row[0])
        except Exception:
            return [], "", 0
        if isinstance(data.get("tokens"), list):
            toks = [t for t in data["tokens"] if t]
            curr = data.get("current") or (toks[0] if toks else "")
            return toks, curr, int(data.get("rotated_at") or 0)
        if data.get("token"):
            return [data["token"]], data["token"], 0
        return [], "", 0
    finally:
        try: conn.close()
        except Exception: pass

def _write_token_row(tokens, current, rotated_at):
    conn = get_db()
    try:
        conn.execute("DELETE FROM system_settings WHERE channel='agent_token'")
        conn.execute(
            "INSERT INTO system_settings (channel, config) VALUES ('agent_token', ?)",
            (json.dumps({"tokens": tokens, "current": current, "rotated_at": rotated_at}),),
        )
        conn.commit()
    finally:
        try: conn.close()
        except Exception: pass

def get_agent_token() -> str:
    _, current, _ = _read_token_row()
    if current:
        return current
    token = secrets.token_urlsafe(32)
    now = _token_now()
    _write_token_row([token], token, now)
    return token

def get_valid_agent_tokens() -> list:
    tokens, current, rotated_at = _read_token_row()
    if not tokens:
        return []
    now = _token_now()
    valid = [current] if current else []
    for t in tokens:
        if t and t != current:
            if not rotated_at or (now - rotated_at) < TOKEN_GRACE_SECONDS:
                valid.append(t)
    return valid

def regenerate_agent_token() -> str:
    token = secrets.token_urlsafe(32)
    tokens, _, _ = _read_token_row()
    all_tokens = [token] + [t for t in existing if t != token][:2] if (existing := tokens) else [token]
    _write_token_row(all_tokens, token, _token_now())
    return token

@router.post("/token/revoke-old")
async def revoke_old_agent_tokens(_: dict = Depends(require_permission("servers_control"))):
    tokens, current, _ = _read_token_row()
    if not current:
        current = get_agent_token()
    revoked = len([t for t in tokens if t != current])
    _write_token_row([current], current, _token_now())
    return {"revoked": revoked, "token": current, "agent_version": AGENT_VERSION}

def _valid_installer_token(token: str) -> bool:
    import hmac as _hm
    if not token:
        return False
    for _vt in get_valid_agent_tokens():
        if _hm.compare_digest(str(_vt), str(token)):
            return True
    return False

@router.get("/token")
async def get_installer_token(_: dict = Depends(require_permission("servers_control"))):
    return {"token": get_agent_token(), "agent_version": AGENT_VERSION}

@router.post("/token/regenerate")
async def regenerate_installer_token(_: dict = Depends(require_permission("servers_control"))):
    return {"token": regenerate_agent_token(), "agent_version": AGENT_VERSION}

def _license_has_capacity():
    try:
        from app.core.state import REALTIME_NODES as _INS_NODES
        from app.core.db import get_license_data as _ins_lic
        lic = _ins_lic() or {}
        max_n = int(str(lic.get("max_nodes", "1")).strip() or 1)
        used = len(_INS_NODES)
        return (used < max_n), used, max_n
    except Exception:
        return True, 0, 1

def _get_master_url(request: Request):
    fwd_host = request.headers.get("x-forwarded-host")
    host_header = request.headers.get("host")
    host = fwd_host if fwd_host else (host_header if host_header else request.url.hostname)
    scheme = "https" if ("pinggy" in host or "ngrok" in host or "trycloudflare" in host) else request.url.scheme
    return f"{scheme}://{host}"

# =====================================================================
# 1. RAW LINUX TEMPLATE
# =====================================================================
LINUX_AGENT_TEMPLATE = _load_template("linux_agent.sh")

@router.get("/install.sh", response_class=PlainTextResponse)
async def linux_installer(request: Request, token: str = "", code: str = ""):
    # Validate code only — it is atomically consumed by /enroll, NOT at download (Bug 1 fix)
    _code_ok = False
    if code:
        try:
            _db = get_db()
            _row = _db.execute("SELECT expires_at, used_at FROM enrollment_codes WHERE code=?", (code,)).fetchone()
            _db.close()
            if _row and not _row[1]:
                import datetime as _dt
                if _row[0] > _dt.datetime.now().isoformat():
                    _code_ok = True
        except Exception:
            pass
    if not _code_ok and not _valid_installer_token(token):
        return PlainTextResponse("ERROR: Invalid or missing installer token.\n", status_code=403)
    _is_upg = request.query_params.get("upgrade", "") == "1"
    _cap_ok, _used_n, _max_n = _license_has_capacity()
    if not _cap_ok and not _is_upg:
        return PlainTextResponse(f"ERROR: License limit reached ({_used_n}/{_max_n} nodes active). Delete a node or upgrade license.\n", status_code=403)
    master_url_base = _get_master_url(request)
    # Unique install ID per download; revoked on node deletion
    install_id = uuid.uuid4().hex[:16]
    try:
        _db = get_db()
        _db.execute("INSERT INTO install_ids (install_id, created_at, token_used) VALUES (?, ?, ?)",
                    (install_id, _token_now_str(), token[:8]))
        _db.commit(); _db.close()
    except: pass
    
    _lin_tpl = _load_template("linux_agent.sh")
    script = _lin_tpl.replace("{{MASTER_URL_BASE}}", master_url_base)
    script = script.replace("{{INSTALL_ID}}", install_id)
    script = script.replace("{{ENROLL_CODE}}", code)
    script = script.replace("{{SECURE_TOKEN}}", token)
    script = script.replace("{{AGENT_VERSION}}", AGENT_VERSION)
    script = script.replace("{{MASTER_ALERT_API}}", f"{master_url_base}/api/v1/watchdog/alert")
    script = script.replace("{{MASTER_HEARTBEAT}}", f"{master_url_base}/api/v1/agent/heartbeat")
    script = script.replace("{{MASTER_RESULT_API}}", f"{master_url_base}/api/v1/agent/command_result")
    return script

# =====================================================================
# 2. RAW WINDOWS TEMPLATE (No Python Format Execution - Zero Bug Guarantee)
# =====================================================================
WINDOWS_AGENT_TEMPLATE = _load_template("windows_agent.ps1")

def _validate_powershell_template(template: str, name: str) -> None:
    """Fail-fast guard: toote hue PowerShell template ko serve hi mat karo.
    Pakadta hai: compressed params (-Param$var), in$var, same-line here-string,
    LaTeX artifacts, escaped percent. Future patches ka safety net."""
    issues = []
    for m in re.finditer(r'-[A-Za-z]+\$[A-Za-z_]', template):
        issues.append("compressed param '%s'" % m.group(0))
    for m in re.finditer(r'\bin\$[A-Za-z_]', template):
        issues.append("missing space in '%s'" % m.group(0))
    if re.search(r"=\s*@'\S", template):
        issues.append("here-string content on same line as @' header")
    if "\\vert{}" in template:
        issues.append("LaTeX \\vert{} artifact")
    if "\\%" in template:
        issues.append("escaped percent \\%")
    if issues:
        raise RuntimeError("Template '%s' FAILED validation: %s" % (name, "; ".join(issues[:10])))

_validate_powershell_template(WINDOWS_AGENT_TEMPLATE, "WINDOWS_AGENT_TEMPLATE")


@router.get("/verify/{install_id}")
async def verify_install(install_id: str):
    """Backend-authoritative install verification: 200 only if this install_id
    has heartbeated (row in installs). Installer polls this instead of scraping logs."""
    from fastapi.responses import JSONResponse
    try:
        _db = get_db()
        _row = _db.execute("SELECT status FROM installs WHERE install_id=?", (install_id,)).fetchone()
        _db.close()
        if _row and _row[0] == "active":
            return {"verified": True, "status": "active"}
        if _row:
            return JSONResponse({"verified": False, "status": _row[0]}, status_code=202)
        return JSONResponse({"verified": False, "status": "pending"}, status_code=404)
    except Exception as e:
        return JSONResponse({"verified": False, "error": str(e)}, status_code=500)


@router.get("/install.ps1", response_class=PlainTextResponse)
async def windows_installer(request: Request, token: str = "", code: str = ""):
    # Validate code only — it is atomically consumed by /enroll, NOT at download (Bug 1 fix)
    _code_ok = False
    if code:
        try:
            _db = get_db()
            _row = _db.execute("SELECT expires_at, used_at FROM enrollment_codes WHERE code=?", (code,)).fetchone()
            _db.close()
            if _row and not _row[1]:
                import datetime as _dt
                if _row[0] > _dt.datetime.now().isoformat():
                    _code_ok = True
        except Exception:
            pass
    if not _code_ok and not _valid_installer_token(token):
        return PlainTextResponse("ERROR: Invalid or missing installer token.", status_code=403)
    _is_upg = request.query_params.get("upgrade", "") == "1"
    _cap_ok, _used_n, _max_n = _license_has_capacity()
    if not _cap_ok and not _is_upg:
        return PlainTextResponse(f"ERROR: License limit reached ({_used_n}/{_max_n} nodes active). Delete a node or upgrade license.", status_code=403)
    master_url_base = _get_master_url(request)
    # Unique install ID per download; revoked on node deletion
    install_id = uuid.uuid4().hex[:16]
    try:
        _db = get_db()
        _db.execute("INSERT INTO install_ids (install_id, created_at, token_used) VALUES (?, ?, ?)",
                    (install_id, _token_now_str(), token[:8]))
        _db.commit(); _db.close()
    except: pass
    
    # Q4 (Claude): fresh load per request - no stale import-time cache
    _win_tpl = _load_template("windows_agent.ps1")
    _validate_powershell_template(_win_tpl, "windows_agent.ps1")
    script = _win_tpl.replace("{{MASTER_URL_BASE}}", master_url_base)
    script = script.replace("{{MASTER_HEARTBEAT}}", f"{master_url_base}/api/v1/agent/heartbeat")
    script = script.replace("{{INSTALL_ID}}", install_id)
    script = script.replace("{{ENROLL_CODE}}", code)
    script = script.replace("{{MASTER_RESULT}}", f"{master_url_base}/api/v1/agent/command_result")
    script = script.replace("{{MASTER_ALERT_URL}}", f"{master_url_base}/api/v1/watchdog/alert")
    script = script.replace("{{SECURE_TOKEN}}", token)
    script = script.replace("{{AGENT_VERSION}}", AGENT_VERSION)
    return script
