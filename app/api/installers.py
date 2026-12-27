from fastapi import APIRouter, Request, Depends
from fastapi.responses import PlainTextResponse
from app.api.settings import get_db
from app.core.auth import require_permission
import os as _os

router = APIRouter(tags=["Smart Installers"])

def _load_template(name):
    p = _os.path.join(_os.path.dirname(_os.path.dirname(__file__)), "templates", name)
    with open(p, "r") as f:
        return f.read()


def _snapshot_dir():
    """Where staged records keep their template snapshots (same
    directory app/api/updates.py writes to)."""
    from app.core import db as _dbmod
    path = _os.path.join(_os.path.dirname(_dbmod.DB_PATH), "agent_snapshots")
    return path


def _render_installer(template_text, master_url_base, token, code,
                      install_id, version):
    """Substitute every placeholder of an installer template.

    ``version`` is the version the rendered agent reports: the
    live ``AGENT_VERSION`` for fresh installs, the staged record's
    version for a version-pinned package. The version is never taken
    from a query parameter — a caller asking for version 1.0 while
    the templates are 1.1 would get an agent that lies about what
    it runs.
    """
    script = template_text.replace("{{MASTER_URL_BASE}}", master_url_base)
    script = script.replace("{{INSTALL_ID}}", install_id)
    script = script.replace("{{ENROLL_CODE}}", code)
    script = script.replace("{{SECURE_TOKEN}}", token)
    script = script.replace("{{AGENT_VERSION}}", version)
    script = script.replace("{{MASTER_ALERT_API}}", f"{master_url_base}/api/v1/watchdog/alert")
    script = script.replace("{{MASTER_ALERT_URL}}", f"{master_url_base}/api/v1/watchdog/alert")
    script = script.replace("{{MASTER_HEARTBEAT}}", f"{master_url_base}/api/v1/agent/heartbeat")
    script = script.replace("{{MASTER_RESULT_API}}", f"{master_url_base}/api/v1/agent/command_result")
    script = script.replace("{{MASTER_RESULT}}", f"{master_url_base}/api/v1/agent/command_result")
    script = script.replace("{{MASTER_POLL}}", f"{master_url_base}/api/v1/agent/poll")
    return script


def _record_package(record_id, template_name):
    """(template_text, version, error) for a staged record's package.

    The package is rendered from the record's snapshot, never from
    the live template directory — a later template edit or rollback
    can never change what an in-flight upgrade downloads.
    """
    from app.core import db as _dbmod
    conn = _dbmod.get_safe_conn()
    try:
        row = conn.execute(
            "SELECT version, linux_sha256, windows_sha256 FROM agent_updates"
            " WHERE id=?", (record_id,)).fetchone()
    finally:
        try:
            conn.close()
        except Exception:
            pass
    if not row:
        return None, None, "No staged update with id %s." % record_id
    path = _os.path.join(_snapshot_dir(), str(record_id), template_name)
    if not _os.path.exists(path):
        return None, None, ("The staged package for update %s is "
                            "incomplete (missing %s). Refusing to serve "
                            "half a package." % (record_id, template_name))
    with open(path, "r") as f:
        return f.read(), row[0], None


def _serve_record_package(request, token, record_id, template_name):
    """Shared token-gated serving for a record-pinned installer."""
    _is_upg = True  # a record package is always an upgrade download
    _dl_ok, _dl_reason = installer_download_allowed(token, False, _is_upg)
    if not _dl_ok:
        return PlainTextResponse("ERROR: %s\n" % (_dl_reason or "Invalid or missing installer token."), status_code=403)
    template_text, version, err = _record_package(record_id, template_name)
    if err:
        return PlainTextResponse("ERROR: %s\n" % err, status_code=404)
    master_url_base = _get_master_url(request)
    install_id = uuid.uuid4().hex[:16]
    try:
        _db = get_db()
        _db.execute("INSERT INTO install_ids (install_id, created_at, token_used) VALUES (?, ?, ?)",
                    (install_id, _token_now_str(), token[:8]))
        _db.commit(); _db.close()
    except: pass
    script = _render_installer(template_text, master_url_base, token,
                               "", install_id, version)
    if template_name == "windows_agent.ps1":
        _validate_powershell_template(script, "windows_agent.ps1")
    return PlainTextResponse(script)


@router.get("/agent/{record_id}/install.sh", response_class=PlainTextResponse)
async def linux_record_installer(request: Request, record_id: int, token: str = ""):
    """The Linux installer for one staged record (version-pinned).

    Served from the record's snapshot with the record's version, so
    an agent updating to that version downloads exactly the code
    that was staged — never whatever the live templates have become
    since. Upgrade downloads are never refused on licence capacity
    (updates are a safety mechanism, Phase 3 decision).
    """
    return _serve_record_package(request, token, record_id, "linux_agent.sh")


@router.get("/agent/{record_id}/install.ps1", response_class=PlainTextResponse)
async def windows_record_installer(request: Request, record_id: int, token: str = ""):
    """The Windows installer for one staged record (version-pinned)."""
    return _serve_record_package(request, token, record_id, "windows_agent.ps1")
import secrets
import json
import re
import uuid

AGENT_VERSION = "1.1"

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
    # The shared fleet token stays valid only as the auto-migration
    # handshake for legacy nodes this master already knows (see
    # app/api/fleet_auth.py). It is never displayed, never returned
    # by any endpoint, and cannot enrol a new node: fresh installs
    # are one-time-code only and an unknown node's heartbeat with
    # the token is refused. Per-agent secrets are checked before
    # this list is ever consulted, and a migrated node refuses the
    # token outright.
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

def _valid_installer_token(token: str) -> bool:
    import hmac as _hm
    if not token:
        return False
    for _vt in get_valid_agent_tokens():
        if _hm.compare_digest(str(_vt), str(token)):
            return True
    return False


def installer_download_allowed(token: str, code_ok: bool, is_upgrade: bool):
    """Decide whether an installer download may proceed.

    A FRESH install is one-time-code only: the shared fleet token
    can never enrol a new node. An UPGRADE download (?upgrade=1, or
    a staged-record package) with a valid token is still allowed —
    already-enrolled nodes fetch agent updates this way, and updates
    are a safety mechanism. The token alone grants no agent access
    to a migrated node (its per-agent secret is required) and an
    unknown node's heartbeat with the token is refused.
    """
    if code_ok:
        return True, ""
    if not is_upgrade:
        return False, ("New nodes install with a one-time enrollment "
                       "code from the Add Node page.")
    if _valid_installer_token(token):
        return True, ""
    return False, ""

def _license_has_capacity():
    """Return (has_capacity, nodes_used, enrolment_limit, reason).

    Phase 3 (blueprint section 10.8): the operative cap is the licensed
    limit while the licence is active or in its 30-day grace period, and
    the free tier (5 nodes) otherwise. An installer download is a NEW
    enrolment, so it is refused at the cap — but an upgrade download
    (``?upgrade=1``) for an already-enrolled node is never refused; the
    callers check ``_is_upg`` for that. SD-028: a failure inside the
    licence check fails CLOSED for new installs (upgrades exempt).
    """
    try:
        from app.core.state import REALTIME_NODES as _INS_NODES
        from app.core.license import can_enroll_new_node as _ins_can
        from app.core.license import get_license_status as _ins_status
        used = len(_INS_NODES)
        allowed, reason = _ins_can(used)
        limit = _ins_status()["enrollment_limit"]
        return allowed, used, limit, reason
    except Exception:
        return False, 0, 0, ("Licence check unavailable. New node "
                             "enrollment is paused; existing nodes keep "
                             "being monitored.")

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
            _row = _db.execute("SELECT expires_at, used_at FROM enrollment_codes WHERE code=?", (__import__("hashlib").sha256(code.encode()).hexdigest(),)).fetchone()
            _db.close()
            if _row and not _row[1]:
                import datetime as _dt
                if _row[0] > _dt.datetime.now().isoformat():
                    _code_ok = True
        except Exception:
            pass
    _is_upg = request.query_params.get("upgrade", "") == "1"
    _dl_ok, _dl_reason = installer_download_allowed(token, _code_ok, _is_upg)
    if not _dl_ok:
        return PlainTextResponse("ERROR: %s\n" % (_dl_reason or "Invalid or missing installer token."), status_code=403)
    _cap_ok, _used_n, _max_n, _cap_reason = _license_has_capacity()
    if not _cap_ok and not _is_upg:
        return PlainTextResponse(f"ERROR: {_cap_reason} ({_used_n}/{_max_n} nodes enrolled). Existing nodes keep being monitored.\n", status_code=403)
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
    script = _render_installer(_lin_tpl, master_url_base, token, code,
                               install_id, AGENT_VERSION)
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
            _row = _db.execute("SELECT expires_at, used_at FROM enrollment_codes WHERE code=?", (__import__("hashlib").sha256(code.encode()).hexdigest(),)).fetchone()
            _db.close()
            if _row and not _row[1]:
                import datetime as _dt
                if _row[0] > _dt.datetime.now().isoformat():
                    _code_ok = True
        except Exception:
            pass
    _is_upg = request.query_params.get("upgrade", "") == "1"
    _dl_ok, _dl_reason = installer_download_allowed(token, _code_ok, _is_upg)
    if not _dl_ok:
        return PlainTextResponse("ERROR: %s" % (_dl_reason or "Invalid or missing installer token."), status_code=403)
    _cap_ok, _used_n, _max_n, _cap_reason = _license_has_capacity()
    if not _cap_ok and not _is_upg:
        return PlainTextResponse(f"ERROR: {_cap_reason} ({_used_n}/{_max_n} nodes enrolled). Existing nodes keep being monitored.", status_code=403)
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
    script = _render_installer(_win_tpl, master_url_base, token, code,
                               install_id, AGENT_VERSION)
    return script
