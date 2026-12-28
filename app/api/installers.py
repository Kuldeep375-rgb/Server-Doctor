from fastapi import APIRouter, Request, Depends
from fastapi.responses import PlainTextResponse
from app.api.settings import get_db
from app.core.auth import require_permission
import os as _os
import asyncio
import datetime
from contextlib import closing
from app.api.enrollment import _code_hash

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


def _upgrade_authorized(request, token):
    """Only legacy clients without agent headers may use the fleet token."""
    node = request.headers.get("X-Node-Id")
    secret = request.headers.get("X-Agent-Secret")
    if node is None and secret is None:
        return installer_download_allowed(token, False, True)[0]
    if not node or not secret or token:
        return False
    from app.core.agent_auth import authenticate_agent_sync
    ok, method, _ = authenticate_agent_sync(node, secret, "")
    return ok and method == "secret"


def _serve_record_package(request, token, record_id, template_name):
    if not _upgrade_authorized(request, token):
        return PlainTextResponse("Invalid update credentials.", status_code=403)
    template_text, version, err = _record_package(record_id, template_name)
    if err:
        return PlainTextResponse("ERROR: %s\n" % err, status_code=404)
    master_url_base = _get_master_url(request)
    install_id = uuid.uuid4().hex[:16]
    try:
        _db = get_db()
        _db.execute("INSERT INTO install_ids (install_id, created_at, token_used) VALUES (?, ?, ?)",
                    (install_id, _token_now_str(), ""))
        _db.commit(); _db.close()
    except: pass
    script = _render_installer(template_text, master_url_base, token,
                               "", install_id, version)
    if template_name == "windows_agent.ps1":
        _validate_powershell_template(script, "windows_agent.ps1")
    return PlainTextResponse(script, headers={"Cache-Control": "no-store"})


@router.get("/agent/{record_id}/install.sh", response_class=PlainTextResponse)
async def linux_record_installer(request: Request, record_id: int, token: str = ""):
    """The Linux installer for one staged record (version-pinned).

    Served from the record's snapshot with the record's version, so
    an agent updating to that version downloads exactly the code
    that was staged — never whatever the live templates have become
    since. Upgrade downloads are never refused on licence capacity
    (updates are a safety mechanism, Phase 3 decision).
    """
    return await asyncio.to_thread(_serve_record_package, request, token, record_id, "linux_agent.sh")


@router.get("/agent/{record_id}/install.ps1", response_class=PlainTextResponse)
async def windows_record_installer(request: Request, record_id: int, token: str = ""):
    """The Windows installer for one staged record (version-pinned)."""
    return await asyncio.to_thread(_serve_record_package, request, token, record_id, "windows_agent.ps1")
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

def _live_installer(request, token, template_name):
    # A download is repeatable. Only registration consumes a pairing code.
    code = request.headers.get("X-Enrollment-Code", "")
    if "code" in request.query_params:
        return PlainTextResponse("Use the pairing code prompt.", status_code=403)
    upgrade = not code and request.query_params.get("upgrade") == "1"
    if code:
        token = ""
        with closing(get_db()) as db:
            row = db.execute(
                "SELECT 1 FROM enrollment_codes WHERE code=? AND used_at IS NULL AND expires_at>?",
                (_code_hash(code), datetime.datetime.now().isoformat())).fetchone()
        if not row:
            return PlainTextResponse("Invalid or expired pairing code.", status_code=403)
    elif not upgrade or not _upgrade_authorized(request, token):
        return PlainTextResponse("Invalid or missing installer credentials.", status_code=403)
    if not upgrade:
        allowed, used, limit, reason = _license_has_capacity()
        if not allowed:
            return PlainTextResponse(f"{reason} ({used}/{limit} nodes enrolled).", status_code=403)

    template = _load_template(template_name)
    if template_name == "windows_agent.ps1":
        _validate_powershell_template(template, template_name)
    install_id = uuid.uuid4().hex
    with closing(get_db()) as db:
        db.execute("INSERT INTO install_ids (install_id, created_at, token_used) VALUES (?, ?, ?)",
                   (install_id, _token_now_str(), _code_hash(code) if code else ""))
        db.commit()
    script = _render_installer(template, _get_master_url(request), token, code, install_id, AGENT_VERSION)
    return PlainTextResponse(script, headers={"Cache-Control": "no-store"})


@router.get("/install.sh", response_class=PlainTextResponse)
async def linux_installer(request: Request, token: str = ""):
    return await asyncio.to_thread(_live_installer, request, token, "linux_agent.sh")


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
        with closing(_db):
            _row = _db.execute(
                "SELECT CASE WHEN c.first_seen IS NULL AND i.status='active' "
                "THEN 'pending' ELSE i.status END FROM installs i "
                "LEFT JOIN confirmed_installs c ON c.install_id=i.install_id AND c.node_id=i.node_id "
                "WHERE i.install_id=?", (install_id,)).fetchone()
        if _row and _row[0] == "active":
            return {"verified": True, "status": "active"}
        if _row:
            return JSONResponse({"verified": False, "status": _row[0]}, status_code=202)
        return JSONResponse({"verified": False, "status": "pending"}, status_code=404)
    except Exception:
        return JSONResponse({"verified": False, "error": "Verification unavailable"}, status_code=503)


@router.get("/install.ps1", response_class=PlainTextResponse)
async def windows_installer(request: Request, token: str = ""):
    return await asyncio.to_thread(_live_installer, request, token, "windows_agent.ps1")
