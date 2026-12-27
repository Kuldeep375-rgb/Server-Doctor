"""Security administration (Security Round, 2026-11-18).

- GET /security/status — the honest security posture: MFA state for
  the caller, IP allowlist state (configured or plainly "not
  configured"), idle timeout, encryption key status, sealed vs
  unsealed command counts, nodes with a sealing public key.
- IP allowlist get/set (admin). Saving a first allowlist creates the
  one-time bypass token (returned once); clearing it rotates the
  token away. Localhost is always allowed; see main.py middleware.
- Idle timeout get/set (admin, 5–120 minutes, default 30).
- Master-key rotation (admin): re-encrypts every stored secret,
  then swaps the key file.
"""
import ipaddress
import os
import secrets as _secrets

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from app.core.auth import get_current_user, require_admin
from app.core.db import (
    get_security_settings, save_security_settings,
    get_ip_allowlist, get_idle_timeout_minutes,
)

router = APIRouter(prefix="/api/v1/security", tags=["Security"])

_BYPASS_FILE_NAME = "allowlist_bypass"
_DISABLE_FILE_NAME = "allowlist.disable"


def _data_dir() -> str:
    try:
        from app.core.db import DB_PATH
        return os.path.dirname(os.path.abspath(DB_PATH)) or "."
    except Exception:
        return "."


def bypass_token_path() -> str:
    return os.path.join(_data_dir(), _BYPASS_FILE_NAME)


def disable_file_path() -> str:
    return os.path.join(_data_dir(), _DISABLE_FILE_NAME)


def allowlist_disabled_by_file() -> bool:
    return os.path.exists(disable_file_path())


def get_bypass_token():
    try:
        with open(bypass_token_path(), "r", encoding="utf-8") as handle:
            token = handle.read().strip()
        return token or None
    except Exception:
        return None


def create_bypass_token() -> str:
    token = _secrets.token_urlsafe(32)
    path = bypass_token_path()
    try:
        directory = os.path.dirname(os.path.abspath(path))
        if directory:
            os.makedirs(directory, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, token.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(path, 0o600)
    except Exception:
        pass
    return token


def delete_bypass_token():
    try:
        os.remove(bypass_token_path())
    except Exception:
        pass


def validate_allowlist(entries) -> list:
    """Validate CIDRs / single IPs. Returns the normalised list or
    raises 400 naming the bad entry — a bad allowlist must never be
    stored and then enforced."""
    clean = []
    for entry in entries or []:
        text = str(entry or "").strip()
        if not text:
            continue
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail="Invalid IP address or CIDR range: %s" % text)
        clean.append(str(network))
    return clean


def ip_allowed(ip: str, allowlist: list) -> bool:
    """Localhost is always allowed (console escape hatch). An empty
    allowlist means 'not configured' — no enforcement at all."""
    if not allowlist:
        return True
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.is_loopback:
        return True
    for entry in allowlist:
        try:
            if addr in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


class AllowlistPayload(BaseModel):
    allowlist: list = []


class IdleTimeoutPayload(BaseModel):
    idle_timeout_minutes: int


@router.get("/status")
async def security_status(current_user: dict = Depends(get_current_user)):
    from app.core import mfa as _mfa
    from app.core.secrets import get_master_key_info
    from app.core.sealing import sealed_command_stats, list_sealed_nodes
    allowlist = get_ip_allowlist()
    return {
        "mfa": {**_mfa.get_mfa_status(current_user["id"]),
                "required": _mfa.is_mfa_required(current_user["id"])},
        "ip_allowlist": {
            "configured": bool(allowlist),
            "entries": allowlist,
            "state": "configured" if allowlist else "not_configured",
            "message": ("IP allowlist is enforced for the admin panel."
                        if allowlist else
                        "IP allowlist not configured. The admin panel is reachable from any address on the network."),
            "localhost_always_allowed": True,
            "bypass_token_exists": get_bypass_token() is not None,
            "disabled_by_console_file": allowlist_disabled_by_file(),
        },
        "idle_timeout_minutes": get_idle_timeout_minutes(),
        "encryption": get_master_key_info(),
        "sealed_commands_last_24h": sealed_command_stats(),
        "nodes_with_sealing_key": list_sealed_nodes(),
    }


@router.get("/allowlist")
async def get_allowlist(admin: dict = Depends(require_admin)):
    allowlist = get_ip_allowlist()
    return {
        "allowlist": allowlist,
        "configured": bool(allowlist),
        "state": "configured" if allowlist else "not_configured",
        "bypass_token_exists": get_bypass_token() is not None,
        "disabled_by_console_file": allowlist_disabled_by_file(),
        "note": "Localhost is always allowed. If you lock yourself out, sign in from the master machine itself, use the one-time bypass token, or create the allowlist.disable file in the data directory.",
    }


@router.post("/allowlist")
async def set_allowlist(payload: AllowlistPayload, admin: dict = Depends(require_admin)):
    entries = validate_allowlist(payload.allowlist)
    cfg = get_security_settings()
    previously_configured = bool(get_ip_allowlist())
    cfg["ip_allowlist"] = entries
    if not save_security_settings(cfg):
        raise HTTPException(status_code=500, detail="Failed to save the IP allowlist")
    response = {
        "status": "success",
        "allowlist": entries,
        "configured": bool(entries),
        "message": ("IP allowlist saved. Panel and API requests from outside these ranges will receive a 403."
                    if entries else
                    "IP allowlist cleared. The admin panel is reachable from any address on the network."),
    }
    if entries and not previously_configured:
        # First enablement: create the one-time bypass token and show
        # it exactly once. It is the escape hatch if the allowlist
        # turns out to be wrong.
        token = create_bypass_token()
        response["bypass_token"] = token
        response["bypass_token_note"] = (
            "Save this one-time bypass token now — it is shown only once. "
            "Send it as the X-Allowlist-Bypass header to reach the panel "
            "from outside the allowlist, for example to clear a wrong "
            "allowlist. Clearing the allowlist deletes this token. "
            "Localhost on the master machine is always allowed without it.")
    if not entries:
        delete_bypass_token()
    return response


@router.post("/idle-timeout")
async def set_idle_timeout(payload: IdleTimeoutPayload, admin: dict = Depends(require_admin)):
    minutes = int(payload.idle_timeout_minutes or 0)
    if minutes < 5 or minutes > 120:
        raise HTTPException(
            status_code=400,
            detail="Idle timeout must be between 5 and 120 minutes.")
    cfg = get_security_settings()
    cfg["idle_timeout_minutes"] = minutes
    if not save_security_settings(cfg):
        raise HTTPException(status_code=500, detail="Failed to save the idle timeout")
    return {"status": "success", "idle_timeout_minutes": minutes,
            "message": "Idle session timeout set to %d minutes." % minutes}


@router.post("/rotate-master-key")
async def rotate_master_key(admin: dict = Depends(require_admin)):
    """Rotate the secrets-at-rest master key: every stored secret is
    re-encrypted with the new key before the key file is swapped, so
    a failure leaves the old key working. If the key comes from the
    environment, the response says so — the env value must be updated
    or the old key wins again on restart."""
    from app.core.secrets import rotate_master_key as _rotate
    try:
        counts = _rotate()
    except Exception as exc:
        raise HTTPException(status_code=500, detail="Master key rotation failed: %s" % exc)
    return {"status": "success", "re_encrypted": counts,
            "message": "Master encryption key rotated. %d settings secrets, %d licence keys, %d AMI secrets and %d MFA secrets were re-encrypted."
                       % (counts.get("settings", 0), counts.get("licence", 0),
                          counts.get("ami", 0), counts.get("mfa", 0))}
