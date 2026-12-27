import datetime
import os
import requests
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from app.api import dashboard, dashboard_combined, receiver, installers, nodes, settings, watchdog, analytics, remediation, terminal, audit, auth, users, enrollment, alerts as alerts_router, ssl as ssl_router, maintenance, backup, updates, reports as reports_router, telephony as telephony_router, backup_monitor as backup_monitor_router, backup_l2 as backup_l2_router, security as security_router, phase7 as phase7_router, network as network_router, push as push_router
from app.core.db import init_db, get_license_data, save_license_data
from app.core import license as license_core
from app.core import activation as activation_core
from app.core import hardware as hardware_core
from pydantic import BaseModel
from contextlib import asynccontextmanager

init_db()

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Security Round (2026-11-18): fail closed at boot when the
    # database holds encrypted secrets but the master key is missing
    # or wrong. A fresh install (no encrypted values) simply creates
    # the key file and continues.
    from app.core.secrets import verify_master_key_or_fail_closed
    verify_master_key_or_fail_closed()
    from app.api.receiver import load_node_state, ensure_flush_worker, flush_node_state_once
    from app.api.ssl import ensure_ssl_worker
    from app.api.backup import ensure_backup_scheduler
    from app.api.network import ensure_network_workers
    # Package 05: network workers start only after startup
    # migrations (sd05.migrate in startup_check.run_migrations),
    # alongside the other workers below -- never before.
    from app.api.telephony import ensure_telephony_workers
    # SD-004: explicit startup verification. Migrations run automatically
    # (fresh install included); schema/integrity failure keeps the
    # dashboard at 503; incomplete restore is visible as degraded,
    # never a false empty fleet.
    from app.core import sd_next as _sd_next
    from app.core import startup_check as _startup_check
    async def _load_and_verify():
        import asyncio as _aio
        def _migrate():
            from contextlib import closing
            from app.core.db import get_safe_conn
            with closing(get_safe_conn()) as _c:
                _startup_check.run_migrations(_c)
        await _aio.to_thread(_migrate)
        await load_node_state()
        def _verify():
            from contextlib import closing
            from app.core.db import get_safe_conn
            from app.core.state import REALTIME_NODES
            with closing(get_safe_conn()) as _c:
                return _startup_check.verify(_c, REALTIME_NODES)
        report = await _aio.to_thread(_verify)
        _sd_next.startup.detail = report
        if not report.get('ok'):
            raise RuntimeError('Startup verification failed: %s' % report.get('degraded'))
        if report.get('degraded'):
            print('[startup] DEGRADED: %s' % '; '.join(report['degraded']))
    async def _verify_ok():
        return True
    await _sd_next.startup.restore(_load_and_verify, _verify_ok)
    
    ensure_flush_worker()
    ensure_ssl_worker()
    from app.core.check_producers import ensure_check_workers
    ensure_check_workers()
    ensure_network_workers()
    ensure_backup_scheduler()
    ensure_telephony_workers()
    # Workstream B (2026-11-18): background licence re-verify (boot +
    # once daily). Best effort, daemon thread — it never blocks or
    # delays boot, and a failure here never stops the server starting.
    try:
        activation_core.start_activation_monitor()
    except Exception:
        pass
    # Offline expiry (2026-11-21, owner order): daily 12:00-local
    # check that expires a Rental activation past its valid_upto
    # without contacting the License Manager. Same best-effort
    # daemon-thread style as the re-verify monitor above.
    try:
        activation_core.start_expiry_monitor()
    except Exception:
        pass
    yield
    await flush_node_state_once()

app = FastAPI(title="Server Doctor - Core Engine", lifespan=lifespan)

def _cors_config():
    """Resolve the CORS policy (Phase 2).

    Precedence:
    1. SERVER_DOCTOR_CORS_ORIGINS — comma-separated exact frontend
       origin(s), e.g. "http://192.168.1.10:8081,http://localhost:8081".
       This is the strict production setting; use it.
    2. SERVER_DOCTOR_CORS_ALLOW_ALL=1 — explicit development mode only.
       Allows every origin ("*") and logs a loud warning. Never use in
       production.
    3. Default (no env set): only localhost and private-network
       (RFC 1918) origins, any port. Server Doctor is a LAN product —
       the dashboard, the agents and the licence server all live on the
       local network — so a LAN-scoped default keeps the real deployment
       working without opening the API to any public website. Set
       SERVER_DOCTOR_CORS_ORIGINS for a strict exact-origin allowlist.

    The policy is logged at startup so the effective setting is always
    visible in the backend log. Credentials are never used (Bearer
    tokens ride in the Authorization header), so allow_credentials stays
    False in all modes.
    """
    explicit = os.getenv("SERVER_DOCTOR_CORS_ORIGINS", "").strip()
    if explicit:
        origins = [o.strip() for o in explicit.split(",") if o.strip()]
        print(f"CORS allowlist (SERVER_DOCTOR_CORS_ORIGINS): {origins}")
        return {"allow_origins": origins, "allow_origin_regex": None}
    if os.getenv("SERVER_DOCTOR_CORS_ALLOW_ALL") == "1":
        print("WARNING: CORS allow-all is enabled (SERVER_DOCTOR_CORS_ALLOW_ALL=1). "
              "Development only — never use in production.")
        return {"allow_origins": ["*"], "allow_origin_regex": None}
    print("CORS: SERVER_DOCTOR_CORS_ORIGINS is not set; allowing localhost and "
          "private-network (RFC 1918) origins only. Set SERVER_DOCTOR_CORS_ORIGINS "
          "to the exact frontend origin(s) for a strict allowlist.")
    private_origin_regex = (
        r"^https?://(localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|"
        r"172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|"
        r"192\.168\.\d+\.\d+)(:\d+)?$"
    )
    return {"allow_origins": [], "allow_origin_regex": private_origin_regex}

# --- IP allowlist middleware (Security Round, 2026-11-18) ------------
# Enforces the admin-configured CIDR allowlist for panel/API traffic.
# CORS is an origin policy, not a network policy — this is the
# network policy. Agent traffic is exempt by path (agents are not
# panel users; allowlisting them would break the fleet), as are
# /api/health and CORS preflight. Localhost is always allowed, the
# one-time bypass token (X-Allowlist-Bypass) is accepted, and the
# console disable-file turns enforcement off — the three escape
# hatches, so a bad allowlist can never brick the install. When no
# allowlist is configured, nothing is enforced and the Security page
# says so plainly.
class _IPAllowlistMiddleware(BaseHTTPMiddleware):
    _EXEMPT_PATHS = (
        "/api/health",
        "/api/v1/heartbeat",
        "/api/v1/enroll",
        "/api/v1/command_result",
        "/api/v1/watchdog/alert",
    )

    async def dispatch(self, request, call_next):
        if request.method == "OPTIONS":
            return await call_next(request)
        path = request.url.path
        if not path.startswith("/api/v1/"):
            return await call_next(request)
        if any(path == p or path.startswith(p + "/")
               for p in self._EXEMPT_PATHS):
            return await call_next(request)
        # Only the allowlist decision is guarded: a failure to read
        # the setting fails closed with a 403. call_next() itself is
        # outside the try, so a downstream error is never rewritten
        # into a 403 by this middleware.
        allowed = True
        try:
            from app.api.security import (
                allowlist_disabled_by_file, get_bypass_token, ip_allowed,
            )
            from app.core.db import get_ip_allowlist
            if allowlist_disabled_by_file():
                allowed = True
            else:
                allowlist = get_ip_allowlist()
                if not allowlist:
                    allowed = True
                else:
                    bypass = request.headers.get("x-allowlist-bypass")
                    stored_bypass = get_bypass_token()
                    if bypass and stored_bypass and bypass == stored_bypass:
                        allowed = True
                    else:
                        fwd = request.headers.get("x-forwarded-for")
                        if fwd:
                            ip = fwd.split(",")[0].strip() or "unknown"
                        elif request.client:
                            ip = request.client.host or "unknown"
                        else:
                            ip = "unknown"
                        allowed = ip_allowed(ip, allowlist)
        except Exception:
            allowed = False
        if not allowed:
            return JSONResponse(
                status_code=403,
                content={"status": "error",
                         "message": "Access denied: this address is not on the IP allowlist for the admin panel."},
            )
        return await call_next(request)


app.add_middleware(_IPAllowlistMiddleware)


# --- Licence activation hard gate (Workstream B, 2026-11-18) --------
# Owner order: without a valid activation, the product does not serve
# the panel at all — this replaces the old free-tier first-run
# behaviour. Every /api/* route returns 403 LICENSE_NOT_ACTIVATED
# except the explicit allowlist below. The gate reads the activation
# state from license_vault on each request (cheap SQLite read) and
# never makes a network call, so it cannot hang a request on the
# License Manager. A database read failure fails closed with the same
# 403 rather than silently opening the product.
#
# Allowlist rationale:
# * /api/health — liveness probe, always open.
# * /api/v1/license/* — status, activate, unlock (legacy signed-key
#   activation) and sync: the operator must be able to see the state
#   and activate without already being activated.
# * Agent ingestion (/api/v1/agent/heartbeat, /api/v1/agent/
#   command_result, /api/v1/agent/*, /api/v1/enroll and
#   /api/v1/enroll/public-key, /api/v1/watchdog/alert,
#   /api/v1/heartbeat) — agents are not panel users; blocking their
#   heartbeats would kill monitoring of nodes that are already
#   enrolled. Panel-driven provisioning (/api/v1/enrollment/*) stays
#   gated because it goes through the panel APIs, not these paths.
# * CORS preflight (OPTIONS) — otherwise the browser cannot even ask.
# * Non-/api paths pass through (the frontend is served separately).
class _LicenseGateMiddleware(BaseHTTPMiddleware):
    _EXEMPT_EXACT = (
        "/api/health",
        "/api/v1/enroll",
        "/api/v1/enroll/public-key",
        "/api/v1/watchdog/alert",
        "/api/v1/heartbeat",
    )
    _EXEMPT_PREFIXES = (
        "/api/v1/license/",
        "/api/v1/agent/",
    )

    async def dispatch(self, request, call_next):
        if request.method == "OPTIONS":
            return await call_next(request)
        path = request.url.path
        if not path.startswith("/api/"):
            return await call_next(request)
        if path in self._EXEMPT_EXACT:
            return await call_next(request)
        if any(path.startswith(p) for p in self._EXEMPT_PREFIXES):
            return await call_next(request)
        if path == "/api/v1/auth/login" and request.method == "POST":
            # Owner spec 2026-12-20: every login attempt, when
            # online, pings the License Manager first — Inactive in
            # LM blocks this login (any user, incl. admin), and
            # re-activation unlocks at the next login. Offline the
            # ping fails harmlessly and the stored signed lock in
            # the DB still blocks. Unreachable never unlocks.
            try:
                from starlette.concurrency import run_in_threadpool
                await run_in_threadpool(
                    activation_core.reverify_once, force=True)
            except Exception as exc:
                print("Login licence ping failed: %s" % exc, flush=True)
        try:
            state = activation_core.activation_state()
            activated = bool(state.get("activated"))
        except Exception as exc:
            print("Licence gate check failed: %s" % exc, flush=True)
            activated = False
            state = {"reason": "not_activated", "status": "UNLICENSED"}
        if not activated:
            # Owner clarification 2026-12-20: a session already
            # logged in when the licence is made Inactive/expired
            # keeps running until it expires naturally; only the
            # NEXT login is blocked (with the message below, on the
            # login page — never a redirect to /register). So a
            # request carrying a still-valid session token passes;
            # login itself carries no token and is blocked.
            if state.get("reason") in ("revoked", "expired", "grace_exhausted"):
                _auth = request.headers.get("authorization") or ""
                if _auth.lower().startswith("bearer "):
                    try:
                        from app.core.auth import (
                            decode_access_token, is_token_revoked)
                        _payload = decode_access_token(_auth[7:].strip())
                        if not (_payload.get("jti")
                                and is_token_revoked(_payload["jti"])):
                            return await call_next(request)
                    except Exception:
                        pass
            # Offline expiry (2026-11-21, owner order): an expired or
            # revoked/inactive licence says so in plain words instead
            # of the generic not-activated message — the Login page
            # surfaces this verbatim. Never-activated stays generic.
            if state.get("reason") == "tampered":
                return JSONResponse(
                    status_code=403,
                    content={"status": "error",
                             "code": "LICENSE_LOCKED",
                             "message": "Licence could not be verified. "
                                        "Please contact Deep Softwares."},
                )
            if state.get("reason") == "revoked":
                return JSONResponse(
                    status_code=403,
                    content={"status": "error",
                             "code": "LICENSE_INACTIVE",
                             "message": "Licence inactive. Please "
                                        "contact Deep Softwares."},
                )
            if state.get("reason") == "grace_exhausted":
                return JSONResponse(
                    status_code=403,
                    content={"status": "error",
                             "code": "LICENSE_CHECKIN_REQUIRED",
                             "message": "Licence verification due. "
                                        "Connect to the internet and "
                                        "sign in again."},
                )
            if state.get("reason") == "expired" or \
                    str(state.get("status") or "").upper() == "EXPIRED":
                return JSONResponse(
                    status_code=403,
                    content={"status": "error",
                             "code": "LICENSE_EXPIRED",
                             "message": "Licence expired. Please "
                                        "renew to continue."},
                )
            return JSONResponse(
                status_code=403,
                content={"status": "error",
                         "code": "LICENSE_NOT_ACTIVATED",
                         "message": "This server is not activated. Open the "
                                    "licence activation page and activate it "
                                    "with the License Manager before signing in."},
            )
        return await call_next(request)


app.add_middleware(_LicenseGateMiddleware)

# CORS must be the OUTERMOST middleware (added last): the licence
# gate and IP allowlist return 403s of their own, and if those
# responses carry no Access-Control-Allow-Origin the browser blocks
# the page from reading them — the login page then wrongly shows
# "Server unreachable" instead of the licence message (live bug
# 2026-12-20). Outermost CORS stamps every response, gate 403s too.
_cors = _cors_config()
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors["allow_origins"],
    allow_origin_regex=_cors["allow_origin_regex"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"]
)

# License Manager ("Mothership") URL — SINGLE SOURCE OF TRUTH lives in
# app/core/activation.py (DEFAULT_MANAGER_URL + get_manager_url(),
# WS1 2026-12-19). This module deliberately has NO copy of the address
# and no import-time snapshot of the SERVER_DOCTOR_MOTHERSHIP env var:
# every Manager call below resolves the URL at request time through
# activation_core.get_manager_url(...), the same resolver activation
# and the background re-verify use, so the paths can never drift
# apart. activation_core is already imported at the top of this file
# and activation.py does not import app.main, so there is no circular
# import. Go-live flip: one line in activation.py (see the comment
# there) — nothing to change here.

# Phase 3 (licence honesty, blueprint section 10.8) — the old
# license_interceptor middleware is GONE, deliberately. It returned 403
# LICENSE_LOCKED for every page and API call when the licence was not
# ACTIVE, so an expired licence locked the owner out of their own
# dashboard — the Dynatrace-style lockout the blueprint explicitly
# forbids. Workstream B (2026-11-19) replaced that blanket lockout with
# an activation gate: the product does not proceed until it is
# activated (Register page -> License Manager verify), with a 30-day
# offline grace from the last successful verify. The gate lives in
# app/core/activation.py (_LicenseGateMiddleware); the licence server
# ("Mothership") below is the activation/sync path, and a signed
# licence key still activates fully offline.

def _request_is_authenticated(request) -> bool:
    """True only for a valid, non-revoked session token."""
    try:
        _auth = request.headers.get("authorization") or ""
        if not _auth.lower().startswith("bearer "):
            return False
        from app.core.auth import decode_access_token, is_token_revoked
        _payload = decode_access_token(_auth[7:].strip())
        if _payload.get("jti") and is_token_revoked(_payload["jti"]):
            return False
        return True
    except Exception:
        return False


@app.get("/api/v1/license/status")
async def check_license_status(request: Request):
    """Honest licence status (Phase 3, extended Workstream B).

    Computed locally from the stored key — this endpoint never calls the
    licence server, so it works offline and can never flip the product
    into a locked state. Owner order 2026-12-20: the FULL software key
    is returned ONLY to a signed-in session (the Licence page sends its
    token); an unauthenticated caller — the login/register pages need
    the gate fields — gets the masked key and no pending key, so the
    key cannot be harvested from the LAN without signing in.
    ``hw_key`` is the CURRENT machine fingerprint, not the stored one,
    so the Register page shows the hardware key the machine has now.
    """
    hw_key = hardware_core.get_current_hardware_key() \
        or hardware_core.get_hardware_key()
    lic_data = get_license_data()
    status = license_core.get_license_status(lic_data=lic_data)
    status["hw_key"] = hw_key
    status["hardware_key"] = hw_key
    try:
        status["hardware_key_changed"] = hardware_core.hardware_key_changed()
    except Exception:
        status["hardware_key_changed"] = False
    status["last_validated_at"] = (lic_data or {}).get("last_validated_at") or ""
    status["last_verified_at"] = status["last_validated_at"]
    state = activation_core.activation_state(lic_data=lic_data)
    # Single source of truth (2026-12-20 live bug): badge, Status tile,
    # register and login banner must never disagree. The gate state
    # (signed record wins) overrides the computed display status.
    _reason_status = {"revoked": "REVOKED", "expired": "EXPIRED",
                      "tampered": "LOCKED", "not_activated": "UNLICENSED",
                      "invalid_key": "LOCKED"}
    if state["reason"] in _reason_status:
        status["status"] = _reason_status[state["reason"]]
        status["stored_status"] = status["status"]
    status["activated"] = state["activated"]
    status["activation_reason"] = state["reason"]
    status["software_mode"] = (lic_data or {}).get("software_mode") or ""
    status["grace_days_left"] = state["grace_days_left"]
    status["lease_days_left"] = state.get("lease_days_left")
    status["lease_warning"] = bool(state.get("lease_warning"))
    status["lease_days"] = state.get("lease_days")
    status["manager_reachable"] = state["manager_reachable"]
    status["manager_url"] = activation_core.get_manager_url(lic_data)
    status["plan_tier"] = (lic_data or {}).get("plan_tier") or ""
    status["last_reverify_at"] = (lic_data or {}).get("last_reverify_at") or ""
    raw_key = (lic_data or {}).get("lic_key") or ""
    status["software_key_masked"] = activation_core.mask_short_key(raw_key) \
        if activation_core.is_short_key_format(raw_key) else status.get("key_masked", "")
    # Owner order 2026-12-20: full key only behind login; masked
    # otherwise (see docstring).
    _authed = _request_is_authenticated(request)
    status["software_key"] = raw_key if _authed else status["software_key_masked"]
    status["software"] = "Server Doctor"
    status["no_of_licenses"] = status.get("node_limit")
    status["installation_date"] = (lic_data or {}).get("reg_date") or ""
    status["valid_upto"] = (lic_data or {}).get("expiry") or ""
    # Register redesign (2026-11-25, WS2): Type stored with the
    # activation, plus the offline-saved pending registration (if
    # any). The pending software key follows the same rule as above:
    # full only behind login, empty otherwise (never prefill a mask).
    status["registration_type"] = (lic_data or {}).get("registration_type") or ""
    try:
        from app.core.db import get_pending_registration
        _pending = get_pending_registration()
    except Exception:
        _pending = None
    status["pending_registration"] = bool(_pending)
    if _pending:
        status["pending_company"] = _pending.get("company") or ""
        status["pending_registration_type"] = _pending.get("registration_type") or ""
        status["pending_hardware_key"] = _pending.get("hardware_key") or ""
        status["pending_software_key"] = \
            (_pending.get("software_key") or "") if _authed else ""
        status["pending_software_mode"] = _pending.get("software_mode") or ""
        status["pending_manager_url"] = _pending.get("manager_url") or ""
        status["pending_saved_at"] = _pending.get("saved_at") or ""
        status["pending_last_checked_at"] = _pending.get("last_checked_at") or ""
    else:
        status["pending_company"] = ""
        status["pending_registration_type"] = ""
        status["pending_hardware_key"] = ""
        status["pending_software_key"] = ""
        status["pending_software_mode"] = ""
        status["pending_manager_url"] = ""
        status["pending_saved_at"] = ""
        status["pending_last_checked_at"] = ""
    try:
        license_core.record_usage_warning(status)
    except Exception:
        pass
    if not _authed:
        # Unauthenticated whitelist (2026-12-20 audit): the public
        # register/login pages need only the gate state and the
        # hardware key (required for licence binding). Client name,
        # dates, node counts, manager URL and key material stay
        # behind login.
        _public = ("status", "stored_status", "activated",
                   "activation_reason", "hw_key", "hardware_key",
                   "hardware_key_changed", "software_mode",
                   "pending_registration", "grace_days_left",
                   "lease_days_left", "lease_warning", "software")
        return {k: status.get(k) for k in _public}
    return status

class LicenseUnlockPayload(BaseModel):
    client_name: str
    license_key: str

@app.post("/api/v1/license/unlock")
async def unlock_software(payload: LicenseUnlockPayload):
    """Activate a licence key (Phase 3).

    Signed keys (SD1....) are verified LOCALLY against the embedded
    vendor public key — no network is needed, and activation works fully
    offline. A signed key whose signature is invalid is refused with an
    honest 400 and nothing is saved.

    Legacy short portal keys are verified against the licence server
    (Mothership). If that server cannot be reached, activation fails
    honestly with a 503 — it never reports a fake success and never
    changes the stored licence. Monitoring is not affected either way.

    An expired signed key is still accepted and stored: the status
    endpoint then reports EXPIRED with its 30-day grace period, and
    monitoring keeps working.
    """
    hw_key = hardware_core.get_current_hardware_key() \
        or hardware_core.get_hardware_key()
    key = (payload.license_key or "").strip()
    if not key:
        return JSONResponse(status_code=400, content={
            "status": "error",
            "message": "Enter a licence key."})

    # 1. Signed key — offline verification, no network involved.
    if license_core.is_signed_key_format(key):
        verified, error = license_core.verify_signed_key(key)
        if error is not None:
            return JSONResponse(status_code=400, content={
                "status": "error", "message": error})
        company = str(verified.get("company") or payload.client_name.strip())
        save_license_data(
            hw_key=hw_key,
            lic_key=key,
            company=company,
            reg_date=str(verified.get("issued") or "-"),
            expiry=str(verified.get("expires") or "-"),
            max_nodes=str(verified["max_nodes"]),
            status="ACTIVE",
            tier=str(verified.get("tier") or "standard"),
            key_source="signed_key",
            signature_valid=1,
        )
        live = license_core.get_license_status()
        if live["status"] == "EXPIRED":
            return {"status": "success",
                    "license_status": "EXPIRED",
                    "message": "Licence key is genuine but expired on %s. "
                               "Monitoring continues for your existing nodes; "
                               "new nodes are limited to the free tier of %d "
                               "nodes until the licence is renewed."
                               % (live["expiry_date"], license_core.FREE_NODE_LIMIT)}
        if live["status"] == "GRACE":
            return {"status": "success",
                    "license_status": "GRACE",
                    "message": "Licence key accepted. It expired on %s and "
                               "you are inside the %d-day grace period, so "
                               "nothing is restricted. Monitoring keeps "
                               "working." % (live["expiry_date"],
                                            license_core.GRACE_DAYS)}
        return {"status": "success",
                "license_status": "ACTIVE",
                "message": "Licence key verified offline and saved: %d nodes, "
                           "valid until %s."
                           % (verified["max_nodes"], verified["expires"])}

    # 2. Legacy portal key — online activation via the licence server.
    # Same single-source resolver as activation/re-verify (WS1).
    manager_url = activation_core.get_manager_url()
    verify_endpoint = f"{manager_url}/api/verify"
    # WS2 (2026-12-19): signed verify responses — send a fresh nonce
    # and believe nothing until the Manager signature + nonce echo
    # verify. An unverifiable answer is "unreachable" (503, nothing
    # changed), never a revocation.
    nonce = activation_core.new_verify_nonce()
    try:
        response = requests.post(verify_endpoint, json={
            "client_name": payload.client_name.strip(),
            "hardware_key": hw_key,
            "short_key": key,
            "nonce": nonce
        }, timeout=10)
        try:
            _resp_body = response.json() if response.content else {}
        except Exception:
            _resp_body = {}
        if not activation_core.verify_manager_signature(
                response.status_code, _resp_body, nonce):
            return JSONResponse(status_code=503, content={
                "status": "error",
                "message": "The licence server response could not be "
                           "verified as genuine, so nothing was changed "
                           "and monitoring is not affected. Check the "
                           "Manager address and that the License Manager "
                           "is up to date, then try again."})

        if response.status_code == 200:
            data = response.json()
            remote_status = str(data.get("status", "ACTIVE")).upper()

            new_company = data.get("company") or payload.client_name.strip()
            r_date = data.get("registered_date") or data.get("reg_date") or data.get("created_at") or "-"
            c_expiry = data.get("expiry") or data.get("valid_upto") or data.get("valid_until") or "-"
            m_nodes = str(data.get("max_nodes") or data.get("licenses") or data.get("no_of_licenses") or "1")

            if remote_status in ["SUSPENDED", "DEACTIVATED", "LOCKED", "REVOKED"]:
                activation_core.store_manager_lock(
                    "LICENSE_REVOKED", data, hw_key=hw_key)
                return JSONResponse(status_code=403, content={
                    "status": "error",
                    "message": "The licence server reports this licence as "
                               "revoked. Monitoring of your existing nodes "
                               "continues; new nodes are limited to the free "
                               "tier of %d nodes." % license_core.FREE_NODE_LIMIT})

            activation_core.store_manager_activation(
                hw_key, key, payload.client_name.strip(), manager_url, data)
            return {"status": "success",
                    "license_status": "ACTIVE",
                    "message": "Licence verified with the licence server and saved."}

        if response.status_code == 403:
            return JSONResponse(status_code=403, content={
                "status": "error",
                "message": "The licence server rejected this key. Check the "
                           "key and the organisation name and try again."})
        return JSONResponse(status_code=400, content={
            "status": "error",
            "message": "Licence validation failed. The licence server "
                       "returned an unexpected response."})

    except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
        return JSONResponse(status_code=503, content={
            "status": "error",
            "message": "The licence server could not be reached at %s. "
                       "Nothing was changed and monitoring is not affected. "
                       "If you have a signed licence key, paste it instead — "
                       "signed keys activate offline." % manager_url})
    except Exception:
        return JSONResponse(status_code=503, content={
            "status": "error",
            "message": "Licence activation failed. Nothing was changed and "
                       "monitoring is not affected."})


class LicenseActivatePayload(BaseModel):
    company: str = ""
    software_key: str = ""
    manager_url: str = ""
    # Offline expiry (2026-11-21): operator-entered software mode
    # (Rental/Full, default Rental), stored at activation as the
    # fallback until the Manager verify response carries one.
    software_mode: str = "Rental"
    # Registration Type is auto-detected server-side (2026-12-20,
    # owner order: no Type choice on the Register form). Kept in the
    # payload for backwards compatibility; ignored.
    registration_type: str = ""


def _normalize_registration_type(value):
    """Normalise a registration Type to "New" / "Re-registration"
    (default "New" for anything unknown)."""
    text = str(value or "").strip().lower()
    if text in ("re-registration", "re_registration", "reregistration"):
        return "Re-registration"
    return "New"


def _detect_registration_type():
    """Auto-detect New vs Re-registration (2026-12-20): an existing
    stored licence row means this install was registered before, so
    any further activation is a re-registration; no row = New. The
    operator is never asked — the Register form has no Type field."""
    try:
        stored = get_license_data() or {}
    except Exception:
        stored = {}
    if any((stored.get(k) or "").strip()
           for k in ("lic_key", "company", "registration_type")):
        return "Re-registration"
    return "New"


@app.post("/api/v1/license/activate")
async def activate_with_manager(payload: LicenseActivatePayload):
    """Activate through the vendor License Manager (Workstream B).

    The Register page posts {company, software_key, manager_url,
    software_mode}. The backend POSTs the Manager /api/verify with
    {hardware_key, short_key} (10s timeout). On ACTIVE it stores the
    company, expiry, max_nodes, plan_tier and token in license_vault
    with status ACTIVE, which is what opens the hard gate. The
    software mode (Rental/Full, default Rental) is stored as the
    operator-entered fallback; a mode carried by the verify response
    wins over it (see store_manager_activation).
    Errors are distinct: wrong key (INVALID_KEY_OR_HARDWARE, 403,
    message exactly "Software key not matching" — the Register page
    shows those plain words and does not proceed), expired
    (LICENSE_EXPIRED, 403), revoked/suspended
    (LICENSE_REVOKED, 403), Manager unreachable/timeout
    (MANAGER_UNREACHABLE, 503). Nothing is stored on any failure.
    A signed SD1 key posted here is refused with a pointer to the
    signed-key option — the two activation paths stay distinct.
    Round 4 (2026-11-21): the verify sends the CURRENT machine
    hardware fingerprint, not the stored one, so a server / LAN-card
    change is detected by the Manager and the re-registration flow
    starts (old key rejected, new key for the current hardware key
    accepted).
    """
    hw_key = hardware_core.get_current_hardware_key() \
        or hardware_core.get_hardware_key()
    company = (payload.company or "").strip()
    short_key = activation_core.normalize_short_key(payload.software_key)
    manager_url = (payload.manager_url or "").strip().rstrip("/")
    if not manager_url:
        # Blank = the configured Manager: env override, then stored,
        # then the single default — the same resolver re-verify uses
        # (WS1). Previously this read DEFAULT_MANAGER_URL directly and
        # silently ignored the SERVER_DOCTOR_MOTHERSHIP override.
        manager_url = activation_core.get_manager_url()
    # Operator-entered software mode (Register form, default Rental);
    # the verify response wins over this when it carries a mode.
    form_mode = activation_core.normalize_software_mode(
        payload.software_mode) or "Rental"
    # Type auto-detected server-side; stored only, never sent to LM.
    form_type = _detect_registration_type()
    if not company:
        return JSONResponse(status_code=400, content={
            "status": "error", "error_code": "MISSING_COMPANY",
            "message": "Enter the company name."})
    if license_core.is_signed_key_format(short_key):
        return JSONResponse(status_code=400, content={
            "status": "error", "error_code": "SIGNED_KEY_USE_UNLOCK",
            "message": "That is a signed offline licence key. Use the "
                       "signed-key option below instead of Manager activation."})
    if not activation_core.is_short_key_format(short_key):
        return JSONResponse(status_code=400, content={
            "status": "error", "error_code": "INVALID_KEY_FORMAT",
            "message": "The software key must look like "
                       "DS-XXXX-XXXX-XXXX-XXXX-XXXX."})
    data, error_code, message = activation_core.verify_with_manager(
        manager_url, hw_key, short_key)
    if error_code is not None:
        # Live bug 2026-12-20: "Update Online" on an already-active
        # install whose client was made Inactive in LM showed the
        # revoked message but stored nothing, so the gate stayed
        # open and login succeeded. A lock verdict for the SAME
        # stored key must persist (status + signed record) so login
        # and panel APIs block until LM Active + Update Online.
        # A verdict for a different key never locks the stored one.
        if error_code in ("LICENSE_EXPIRED", "LICENSE_REVOKED"):
            _stored = get_license_data() or {}
            if activation_core.normalize_short_key(
                    _stored.get("lic_key") or "") == short_key:
                activation_core.store_manager_lock(
                    error_code, data, hw_key=hw_key)
        status_code = 503 if error_code in ("MANAGER_UNREACHABLE",
                                            "MANAGER_ERROR") else 403
        return JSONResponse(status_code=status_code, content={
            "status": "error", "error_code": error_code,
            "message": message})
    activation_core.store_manager_activation(
        hw_key, short_key, company, manager_url, data,
        software_mode=form_mode, registration_type=form_type)
    # Register redesign (2026-11-25, WS2): a successful online
    # activation supersedes any offline-saved pending record.
    try:
        from app.core.db import clear_pending_registration
        clear_pending_registration()
    except Exception:
        pass
    stored = get_license_data() or {}
    return {"status": "success",
            "license_status": "ACTIVE",
            "error_code": None,
            "company": data.get("company") or company,
            "expiry": str(data.get("expiry") or ""),
            "max_nodes": data.get("max_nodes"),
            "plan_tier": data.get("plan_tier") or "",
            "software_mode": stored.get("software_mode") or "",
            "registration_type": stored.get("registration_type") or "",
            "message": "Licence activated with the License Manager: %s, "
                       "%s nodes, valid until %s."
                       % (data.get("company") or company,
                          data.get("max_nodes") or "?",
                          data.get("expiry") or "no expiry recorded")}


class LicenseSaveOfflinePayload(BaseModel):
    company: str = ""
    software_key: str = ""
    manager_url: str = ""
    software_mode: str = "Rental"
    registration_type: str = ""


@app.post("/api/v1/license/save-offline")
async def save_offline_registration(payload: LicenseSaveOfflinePayload):
    """Save a registration LOCALLY, pending online verification
    (Register redesign, 2026-11-25, WS2 — "Update Offline").

    The Register page posts {company, software_key, manager_url,
    software_mode, registration_type}. The entered software key +
    details are stored in license_pending_registration as "stored,
    pending online verification". NO verification happens here and
    NO call is made to the License Manager — DS- keys are not
    self-contained signed payloads, so only the Manager can verify
    them; inventing an offline key check would be a fake. The
    pending record is picked up by the background re-verify
    (activation.reverify_once: boot + once daily), which attempts a
    real Manager verify when the Manager is reachable; a successful
    verify stores a normal activation and clears the pending row.
    Login stays BLOCKED while only a pending record exists: the
    pending row never touches license_vault, so activation_state()
    still reports not_activated and the hard gate still returns 403
    LICENSE_NOT_ACTIVATED. Nothing is stored on any failure.
    Input validation mirrors /activate (missing company, signed
    SD1 key, malformed DS- key) — that is format checking, not key
    verification.
    """
    from app.core.db import save_pending_registration
    hw_key = hardware_core.get_current_hardware_key() \
        or hardware_core.get_hardware_key()
    company = (payload.company or "").strip()
    short_key = activation_core.normalize_short_key(payload.software_key)
    manager_url = (payload.manager_url or "").strip().rstrip("/")
    if not manager_url:
        manager_url = activation_core.get_manager_url()
    form_mode = activation_core.normalize_software_mode(
        payload.software_mode) or "Rental"
    form_type = _detect_registration_type()
    if activation_core.is_activated():
        return JSONResponse(status_code=409, content={
            "status": "error", "error_code": "ALREADY_ACTIVATED",
            "message": "Software is already activated. Nothing was saved."})
    if not company:
        return JSONResponse(status_code=400, content={
            "status": "error", "error_code": "MISSING_COMPANY",
            "message": "Enter the company name."})
    if license_core.is_signed_key_format(short_key):
        return JSONResponse(status_code=400, content={
            "status": "error", "error_code": "SIGNED_KEY_USE_UNLOCK",
            "message": "That is a signed offline licence key. Use the "
                       "signed-key option below instead of Manager activation."})
    if not activation_core.is_short_key_format(short_key):
        return JSONResponse(status_code=400, content={
            "status": "error", "error_code": "INVALID_KEY_FORMAT",
            "message": "The software key must look like "
                       "DS-XXXX-XXXX-XXXX-XXXX-XXXX."})
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ok = save_pending_registration(
        hw_key, short_key, company,
        manager_url=manager_url, software_mode=form_mode,
        registration_type=form_type, saved_at=now_str)
    if not ok:
        return JSONResponse(status_code=500, content={
            "status": "error", "error_code": "SAVE_FAILED",
            "message": "Could not save the registration locally. Nothing was stored."})
    return {"status": "success",
            "pending_verification": True,
            "company": company,
            "hardware_key": hw_key,
            "software_key": short_key,
            "software_mode": form_mode,
            "registration_type": form_type,
            "manager_url": manager_url,
            "saved_at": now_str,
            "message": "Saved locally — will verify when online"}

app.include_router(dashboard_combined.router)
app.include_router(receiver.router)
app.include_router(installers.router, prefix="/api/v1/installers")
app.include_router(nodes.router)
app.include_router(settings.router)
app.include_router(watchdog.router)
app.include_router(enrollment.router)
app.include_router(analytics.router)
app.include_router(remediation.router)
app.include_router(terminal.router)
app.include_router(audit.router)
app.include_router(auth.router)
app.include_router(users.router)
app.include_router(alerts_router.router)
app.include_router(ssl_router.router)
app.include_router(maintenance.router)
app.include_router(backup.router)
app.include_router(updates.router)
app.include_router(push_router.router)
app.include_router(reports_router.router)
app.include_router(telephony_router.router)
app.include_router(backup_monitor_router.router)
app.include_router(backup_l2_router.router)
app.include_router(security_router.router)
app.include_router(phase7_router.router)
app.include_router(network_router.router)

@app.get("/api/health")
async def health_check():
    return {"status": "success"}

@app.post("/api/v1/license/sync")
async def sync_license():
    """Optional licence-server sync (Phase 3).

    Refreshes the stored company/expiry/node-limit from the licence
    server when it can be reached. The server is never required: when it
    cannot be reached, the local licence state is returned unchanged and
    monitoring continues — a failed sync restricts nothing. A remote
    revocation is recorded honestly (status REVOKED) but still never
    blocks monitoring; only new-node enrolment above the free tier stops.
    Signed keys are verified locally first, so a valid signed key is
    never downgraded by a failed or stale server response.
    """
    lic_data = get_license_data()
    if not lic_data or not lic_data.get("lic_key"):
        return {"status": "UNLICENSED",
                "message": "No licence key is installed. This server is not "
                           "activated. Open the licence activation page and "
                           "activate it with the License Manager before "
                           "signing in."}

    # Round 4 (2026-11-21): the verify sends the CURRENT machine
    # fingerprint, not the stored one (same reason as reverify_once:
    # a server / LAN-card change must reach the Manager). A sync that
    # finds a hardware mismatch therefore deactivates via the same
    # path as a re-verify instead of silently keeping a dead key.
    hw_key = hardware_core.get_current_hardware_key() \
        or hardware_core.get_hardware_key()
    short_key = lic_data["lic_key"]
    old_company = lic_data["company"]
    # Same single-source resolver as activation/re-verify (WS1):
    # env override, then the stored manager_url, then the default.
    manager_url = activation_core.get_manager_url(lic_data)
    verify_endpoint = f"{manager_url}/api/verify"
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # A valid signed key stands on its own: refresh from the server only
    # as a bonus, never as a requirement.
    signed_payload = None
    if license_core.is_signed_key_format(short_key):
        signed_payload, _err = license_core.verify_signed_key(short_key)
        if signed_payload is None:
            return {"status": license_core.get_license_status(lic_data=lic_data)["status"],
                    "message": "The stored signed licence key no longer "
                               "verifies. Nothing was changed. Monitoring "
                               "continues."}

    # WS2 (2026-12-19): signed verify responses — fresh nonce, and
    # an unverifiable answer is "unreachable" (nothing changed),
    # never a revocation or hardware mismatch.
    nonce = activation_core.new_verify_nonce()
    try:
        response = requests.post(verify_endpoint, json={
            "client_name": old_company,
            "hardware_key": hw_key,
            "short_key": short_key,
            "nonce": nonce
        }, timeout=8)
        try:
            _resp_body = response.json() if response.content else {}
        except Exception:
            _resp_body = {}
        if not activation_core.verify_manager_signature(
                response.status_code, _resp_body, nonce):
            current = license_core.get_license_status(lic_data=lic_data)
            return {"status": current["status"],
                    "message": "Licence server response could not be "
                               "verified as genuine. Nothing changed. "
                               "Monitoring continues."}

        if response.status_code == 200:
            data = response.json()
            remote_status = str(data.get("status", "ACTIVE")).upper()

            new_company = data.get("company") or old_company
            r_date = data.get("registered_date") or data.get("reg_date") or data.get("created_at") or lic_data.get("reg_date", "-")
            c_expiry = data.get("expiry") or data.get("valid_upto") or data.get("valid_until") or lic_data.get("expiry", "-")
            m_nodes = str(data.get("max_nodes") or data.get("licenses") or data.get("no_of_licenses") or lic_data.get("max_nodes", "1"))

            if remote_status in ["EXPIRED", "LICENSE_EXPIRED"] \
                    and signed_payload is None:
                activation_core.store_manager_lock(
                    "LICENSE_EXPIRED", data, hw_key=hw_key)
                return {"status": "EXPIRED",
                        "message": "Licence expired. Please renew to continue."}

            if remote_status in ["DEACTIVATED", "REVOKED", "SUSPENDED", "LOCKED"]:
                # A revocation ends the paid entitlement, not the product.
                # A signed key's own facts (company, expiry, node limit)
                # are cryptographically verified, so they are kept; only
                # the status changes. Monitoring keeps running either way
                # (see app/core/license.py).
                if signed_payload is not None:
                    save_license_data(
                        hw_key, short_key,
                        str(signed_payload.get("company") or new_company),
                        str(signed_payload.get("issued") or r_date),
                        str(signed_payload.get("expires") or c_expiry),
                        str(signed_payload["max_nodes"]), "REVOKED",
                        tier=str(signed_payload.get("tier") or "standard"),
                        key_source="signed_key", signature_valid=1,
                        last_validated_at=now_str, licence_record="")
                else:
                    activation_core.store_manager_lock(
                        "LICENSE_REVOKED", data, hw_key=hw_key)
                return {"status": "REVOKED",
                        "message": "Licence revoked by the licence server. "
                                   "Monitoring continues for existing nodes; "
                                   "new nodes are limited to the free tier of "
                                   "%d nodes." % license_core.FREE_NODE_LIMIT}

            if signed_payload is not None:
                # Keep the signed key's own facts (they are cryptographically
                # verified); only record that the server was reachable.
                save_license_data(hw_key, short_key,
                                  str(signed_payload.get("company") or new_company),
                                  str(signed_payload.get("issued") or r_date),
                                  str(signed_payload.get("expires") or c_expiry),
                                  str(signed_payload["max_nodes"]), "ACTIVE",
                                  tier=str(signed_payload.get("tier") or "standard"),
                                  key_source="signed_key",
                                  signature_valid=1,
                                  last_validated_at=now_str,
                                  licence_record="")
            else:
                # Single writer (2026-12-20 live bug): sync must go
                # through store_manager_activation like Update/re-verify,
                # else the sticky signed REVOKED record survives an
                # ACTIVE sync and badge/tile disagree forever.
                activation_core.store_manager_activation(
                    hw_key, short_key, old_company, manager_url, data)
            return {"status": "ACTIVE",
                    "message": "Licence updated from the licence server."}

        if response.status_code == 403:
            # Round 4 (2026-11-21): a 403 here means the stored key
            # no longer matches this hardware (or is revoked). A
            # hardware mismatch deactivates at once — same as the
            # re-verify path — so the operator lands on the Register
            # page with the CURRENT hardware key instead of keeping
            # a dead activation.
            _detail = ""
            try:
                _body = response.json() if response.content else {}
                _detail = _body.get("detail") if isinstance(_body, dict) else ""
                if isinstance(_detail, dict):
                    _detail = _detail.get("code") or _detail.get("message") or ""
                _detail = str(_detail or "").strip().upper()
            except Exception:
                _detail = ""
            if "INVALID_KEY_OR_HARDWARE" in _detail and signed_payload is None:
                # (Signed keys never deactivate here: a valid signed
                # key stands on its own offline, whatever the Manager
                # says about it.)
                activation_core.deactivate_for_hardware_change()
                return {"status": "UNLICENSED",
                        "message": "Software key not matching"}
            # Lock verdicts persist (2026-12-20 live bug class): a
            # 403 LICENSE_REVOKED/LICENSE_EXPIRED on sync must lock
            # the gate, not just report "nothing changed".
            for _code in ("LICENSE_EXPIRED", "LICENSE_REVOKED"):
                if _code in _detail and signed_payload is None:
                    activation_core.store_manager_lock(
                        _code, _body, hw_key=hw_key)
                    return {"status": ("EXPIRED" if _code == "LICENSE_EXPIRED"
                                        else "REVOKED"),
                            "message": ("Licence expired. Please renew to continue."
                                        if _code == "LICENSE_EXPIRED" else
                                        "Licence inactive. Please "
                                        "contact Deep Softwares.")}
            current = license_core.get_license_status(lic_data=lic_data)
            return {"status": current["status"],
                    "message": "Licence server rejected this key. "
                               "Nothing changed. Monitoring continues."}

        current = license_core.get_license_status(lic_data=lic_data)
        return {"status": current["status"],
                "message": "Licence server returned an unexpected response. "
                           "Nothing changed. Monitoring continues."}

    except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
        current = license_core.get_license_status(lic_data=lic_data)
        return {"status": current["status"],
                "message": "Licence server unreachable. Nothing changed. "
                           "Monitoring continues."}
    except Exception:
        current = license_core.get_license_status(lic_data=lic_data)
        return {"status": current["status"],
                "message": "Licence sync failed. Nothing changed. Monitoring "
                           "continues."}
