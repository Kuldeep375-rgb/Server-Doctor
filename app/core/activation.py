"""Server Doctor — client-side License Manager activation (Workstream B).

This module owns the activation state that the hard gate, the Register
page and the licence status endpoint all read:

* ``verify_with_manager`` — one POST to the vendor License Manager
  ``/api/verify`` with ``{hardware_key, short_key, nonce}`` (10s
  timeout). Since the public-ready round (WS2, 2026-12-19) every
  Manager response is Ed25519-signed and the nonce is echoed inside
  the signed body; the signature is verified here before any answer
  is believed (see MANAGER_PUBLIC_KEYS_HEX below).
* ``activation_state`` — the single decision function: is this
  installation activated right now, how many offline-grace days are
  left, and was the Manager reachable at the last check.
* ``reverify_once`` / ``start_activation_monitor`` — background
  re-verification on boot and once daily, best effort, never blocking.
  Round 4 (2026-11-21): the re-verify sends the CURRENT machine
  hardware fingerprint, and a 403 INVALID_KEY_OR_HARDWARE
  deactivates at once (``deactivate_for_hardware_change``) so the
  operator lands on the Register page for re-registration.

Activation rules (owner order, 2026-11-18):
* A Manager activation (key_source ``mothership``, status ACTIVE) is
  valid while its expiry has not passed AND no more than 30 days have
  passed since the last successful verify. Inside that window the
  tool keeps working even when the Manager cannot be reached.
* A valid locally-signed key (SD1, key_source ``signed_key``) also
  counts as an activation — the vendor-signed offline path is kept
  intact (see WORKSTREAM-B-NOTES.md). Its grace window is the same
  30 days past expiry.
* Anything else — no key, revoked/suspended, expired, or grace
  exhausted — is not activated, and the hard gate applies.

The Manager token returned on a successful verify is stored encrypted
in license_vault and is never returned to any client.
"""

import base64
import datetime
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import threading
import time

import requests

logger = logging.getLogger(__name__)

GRACE_DAYS = 30
# Licence lease / check-in (2026-12-20, owner approved): a Rental
# licence must successfully ping the License Manager at least every
# 7 days; Full (paid in full) gets 90 days; unknown legacy mode keeps
# the old 30. Warning banner in the last stretch; after the lease,
# login blocks until an online verify succeeds (connect internet ->
# auto-unlock if Active). Inactive/expired saved locks block
# immediately regardless of lease.
LEASE_DAYS = {"Rental": 7, "Full": 90}
LEASE_WARN_DAYS = {"Rental": 3, "Full": 14}
LEASE_DEFAULT_DAYS = 30
LEASE_DEFAULT_WARN_DAYS = 7

# --- License Manager URL: SINGLE SOURCE OF TRUTH (WS1, 2026-12-19) --
# DEFAULT_MANAGER_URL below is the ONLY definition of the default
# License Manager ("Mothership") address in Server Doctor. Manager
# activation, the background re-verify, the licence status endpoint
# and the legacy unlock/sync paths in app/main.py ALL resolve the
# address through get_manager_url() in this module — never hard-code
# the address anywhere else. (The Register page has no copy either:
# it receives manager_url from the licence status endpoint.)
#
# GO-LIVE FLIP — at final-build time, when the public License
# Manager is live, change ONLY the DEFAULT_MANAGER_URL line below to:
#     DEFAULT_MANAGER_URL = "https://license.deepsoftwares.in"
# (or the final subdomain). No other code change is needed to go
# public. Until then the default stays the local address.
# Alternatively, with no code change at all, set the
# SERVER_DOCTOR_MOTHERSHIP environment variable at runtime: it
# overrides both the stored manager_url and this default (see
# get_manager_url()), which is also how an already-activated install
# is pointed at a new Manager address.
DEFAULT_MANAGER_URL = "http://192.168.56.20:9000"
MANAGER_URL_ENV_VAR = "SERVER_DOCTOR_MOTHERSHIP"

# --- License Manager verify-response signing (WS2, 2026-12-19) -----
# The Manager signs EVERY /api/verify response (200 and errors) with
# a dedicated Ed25519 keypair held only on the Manager
# (secure_keys/verify_signing_private.pem there; the private key
# never leaves it). The matching PUBLIC key(s) are embedded here:
# a response whose signature is missing/invalid, or whose echoed
# nonce does not match the fresh random nonce sent with the request
# (a replayed old "ACTIVE" answer), is treated as MANAGER_UNREACHABLE
# — the existing offline-grace path — and NEVER as revoked/expired.
# A fake Manager therefore cannot kill a licence, while a genuine
# signed 403 revocation still deactivates exactly as before.
#
# ROTATION: to rotate the Manager signing key, ship a Server Doctor
# update listing BOTH the new and old public keys here (verification
# tries every listed key), switch the Manager to the new private
# key, then drop the old key in a later update. Clients that only
# know the old key treat new-key answers as unreachable (grace), so
# the SD update should reach clients before the Manager switches.
# There is deliberately no in-band key discovery.
#
# SERVER_DOCTOR_MANAGER_PUBLIC_KEY_HEX overrides the embedded key(s)
# with a single hex public key — for testing against a throwaway
# Manager keypair and for emergency rotation. It is read at call
# time, never frozen at import.
MANAGER_PUBLIC_KEYS_HEX = (
    "6675a115b8c1b6295e4f239004b41cba0dfdd12f50dd01f5b42e5a95d8cc39ac",
)
MANAGER_PUBLIC_KEY_ENV_VAR = "SERVER_DOCTOR_MANAGER_PUBLIC_KEY_HEX"
VERIFY_TIMEOUT_SECONDS = 10
REVERIFY_TIMEOUT_SECONDS = 8
REVERIFY_INTERVAL_SECONDS = 24 * 60 * 60

# Offline-lock round (2026-12-20): new keys are 5 groups
# (DS-XXXX-XXXX-XXXX-XXXX-XXXX, ~103 bits); legacy 3-group keys
# already issued keep working.
SHORT_KEY_RE = re.compile(
    r"^DS-[A-Z0-9]{4}(?:-[A-Z0-9]{4}){2}$"
    r"|^DS-[A-Z0-9]{4}(?:-[A-Z0-9]{4}){4}$")

MANAGER_ERROR_CODES = (
    "INVALID_KEY_OR_HARDWARE",
    "LICENSE_EXPIRED",
    "LICENSE_REVOKED",
)

_NOW_FORMATS = ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d")


def _parse_datetime(value):
    """Parse the datetime shapes stored in license_vault. Returns a
    naive local datetime, or None when empty/unparseable."""
    if not value:
        return None
    text = str(value).strip()
    if text in ("-", "None", ""):
        return None
    for fmt in _NOW_FORMATS:
        try:
            return datetime.datetime.strptime(text, fmt)
        except ValueError:
            continue
    try:
        return datetime.datetime.fromisoformat(text[:19])
    except ValueError:
        return None


def _now_str():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def normalize_short_key(key):
    """Uppercase and strip a short key (DS-XXXX-XXXX-XXXX)."""
    return str(key or "").strip().upper()


def is_short_key_format(key):
    return bool(SHORT_KEY_RE.match(normalize_short_key(key)))


def normalize_software_mode(value):
    """Normalise a software mode to "Rental" / "Full" ("" when unknown).

    Accepts either spelling the Manager verify response or the
    Register form may send ("Rental", "Full", case-insensitive).
    Anything else — including the empty string on legacy rows — stays
    unknown: the 12:00 expiry job treats unknown as "do not flip",
    and activation_state treats it as legacy (the existing transient
    expiry behaviour is kept).
    """
    text = str(value or "").strip().lower()
    if text == "rental":
        return "Rental"
    if text == "full":
        return "Full"
    return ""


def mask_short_key(key):
    """Mask a Manager short key as DS-XXXX-...-XXXX: first segment,
    ellipsis, last segment. Any other key falls back to the generic
    mask (first 6 / last 4). The full key is never exposed."""
    clean = str(key or "").strip()
    if not clean:
        return ""
    parts = clean.split("-")
    if len(parts) in (4, 6) and parts[0].upper() == "DS":
        return "%s-%s-...-%s" % (parts[0].upper(), parts[1].upper(), parts[-1].upper())
    if len(clean) <= 8:
        return "••••"
    return "%s…%s" % (clean[:6], clean[-4:])


def get_manager_url(lic_data=None):
    """The one Manager URL resolver (WS1, 2026-12-19).

    Every Manager call in Server Doctor — activation, background
    re-verify, licence status, legacy unlock and sync in
    app/main.py — resolves its address here, at call time (never
    frozen at import time), so all of them always use the same URL.

    Precedence:
    1. SERVER_DOCTOR_MOTHERSHIP environment variable — the explicit
       deployment override; it wins over everything, including a
       manager_url stored by an earlier activation, so an install
       can be repointed (e.g. local -> public HTTPS) by config alone.
    2. The manager_url stored in license_vault at activation time.
    3. DEFAULT_MANAGER_URL — the single default definition above
       (local address for now; one-line flip to the public HTTPS
       address at final-build time, see the comment there).

    ``lic_data`` is the stored licence row; when omitted it is read
    from the database (best effort — a read failure falls through to
    the env/default rather than raising). Pass ``{}`` to resolve
    env-or-default without consulting the stored value.
    """
    env_url = os.getenv(MANAGER_URL_ENV_VAR, "").strip()
    if env_url:
        return env_url.rstrip("/")
    if lic_data is None:
        try:
            from app.core.db import get_license_data
            lic_data = get_license_data() or {}
        except Exception:
            lic_data = {}
    stored = str((lic_data or {}).get("manager_url") or "").strip()
    if stored:
        return stored.rstrip("/")
    return DEFAULT_MANAGER_URL


def new_verify_nonce():
    """Fresh random anti-replay nonce for one /api/verify request."""
    return secrets.token_hex(16)


def canonical_verify_message(status_code, body):
    """The exact bytes the Manager signs for a verify response.
    ``body`` must NOT contain the ``signature`` field itself (the
    nonce echo IS part of the signed body). Must stay identical to
    the License Manager's app/core/verify_signing.py
    canonical_verify_message(). The status code is inside the signed
    message so a signed 200 body cannot be transplanted onto a 403
    (or the reverse)."""
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False).encode("utf-8")
    return (b"DeepSoftwares-LM-Verify-v1\n"
            + str(int(status_code)).encode("ascii") + b"\n" + canonical)


def get_manager_public_keys():
    """Raw Ed25519 public keys trusted to sign Manager responses.
    The SERVER_DOCTOR_MANAGER_PUBLIC_KEY_HEX env override (testing /
    emergency rotation) replaces the embedded list with one key; a
    malformed override yields no keys, so every response is treated
    as unverifiable (unreachable/grace) rather than trusted."""
    env_hex = os.getenv(MANAGER_PUBLIC_KEY_ENV_VAR, "").strip()
    hex_keys = (env_hex,) if env_hex else MANAGER_PUBLIC_KEYS_HEX
    keys = []
    for hex_key in hex_keys:
        try:
            raw = bytes.fromhex(str(hex_key).strip())
        except ValueError:
            continue
        if len(raw) == 32:
            keys.append(raw)
    return keys


def verify_manager_signature(status_code, data, nonce):
    """True only when ``data`` is a genuine Manager verify response
    to THIS request: it carries a ``signature`` that verifies under
    a trusted Manager public key over the canonical message, AND its
    echoed ``nonce`` matches the nonce sent with the request (so a
    captured old response cannot be replayed). Never raises."""
    try:
        if not isinstance(data, dict):
            return False
        if data.get("nonce") != nonce:
            return False
        signature = data.get("signature")
        if not signature or not isinstance(signature, str):
            return False
        raw_signature = base64.urlsafe_b64decode(
            signature + "=" * (-len(signature) % 4))
        body = {k: v for k, v in data.items() if k != "signature"}
        message = canonical_verify_message(status_code, body)
        from app.core.license import ed25519_verify
        return any(ed25519_verify(raw_signature, message, public_key)
                   for public_key in get_manager_public_keys())
    except Exception:
        return False



# --- Signed licence record + clock-rollback guard (2026-12-20) -----
# The LM returns a persistent signed licence record with every verify
# outcome for a known licence (see LM verify_signing.sign_licence_record).
# It is stored in license_vault.licence_record as JSON
# {"record": {...}, "signature": "..."} and verified locally on every
# gate decision: expiry/mode/status come from the SIGNED record, not
# the editable plaintext columns, so a client (or their developer)
# editing the database cannot extend the date — a tampered record
# locks the software. Legacy rows with no record keep working until
# the next successful verify stores one (no genuine client is shut
# down by the upgrade itself).
#
# Clock rollback: last_seen_date stores the latest date this install
# has ever seen, HMAC-bound to the licence signature + hardware key.
# Expiry decisions use effective_today = max(today, last_seen), so
# setting the system clock back cannot extend a Rental licence,
# while a genuine small clock correction never locks anyone out
# (the licence simply ages by real elapsed days).

def canonical_licence_record_message(record):
    """Exact bytes the LM signs for a licence record. Must stay
    identical to LM app/core/verify_signing.py
    canonical_licence_record_message()."""
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False).encode("utf-8")
    return b"DeepSoftwares-LM-LicenceRecord-v1\n" + canonical


def verify_licence_record(record, signature):
    """True only when ``signature`` is a genuine LM signature over
    ``record`` under a trusted Manager public key. Never raises."""
    try:
        if not isinstance(record, dict) or not signature:
            return False
        raw_signature = base64.urlsafe_b64decode(
            str(signature) + "=" * (-len(str(signature)) % 4))
        message = canonical_licence_record_message(record)
        from app.core.license import ed25519_verify
        return any(ed25519_verify(raw_signature, message, public_key)
                   for public_key in get_manager_public_keys())
    except Exception:
        return False


def parse_stored_licence_record(lic_data):
    """(record, signature, present) from the stored JSON, or
    (None, "", False) when no record is stored (legacy row). A stored
    value that does not parse is present-but-invalid (tamper)."""
    raw = str((lic_data or {}).get("licence_record") or "").strip()
    if not raw:
        return None, "", False
    try:
        parsed = json.loads(raw)
        record = parsed.get("record")
        signature = str(parsed.get("signature") or "")
        if not isinstance(record, dict):
            return None, "", True
        return record, signature, True
    except Exception:
        return None, "", True


def _last_seen_hmac(date_str, lic_data):
    _record, signature, _present = parse_stored_licence_record(lic_data)
    key_material = "%s|%s" % (signature, (lic_data or {}).get("hw_key") or "")
    return hmac.new(hashlib.sha256(key_material.encode("utf-8")).digest(),
                    date_str.encode("ascii"), hashlib.sha256).hexdigest()[:32]


def make_last_seen_value(date_value, lic_data):
    date_str = date_value.strftime("%Y-%m-%d")
    return "%s|%s" % (date_str, _last_seen_hmac(date_str, lic_data))


def read_last_seen_date(lic_data):
    """(date_or_None, tampered). Empty stored value = never recorded
    (not tamper). A value whose HMAC does not match, on a row that
    HAS a signed record, is tamper."""
    raw = str((lic_data or {}).get("last_seen_date") or "").strip()
    if not raw:
        return None, False
    parts = raw.split("|")
    parsed = _parse_datetime(parts[0]) if parts else None
    if parsed is None:
        _r, _s, present = parse_stored_licence_record(lic_data)
        return None, present
    _r, _s, present = parse_stored_licence_record(lic_data)
    if present:
        expected = _last_seen_hmac(parts[0], lic_data)
        given = parts[1] if len(parts) > 1 else ""
        if not hmac.compare_digest(expected, given):
            return None, True
    return parsed.date(), False


def effective_today(lic_data, today=None):
    """(effective_date, tampered): max(today, last_seen) so a clock
    set backwards cannot extend the licence."""
    today = today or datetime.date.today()
    last_seen, tampered = read_last_seen_date(lic_data)
    if last_seen is not None and last_seen > today:
        return last_seen, tampered
    return today, tampered


def record_last_seen(lic_data=None, today=None):
    """Advance the stored last-seen date to today (never backwards).
    Best effort; never raises. Called from the daily check, the
    background re-verify and activation storage."""
    try:
        from app.core.db import get_license_data, save_license_data
        lic_data = lic_data if lic_data is not None else (get_license_data() or {})
        if not lic_data or not (lic_data.get("lic_key") or "").strip():
            return False
        today = today or datetime.date.today()
        last_seen, _tampered = read_last_seen_date(lic_data)
        target = max(today, last_seen) if last_seen else today
        value = make_last_seen_value(target, lic_data)
        if str(lic_data.get("last_seen_date") or "") == value:
            return True
        save_license_data(
            lic_data.get("hw_key", ""), lic_data.get("lic_key", ""),
            lic_data.get("company", ""), lic_data.get("reg_date", ""),
            lic_data.get("expiry", ""),
            max_nodes=str(lic_data.get("max_nodes", "1") or "1"),
            status=lic_data.get("status") or "ACTIVE",
            last_seen_date=value)
        return True
    except Exception as exc:
        logger.warning("Could not record last-seen date: %s", exc)
        return False


def _checkin_hmac(date_str, lic_data):
    _record, signature, _present = parse_stored_licence_record(lic_data)
    key_material = "%s|%s|%s" % (signature,
                                 (lic_data or {}).get("hw_key") or "",
                                 (lic_data or {}).get("lic_key") or "")
    return hmac.new(hashlib.sha256(key_material.encode("utf-8")).digest(),
                    ("checkin:" + date_str).encode("ascii"),
                    hashlib.sha256).hexdigest()[:32]


def make_checkin_value(date_value, lic_data):
    date_str = date_value.strftime("%Y-%m-%d")
    return "%s|%s" % (date_str, _checkin_hmac(date_str, lic_data))


def read_last_checkin(lic_data):
    """(date_or_None, tampered). Empty = never stamped (legacy row,
    not tamper). A stamped value whose HMAC does not match was
    edited in the DB to extend the lease -> tamper, lock."""
    raw = str((lic_data or {}).get("last_checkin") or "").strip()
    if not raw:
        return None, False
    parts = raw.split("|")
    parsed = _parse_datetime(parts[0]) if parts else None
    if parsed is None or len(parts) < 2:
        return None, True
    if not hmac.compare_digest(_checkin_hmac(parts[0], lic_data), parts[1]):
        return None, True
    return parsed.date(), False


def record_checkin(today=None):
    """Stamp today as the last successful LM check-in (HMAC-bound).
    Called only after a genuine ACTIVE verify. Never raises."""
    try:
        from app.core.db import get_license_data, save_license_data
        lic_data = get_license_data() or {}
        if not (lic_data.get("lic_key") or "").strip():
            return False
        today = today or datetime.date.today()
        value = make_checkin_value(today, lic_data)
        save_license_data(
            lic_data.get("hw_key", ""), lic_data.get("lic_key", ""),
            lic_data.get("company", ""), lic_data.get("reg_date", ""),
            lic_data.get("expiry", ""),
            max_nodes=str(lic_data.get("max_nodes", "1") or "1"),
            status=lic_data.get("status") or "ACTIVE",
            last_checkin=value)
        return True
    except Exception as exc:
        logger.warning("Could not record licence check-in: %s", exc)
        return False


def verify_with_manager(manager_url, hardware_key, short_key, timeout=VERIFY_TIMEOUT_SECONDS, _post=None):
    """POST {hardware_key, short_key, nonce} to the Manager
    /api/verify and verify the signed response (WS2, 2026-12-19).

    Returns (data, error_code, message). On success data is the
    Manager response dict and error_code is None. On failure data is
    None and error_code is one of INVALID_KEY_OR_HARDWARE,
    LICENSE_EXPIRED, LICENSE_REVOKED, MANAGER_UNREACHABLE or
    MANAGER_ERROR. A response with a missing/invalid signature or a
    mismatched nonce echo is MANAGER_UNREACHABLE (offline grace) —
    never revoked/expired — so a fake Manager cannot kill a licence.
    Never raises.
    """
    post = _post or requests.post
    endpoint = "%s/api/verify" % str(manager_url or "").rstrip("/")
    # Fresh random anti-replay nonce per request; the Manager echoes
    # it inside the signed body (see verify_manager_signature).
    nonce = new_verify_nonce()
    try:
        response = post(endpoint, json={
            "hardware_key": hardware_key,
            "short_key": short_key,
            "nonce": nonce,
        }, timeout=timeout)
    except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as exc:
        logger.warning("License Manager unreachable at %s: %s", endpoint, exc)
        return None, "MANAGER_UNREACHABLE", (
            "The License Manager could not be reached at %s. Check the "
            "address and that the License Manager is running, then try "
            "again." % endpoint)
    except Exception as exc:
        logger.warning("License Manager verify failed: %s", exc)
        return None, "MANAGER_ERROR", "Licence verification failed. Nothing was changed."
    try:
        data = response.json() if response.content else {}
    except Exception:
        data = {}
    if not isinstance(data, dict):
        data = {}
    # WS2 signature gate: believe NOTHING in the body — not ACTIVE,
    # not a 403 revocation — until the Ed25519 signature and nonce
    # echo check out. Failure is "manager unreachable" (grace), so an
    # unsigned/forged/replayed answer changes nothing.
    if not verify_manager_signature(response.status_code, data, nonce):
        logger.warning(
            "License Manager response from %s failed signature/nonce "
            "verification (HTTP %s); treating the Manager as "
            "unreachable, nothing changed.",
            endpoint, response.status_code)
        return None, "MANAGER_UNREACHABLE", (
            "The License Manager response could not be verified as "
            "genuine, so it was treated as unreachable and nothing "
            "was changed. Check the Manager address (%s) and that "
            "the License Manager is up to date, then try again."
            % endpoint)
    if response.status_code == 200:
        status = str(data.get("status", "")).strip().upper()
        if status == "ACTIVE":
            return data, None, ""
        if status in ("EXPIRED", "LICENSE_EXPIRED"):
            return data, "LICENSE_EXPIRED", "Licence expired. Please renew to continue."
        if status in ("REVOKED", "SUSPENDED", "DEACTIVATED", "LOCKED"):
            return data, "LICENSE_REVOKED", "This licence was revoked or suspended."
        return None, "MANAGER_ERROR", (
            "The License Manager returned an unexpected response. "
            "Nothing was changed.")
    if response.status_code == 403:
        detail = data.get("detail") if isinstance(data, dict) else None
        if isinstance(detail, dict):
            detail = detail.get("code") or detail.get("message") or ""
        detail = str(detail or "").strip().upper()
        for code in MANAGER_ERROR_CODES:
            if code in detail:
                if code == "INVALID_KEY_OR_HARDWARE":
                    # Round 4 (2026-11-21, owner order): the mismatch
                    # message is exactly these plain words — the
                    # Register page shows them verbatim and the user
                    # must not proceed on them.
                    message = "Software key not matching"
                elif code == "LICENSE_EXPIRED":
                    message = "Licence expired. Please renew to continue."
                else:
                    message = "This licence was revoked or suspended."
                # Signed body returned for expired/revoked so the
                # caller can store the signed licence record (the
                # offline lock then survives database edits).
                return (data if code in ("LICENSE_EXPIRED", "LICENSE_REVOKED")
                        else None), code, message
        return None, "INVALID_KEY_OR_HARDWARE", "Software key not matching"
    return None, "MANAGER_ERROR", (
        "Licence verification failed (the License Manager returned "
        "HTTP %s). Nothing was changed." % response.status_code)


def store_manager_activation(hardware_key, short_key, company, manager_url, data, software_mode=None, registration_type=None):
    """Persist a successful Manager activation in license_vault.

    Software mode resolution (owner order 2026-11-21): the verify
    response wins when it carries one, then the operator-entered
    Register-form value passed in, then the value already stored —
    a response that omits the mode never blanks it. Registration
    Type (2026-11-25, WS2): the form value passed in wins, then the
    value already stored (sticky in save_license_data).
    """
    from app.core.db import get_license_data, save_license_data
    prev = get_license_data() or {}
    expiry = str(data.get("expiry") or data.get("valid_upto")
                 or data.get("valid_until") or prev.get("expiry") or "")
    max_nodes = str(data.get("max_nodes") or data.get("licenses")
                    or data.get("no_of_licenses") or "1")
    reg_date = str(data.get("registered_date") or data.get("reg_date")
                   or data.get("created_at") or prev.get("reg_date") or "")
    mode = normalize_software_mode(
        data.get("software_mode") or data.get("mode")
        or software_mode or prev.get("software_mode"))
    # Offline expiry lock (2026-12-20): store the LM-signed licence
    # record when the response carries a valid one; an invalid/absent
    # record never overwrites a stored valid one.
    record_value = None
    rec = data.get("licence_record")
    rec_sig = str(data.get("licence_signature") or "")
    if isinstance(rec, dict) and verify_licence_record(rec, rec_sig):
        record_value = json.dumps({"record": rec, "signature": rec_sig},
                                  sort_keys=True)
    result = save_license_data(
        hw_key=hardware_key,
        lic_key=short_key,
        company=company or str(data.get("company") or ""),
        reg_date=reg_date,
        expiry=expiry,
        max_nodes=max_nodes,
        status="ACTIVE",
        tier=str(data.get("plan_tier") or data.get("tier") or "licensed"),
        key_source="mothership",
        signature_valid=0,
        last_validated_at=_now_str(),
        plan_tier=str(data.get("plan_tier") or ""),
        license_token=str(data.get("token") or ""),
        manager_url=manager_url,
        manager_reachable=True,
        last_reverify_at=_now_str(),
        software_mode=(mode or None),
        registration_type=(registration_type or None),
        # A genuine ACTIVE verify supersedes any stored lock record:
        # clear it when the response carries no record, else a stale
        # REVOKED signed record would keep the gate locked forever.
        licence_record=(record_value if record_value is not None else ""),
    )
    record_last_seen()
    record_checkin()
    return result


def store_manager_lock(error_code, data=None, hw_key=None):
    """Persist a Manager lock verdict (LICENSE_REVOKED / LICENSE_EXPIRED).

    Live bug 2026-12-20: client set Inactive in LM, SD "Update Online"
    showed the revoked message, but the stored row stayed ACTIVE
    because the /activate failure path stored nothing — so the gate
    never locked and login succeeded. Every verify outcome must
    update stored state: this helper is the single lock writer used
    by Update Online (/activate), /sync and background re-verify.
    Stores the signed licence record from the signature-verified
    body when present, so the lock is tamper-evident offline.
    Returns True when a lock was stored. Never raises.
    """
    if error_code not in ("LICENSE_EXPIRED", "LICENSE_REVOKED"):
        return False
    try:
        from app.core.db import get_license_data, save_license_data
        lic_data = get_license_data() or {}
        if not (lic_data.get("lic_key") or "").strip():
            return False
        record_value = None
        if isinstance(data, dict):
            rec = data.get("licence_record")
            rec_sig = str(data.get("licence_signature") or "")
            if isinstance(rec, dict) and verify_licence_record(rec, rec_sig):
                record_value = json.dumps(
                    {"record": rec, "signature": rec_sig}, sort_keys=True)
        save_license_data(
            hw_key or lic_data.get("hw_key", ""), lic_data["lic_key"],
            lic_data.get("company", ""), lic_data.get("reg_date", ""),
            lic_data.get("expiry", ""),
            max_nodes=str(lic_data.get("max_nodes", "1") or "1"),
            status=("EXPIRED" if error_code == "LICENSE_EXPIRED"
                    else "REVOKED"),
            manager_reachable=True, last_reverify_at=_now_str(),
            licence_record=record_value)
        record_last_seen()
        logger.warning("Licence locked by License Manager verdict %s; "
                       "login and panel APIs are now blocked until the "
                       "licence is Active again and Update Online runs.",
                       error_code)
        return True
    except Exception as exc:
        logger.warning("Could not persist licence lock %s: %s",
                       error_code, exc)
        return False


def activation_state(lic_data=None, today=None):
    """Decide whether this installation is activated right now.

    Returns a dict with ``activated`` (bool), ``reason`` (machine
    string), ``grace_days_left`` (int, 0 when not activated),
    ``manager_reachable`` (True/False/None when never probed) and
    ``status`` (the stored licence status). Pure function of the
    stored row — it never makes a network call.
    """
    if today is None:
        today = datetime.date.today()
    if lic_data is None:
        try:
            from app.core.db import get_license_data
            lic_data = get_license_data()
        except Exception:
            lic_data = None
    if not lic_data or not (lic_data.get("lic_key") or "").strip():
        return {"activated": False, "reason": "not_activated",
                "grace_days_left": 0, "manager_reachable": None,
                "status": "UNLICENSED"}
    stored_status = str(lic_data.get("status") or "").strip().upper()
    manager_reachable = lic_data.get("manager_reachable")
    if manager_reachable is not None:
        manager_reachable = bool(manager_reachable)
    if stored_status in ("REVOKED", "SUSPENDED", "DEACTIVATED", "LOCKED"):
        return {"activated": False, "reason": "revoked",
                "grace_days_left": 0, "manager_reachable": manager_reachable,
                "status": stored_status}
    if stored_status not in ("ACTIVE", "GRACE"):
        # Offline expiry (2026-11-21): a stored EXPIRED row is an
        # expired licence, not a never-activated one — the hard gate
        # turns this reason into the plain-words "License expired"
        # 403 instead of the generic not-activated one.
        reason = "expired" if stored_status == "EXPIRED" else "not_activated"
        return {"activated": False, "reason": reason,
                "grace_days_left": 0, "manager_reachable": manager_reachable,
                "status": stored_status or "UNLICENSED"}

    # Offline expiry lock (2026-12-20): when an LM-signed licence
    # record is stored, it is the source of truth. A record that
    # fails verification (edited/tampered) locks the software; a
    # valid record overrides the editable plaintext columns, so
    # editing expiry/mode/status in the database changes nothing.
    # The clock-rollback guard makes expiry use effective_today.
    record, record_sig, record_present = parse_stored_licence_record(lic_data)
    eff_today, clock_tampered = effective_today(lic_data, today)
    if record_present:
        if record is None or not verify_licence_record(record, record_sig):
            return {"activated": False, "reason": "tampered",
                    "grace_days_left": 0,
                    "manager_reachable": manager_reachable,
                    "status": "LOCKED"}
        if clock_tampered:
            return {"activated": False, "reason": "tampered",
                    "grace_days_left": 0,
                    "manager_reachable": manager_reachable,
                    "status": "LOCKED"}
        rec_status = str(record.get("status") or "").strip().upper()
        if rec_status in ("REVOKED", "SUSPENDED", "DEACTIVATED", "LOCKED"):
            return {"activated": False, "reason": "revoked",
                    "grace_days_left": 0,
                    "manager_reachable": manager_reachable,
                    "status": rec_status}
        if rec_status == "EXPIRED":
            return {"activated": False, "reason": "expired",
                    "grace_days_left": 0,
                    "manager_reachable": manager_reachable,
                    "status": "EXPIRED"}
        # Signed facts win over plaintext columns from here on.
        lic_data = dict(lic_data)
        if record.get("valid_upto"):
            lic_data["expiry"] = str(record["valid_upto"])
        if record.get("software_mode"):
            lic_data["software_mode"] = str(record["software_mode"])
    today = eff_today

    # Expiry: a licence whose expiry date has passed is not activated,
    # except inside the 30-day grace window for a signed key.
    from app.core.license import parse_date, is_signed_key_format, verify_signed_key
    expiry_date = parse_date(lic_data.get("expiry"))
    key_source = str(lic_data.get("key_source") or "")
    signed = is_signed_key_format(lic_data.get("lic_key") or "")
    if signed:
        key_source = "signed_key"
        payload, _err = verify_signed_key(lic_data.get("lic_key"))
        if payload is None:
            return {"activated": False, "reason": "invalid_key",
                    "grace_days_left": 0,
                    "manager_reachable": manager_reachable,
                    "status": stored_status}
        if expiry_date is not None:
            expiry_date = parse_date(payload.get("expires"))
    # Offline expiry (2026-11-21, owner order): for a Manager
    # activation the stored software mode decides. Rental expires on
    # valid_upto (the existing transient enforcement below). Full
    # NEVER auto-expires on its expiry date, so the check is skipped
    # for it. Unknown/empty mode (legacy rows, signed keys) keeps the
    # existing behaviour. The 30-day offline-reverify grace further
    # below is untouched for every mode.
    mode = normalize_software_mode(lic_data.get("software_mode"))
    if expiry_date is not None and today > expiry_date:
        if signed:
            grace_ends = expiry_date + datetime.timedelta(days=GRACE_DAYS)
            if today <= grace_ends:
                return {"activated": True, "reason": "grace",
                        "grace_days_left": max(0, (grace_ends - today).days),
                        "manager_reachable": manager_reachable,
                        "status": "GRACE"}
            return {"activated": False, "reason": "expired",
                    "grace_days_left": 0, "manager_reachable": manager_reachable,
                    "status": "EXPIRED"}
        if mode == "Full":
            # Full never auto-expires — fall through to the active
            # checks below.
            pass
        else:
            return {"activated": False, "reason": "expired",
                    "grace_days_left": 0, "manager_reachable": manager_reachable,
                    "status": "EXPIRED"}

    if key_source == "mothership":
        # Licence lease (2026-12-20): Rental 7 days / Full 90 days
        # between successful LM check-ins. The check-in stamp is
        # HMAC-bound; editing it in the DB locks (tampered). Legacy
        # rows without a stamp fall back to last_validated_at until
        # the next successful verify stamps the check-in.
        lease_days = LEASE_DAYS.get(mode, LEASE_DEFAULT_DAYS)
        warn_days = LEASE_WARN_DAYS.get(mode, LEASE_DEFAULT_WARN_DAYS)
        checkin, checkin_tampered = read_last_checkin(lic_data)
        if checkin_tampered:
            return {"activated": False, "reason": "tampered",
                    "grace_days_left": 0, "lease_days_left": 0,
                    "lease_warning": False, "lease_days": lease_days,
                    "manager_reachable": manager_reachable,
                    "status": "LOCKED"}
        if checkin is None:
            last_verified = _parse_datetime(lic_data.get("last_validated_at"))
            checkin = last_verified.date() if last_verified else None
        if checkin is None:
            return {"activated": True, "reason": "active",
                    "grace_days_left": lease_days,
                    "lease_days_left": lease_days,
                    "lease_warning": False, "lease_days": lease_days,
                    "manager_reachable": manager_reachable,
                    "status": "ACTIVE"}
        days_since = max(0, (today - checkin).days)
        lease_left = lease_days - days_since
        if lease_left <= 0:
            return {"activated": False, "reason": "grace_exhausted",
                    "grace_days_left": 0, "lease_days_left": 0,
                    "lease_warning": False, "lease_days": lease_days,
                    "manager_reachable": manager_reachable,
                    "status": "ACTIVE"}
        return {"activated": True, "reason": "active",
                "grace_days_left": lease_left,
                "lease_days_left": lease_left,
                "lease_warning": lease_left <= warn_days,
                "lease_days": lease_days,
                "manager_reachable": manager_reachable,
                "status": "ACTIVE"}
    return {"activated": True, "reason": "active",
            "grace_days_left": GRACE_DAYS,
            "manager_reachable": manager_reachable,
            "status": "ACTIVE"}


def is_activated(lic_data=None):
    """True when the stored activation currently satisfies the gate."""
    try:
        return bool(activation_state(lic_data=lic_data)["activated"])
    except Exception:
        return False


def deactivate_for_hardware_change():
    """Deactivate this installation after a hardware-key mismatch.

    Round 4 (2026-11-21) re-registration flow: the License Manager
    answered a verify with 403 INVALID_KEY_OR_HARDWARE, which means
    the machine's hardware key no longer matches the one the stored
    software key was issued for (server changed or LAN card changed;
    the Manager also revokes the old software key the moment the
    vendor issues a new one). The stored software key is therefore
    cleared — the installation is unactivated, the frontend gate
    sends the operator to the Register page, and only a fresh
    activation with the NEW software key (for the CURRENT hardware
    key) can open sign-in again. Company, expiry, node limit and
    mode are kept on the row so the Register page can show them; the
    Manager token is wiped with the key. The PREVIOUS stored hardware
    key is kept (not overwritten with the current one) so the change
    stays visible — ``hardware_key_changed()`` keeps reporting True
    and the Register page keeps showing its "hardware changed"
    notice — until a successful re-activation stores the new
    hardware key. Never raises; returns True when the row was
    cleared.
    """
    now = _now_str()
    try:
        from app.core.db import get_license_data, save_license_data
        lic_data = get_license_data() or {}
        save_license_data(
            lic_data.get("hw_key", ""), "", lic_data.get("company", ""),
            lic_data.get("reg_date", ""), lic_data.get("expiry", ""),
            max_nodes=str(lic_data.get("max_nodes", "1") or "1"),
            status="UNLICENSED",
            license_token="",
            manager_reachable=True, last_reverify_at=now)
        logger.warning(
            "Hardware key changed: License Manager rejected the stored "
            "software key (INVALID_KEY_OR_HARDWARE). Installation "
            "deactivated; re-registration required.")
        return True
    except Exception as exc:
        logger.warning("Hardware-change deactivation failed: %s", exc)
        return False


def reverify_once(_post=None, force=False):
    """Re-verify the stored Manager activation once, in the background.

    Returns a dict with ``outcome``: ``active`` (Manager confirmed),
    ``expired`` / ``revoked`` (Manager says so — stored as such),
    ``hardware_mismatch`` (Manager answered 403
    INVALID_KEY_OR_HARDWARE — the hardware key changed, so the
    installation is deactivated and the Register page is shown),
    ``unreachable`` (nothing changed except the reachability record),
    or ``skipped`` (nothing stored to verify). Never raises and never
    blocks: it only ever updates license_vault, it never gates.
    """
    now = _now_str()
    try:
        from app.core.db import (get_license_data, save_license_data,
                                 get_pending_registration,
                                 save_pending_registration,
                                 clear_pending_registration)
        from app.core.hardware import get_current_hardware_key, get_hardware_key
        lic_data = get_license_data()
        # Register redesign (2026-11-25, WS2): pick up an offline-
        # saved pending registration. The pending record is verified
        # on the next online check-in — this function IS that
        # check-in (boot + once daily). A successful Manager verify
        # stores a normal activation (which opens the gate) and
        # clears the pending row. Any other outcome keeps the pending
        # row (only last_checked_at advances) so the operator can
        # correct the key on the Register page; login stays BLOCKED
        # throughout because the pending row never touches
        # license_vault. When the installation is already activated
        # the pending row is stale and is simply cleared.
        pending = get_pending_registration()
        if pending:
            if is_activated(lic_data):
                clear_pending_registration()
            else:
                # Same single-source resolver (WS1): the env override
                # wins even over the URL saved with the pending
                # record; otherwise the pending record's URL is the
                # "stored" value, ahead of any vault manager_url.
                p_manager_url = get_manager_url({
                    "manager_url": (pending.get("manager_url") or "").strip()
                    or (lic_data or {}).get("manager_url") or "",
                })
                p_hw_key = get_current_hardware_key() or get_hardware_key()
                p_data, p_error, _p_msg = verify_with_manager(
                    p_manager_url, p_hw_key, pending["software_key"],
                    timeout=REVERIFY_TIMEOUT_SECONDS, _post=_post)
                if p_error is None and p_data is not None:
                    store_manager_activation(
                        p_hw_key, pending["software_key"],
                        pending.get("company") or "", p_manager_url, p_data,
                        software_mode=pending.get("software_mode") or "Rental",
                        registration_type=pending.get("registration_type") or "New")
                    clear_pending_registration()
                    return {"outcome": "active",
                            "via": "pending_registration"}
                # Any failure: keep the pending record, record the
                # attempt, and report the outcome honestly. A wrong
                # key is NOT deleted — the operator corrects it on
                # the Register page (online activate with the right
                # key, or a fresh offline save).
                save_pending_registration(
                    pending.get("hardware_key") or p_hw_key,
                    pending["software_key"],
                    pending.get("company") or "",
                    manager_url=pending.get("manager_url") or "",
                    software_mode=pending.get("software_mode") or "Rental",
                    registration_type=pending.get("registration_type") or "New",
                    saved_at=pending.get("saved_at") or "",
                    last_checked_at=now)
                if p_error == "MANAGER_UNREACHABLE":
                    return {"outcome": "pending_unreachable"}
                if p_error == "INVALID_KEY_OR_HARDWARE":
                    return {"outcome": "pending_invalid"}
                if p_error == "LICENSE_EXPIRED":
                    return {"outcome": "pending_expired"}
                if p_error == "LICENSE_REVOKED":
                    return {"outcome": "pending_revoked"}
                return {"outcome": "pending_unreachable"}
        if not lic_data or not (lic_data.get("lic_key") or "").strip():
            return {"outcome": "skipped"}
        if str(lic_data.get("key_source") or "") != "mothership":
            return {"outcome": "skipped"}
        if not force and str(lic_data.get("status") or "").strip().upper() in (
                "REVOKED", "SUSPENDED", "DEACTIVATED", "LOCKED"):
            # Background re-verify leaves a revoked licence alone;
            # force=True (login attempt / Update Online, owner spec
            # 2026-12-20) pings LM so re-activation unlocks at the
            # next login. Offline: unreachable -> stored lock stands.
            return {"outcome": "skipped"}
        manager_url = get_manager_url(lic_data)
        # Round 4 (2026-11-21): send the CURRENT machine fingerprint,
        # not the stored one. The stored fingerprint is deliberately
        # stable and would hide a server / LAN-card change; the
        # Manager must see the fingerprint this machine has now, so
        # a mismatch comes back as 403 INVALID_KEY_OR_HARDWARE and
        # the re-registration flow starts. Fall back to the stored
        # value only when no current source is readable at all.
        hw_key = get_current_hardware_key() or get_hardware_key()
        data, error_code, _message = verify_with_manager(
            manager_url, hw_key, lic_data["lic_key"],
            timeout=REVERIFY_TIMEOUT_SECONDS, _post=_post)
        if error_code is None and data is not None:
            store_manager_activation(
                hw_key, lic_data["lic_key"],
                lic_data.get("company") or "", manager_url, data)
            return {"outcome": "active"}
        if error_code == "MANAGER_UNREACHABLE":
            save_license_data(
                hw_key, lic_data["lic_key"], lic_data.get("company", ""),
                lic_data.get("reg_date", ""), lic_data.get("expiry", ""),
                max_nodes=str(lic_data.get("max_nodes", "1") or "1"),
                status=lic_data.get("status") or "ACTIVE",
                manager_reachable=False, last_reverify_at=now)
            return {"outcome": "unreachable"}
        if error_code == "INVALID_KEY_OR_HARDWARE":
            # The hardware key changed (or the key was never issued
            # for this hardware). The stored key is dead — the
            # Manager revokes the old software key the moment a new
            # one is issued for the new hardware — so deactivate at
            # once and send the operator to the Register page with
            # the CURRENT hardware key shown there.
            deactivate_for_hardware_change()
            return {"outcome": "hardware_mismatch"}
        if error_code in ("LICENSE_EXPIRED", "LICENSE_REVOKED"):
            store_manager_lock(error_code, data, hw_key=hw_key)
            return {"outcome": ("expired" if error_code == "LICENSE_EXPIRED"
                                 else "revoked")}
        save_license_data(
            hw_key, lic_data["lic_key"], lic_data.get("company", ""),
            lic_data.get("reg_date", ""), lic_data.get("expiry", ""),
            max_nodes=str(lic_data.get("max_nodes", "1") or "1"),
            status=lic_data.get("status") or "ACTIVE",
            manager_reachable=False, last_reverify_at=now)
        return {"outcome": "unreachable"}
    except Exception as exc:
        logger.warning("Background licence re-verify failed: %s", exc)
        return {"outcome": "unreachable"}


_monitor_started = False


def _monitor_loop():
    """Boot re-verify, then once daily. Runs in a daemon thread; any
    failure is logged and the loop keeps its daily schedule."""
    try:
        reverify_once()
    except Exception as exc:  # pragma: no cover - defence in depth
        logger.warning("Licence re-verify at boot failed: %s", exc)
    while True:
        try:
            time.sleep(REVERIFY_INTERVAL_SECONDS)
            reverify_once()
        except Exception as exc:  # pragma: no cover - defence in depth
            logger.warning("Licence re-verify failed: %s", exc)


def start_activation_monitor():
    """Start the background re-verify thread (once per process).
    Best effort and non-blocking: it never raises and never delays
    boot — the thread does the first re-verify itself."""
    global _monitor_started
    if _monitor_started:
        return
    _monitor_started = True
    try:
        thread = threading.Thread(target=_monitor_loop, name="license-reverify",
                                  daemon=True)
        thread.start()
    except Exception as exc:
        logger.warning("Could not start licence re-verify thread: %s", exc)


# --- Daily 12:00 offline expiry (owner order 2026-11-21) -------------
# A Rental Manager activation whose stored valid_upto (license_vault
# .expiry) has passed expires OFFLINE — no License Manager contact is
# needed, so it works even when the Manager is unreachable. The flip
# is persisted (status EXPIRED) so the hard gate blocks sign-in and
# the status endpoint reports it. Full never flips. Unknown/empty
# mode (legacy rows, signed keys) never flips either: those keep the
# existing transient behaviour in activation_state. Scheduler style
# follows the backup scheduler (app/api/backup.py): an hourly daemon
# loop, once-per-day guard in setup_state, semantics "runs when the
# backend is up at that hour; if it was down at noon, runs at the
# next hourly check after startup".
_EXPIRY_CHECK_HOUR = 0  # midnight (owner order 2026-12-20)
_EXPIRY_LAST_RUN_KEY = "license_expiry_last_run"
_expiry_monitor_started = False


def _expiry_last_run_date():
    """Date (YYYY-MM-DD) the 12:00 expiry check last ran, "" if never."""
    try:
        from app.core.db import get_safe_conn
        conn = get_safe_conn()
        row = conn.execute(
            "SELECT value FROM setup_state WHERE key = ?",
            (_EXPIRY_LAST_RUN_KEY,)).fetchone()
        conn.close()
        if row and row[0]:
            return str(row[0]).strip()
    except Exception:
        pass
    return ""


def _expiry_mark_run(date_str):
    try:
        from app.core.db import get_safe_conn
        conn = get_safe_conn()
        conn.execute(
            "INSERT INTO setup_state (key, value, updated_at)"
            " VALUES (?, ?, datetime('now', 'localtime'))"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value,"
            " updated_at = datetime('now', 'localtime')",
            (_EXPIRY_LAST_RUN_KEY, date_str))
        conn.commit()
        conn.close()
    except Exception as exc:
        logger.warning("Could not record licence expiry run: %s", exc)


def check_daily_expiry(now=None):
    """Run one offline-expiry check (the 12:00 job's work).

    ``now`` is a datetime, injectable for tests (do not wait for
    noon). Returns {"outcome": "active" | "expired" | "skipped" |
    "error"}. Only an ACTIVE Manager activation with stored mode
    Rental and today past its stored expiry flips to EXPIRED. Never
    raises.
    """
    now = now or datetime.datetime.now()
    today = now.date()
    record_last_seen(today=today)
    try:
        from app.core.db import get_license_data, save_license_data
        from app.core.license import parse_date
        lic_data = get_license_data()
        if not lic_data or not (lic_data.get("lic_key") or "").strip():
            return {"outcome": "skipped"}
        if str(lic_data.get("key_source") or "") != "mothership":
            return {"outcome": "skipped"}
        if str(lic_data.get("status") or "").strip().upper() != "ACTIVE":
            return {"outcome": "skipped"}
        # Signed record wins over plaintext columns (2026-12-20).
        record, record_sig, record_present = parse_stored_licence_record(lic_data)
        if record_present and (record is None
                               or not verify_licence_record(record, record_sig)):
            return {"outcome": "tampered"}
        eff_today, _ct = effective_today(lic_data, today)
        today = eff_today
        if record_present and record:
            if record.get("valid_upto"):
                lic_data = dict(lic_data, expiry=str(record["valid_upto"]))
            if record.get("software_mode"):
                lic_data = dict(lic_data,
                                software_mode=str(record["software_mode"]))
        mode = normalize_software_mode(lic_data.get("software_mode"))
        if mode != "Rental":
            # Full never auto-expires; unknown/empty mode keeps the
            # legacy transient behaviour (no persisted flip here).
            return {"outcome": "skipped"}
        expiry_date = parse_date(lic_data.get("expiry"))
        if expiry_date is None:
            return {"outcome": "skipped"}
        if today <= expiry_date:
            return {"outcome": "active"}
        save_license_data(
            lic_data.get("hw_key", ""), lic_data.get("lic_key", ""),
            lic_data.get("company", ""), lic_data.get("reg_date", ""),
            lic_data.get("expiry", ""),
            max_nodes=str(lic_data.get("max_nodes", "1") or "1"),
            status="EXPIRED")
        logger.warning(
            "Licence expired offline: Rental valid_upto %s passed; "
            "status set to EXPIRED", lic_data.get("expiry"))
        return {"outcome": "expired"}
    except Exception as exc:
        logger.warning("Daily licence expiry check failed: %s", exc)
        return {"outcome": "error"}


def _expiry_due(now):
    """True when the 12:00 check has not run yet today and the hour
    has come (hour >= 12, so a backend that was down at noon runs it
    at the next hourly check after startup)."""
    if now.hour < _EXPIRY_CHECK_HOUR:
        return False
    return _expiry_last_run_date() != now.strftime("%Y-%m-%d")


def _expiry_loop():
    """Hourly check for the 12:00 offline expiry (daemon thread)."""
    while True:
        try:
            now = datetime.datetime.now()
            if _expiry_due(now):
                # Daily sync first (2026-12-20): LM edits (date
                # shortened, Inactive, renewal) are picked up here
                # when the Manager is reachable; offline, the signed
                # record + date check below still enforces expiry.
                try:
                    reverify_once()
                except Exception:
                    pass
                check_daily_expiry(now=now)
                _expiry_mark_run(now.strftime("%Y-%m-%d"))
        except Exception as exc:  # pragma: no cover - defence in depth
            logger.warning("Licence expiry monitor failed: %s", exc)
        time.sleep(3600)


def start_expiry_monitor():
    """Start the daily 12:00 offline-expiry thread (once per process).
    Best effort and non-blocking like the re-verify monitor."""
    global _expiry_monitor_started
    if _expiry_monitor_started:
        return
    _expiry_monitor_started = True
    try:
        thread = threading.Thread(target=_expiry_loop, name="license-expiry",
                                  daemon=True)
        thread.start()
    except Exception as exc:
        logger.warning("Could not start licence expiry monitor: %s", exc)
