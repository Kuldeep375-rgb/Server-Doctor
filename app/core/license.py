"""Server Doctor — licence honesty core (Phase 3, blueprint section 10.8).

This module is the single source of truth for everything licence-related:

* Local signed-key validation (Ed25519, pure standard library — no new
  dependency, so a fresh Master install needs no extra package).
  A licence key is ``SD1.<payload>.<signature>`` where the payload is a
  canonical JSON object (company, tier, max_nodes, expires) and the
  signature is Ed25519 over the payload segment. Only keys signed with
  the vendor private key validate; the public key is embedded below.
  The private key is NOT in this repository — it lives with the owner
  (see ``tools/make_license_key.py`` and the Phase 3 progress notes).
* Honest licence status: expiry NEVER blocks monitoring. Monitoring,
  alerting, the dashboard and node data keep working in every licence
  state. The only thing a licence ever limits is enrolling NEW nodes,
  and only up to a clearly stated limit.
* Free tier: 5 nodes, free forever, full features, no expiry.
* Offline grace: 30 days past expiry (or past a failed online
  re-validation) before any restriction applies at all.
* Usage warnings at 80% and 95% of the node limit, recorded once per
  threshold crossing as an incident so they show up in Alerts.

Node load: zero — everything here runs on the master only.

Big-tool parity (blueprint section 10.8 / research-scratch/license-system.md):
* Nagios XI — per-node pricing, hard block on ADDING nodes only, keeps
  monitoring after maintenance expiry. This module copies that.
* PRTG — 30-day trial degrading to a useful free tier, offline
  activation, full feature set at every tier. Copied: free tier + offline key.
* Datadog / Dynatrace — auto-charge overages and UI lockout with data
  deletion on expiry. Explicitly NOT copied: no auto-charge exists in
  this product, and expiry never locks the UI or deletes data.
* New Relic — warning at 85% before a hard stop. Copied as 80%/95%
  warnings, but the "hard stop" here only ever refuses a NEW node.
"""

import base64
import binascii
import datetime
import hashlib
import json
import os

# ---------------------------------------------------------------------------
# Constants (blueprint section 10.8)
# ---------------------------------------------------------------------------

FREE_NODE_LIMIT = 5
GRACE_DAYS = 30
WARN_80_PERCENT = 80
WARN_95_PERCENT = 95

# Vendor Ed25519 public key (32 bytes, hex). The matching private key is
# held by the owner only and is never stored in this repository. To rotate
# the keypair, generate a new one with tools/make_license_key.py --new-keypair
# and replace this value; note that keys signed with the old private key
# stop validating after rotation, so every customer key must be reissued.
VENDOR_PUBLIC_KEY_HEX = "8af7511970e4859f7f05edc8495f4be62be7517e374c7d86629a70bd6b484918"

KEY_PREFIX = "SD1"


# ---------------------------------------------------------------------------
# Ed25519 verification (RFC 8032, pure standard library)
# ---------------------------------------------------------------------------
# Small, well-known arithmetic. Correctness is proven by the test suite,
# which cross-checks sign/verify against the `cryptography` package and
# checks tamper rejection. The server only ever VERIFIES; signing lives
# in tools/make_license_key.py and uses the same functions.

_Q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493


def _hint(data: bytes) -> int:
    return int.from_bytes(hashlib.sha512(data).digest(), "little")


def _point_add(point_p, point_q):
    # Twisted Edwards curve -x^2 + y^2 = 1 + d*x^2*y^2 (a = -1), so the
    # y-coordinate of the sum uses +x1*x2, not -x1*x2: with the minus
    # sign, P + (-P) does not come out as the identity point.
    x1, y1 = point_p
    x2, y2 = point_q
    d = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
    x3 = (x1 * y2 + x2 * y1) * pow(1 + d * x1 * x2 * y1 * y2, _Q - 2, _Q)
    y3 = (y1 * y2 + x1 * x2) * pow(1 - d * x1 * x2 * y1 * y2, _Q - 2, _Q)
    return [x3 % _Q, y3 % _Q]


def _x_recover(y: int) -> int:
    d = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
    xx = (y * y - 1) * pow(d * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * pow(2, (_Q - 1) // 4, _Q)) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BASE_Y = (4 * pow(5, _Q - 2, _Q)) % _Q
_BASE_X = _x_recover(_BASE_Y)
_BASE_POINT = [_BASE_X % _Q, _BASE_Y % _Q]


def _scalarmult(point, scalar: int):
    if scalar == 0:
        return [0, 1]
    half = _scalarmult(point, scalar // 2)
    doubled = _point_add(half, half)
    if scalar & 1:
        return _point_add(doubled, point)
    return doubled


def _encode_point(point) -> bytes:
    x, y = point
    bits = (y & ((1 << 255) - 1)) | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


def _decode_point(data: bytes):
    if len(data) != 32:
        raise ValueError("encoded point must be 32 bytes")
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    x = _x_recover(y)
    if (x & 1) != ((int.from_bytes(data, "little") >> 255) & 1):
        x = _Q - x
    point = [x, y]
    d = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
    if (-x * x + y * y - 1 - d * x * x * y * y) % _Q != 0:
        raise ValueError("point is not on the curve")
    return point


def _public_key_from_seed(seed: bytes) -> bytes:
    hashed = hashlib.sha512(seed).digest()
    scalar = 2 ** 254 + sum(2 ** i * ((hashed[i // 8] >> (i % 8)) & 1)
                             for i in range(3, 254))
    return _encode_point(_scalarmult(_BASE_POINT, scalar))


def _sign_with_seed(message: bytes, seed: bytes) -> bytes:
    hashed = hashlib.sha512(seed).digest()
    scalar = 2 ** 254 + sum(2 ** i * ((hashed[i // 8] >> (i % 8)) & 1)
                             for i in range(3, 254))
    public = _encode_point(_scalarmult(_BASE_POINT, scalar))
    nonce = _hint(hashed[32:] + message)
    commitment = _encode_point(_scalarmult(_BASE_POINT, nonce))
    challenge = _hint(commitment + public + message)
    proof = (nonce + challenge * scalar) % _L
    return commitment + proof.to_bytes(32, "little")


_ED25519_VERIFY_CACHE = {}


def ed25519_verify(signature: bytes, message: bytes, public_key: bytes) -> bool:
    """Return True only if the Ed25519 signature is valid. Never raises
    for malformed input — a bad signature is simply invalid.

    Speed (2026-12-20): the pure-Python path below costs ~2 s per call
    and the licence gate runs it on every request, so the Licence page
    took 5-10 s to load. Use the native ``cryptography`` verifier when
    available (microseconds) and cache results keyed by the exact
    signature+message+key, so a tampered record (different bytes)
    always re-verifies. The pure-Python path stays as fallback."""
    try:
        if len(signature) != 64 or len(public_key) != 32:
            return False
        cache_key = hashlib.sha256(
            signature + b"|" + public_key + b"|" + message).digest()
        cached = _ED25519_VERIFY_CACHE.get(cache_key)
        if cached is not None:
            return cached
        result = _ed25519_verify_uncached(signature, message, public_key)
        if len(_ED25519_VERIFY_CACHE) > 64:
            _ED25519_VERIFY_CACHE.clear()
        _ED25519_VERIFY_CACHE[cache_key] = result
        return result
    except Exception:
        return False


def _ed25519_verify_uncached(signature: bytes, message: bytes,
                             public_key: bytes) -> bool:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey)
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            signature, message)
        return True
    except ImportError:
        pass
    except Exception:
        return False
    try:
        commitment = _decode_point(signature[:32])
        signer = _decode_point(public_key)
        proof = int.from_bytes(signature[32:], "little")
        if proof >= _L:
            return False
        challenge = _hint(signature[:32] + public_key + message)
        left = _scalarmult(_BASE_POINT, proof)
        right = _point_add(commitment, _scalarmult(signer, challenge))
        return left == right
    except Exception:
        return False


def generate_keypair():
    """Generate a fresh Ed25519 keypair. Returns (seed_hex, public_hex).
    Used by tools/make_license_key.py only — never at server runtime."""
    seed = os.urandom(32)
    return seed.hex(), _public_key_from_seed(seed).hex()


# ---------------------------------------------------------------------------
# Signed licence keys: SD1.<base64url(payload)>.<base64url(signature)>
# ---------------------------------------------------------------------------

_VERIFY_CACHE = {}


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(text: str):
    try:
        padded = text + "=" * (-len(text) % 4)
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, binascii.Error):
        return None


def create_signed_key(payload: dict, seed_hex: str) -> str:
    """Sign a licence payload dict with the vendor private seed (hex).
    Used by tools/make_license_key.py only — never at server runtime."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    payload_segment = _b64url_encode(canonical.encode("utf-8"))
    seed = bytes.fromhex(seed_hex)
    signature = _sign_with_seed(payload_segment.encode("ascii"), seed)
    return "%s.%s.%s" % (KEY_PREFIX, payload_segment, _b64url_encode(signature))


def parse_signed_key(key: str):
    """Parse a signed key without verifying it.

    Returns (payload_dict, error_string). The payload is returned only
    when the key is well formed JSON with the required fields; the error
    explains what is wrong. A parsed payload is NOT a trusted payload —
    call verify_signed_key() before trusting any field.
    """
    if not key or not isinstance(key, str):
        return None, "No licence key was provided."
    parts = key.strip().split(".")
    if len(parts) != 3 or parts[0] != KEY_PREFIX:
        return None, "Not a signed licence key."
    payload_raw = _b64url_decode(parts[1])
    if payload_raw is None:
        return None, "Licence key payload is not valid base64."
    try:
        payload = json.loads(payload_raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None, "Licence key payload is not valid JSON."
    if not isinstance(payload, dict):
        return None, "Licence key payload must be an object."
    if payload.get("v") != 1:
        return None, "Licence key version is not supported."
    try:
        max_nodes = int(payload.get("max_nodes", 0))
    except (TypeError, ValueError):
        return None, "Licence key has no valid node limit."
    if max_nodes < 1 or max_nodes > 100000:
        return None, "Licence key node limit is out of range."
    if not payload.get("expires") or parse_date(payload.get("expires")) is None:
        return None, "Licence key has no valid expiry date."
    return payload, None


def verify_signed_key(key: str):
    """Verify a signed licence key against the embedded vendor public key.

    Returns (payload_dict, error_string). On success the payload is
    trusted: it was signed by the vendor and has not been changed since.
    On failure the payload is None and the error says why. An expired
    payload still verifies — expiry is a status question, handled by
    get_license_status(), not a signature question.
    """
    if not key or not isinstance(key, str):
        return None, "No licence key was provided."
    cache_key = hashlib.sha256(key.strip().encode("utf-8")).hexdigest()
    if cache_key in _VERIFY_CACHE:
        return _VERIFY_CACHE[cache_key]
    payload, error = parse_signed_key(key)
    if error is not None:
        result = (None, error)
        _VERIFY_CACHE[cache_key] = result
        return result
    if VENDOR_PUBLIC_KEY_HEX.startswith("REPLACE-ME"):
        result = (None, "No vendor public key is configured on this server.")
        _VERIFY_CACHE[cache_key] = result
        return result
    try:
        public_key = bytes.fromhex(VENDOR_PUBLIC_KEY_HEX)
    except ValueError:
        result = (None, "The vendor public key on this server is malformed.")
        _VERIFY_CACHE[cache_key] = result
        return result
    parts = key.strip().split(".")
    signature = _b64url_decode(parts[2])
    if signature is None:
        result = (None, "Licence key signature is not valid base64.")
        _VERIFY_CACHE[cache_key] = result
        return result
    if not ed25519_verify(signature, parts[1].encode("ascii"), public_key):
        result = (None, "Licence key signature is invalid. The key was not "
                         "issued by Deep Softwares or has been changed.")
        _VERIFY_CACHE[cache_key] = result
        return result
    result = (payload, None)
    _VERIFY_CACHE[cache_key] = result
    return result


def is_signed_key_format(key: str) -> bool:
    """True when the key at least looks like a signed key (SD1.x.y)."""
    if not key or not isinstance(key, str):
        return False
    parts = key.strip().split(".")
    return len(parts) == 3 and parts[0] == KEY_PREFIX


def mask_key(key: str) -> str:
    """Show only the ends of a stored key — the full key is never sent
    to any client. Returns "" when no key is stored."""
    if not key:
        return ""
    clean = str(key).strip()
    if len(clean) <= 8:
        return "••••"
    return "%s…%s" % (clean[:6], clean[-4:])


# ---------------------------------------------------------------------------
# Dates and status
# ---------------------------------------------------------------------------

_DATE_FORMATS = ("%Y-%m-%d", "%d-%m-%Y", "%Y/%m/%d", "%d/%m/%Y",
                 "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S")


def parse_date(value):
    """Parse the many date shapes stored in license_vault. Returns a
    datetime.date, or None when the value is empty, "-" or unparseable.
    An unparseable expiry is treated as "no expiry recorded", never as
    expired — an unknown date must not lock anyone out."""
    if not value:
        return None
    text = str(value).strip()
    if text in ("-", "None", ""):
        return None
    for fmt in _DATE_FORMATS:
        try:
            return datetime.datetime.strptime(text, fmt).date()
        except ValueError:
            continue
    try:
        return datetime.date.fromisoformat(text[:10])
    except ValueError:
        return None


def _nodes_used(nodes_used=None) -> int:
    if nodes_used is not None:
        try:
            return max(0, int(nodes_used))
        except (TypeError, ValueError):
            return 0
    try:
        from app.core.state import REALTIME_NODES
        return len(REALTIME_NODES)
    except Exception:
        return 0


def _stored_status(lic_data):
    if not lic_data:
        return ""
    return str(lic_data.get("status") or "").strip().upper()


def get_license_status(lic_data=None, nodes_used=None, today=None):
    """Compute the honest licence status from one license_vault row.

    Never blocks monitoring: the returned dict always carries
    ``monitoring: "running"`` and ``monitoring_blocked: False`` in every
    state, including expired and revoked. The only restriction the
    licence ever imposes is on enrolling NEW nodes, expressed as
    ``enrollment_limit`` (the operative cap for adding a node) and, when
    that cap is already reached, one entry in ``restricted_features``.

    Status values: UNLICENSED, ACTIVE, GRACE, EXPIRED, REVOKED.
    """
    if today is None:
        today = datetime.date.today()
    if lic_data is None:
        try:
            import app.core.db as _db
            lic_data = _db.get_license_data()
        except Exception:
            lic_data = None
    used = _nodes_used(nodes_used)
    stored = _stored_status(lic_data)
    raw_key = (lic_data or {}).get("lic_key") or ""
    company = (lic_data or {}).get("company") or ""
    reg_date = (lic_data or {}).get("reg_date") or ""
    expiry_raw = (lic_data or {}).get("expiry") or ""

    # --- No licence at all: not activated; the gate locks the panel. ---
    if not lic_data or not raw_key:
        return _build_status(
            status="UNLICENSED", tier="community", key_source="none",
            signature_valid=None, node_limit=FREE_NODE_LIMIT,
            enrollment_limit=FREE_NODE_LIMIT, used=used, today=today,
            company=company, reg_date=reg_date, expiry_raw="",
            expiry_date=None, key_masked="", stored_status=stored,
            grace_ends=None, days_to_expiry=None,
            note="No licence key is installed. This server is not activated. "
                 "Open the licence activation page and activate it with the "
                 "License Manager before signing in.",
        )

    # --- What kind of key is stored? ---
    key_source = (lic_data or {}).get("key_source") or ""
    signature_valid = (lic_data or {}).get("signature_valid")
    payload = None
    if is_signed_key_format(raw_key):
        key_source = "signed_key"
        payload, _err = verify_signed_key(raw_key)
        signature_valid = payload is not None
        if payload is not None:
            expiry_raw = str(payload.get("expires") or expiry_raw)
    elif not key_source:
        # A short key activated through the licence server before signed
        # keys existed. It is a real licence; it is simply not locally
        # signed, and the status says so instead of pretending otherwise.
        key_source = "mothership"
        signature_valid = False

    tier = (lic_data or {}).get("tier") or ""
    if payload is not None and payload.get("tier"):
        tier = str(payload["tier"])
    if not tier:
        tier = "licensed" if key_source == "mothership" else "community"

    try:
        node_limit = int(str((lic_data or {}).get("max_nodes") or "1").strip() or 1)
    except ValueError:
        node_limit = 1
    if payload is not None:
        node_limit = int(payload["max_nodes"])
    node_limit = max(1, node_limit)

    expiry_date = parse_date(expiry_raw)
    days_to_expiry = (expiry_date - today).days if expiry_date else None

    # --- Revocation (including the old stored LOCKED state) never locks
    # monitoring either. It ends the paid entitlement, not the product. ---
    if stored in ("REVOKED", "SUSPENDED", "DEACTIVATED", "LOCKED"):
        return _build_status(
            status="REVOKED", tier=tier, key_source=key_source,
            signature_valid=signature_valid, node_limit=node_limit,
            enrollment_limit=FREE_NODE_LIMIT, used=used, today=today,
            company=company, reg_date=reg_date, expiry_raw=expiry_raw,
            expiry_date=expiry_date, key_masked=mask_key(raw_key),
            stored_status=stored, grace_ends=None,
            days_to_expiry=days_to_expiry,
            note="This licence was revoked or suspended by the licence "
                 "server. Monitoring, alerting and the dashboard keep "
                 "working for the nodes already enrolled. New nodes can "
                 "only be added up to the free tier of %d nodes until a "
                 "valid licence is installed." % FREE_NODE_LIMIT,
        )

    # --- Expiry with a 30-day grace period. ---
    if expiry_date is not None and today > expiry_date:
        # Round 4 (2026-11-21) Full display fix: a Full Manager
        # licence NEVER expires on its valid_upto — the gate in
        # activation_state() already skips the expiry check for it —
        # so this computed status must agree with the gate instead of
        # reporting EXPIRED/GRACE while sign-in stays open. A Full
        # licence past valid_upto is ACTIVE here, with a note saying
        # so. This is display-only: the 30-day offline-reverify grace
        # (last_validated_at) is untouched and still gates a Full
        # licence the Manager has not been heard from in 30+ days.
        # Signed keys and Rental/unknown-mode rows keep the grace /
        # expired behaviour below exactly as before.
        if (key_source == "mothership"
                and str((lic_data or {}).get("software_mode") or "")
                .strip().lower() == "full"):
            return _build_status(
                status="ACTIVE", tier=tier, key_source=key_source,
                signature_valid=signature_valid, node_limit=node_limit,
                enrollment_limit=node_limit, used=used, today=today,
                company=company, reg_date=reg_date, expiry_raw=expiry_raw,
                expiry_date=expiry_date, key_masked=mask_key(raw_key),
                stored_status=stored, grace_ends=None,
                days_to_expiry=days_to_expiry,
                note="This is a Full licence: it never expires on its "
                     "valid_upto date (%s), so it stays active. "
                     "Monitoring, alerting and the dashboard keep "
                     "working." % expiry_date.isoformat(),
            )
        grace_ends = expiry_date + datetime.timedelta(days=GRACE_DAYS)
        if today <= grace_ends:
            return _build_status(
                status="GRACE", tier=tier, key_source=key_source,
                signature_valid=signature_valid, node_limit=node_limit,
                enrollment_limit=node_limit, used=used, today=today,
                company=company, reg_date=reg_date, expiry_raw=expiry_raw,
                expiry_date=expiry_date, key_masked=mask_key(raw_key),
                stored_status=stored, grace_ends=grace_ends,
                days_to_expiry=days_to_expiry,
                note="This licence expired on %s. Nothing is restricted "
                     "during the %d-day grace period, which ends on %s. "
                     "Monitoring, alerting and the dashboard keep working."
                     % (expiry_date.isoformat(), GRACE_DAYS,
                        grace_ends.isoformat()),
            )
        return _build_status(
            status="EXPIRED", tier=tier, key_source=key_source,
            signature_valid=signature_valid, node_limit=node_limit,
            enrollment_limit=FREE_NODE_LIMIT, used=used, today=today,
            company=company, reg_date=reg_date, expiry_raw=expiry_raw,
            expiry_date=expiry_date, key_masked=mask_key(raw_key),
            stored_status=stored, grace_ends=grace_ends,
            days_to_expiry=days_to_expiry,
            note="This licence expired on %s and the %d-day grace period "
                 "ended on %s. Monitoring, alerting and the dashboard keep "
                 "working for the nodes already enrolled. New nodes can "
                 "only be added up to the free tier of %d nodes until the "
                 "licence is renewed." % (expiry_date.isoformat(), GRACE_DAYS,
                                          grace_ends.isoformat(),
                                          FREE_NODE_LIMIT),
        )

    # --- Active licence. ---
    return _build_status(
        status="ACTIVE", tier=tier, key_source=key_source,
        signature_valid=signature_valid, node_limit=node_limit,
        enrollment_limit=node_limit, used=used, today=today,
        company=company, reg_date=reg_date, expiry_raw=expiry_raw,
        expiry_date=expiry_date, key_masked=mask_key(raw_key),
        stored_status=stored, grace_ends=None,
        days_to_expiry=days_to_expiry,
        note="Licence is active. Monitoring, alerting and the dashboard "
             "work normally.",
    )


def _build_status(status, tier, key_source, signature_valid, node_limit,
                  enrollment_limit, used, today, company, reg_date,
                  expiry_raw, expiry_date, key_masked, stored_status,
                  grace_ends, days_to_expiry, note):
    """Assemble the status dict. One builder so every state carries the
    same fields — a caller can never mistake a missing field for a lock."""
    enrollment_limit = max(1, int(enrollment_limit))
    usage_percent = round(100.0 * used / enrollment_limit) if enrollment_limit else 0
    warnings = []
    if used and enrollment_limit:
        ratio = used / enrollment_limit
        if ratio >= WARN_95_PERCENT / 100.0:
            warnings.append({
                "level": 95,
                "message": "You are using %d of %d nodes (%d%%). Add a node "
                           "beyond %d and enrolment will be refused until "
                           "nodes are removed or the licence is upgraded. "
                           "Monitoring of existing nodes is not affected."
                           % (used, enrollment_limit, usage_percent,
                              enrollment_limit),
            })
        elif ratio >= WARN_80_PERCENT / 100.0:
            warnings.append({
                "level": 80,
                "message": "You are using %d of %d nodes (%d%%). Plan a "
                           "licence upgrade before you reach the limit — "
                           "enrolment of new nodes stops at %d nodes."
                           % (used, enrollment_limit, usage_percent,
                              enrollment_limit),
            })
    restricted_features = []
    if used >= enrollment_limit:
        if status in ("EXPIRED", "REVOKED"):
            reason = ("The licence is %s, so new nodes can only be added up "
                      "to the free tier of %d nodes. %d node(s) are already "
                      "enrolled and they keep being monitored."
                      % (status.lower(), FREE_NODE_LIMIT, used))
        elif status == "UNLICENSED":
            reason = ("The free tier allows up to %d nodes and %d are "
                      "already enrolled. Remove a node or install a licence "
                      "key to add another. Existing nodes keep being "
                      "monitored." % (FREE_NODE_LIMIT, used))
        else:
            reason = ("The licence allows %d nodes and %d are already "
                      "enrolled. Remove a node or upgrade the licence to "
                      "add another. Existing nodes keep being monitored."
                      % (enrollment_limit, used))
        restricted_features.append({
            "feature": "new_node_enrollment",
            "reason": reason,
        })
    return {
        # Core state — always present, always honest.
        "status": status,
        "tier": tier,
        "key_source": key_source,
        "signature_valid": signature_valid,
        "monitoring": "running",
        "monitoring_blocked": False,
        # Counts and limits.
        "node_limit": node_limit,
        "enrollment_limit": enrollment_limit,
        "nodes_used": used,
        "usage_percent": usage_percent,
        "free_tier_limit": FREE_NODE_LIMIT,
        # Dates.
        "company": company,
        "reg_date": reg_date,
        "expiry": expiry_raw,
        "expiry_date": expiry_date.isoformat() if expiry_date else None,
        "days_to_expiry": days_to_expiry,
        "grace_days": GRACE_DAYS,
        "grace_ends": grace_ends.isoformat() if grace_ends else None,
        "grace_days_remaining": max(0, (grace_ends - today).days)
                                if grace_ends and status == "GRACE" else 0,
        # What is actually restricted, and the early warnings.
        "restricted_features": restricted_features,
        "warnings": warnings,
        "limit_reached": used >= enrollment_limit,
        # Key identity — masked, never the full key.
        "key_masked": key_masked,
        "key_present": bool(key_masked),
        # Backwards-compatible aliases for older UI code.
        "max_nodes": node_limit,
        "stored_status": stored_status,
        "message": note,
    }


def can_enroll_new_node(nodes_used=None, lic_data=None, today=None):
    """Decide whether a NEW node may be enrolled.

    Returns (allowed, reason). ``allowed`` is False only when the
    operative node cap is already reached. Existing nodes are never
    affected: this function is only consulted for new enrolments,
    installer downloads and first heartbeats of unknown nodes.
    """
    status = get_license_status(lic_data=lic_data, nodes_used=nodes_used,
                                today=today)
    used = status["nodes_used"]
    limit = status["enrollment_limit"]
    if used < limit:
        return True, ""
    if status["status"] in ("EXPIRED", "REVOKED"):
        return False, ("Licence is %s. Monitoring continues for the %d "
                       "node(s) already enrolled, but new nodes cannot be "
                       "added above the free tier of %d nodes until the "
                       "licence is renewed."
                       % (status["status"].lower(), used, FREE_NODE_LIMIT))
    if status["status"] == "UNLICENSED":
        return False, ("Free tier allows up to %d nodes and %d are already "
                       "enrolled. Remove a node or install a licence key "
                       "to add another. Existing nodes keep being monitored."
                       % (FREE_NODE_LIMIT, used))
    return False, ("Licence allows %d nodes and %d are already enrolled. "
                   "Remove a node or upgrade the licence to add another. "
                   "Existing nodes keep being monitored." % (limit, used))


def record_usage_warning(status=None):
    """Write a licence-usage incident the first time a warning threshold
    is crossed, and once more if usage climbs to the next threshold.

    The last warned level is stored in license_vault so a status poll
    every few seconds does not spam the incident log. Returns the
    warning dict that was recorded, or None when nothing was recorded.
    No Telegram/email is sent for usage warnings — the incident is the
    alert, visible on the Dashboard and the Alerts page.
    """
    if status is None:
        status = get_license_status()
    warnings = status.get("warnings") or []
    if not warnings:
        return None
    level = str(warnings[0]["level"])
    try:
        import app.core.db as _db
        current = _db.get_license_data() or {}
        if str(current.get("last_usage_warning") or "") == level:
            return None
        # Keep the stored row honest: an install with no licence row at
        # all records the warning against an UNLICENSED row, never ACTIVE.
        _stored_status = current.get("status") if current else "UNLICENSED"
        _db.save_license_data(
            current.get("hw_key", ""), current.get("lic_key", ""),
            current.get("company", ""), current.get("reg_date", ""),
            current.get("expiry", ""),
            max_nodes=str(current.get("max_nodes", "1") or "1"),
            status=_stored_status or "UNLICENSED",
            last_usage_warning=level,
        )
        _db.save_incident(
            "LICENSE", "License", "license", "LICENSE_USAGE",
            "Licence usage at %d%%: %d of %d nodes in use. %s"
            % (status["usage_percent"], status["nodes_used"],
               status["enrollment_limit"], warnings[0]["message"]),
            "ACTIVE",
        )
    except Exception:
        return None
    return warnings[0]
