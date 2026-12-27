"""Sealed command payloads (Security Round, 2026-11-18).

Design (see SECURITY-ROUND-DESIGN-2026-11-18.md §3): the brief's
suggested X25519 + AES-GCM shape cannot be decrypted on the actual
agents — the Linux agent is stdlib + psutil with only the openssl CLI
(which cannot handle a GCM tag), and the Windows agent is .NET
Framework PowerShell (no X25519, no AesGcm). The construction used
here has the same properties (ephemeral key = forward secrecy,
Encrypt-then-MAC = tamper-evidence) with primitives both agents
really have:

  ephemeral ECDH P-256 + HKDF-SHA256 + AES-256-CBC + HMAC-SHA256

- The agent keypair is generated ON THE AGENT at enrolment (private
  key never leaves the node, 0600 file). The public key is sent in
  the enrol request and stored canonically as a raw 65-byte
  uncompressed EC point (base64) in ``agent_public_keys``.
- Envelope (JSON, stored in command_queue.payload when sealed):
  {"v":1, "alg":"ECDH-P256-HKDF-SHA256-AES256-CBC-HMACSHA256",
   "eph_pub":<b64 raw point>, "iv":<b64>, "ct":<b64>, "tag":<b64>}
  HKDF: salt = 32 zero bytes, info = b"server-doctor-sealed-v1",
  L = 64 -> 32-byte encryption key + 32-byte MAC key. The HMAC
  covers iv || ct. A flipped byte fails the MAC and the command is
  never executed — the agent reports ``sealed_decrypt_failed``.
- ``seal_payload_for_node`` is called at queue time by every dispatch
  site. A node with no registered public key, or a seal failure,
  falls back to the existing unsealed channel and the command is
  labelled "Unsealed" in the UI/log — never silently claimed sealed.
- Cost: one ECDH + one AES operation per command, at queue time on
  the master and once on the agent. Zero per-heartbeat work.
"""
import base64
import hashlib
import hmac
import json
import logging
import os
import secrets

_logger = logging.getLogger("server_doctor.sealing")

ALGORITHM = "ECDH-P256-HKDF-SHA256-AES256-CBC-HMACSHA256"
HKDF_INFO = b"server-doctor-sealed-v1"
SEAL_VERSION = 1

# Fixed DER prefix of a P-256 SubjectPublicKeyInfo (SEQUENCE + Algorithm
# Identifier for ecPublicKey + prime256v1 + BIT STRING header). The
# Linux agent rebuilds an SPKI PEM from a raw point with this prefix
# (stdlib only) so `openssl pkeyutl -derive` can use it.
_SPKI_PREFIX = bytes.fromhex(
    "3059301306072a8648ce3d020106082a8648ce3d030107034200"
)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def _hkdf_sha256(shared_secret: bytes, length: int = 64) -> bytes:
    """RFC 5869 HKDF-SHA256, salt = 32 zero bytes (no salt is stored
    per command; the ephemeral key already makes every seal unique)."""
    salt = b"\x00" * 32
    prk = hmac.new(salt, shared_secret, hashlib.sha256).digest()
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(prk, block + HKDF_INFO + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def _split_keys(shared_secret: bytes):
    material = _hkdf_sha256(shared_secret, 64)
    return material[:32], material[32:]


def raw_point_to_pem_spki(raw_point_b64: str) -> str:
    """Rebuild a PEM SPKI public key from a base64 raw uncompressed
    point (65 bytes, 0x04 || X || Y). Used by the Linux agent."""
    point = _unb64(raw_point_b64)
    if len(point) != 65 or point[0] != 0x04:
        raise ValueError("Public key point must be a 65-byte uncompressed point")
    der = _SPKI_PREFIX + point
    body = base64.b64encode(der).decode("ascii")
    lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    return "-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n" % lines


def pem_to_raw_point(pem_text: str) -> str:
    """Canonicalise a PEM EC public key to a base64 raw point."""
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    key = load_pem_public_key(pem_text.encode("utf-8"))
    numbers = key.public_numbers()
    x = numbers.x.to_bytes(32, "big")
    y = numbers.y.to_bytes(32, "big")
    return _b64(b"\x04" + x + y)


def canonicalise_public_key(value) -> str:
    """Accept a PEM string or {"format": "raw"|"pem", "x"/"y"/"pem"}
    and return the canonical base64 raw point. Raises ValueError on
    anything unusable — a bad key is never stored silently."""
    if isinstance(value, str):
        return pem_to_raw_point(value)
    if isinstance(value, dict):
        fmt = str(value.get("format") or "").lower()
        if fmt == "raw":
            x = _unb64(str(value.get("x") or ""))
            y = _unb64(str(value.get("y") or ""))
            if len(x) != 32 or len(y) != 32:
                raise ValueError("Raw public key needs 32-byte x and y")
            return _b64(b"\x04" + x + y)
        if fmt == "pem":
            return pem_to_raw_point(str(value.get("pem") or ""))
    raise ValueError("Unrecognised agent public key format")


def store_agent_public_key(node_id: str, public_key_value) -> bool:
    """Store (or replace) a node's public key, canonically. Returns
    False when the key is unusable — the node stays unsealed and the
    failure is logged, never silently accepted."""
    try:
        raw = canonicalise_public_key(public_key_value)
    except Exception as exc:
        _logger.warning("Refused unusable agent public key for %s: %s", node_id, exc)
        return False
    try:
        from app.core.db import get_safe_conn
        conn = get_safe_conn()
        conn.execute(
            "INSERT INTO agent_public_keys (node_id, public_key, key_format, "
            "algorithm, created_at) VALUES (?, ?, 'raw-point', ?, "
            "datetime('now','localtime')) ON CONFLICT(node_id) DO UPDATE SET "
            "public_key=excluded.public_key, algorithm=excluded.algorithm, "
            "created_at=excluded.created_at",
            (node_id, raw, ALGORITHM),
        )
        conn.commit()
        conn.close()
        return True
    except Exception as exc:
        _logger.warning("Could not store agent public key for %s: %s", node_id, exc)
        return False


def get_agent_public_key(node_id: str):
    try:
        from app.core.db import get_safe_conn
        conn = get_safe_conn()
        cur = conn.execute(
            "SELECT public_key FROM agent_public_keys WHERE node_id=?", (node_id,))
        row = cur.fetchone()
        conn.close()
        return row[0] if row else None
    except Exception:
        return None


def list_sealed_nodes():
    try:
        from app.core.db import get_safe_conn
        conn = get_safe_conn()
        cur = conn.execute("SELECT node_id FROM agent_public_keys ORDER BY node_id")
        rows = [r[0] for r in cur.fetchall()]
        conn.close()
        return rows
    except Exception:
        return []


def seal_payload(public_key_raw_b64: str, plaintext: bytes) -> dict:
    """Seal bytes for the holder of the matching private key."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    point = _unb64(public_key_raw_b64)
    if len(point) != 65 or point[0] != 0x04:
        raise ValueError("Public key point must be a 65-byte uncompressed point")
    x = int.from_bytes(point[1:33], "big")
    y = int.from_bytes(point[33:65], "big")
    peer_numbers = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1())
    peer_key = peer_numbers.public_key()
    ephemeral = ec.generate_private_key(ec.SECP256R1())
    shared = ephemeral.exchange(ec.ECDH(), peer_key)
    derived = HKDF(algorithm=hashes.SHA256(), length=64, salt=b"\x00" * 32,
                   info=HKDF_INFO).derive(shared)
    enc_key, mac_key = derived[:32], derived[32:]
    iv = secrets.token_bytes(16)
    pad_len = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad_len]) * pad_len
    encryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    tag = hmac.new(mac_key, iv + ciphertext, hashlib.sha256).digest()
    eph_numbers = ephemeral.public_key().public_numbers()
    eph_point = (b"\x04" + eph_numbers.x.to_bytes(32, "big")
                 + eph_numbers.y.to_bytes(32, "big"))
    return {
        "v": SEAL_VERSION,
        "alg": ALGORITHM,
        "eph_pub": _b64(eph_point),
        "iv": _b64(iv),
        "ct": _b64(ciphertext),
        "tag": _b64(tag),
    }


def unseal_with_private_key(private_key_pem: bytes, envelope: dict) -> bytes:
    """Reference unseal (master-side, used by tests to prove the
    construction; the agents run the same steps with openssl CLI /
    .NET). Raises ValueError on any tamper or mismatch — never
    returns plaintext on a failed MAC."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    if not isinstance(envelope, dict) or envelope.get("v") != SEAL_VERSION \
            or envelope.get("alg") != ALGORITHM:
        raise ValueError("Not a Server Doctor sealed envelope (v1)")
    point = _unb64(str(envelope["eph_pub"]))
    if len(point) != 65 or point[0] != 0x04:
        raise ValueError("Bad ephemeral public key in envelope")
    x = int.from_bytes(point[1:33], "big")
    y = int.from_bytes(point[33:65], "big")
    eph_key = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    private_key = load_pem_private_key(private_key_pem, password=None)
    shared = private_key.exchange(ec.ECDH(), eph_key)
    derived = HKDF(algorithm=hashes.SHA256(), length=64, salt=b"\x00" * 32,
                   info=HKDF_INFO).derive(shared)
    enc_key, mac_key = derived[:32], derived[32:]
    iv = _unb64(str(envelope["iv"]))
    ciphertext = _unb64(str(envelope["ct"]))
    tag = _unb64(str(envelope["tag"]))
    expected = hmac.new(mac_key, iv + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, tag):
        raise ValueError("Sealed payload authentication failed (tampered or wrong key)")
    decryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    pad_len = padded[-1]
    if pad_len < 1 or pad_len > 16 or padded[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Sealed payload padding is invalid")
    return padded[:-pad_len]


def seal_payload_for_node(node_id: str, payload: dict):
    """Queue-time sealing helper for every dispatch site.

    Returns (payload_json_str, sealed_flag). A node with no
    registered public key, or any seal failure, falls back to the
    existing unsealed channel — and the caller records sealed=0 so
    the command is labelled "Unsealed", never silently claimed
    sealed.
    """
    plain = json.dumps(payload)
    raw_pub = get_agent_public_key(node_id) if node_id else None
    if not raw_pub:
        return plain, 0
    try:
        envelope = seal_payload(raw_pub, plain.encode("utf-8"))
        return json.dumps(envelope), 1
    except Exception as exc:
        _logger.warning(
            "Sealing failed for node %s (%s); dispatching unsealed so the "
            "command is not lost. The command will be labelled Unsealed.",
            node_id, exc)
        return plain, 0


def sealed_command_stats():
    """Sealed vs unsealed dispatch counts (last 24 h) for the
    Security page. Never fails the page when the column is absent
    (pre-round databases)."""
    try:
        from app.core.db import get_safe_conn
        conn = get_safe_conn()
        try:
            cur = conn.execute(
                "SELECT sealed, COUNT(*) FROM command_queue WHERE "
                "datetime(timestamp) >= datetime('now', '-1 day') "
                "GROUP BY sealed")
            rows = {int(r[0] or 0): int(r[1]) for r in cur.fetchall()}
        except Exception:
            rows = {}
        conn.close()
        return {"sealed": rows.get(1, 0), "unsealed": rows.get(0, 0)}
    except Exception:
        return {"sealed": 0, "unsealed": 0}
