"""SSL Manager — Phase A backend (design: SSL-MANAGER-DESIGN.md) + Phase B
ACME auto-renew (design §13).

Expiry monitoring + alerts + manual install/renew from the frontend.
Phase B adds: opt-in ACME auto-renew (Let's Encrypt, http-01), CSR
generation on the agent, PEM→PFX conversion on the agent, and
renewal-health alerting through the Phase 4 alert engine.

Staged files live on the filesystem only
(~/server-doctor/ssl_staging/<uuid>/, 0700 dir, 0600 files); the DB stores
metadata only. No API response ever contains key material, PFX bytes, or a
PFX password. Private keys are generated on the agent and never leave the
node; the master only ever receives the public CSR and the issued chain.

Validation uses Python `cryptography` when importable; otherwise it falls
back to the `openssl` CLI on the master host (same checks, same result
shape). Deployment note: the multipart upload endpoint needs
`python-multipart` installed alongside FastAPI. ACME renewals need the
`cryptography` package on the Master (JWS signing); without it a renewal
fails honestly with a clear message instead of a silent failure.

Sealed payloads (design §13, Phase B hardening candidate): NOT built in
this phase — see the note above `_wipe_terminal_ssl_payloads_sync` for
exactly why and what it needs. The PFX-password payload wipe from Phase A
still applies.
"""

import asyncio
import datetime
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import socket
import ssl as _sslmod
import subprocess
import tempfile
import threading
import time
import uuid
import zipfile

from fastapi import APIRouter, Depends, Request
from fastapi.responses import FileResponse, JSONResponse

from app.core.auth import require_permission
from app.core.db import get_safe_conn, save_incident
from app.core.state import REALTIME_NODES
from app.core.sealing import seal_payload_for_node as _seal
from app.api.receiver import queue_alert
from app.api.settings import get_async_db
from app.core import acme as _acme

try:
    from cryptography import x509 as _cx509
    from cryptography.hazmat.primitives import hashes as _chashes
    from cryptography.hazmat.primitives import serialization as _cser
    from cryptography.hazmat.primitives.serialization import pkcs12 as _cpkcs12
    from cryptography.x509.oid import NameOID as _cNameOID
    _HAS_CRYPTO = True
except Exception:
    _HAS_CRYPTO = False

router = APIRouter(prefix="/api/v1/ssl", tags=["SSL Manager"])

STAGING_ROOT = os.path.join(os.path.expanduser("~"), "server-doctor", "ssl_staging")
MAX_FILE_BYTES = 1024 * 1024  # 1 MB per file (design §8.8)
MAX_FILES_PER_UPLOAD = 3
TOKEN_TTL_SECONDS = 24 * 3600  # one-time download tokens live 24 h
STAGING_TTL_SECONDS = 24 * 3600
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
TARGET_TYPES = ("nginx", "apache", "iis", "httpsys")

# Ordered alert levels (design §7.3). NEVER a single boolean: any move to a
# worse level fires, any move to a better level fires the recovery.
LEVEL_ORDER = {"none": 0, "30": 1, "14": 2, "7": 3, "1": 4, "expired": 5}
SSL_ACTIONS = ("ssl_install", "ssl_selfsigned", "ssl_remove", "ssl_scan",
               "ssl_csr", "ssl_acme_challenge", "ssl_acme_challenge_stop",
               "ssl_pem_to_pfx")
TERMINAL_CMD_STATUS = ("COMPLETED", "FAILED", "EXPIRED", "TIMEOUT")

# Phase B — ACME auto-renew (design §13). All master-side; the agent only
# serves the http-01 challenge token and holds the private key.
ACME_RENEW_WITHIN_DAYS = 30  # auto-renew when this many days are left
ACME_MAX_AUTO_FAILURES = 5  # stop auto-attempting after this many failures
ACME_CHALLENGE_TIMEOUT_SECONDS = 150  # wait this long for challenge validation
ACME_CSR_TIMEOUT_SECONDS = 120  # wait this long for the agent to return a CSR
ACME_INSTALL_TIMEOUT_SECONDS = 240  # wait this long for the install to verify
ACME_CHALLENGE_PORT = 80  # http-01 is defined on port 80; never configurable to another port in production
ACME_CHALLENGE_SERVE_SECONDS = 300  # agent serves the token for at most this long
# Certs whose renewal is running right now (cert_id set, in-memory only).
# Guards the daily scheduler and manual triggers against double renewal.
_RENEWAL_IN_PROGRESS = set()
_RENEWAL_LOCK = threading.Lock()

_TABLES_OK = False


def _normalize_thumbprint(value):
    """Normalise a certificate thumbprint/fingerprint to plain uppercase
    hex: colons, spaces and dashes stripped. Accepts SHA-1 (40 hex) and
    SHA-256 (64 hex), plain or colon-separated."""
    return re.sub(r"[^0-9A-Fa-f]", "", str(value or "")).upper()


def _parse_agent_thumbprints(result):
    """Parse the thumbprint(s) an agent reports in an OK result.
    Returns (primary, sha1): primary is the fingerprint after 'serves'
    (SHA-256 when the agent reports one, otherwise SHA-1) and sha1 is the
    explicit '(sha1 ...)' token when present, else ''. Returns ('', '')
    when no parseable thumbprint is present."""
    text = str(result or "")
    primary = ""
    m = re.search(r"serves\s+([0-9A-Fa-f][0-9A-Fa-f:]{39,94})", text)
    if m:
        primary = _normalize_thumbprint(m.group(1))
        if len(primary) not in (40, 64):
            primary = ""
    sha1 = ""
    m2 = re.search(r"sha1\s+([0-9A-Fa-f]{40})", text, re.IGNORECASE)
    if m2:
        sha1 = _normalize_thumbprint(m2.group(1))
    return primary, sha1


def _strip_bound_host(value):
    """Strip scheme, path and port from a bound-site value such as
    'https://shop.example.com:443' or 'https://*:443'. Returns the bare
    hostname, or '' when nothing usable remains."""
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0].strip()
    if ":" in text:
        host, _, port = text.rpartition(":")
        if port.isdigit() and host:
            text = host
    return text.strip().strip("[]")


def _now_utc():
    return datetime.datetime.now(datetime.timezone.utc)


def _now_str():
    return _now_utc().strftime("%Y-%m-%d %H:%M:%S")


def _dt_to_str(dt):
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _parse_dt(value):
    """Parse a stored datetime string (UTC naive '%Y-%m-%d %H:%M:%S' or ISO)
    into an aware UTC datetime. Returns None when unparseable."""
    if not value:
        return None
    if isinstance(value, datetime.datetime):
        dt = value
    else:
        text = str(value).strip()
        dt = None
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
            try:
                dt = datetime.datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        if dt is None:
            try:
                dt = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
            except ValueError:
                return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def _days_left(not_after):
    dt = _parse_dt(not_after)
    if dt is None:
        return None
    return (dt - _now_utc()).days


def _level_for(days_left):
    if days_left is None:
        return "none"
    if days_left <= 0:
        return "expired"
    if days_left <= 1:
        return "1"
    if days_left <= 7:
        return "7"
    if days_left <= 14:
        return "14"
    if days_left <= 30:
        return "30"
    return "none"


def _actor(auth):
    try:
        if isinstance(auth, dict):
            return str(auth.get("username") or auth.get("sub") or "unknown")
        if auth:
            return str(auth)
    except Exception:
        pass
    return "unknown"


def _cert_to_dict(row):
    d = dict(row)
    try:
        d["san"] = json.loads(d.get("san") or "[]")
    except Exception:
        d["san"] = []
    d["days_left"] = _days_left(d.get("not_after"))
    d["managed"] = bool(d.get("managed"))
    d["live_ok"] = bool(d.get("live_ok"))
    # Phase B: auto-renew state. next_renewal_at is derived when it was
    # never stored: 30 days before expiry for an auto-renew cert.
    d["auto_renew"] = bool(d.get("auto_renew"))
    d["renewal_failures"] = int(d.get("renewal_failures") or 0)
    if d["auto_renew"] and not d.get("next_renewal_at"):
        na = _parse_dt(d.get("not_after"))
        if na is not None:
            d["next_renewal_at"] = _dt_to_str(
                na - datetime.timedelta(days=ACME_RENEW_WITHIN_DAYS))
    return d


def _install_to_dict(row):
    # ssl_installs has no payload column by design: nothing secret can leak
    # through this serialiser.
    return dict(row)


async def _ssl_ensure_tables():
    """Defensive table creation (same pattern as _svc_ensure_tables in
    nodes.py). init_db() is the primary creator; this only covers a DB that
    predates the SSL tables."""
    global _TABLES_OK
    if _TABLES_OK:
        return
    conn = await get_async_db()
    if conn is None:
        return
    try:
        await conn.executescript(
            "CREATE TABLE IF NOT EXISTS ssl_certificates ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT, node_id TEXT NOT NULL,"
            " hostname TEXT NOT NULL, port INTEGER NOT NULL DEFAULT 443,"
            " display_name TEXT, source TEXT NOT NULL DEFAULT 'manual_upload',"
            " managed INTEGER NOT NULL DEFAULT 0, issuer TEXT, subject TEXT,"
            " san TEXT, serial TEXT, thumbprint TEXT, not_before TEXT,"
            " not_after TEXT, last_checked_at TEXT, live_ok INTEGER NOT NULL DEFAULT 0,"
            " last_alert_level TEXT DEFAULT 'none', target_type TEXT,"
            " target_site TEXT, created_by TEXT,"
            " created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),"
            " updated_at TEXT);"
            "CREATE TABLE IF NOT EXISTS ssl_installs ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " cert_id INTEGER REFERENCES ssl_certificates(id), node_id TEXT NOT NULL,"
            " action TEXT NOT NULL, actor TEXT, cmd_id TEXT,"
            " status TEXT NOT NULL DEFAULT 'pending', old_thumbprint TEXT,"
            " new_thumbprint TEXT, error TEXT,"
            " created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),"
            " completed_at TEXT, verified_at TEXT);"
            "CREATE TABLE IF NOT EXISTS ssl_staging ("
            " staged_id TEXT PRIMARY KEY, cert_id INTEGER REFERENCES ssl_certificates(id),"
            " node_id TEXT NOT NULL, format TEXT NOT NULL, file_names TEXT,"
            " sha256 TEXT, created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),"
            " expires_at TEXT);"
            "CREATE TABLE IF NOT EXISTS ssl_download_tokens ("
            " token_hash TEXT PRIMARY KEY, install_row_id INTEGER,"
            " node_id TEXT NOT NULL, install_id TEXT, staged_id TEXT, cert_id INTEGER,"
            " created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),"
            " expires_at TEXT, used_at TEXT);"
        )
        # NB-SSL-3: command_queue is the dispatch target and must exist
        # before the ALTER below and before any _ssl_dispatch INSERT.
        # Exact schema from the lazy CREATE in app/api/nodes.py.
        await conn.execute(
            "CREATE TABLE IF NOT EXISTS command_queue (cmd_id TEXT PRIMARY KEY, node_id TEXT, action TEXT, payload TEXT, status TEXT, result TEXT, timestamp DATETIME DEFAULT CURRENT_TIMESTAMP, install_id TEXT)")
        # NB-SSL-3: the PRAGMA read must use the async-with cursor pattern
        # used elsewhere in this file. The previous one-liner
        # (await conn.execute(...).fetchall()) raises AttributeError under
        # aiosqlite, so the ALTER below never ran and a command_queue
        # without expires_at broke every dispatch.
        async with conn.execute("PRAGMA table_info(command_queue)") as cur:
            cols = [r[1] for r in await cur.fetchall()]
        if "expires_at" not in cols:
            await conn.execute("ALTER TABLE command_queue ADD COLUMN expires_at INTEGER")
        # Phase B: ACME auto-renew columns on pre-Phase-B databases.
        # Same guarded-ALTER pattern; init_db() is the primary creator.
        for _table, _cols in (
            ("ssl_certificates", (
                ("auto_renew", "INTEGER NOT NULL DEFAULT 0"),
                ("acme_directory", "TEXT"),
                ("last_renewal_at", "TEXT"),
                ("next_renewal_at", "TEXT"),
                ("renewal_failures", "INTEGER NOT NULL DEFAULT 0"),
                ("last_renewal_error", "TEXT"),
                ("csr_pem", "TEXT"),
                ("csr_created_at", "TEXT"),
            )),
            ("ssl_installs", (
                ("method", "TEXT NOT NULL DEFAULT 'manual'"),
            )),
        ):
            async with conn.execute("PRAGMA table_info(%s)" % _table) as cur:
                _have = {r[1] for r in await cur.fetchall()}
            for _name, _decl in _cols:
                if _name not in _have:
                    await conn.execute(
                        "ALTER TABLE %s ADD COLUMN %s %s" % (_table, _name, _decl))
        await conn.commit()
        _TABLES_OK = True
    except Exception as exc:
        # NB-SSL-3: never swallow this silently. A failed CREATE/ALTER here
        # (e.g. command_queue missing on a fresh DB) used to be hidden while
        # _TABLES_OK was still set, so dispatch then failed downstream and
        # was misreported as node_offline. Leave _TABLES_OK False so the
        # next call retries, and log the real error.
        print("SSL table setup failed: %s" % exc)
    finally:
        try:
            await conn.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Master self-harm guard (design §8.6 / §9)
# ---------------------------------------------------------------------------

def _master_hostnames():
    names = {"localhost", "127.0.0.1"}
    try:
        names.add(socket.gethostname().lower())
    except Exception:
        pass
    try:
        names.add(socket.getfqdn().lower())
    except Exception:
        pass
    return {n for n in names if n}


def _is_master_target(hostname, port, request=None):
    """True when hostname:port is the binding the Master dashboard itself is
    served on. The dashboard port is the port this API request arrived on;
    the well-known dashboard ports are refused as a safety net."""
    if not hostname:
        return False
    if str(hostname).lower() not in _master_hostnames():
        return False
    try:
        port = int(port or 443)
    except (TypeError, ValueError):
        port = 443
    req_port = None
    try:
        if request is not None:
            req_port = request.url.port
    except Exception:
        req_port = None
    if req_port is not None and port == req_port:
        return True
    return port in (443, 8000, 8443, 8001)


# ---------------------------------------------------------------------------
# Live TLS probe (design §3.1 / §6): one handshake per cert, SNI on.
# ---------------------------------------------------------------------------

def _openssl_cert_info_pem(pem_bytes):
    """Parse a PEM certificate with the openssl CLI. Returns an info dict or
    None when unparseable."""
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(prefix="sd-ssl-", suffix=".pem")
        with os.fdopen(fd, "wb") as fh:
            fh.write(pem_bytes)
        out = subprocess.run(
            ["openssl", "x509", "-noout", "-subject", "-issuer", "-dates",
             "-serial", "-fingerprint", "-sha256", "-ext", "subjectAltName",
             "-in", tmp],
            capture_output=True, text=True, timeout=15,
        )
        if out.returncode != 0:
            # Older OpenSSL (1.1.1) has no -ext flag: retry without it
            # (SAN list will be empty, CN matching still applies).
            out = subprocess.run(
                ["openssl", "x509", "-noout", "-subject", "-issuer", "-dates",
                 "-serial", "-fingerprint", "-sha256", "-in", tmp],
                capture_output=True, text=True, timeout=15,
            )
        if out.returncode != 0:
            return None
        text = out.stdout or ""
        info = {}
        m = re.search(r"subject=(.*)", text)
        if m:
            info["subject"] = m.group(1).strip()
        m = re.search(r"issuer=(.*)", text)
        if m:
            info["issuer"] = m.group(1).strip()
        m = re.search(r"notBefore=(.*)", text)
        if m:
            info["not_before"] = _parse_openssl_date(m.group(1).strip())
        m = re.search(r"notAfter=(.*)", text)
        if m:
            info["not_after"] = _parse_openssl_date(m.group(1).strip())
        m = re.search(r"serial=([0-9A-Fa-f]+)", text)
        if m:
            info["serial"] = m.group(1).upper()
        m = re.search(r"Fingerprint=([0-9A-Fa-f:]+)", text, re.IGNORECASE)
        if m:
            info["thumbprint"] = m.group(1).replace(":", "").lower()
        info["san"] = re.findall(r"DNS:([A-Za-z0-9._*-]+)", text)
        info["ip_san"] = re.findall(r"IP Address:([0-9A-Fa-f.:]+)", text)
        cn = re.search(r"CN\s*=\s*([^,/\n]+)", info.get("subject", ""))
        info["cn"] = cn.group(1).strip() if cn else ""
        info["self_signed"] = bool(info.get("subject")) and info.get("subject") == info.get("issuer")
        return info
    except Exception:
        return None
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except Exception:
                pass


def _parse_openssl_date(text):
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y GMT"):
        try:
            return datetime.datetime.strptime(text, fmt).replace(tzinfo=datetime.timezone.utc)
        except ValueError:
            continue
    return None


def _crypto_cert_info(cert):
    san = []
    ip_san = []
    try:
        ext = cert.extensions.get_extension_for_class(_cx509.SubjectAlternativeName)
        san = list(ext.value.get_values_for_type(_cx509.DNSName))
        ip_san = [str(v) for v in ext.value.get_values_for_type(_cx509.IPAddress)]
    except Exception:
        pass
    cn = ""
    try:
        attrs = cert.subject.get_attributes_for_oid(_cNameOID.COMMON_NAME)
        cn = attrs[0].value if attrs else ""
    except Exception:
        pass
    try:
        nb = cert.not_valid_before_utc
    except AttributeError:
        nb = cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)
    try:
        na = cert.not_valid_after_utc
    except AttributeError:
        na = cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_before": nb,
        "not_after": na,
        "serial": format(cert.serial_number, "X"),
        "thumbprint": cert.fingerprint(_chashes.SHA256()).hex(),
        "thumbprint_sha1": cert.fingerprint(_chashes.SHA1()).hex(),
        "san": san,
        "ip_san": ip_san,
        "cn": cn,
        "self_signed": cert.subject == cert.issuer,
    }


def _parse_der_cert(der_bytes):
    """Parse a DER certificate from a live handshake into an info dict."""
    if _HAS_CRYPTO:
        try:
            return _crypto_cert_info(_cx509.load_der_x509_certificate(der_bytes))
        except Exception:
            return None
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(prefix="sd-ssl-", suffix=".der")
        with os.fdopen(fd, "wb") as fh:
            fh.write(der_bytes)
        out = subprocess.run(
            ["openssl", "x509", "-inform", "DER", "-noout", "-subject", "-issuer",
             "-dates", "-serial", "-fingerprint", "-sha256", "-ext",
             "subjectAltName", "-in", tmp],
            capture_output=True, text=True, timeout=15,
        )
        if out.returncode != 0:
            out = subprocess.run(
                ["openssl", "x509", "-inform", "DER", "-noout", "-subject", "-issuer",
                 "-dates", "-serial", "-fingerprint", "-sha256", "-in", tmp],
                capture_output=True, text=True, timeout=15,
            )
        if out.returncode != 0:
            return None
        return _openssl_text_to_info(out.stdout or "")
    except Exception:
        return None
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except Exception:
                pass


def _openssl_text_to_info(text):
    info = {}
    m = re.search(r"subject=(.*)", text)
    if m:
        info["subject"] = m.group(1).strip()
    m = re.search(r"issuer=(.*)", text)
    if m:
        info["issuer"] = m.group(1).strip()
    m = re.search(r"notBefore=(.*)", text)
    if m:
        info["not_before"] = _parse_openssl_date(m.group(1).strip())
    m = re.search(r"notAfter=(.*)", text)
    if m:
        info["not_after"] = _parse_openssl_date(m.group(1).strip())
    m = re.search(r"serial=([0-9A-Fa-f]+)", text)
    if m:
        info["serial"] = m.group(1).upper()
    m = re.search(r"Fingerprint=([0-9A-Fa-f:]+)", text, re.IGNORECASE)
    if m:
        info["thumbprint"] = m.group(1).replace(":", "").lower()
    info["san"] = re.findall(r"DNS:([A-Za-z0-9._*-]+)", text)
    info["ip_san"] = re.findall(r"IP Address:([0-9A-Fa-f.:]+)", text)
    cn = re.search(r"CN\s*=\s*([^,/\n]+)", info.get("subject", ""))
    info["cn"] = cn.group(1).strip() if cn else ""
    info["self_signed"] = bool(info.get("subject")) and info.get("subject") == info.get("issuer")
    return info


def _probe_cert(hostname, port, timeout=5):
    """Live TLS handshake with SNI. Returns a dict with ok, chain_ok,
    thumbprint, not_after/not_before, san, cn, self_signed, error.
    On chain failure the presented cert is still read (untrusted context)
    so expiry data survives a broken chain."""
    result = {"ok": False, "chain_ok": False, "error": ""}
    try:
        port = int(port or 443)
    except (TypeError, ValueError):
        result["error"] = "Invalid port."
        return result
    der = None
    # SD-006: private CA only via configured trust store file
    # (SERVER_DOCTOR_SSL_TRUST_STORE); self-signed alone never trusted.
    _trust = os.environ.get("SERVER_DOCTOR_SSL_TRUST_STORE", "").strip()
    _is_ip = False
    try:
        import ipaddress as _ipa
        _ipa.ip_address(hostname); _is_ip = True
    except Exception:
        pass
    try:
        ctx = _sslmod.create_default_context(cafile=_trust or None)
        if _is_ip:
            # IP identity is checked exactly against IP SAN by the
            # producer; SNI/hostname check would reject valid IP certs.
            ctx.check_hostname = False
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=None if _is_ip else hostname) as ssock:
                der = ssock.getpeercert(binary_form=True)
        result["chain_ok"] = True
    except _sslmod.SSLCertVerificationError:
        # Chain untrusted/expired/self-signed: re-read with an untrusted
        # context so the presented cert is still inspected.
        try:
            ctx2 = _sslmod.SSLContext(_sslmod.PROTOCOL_TLS_CLIENT)
            ctx2.check_hostname = False
            ctx2.verify_mode = _sslmod.CERT_NONE
            with socket.create_connection((hostname, port), timeout=timeout) as sock:
                with ctx2.wrap_socket(sock, server_hostname=None if _is_ip else hostname) as ssock:
                    der = ssock.getpeercert(binary_form=True)
            result["chain_ok"] = False
        except Exception as exc:
            result["error"] = "TLS handshake failed: %s" % str(exc)[:200]
            return result
    except Exception as exc:
        result["error"] = "Connection failed: %s" % str(exc)[:200]
        return result
    if not der:
        result["error"] = "No certificate presented."
        return result
    info = _parse_der_cert(der)
    if not info:
        result["error"] = "Presented certificate could not be parsed."
        return result
    # SHA-1 fingerprint of the served cert, for the NB-SSL-2 fallback:
    # an agent that only reports the native SHA-1 thumbprint is compared
    # against this, never against the SHA-256 thumbprint.
    if not info.get("thumbprint_sha1"):
        info["thumbprint_sha1"] = hashlib.sha1(der).hexdigest()
    result.update(info)
    result["ok"] = True
    return result


# ---------------------------------------------------------------------------
# Validation at upload time (design §5.4). Fail = no staged bundle, install
# stays blocked. Chain problems warn; they never fail an upload.
# ---------------------------------------------------------------------------

def _domain_matches(hostname, san, cn, ip_san=None):
    """SD-006 identity check. IP host: exact IP SAN only (no DNS SAN,
    no CN, no wildcard). DNS host: exact SAN or single-label wildcard;
    legacy CN only when the cert carries no SAN at all."""
    host = (hostname or "").lower().strip().rstrip(".")
    try:
        import ipaddress as _ipa
        ip = _ipa.ip_address(host)
    except Exception:
        ip = None
    if ip is not None:
        for entry in (ip_san or []):
            try:
                if _ipa.ip_address(str(entry).strip()) == ip:
                    return True
            except Exception:
                continue
        return False
    names = [(s or "").lower().strip().rstrip(".") for s in (san or [])]
    if not names and cn:
        names = [cn.lower().strip().rstrip(".")]
    for name in names:
        if name == host:
            return True
        if name.startswith("*."):
            suffix = name[1:]  # .example.com
            if host.endswith(suffix):
                label = host[: -len(suffix)]
                if label and "." not in label:
                    return True
    return False


def _openssl_pubkey(pem_bytes, is_key):
    """Public key bytes for a cert or a private key, via the openssl CLI.
    Used for the key-matches-cert check on the fallback path."""
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(prefix="sd-ssl-", suffix=".pem")
        with os.fdopen(fd, "wb") as fh:
            fh.write(pem_bytes)
        if is_key:
            cmd = ["openssl", "pkey", "-in", tmp, "-pubout"]
        else:
            cmd = ["openssl", "x509", "-in", tmp, "-noout", "-pubkey"]
        out = subprocess.run(cmd, capture_output=True, timeout=15)
        if out.returncode != 0:
            return None
        return out.stdout
    except Exception:
        return None
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except Exception:
                pass


def _openssl_chain_links(leaf_info, chain_pem):
    """Check each chain cert links to the next (issuer == next subject).
    Returns (linked_ok, chain_subjects)."""
    blocks = re.findall(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
        chain_pem.decode("utf-8", "ignore"), re.DOTALL)
    if not blocks:
        return False, []
    subjects, issuers = [], []
    for block in blocks:
        info = _openssl_cert_info_pem(block.encode("utf-8"))
        if not info:
            return False, []
        subjects.append(info.get("subject", ""))
        issuers.append(info.get("issuer", ""))
    if leaf_info.get("issuer") != subjects[0]:
        return False, subjects
    for i in range(len(blocks) - 1):
        if issuers[i] != subjects[i + 1]:
            return False, subjects
    return True, subjects


def _validate_pair(cert_bytes, key_bytes, chain_bytes, hostname):
    """Validate a PEM cert + key (+ optional chain) for `hostname`.
    Returns (checks, info). checks is a list of {check, status, detail}."""
    checks = []
    info = {"san": [], "cn": "", "issuer": "", "subject": "", "serial": "",
            "thumbprint": "", "not_before": None, "not_after": None}

    def add(name, status, detail):
        checks.append({"check": name, "status": status, "detail": detail})

    cert_info = None
    key_ok = False
    if _HAS_CRYPTO:
        try:
            cert = _cx509.load_pem_x509_certificate(cert_bytes)
            cert_info = _crypto_cert_info(cert)
            add("parse_certificate", "pass", "Certificate parses as valid PEM.")
        except Exception as exc:
            add("parse_certificate", "fail", "Certificate does not parse: %s" % str(exc)[:150])
        try:
            key = _cser.load_pem_private_key(key_bytes, password=None)
            key_ok = True
            add("parse_key", "pass", "Private key parses as valid PEM.")
        except Exception as exc:
            add("parse_key", "fail", "Private key does not parse (encrypted keys are not supported): %s" % str(exc)[:150])
        if cert_info and key_ok:
            try:
                match = (cert.public_key().public_bytes(
                    _cser.Encoding.PEM, _cser.PublicFormat.SubjectPublicKeyInfo)
                    == key.public_key().public_bytes(
                        _cser.Encoding.PEM, _cser.PublicFormat.SubjectPublicKeyInfo))
            except Exception:
                match = False
            if match:
                add("key_matches_certificate", "pass", "Private key matches the certificate public key.")
            else:
                add("key_matches_certificate", "fail", "Private key does NOT match the certificate.")
    else:
        cert_info = _openssl_cert_info_pem(cert_bytes)
        if cert_info:
            add("parse_certificate", "pass", "Certificate parses as valid PEM.")
        else:
            add("parse_certificate", "fail", "Certificate does not parse as PEM.")
        cert_pub = _openssl_pubkey(cert_bytes, False) if cert_info else None
        key_pub = _openssl_pubkey(key_bytes, True)
        if key_pub is None:
            add("parse_key", "fail", "Private key does not parse (encrypted keys are not supported).")
        else:
            add("parse_key", "pass", "Private key parses as valid PEM.")
            if cert_pub and cert_pub == key_pub:
                add("key_matches_certificate", "pass", "Private key matches the certificate public key.")
            else:
                add("key_matches_certificate", "fail", "Private key does NOT match the certificate.")

    if cert_info:
        info.update({k: cert_info.get(k) for k in
                     ("san", "cn", "issuer", "subject", "serial", "thumbprint")})
        info["not_before"] = _dt_to_str(cert_info.get("not_before"))
        info["not_after"] = _dt_to_str(cert_info.get("not_after"))
        now = _now_utc()
        nb = cert_info.get("not_before")
        na = cert_info.get("not_after")
        if na and na <= now:
            add("not_expired", "fail", "Certificate already expired on %s." % _dt_to_str(na))
        elif na:
            add("not_expired", "pass", "Certificate is in date (expires %s)." % _dt_to_str(na))
            days = (na - now).days
            if days <= 30:
                add("expiry_soon", "warn", "Certificate expires in %d days; installing it is of limited value." % days)
            else:
                add("expiry_soon", "pass", "Certificate has %d days of validity left." % days)
        if nb and nb > now:
            add("not_yet_valid", "fail", "Certificate is not valid until %s." % _dt_to_str(nb))
        elif nb:
            add("not_yet_valid", "pass", "Certificate is already valid.")
        if _domain_matches(hostname, cert_info.get("san") or [], cert_info.get("cn") or "", cert_info.get("ip_san") or []):
            add("domain_match", "pass", "Hostname %s is covered by the certificate." % hostname)
        else:
            add("domain_match", "fail", "Hostname %s is not in the certificate SAN/CN list." % hostname)
        if chain_bytes:
            if _HAS_CRYPTO:
                try:
                    blocks = re.findall(
                        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
                        chain_bytes.decode("utf-8", "ignore"), re.DOTALL)
                    chain_certs = [_cx509.load_pem_x509_certificate(b.encode("utf-8")) for b in blocks]
                    linked = bool(chain_certs) and (
                        chain_certs[0].subject == cert.issuer)
                    for i in range(len(chain_certs) - 1):
                        if chain_certs[i].issuer != chain_certs[i + 1].subject:
                            linked = False
                    if linked:
                        add("chain", "pass", "Chain links leaf to intermediate(s).")
                    else:
                        add("chain", "warn", "Chain file does not link cleanly to the leaf certificate.")
                except Exception as exc:
                    add("chain", "warn", "Chain file could not be parsed: %s" % str(exc)[:120])
            else:
                linked, _ = _openssl_chain_links(cert_info, chain_bytes)
                if linked:
                    add("chain", "pass", "Chain links leaf to intermediate(s).")
                else:
                    add("chain", "warn", "Chain file does not link cleanly to the leaf certificate.")
        else:
            if cert_info.get("self_signed"):
                add("chain", "pass", "Self-signed certificate; no chain expected.")
            else:
                add("chain", "warn", "No chain file supplied for a CA certificate; browsers may show errors without intermediates.")
    return checks, info


def _validate_pfx(pfx_bytes, password, hostname):
    """Validate a PFX bundle. Returns (checks, info, cert_bytes, key_bytes,
    chain_bytes) — the extracted PEM parts, or Nones on failure."""
    checks = []
    info = {"san": [], "cn": "", "issuer": "", "subject": "", "serial": "",
            "thumbprint": "", "not_before": None, "not_after": None}

    def add(name, status, detail):
        checks.append({"check": name, "status": status, "detail": detail})

    if _HAS_CRYPTO:
        try:
            key, cert, chain = _cpkcs12.load_key_and_certificates(
                pfx_bytes, (password or "").encode("utf-8") or None)
        except Exception:
            add("pfx_open", "fail", "PFX file could not be opened with the given password.")
            return checks, info, None, None, None
        if cert is None or key is None:
            add("pfx_open", "fail", "PFX must contain exactly one private key and one leaf certificate.")
            return checks, info, None, None, None
        add("pfx_open", "pass", "PFX opened with the given password.")
        cert_pem = cert.public_bytes(_cser.Encoding.PEM)
        key_pem = key.private_bytes(
            _cser.Encoding.PEM, _cser.PrivateFormat.PKCS8,
            _cser.NoEncryption())
        chain_pem = b"".join(
            c.public_bytes(_cser.Encoding.PEM) for c in (chain or [])) or None
        sub_checks, sub_info = _validate_pair(cert_pem, key_pem, chain_pem, hostname)
        checks.extend(sub_checks)
        info.update(sub_info)
        return checks, info, cert_pem, key_pem, chain_pem

    # openssl CLI fallback: extract cert + key from the PFX, then validate
    # the pair with the same code path as a PEM upload.
    tmpdir = tempfile.mkdtemp(prefix="sd-ssl-pfx-")
    try:
        pfx_path = os.path.join(tmpdir, "bundle.pfx")
        cert_path = os.path.join(tmpdir, "cert.pem")
        key_path = os.path.join(tmpdir, "key.pem")
        with open(pfx_path, "wb") as fh:
            fh.write(pfx_bytes)
        passin = "pass:%s" % (password or "")
        r1 = subprocess.run(
            ["openssl", "pkcs12", "-in", pfx_path, "-passin", passin,
             "-nokeys", "-clcerts", "-out", cert_path],
            capture_output=True, timeout=20)
        r2 = subprocess.run(
            ["openssl", "pkcs12", "-in", pfx_path, "-passin", passin,
             "-nocerts", "-nodes", "-out", key_path],
            capture_output=True, timeout=20)
        if r1.returncode != 0 or r2.returncode != 0 \
                or not os.path.exists(cert_path) or not os.path.exists(key_path):
            add("pfx_open", "fail", "PFX file could not be opened with the given password.")
            return checks, info, None, None, None
        add("pfx_open", "pass", "PFX opened with the given password.")
        with open(cert_path, "rb") as fh:
            cert_pem = fh.read()
        with open(key_path, "rb") as fh:
            key_pem = fh.read()
        sub_checks, sub_info = _validate_pair(cert_pem, key_pem, None, hostname)
        checks.extend(sub_checks)
        info.update(sub_info)
        return checks, info, cert_pem, key_pem, None
    except Exception as exc:
        add("pfx_open", "fail", "PFX file could not be processed: %s" % str(exc)[:120])
        return checks, info, None, None, None
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def _validation_passed(checks):
    return not any(c.get("status") == "fail" for c in checks)


# ---------------------------------------------------------------------------
# Staging (filesystem only) + one-time download tokens
# ---------------------------------------------------------------------------

def _stage_bundle(staged_id, files, fmt):
    """Write staged files (0600) into a 0700 directory and build the bundle
    zip the agent downloads. Returns (sha256_of_zip, file_names)."""
    staged_dir = os.path.join(STAGING_ROOT, staged_id)
    os.makedirs(staged_dir, mode=0o700, exist_ok=True)
    os.chmod(staged_dir, 0o700)
    names = []
    for name, data in files.items():
        path = os.path.join(staged_dir, name)
        with open(path, "wb") as fh:
            fh.write(data)
        os.chmod(path, 0o600)
        names.append(name)
    zip_path = os.path.join(staged_dir, "bundle.zip")
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name in names:
            zf.write(os.path.join(staged_dir, name), arcname=name)
    os.chmod(zip_path, 0o600)
    digest = hashlib.sha256()
    with open(zip_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest(), names


def _delete_staging(staged_id):
    if not staged_id:
        return
    shutil.rmtree(os.path.join(STAGING_ROOT, staged_id), ignore_errors=True)


def _new_download_token():
    return secrets.token_hex(32)  # 256-bit random token


def _token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


async def _ssl_dispatch(node_id, action, payload, ttl_seconds=600):
    """Queue a command for the agent, bound to the node's current active
    install_id (same binding as _dispatch_to_agent in nodes.py). Returns
    (cmd_id, error): (cmd_id, None) on success, else (None, error) where
    error is 'node_offline' when the node is unknown/offline, or
    'dispatch_failed: <detail>' when the queue write itself failed.
    Callers must surface the dispatch error, never report a queue failure
    as node_offline (NB-SSL-3). Non-blocking: the command_result hook
    drives status afterwards."""
    await _ssl_ensure_tables()
    node = REALTIME_NODES.get(node_id)
    if not node or not node.get("is_online"):
        return None, "node_offline"
    install_id = node.get("install_id")
    cmd_id = str(uuid.uuid4())
    conn = await get_async_db()
    if conn is None:
        return None, "dispatch_failed: database unavailable"
    try:
        await conn.execute(
            "INSERT INTO command_queue (cmd_id, node_id, action, payload, sealed, status, install_id, expires_at)"
            " VALUES (?, ?, ?, ?, ?, 'PENDING', ?, ?)",
            (cmd_id, node_id, action, *_seal(node_id, payload), install_id,
             int(time.time()) + int(ttl_seconds)))
        await conn.commit()
        return cmd_id, None
    except Exception as exc:
        return None, "dispatch_failed: %s" % str(exc)[:200]
    finally:
        try:
            await conn.close()
        except Exception:
            pass


def _alert_channel(node_id):
    """Alert channel configured for the node (node_services), else TELEGRAM."""
    if not node_id:
        return "TELEGRAM"
    try:
        conn = get_safe_conn()
        row = conn.execute(
            "SELECT channel FROM node_services WHERE node_id=? AND channel IS NOT NULL AND channel != '' LIMIT 1",
            (node_id,)).fetchone()
        conn.close()
        if row and row[0]:
            return str(row[0]).upper()
    except Exception:
        pass
    return "TELEGRAM"


# ---------------------------------------------------------------------------
# Expiry evaluation + verification loop (sync; run in a worker thread).
# ---------------------------------------------------------------------------

def _evaluate_and_alert_sync(conn, cert, probe=None, revision=None, observed=None):
    """Record the SSL observation through the checks producer
    (app.core.check_producers): one sd_cases incident + one dispatched
    event per transition, maintenance muted, a failed probe is a gap
    that holds any open case. Replaces the legacy ladder queue_alert +
    save_incident path (no double-write). Keeps last_alert_level updated
    for the SSL page. Returns the ladder level for display."""
    days = _days_left(cert.get("not_after"))
    new_level = _level_for(days)
    try:
        from app.core import check_producers
        check_producers.evaluate_ssl(cert, probe, revision=revision, observed=observed)
    except Exception as exc:
        print("SSL producer failed cert=%s: %r" % (cert.get("id"), exc))
    conn.execute("UPDATE ssl_certificates SET last_alert_level=? WHERE id=?",
                 (new_level, cert["id"]))
    conn.commit()
    return new_level


def _probe_and_evaluate_sync(cert_id):
    """Live-probe one cert, refresh its stored fields, evaluate the alert
    ladder. Returns the updated cert dict, or None when not found."""
    conn = get_safe_conn()
    try:
        row = conn.execute("SELECT * FROM ssl_certificates WHERE id=?", (cert_id,)).fetchone()
        if not row:
            return None
        cert = dict(row)
        # SD-007: reserve revision + observation time at scheduling,
        # before the probe runs.
        _revision = _observed = None
        try:
            from app.core import check_producers as _cp
            _revision = _cp.reserve_revision()
            import time as _time
            _observed = int(_time.time())
        except Exception:
            pass
        probe = _probe_cert(cert["hostname"], cert.get("port") or 443)
        now = _now_str()
        if probe.get("ok"):
            conn.execute(
                "UPDATE ssl_certificates SET not_after=?, not_before=?, thumbprint=?,"
                " issuer=?, subject=?, san=?, serial=?, live_ok=1, last_checked_at=?,"
                " updated_at=? WHERE id=?",
                (_dt_to_str(probe.get("not_after")), _dt_to_str(probe.get("not_before")),
                 probe.get("thumbprint"), probe.get("issuer"), probe.get("subject"),
                 json.dumps(probe.get("san") or []), probe.get("serial"), now, now, cert_id))
        else:
            conn.execute(
                "UPDATE ssl_certificates SET live_ok=0, last_checked_at=?, updated_at=? WHERE id=?",
                (now, now, cert_id))
        conn.commit()
        row = conn.execute("SELECT * FROM ssl_certificates WHERE id=?", (cert_id,)).fetchone()
        cert = dict(row)
        _evaluate_and_alert_sync(conn, cert, probe, revision=_revision, observed=_observed)
        return _cert_to_dict(cert)
    except Exception:
        return None
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _verify_install_sync(install_row_id):
    """Verification loop (design §6). Runs after the agent reported OK with a
    thumbprint: the master handshakes hostname:port itself and only marks
    the operation verified (and updates the cert row) when the served cert
    matches. On any failure the old cert row is left untouched."""
    conn = get_safe_conn()
    try:
        row = conn.execute("SELECT * FROM ssl_installs WHERE id=?", (install_row_id,)).fetchone()
        if not row:
            return
        inst = dict(row)
        cert_row = conn.execute("SELECT * FROM ssl_certificates WHERE id=?",
                                (inst["cert_id"],)).fetchone()
        if not cert_row:
            conn.execute("UPDATE ssl_installs SET status='failed', error=? WHERE id=?",
                         ("Certificate row no longer exists.", install_row_id))
            conn.commit()
            return
        cert = dict(cert_row)
        # NB-SSL-1/2: compare normalised thumbprints. expected is the
        # fingerprint the agent reported (SHA-256, 64 hex, when the agent
        # reports one; SHA-1, 40 hex, from an older Windows agent). A
        # missing expected value is a failure, never a skipped check: an
        # install that serves the wrong certificate must not verify.
        expected = _normalize_thumbprint(inst.get("new_thumbprint") or "")
        probe = _probe_cert(cert["hostname"], cert.get("port") or 443)
        problems = []
        if not probe.get("ok"):
            problems.append("live probe failed: %s" % probe.get("error", "unknown"))
        else:
            served256 = _normalize_thumbprint(probe.get("thumbprint") or "")
            served1 = _normalize_thumbprint(probe.get("thumbprint_sha1") or "")
            if not expected:
                problems.append("no installed thumbprint was recorded for this operation, so the served certificate could not be compared")
            elif len(expected) == 40:
                if not served1:
                    problems.append("served certificate SHA-1 fingerprint could not be read")
                elif served1 != expected:
                    problems.append("served thumbprint %s does not match installed %s" % (served1[:16], expected[:16]))
            elif len(expected) == 64:
                if served256 != expected:
                    problems.append("served thumbprint %s does not match installed %s" % (served256[:16], expected[:16]))
            else:
                problems.append("recorded installed thumbprint has an unexpected length (%d hex chars)" % len(expected))
            na = probe.get("not_after")
            if na and na <= _now_utc():
                problems.append("served certificate is expired")
            if not probe.get("chain_ok") and not probe.get("self_signed") \
                    and cert.get("source") != "self_signed":
                problems.append("served certificate chain does not validate against system roots")
            if not _domain_matches(cert["hostname"], probe.get("san") or [], probe.get("cn") or "", probe.get("ip_san") or []):
                problems.append("served certificate does not cover hostname %s" % cert["hostname"])
        now = _now_str()
        if problems:
            reason = "; ".join(problems)
            conn.execute(
                "UPDATE ssl_installs SET status='failed', error=?, completed_at=? WHERE id=?",
                (("Verification failed: %s. The previous certificate is still serving." % reason)[:500],
                 now, install_row_id))
            conn.commit()
            return
        conn.execute(
            "UPDATE ssl_installs SET status='verified', verified_at=?, completed_at=? WHERE id=?",
            (now, now, install_row_id))
        conn.execute(
            "UPDATE ssl_certificates SET thumbprint=?, not_after=?, not_before=?,"
            " issuer=?, subject=?, san=?, serial=?, live_ok=1, last_alert_level='none',"
            " managed=1, last_checked_at=?, updated_at=? WHERE id=?",
            (probe.get("thumbprint"), _dt_to_str(probe.get("not_after")),
             _dt_to_str(probe.get("not_before")), probe.get("issuer"),
             probe.get("subject"), json.dumps(probe.get("san") or []),
             probe.get("serial"), now, now, cert["id"]))
        conn.commit()
        # Staged bundle is consumed: delete the staging directory.
        trow = conn.execute(
            "SELECT staged_id FROM ssl_download_tokens WHERE install_row_id=?",
            (install_row_id,)).fetchone()
        if trow and trow[0]:
            _delete_staging(trow[0])
            conn.execute("DELETE FROM ssl_staging WHERE staged_id=?", (trow[0],))
            conn.execute("DELETE FROM ssl_download_tokens WHERE install_row_id=?", (install_row_id,))
            conn.commit()
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _wipe_terminal_ssl_payloads_sync():
    """PFX password wipe (design §8.2): any ssl_install / ssl_selfsigned /
    ssl_pem_to_pfx command that reached a terminal state must no longer
    carry its payload. Covers the timeout/expiry paths the command_result
    hook never sees.

    NOTE — sealed payloads (design §13, Phase B hardening candidate):
    NOT built in this phase, deliberately, and the reason is concrete,
    not a lack of time. Sealing a payload so only the target agent can
    read it needs a per-agent asymmetric key: the agent would generate
    a keypair at enrolment, the master would store the public key, and
    the master would seal each command with it. That machinery does not
    exist anywhere in the product today: enrolment issues a shared
    fleet token or a per-agent PBKDF2 secret whose hash (not the
    secret) is what the master stores, so the master has no per-agent
    secret it could seal with, and sealing with the shared fleet token
    would gain nothing — the token itself is stored in the same
    database (system_settings) as the payloads it would protect, so
    anyone who can read a payload can read the sealing key next to it.
    What sealing needs (a later phase): agent keypair generation at
    enrolment, public-key storage in agent_credentials, master-side
    sealing (X25519 + AES-GCM, one sealed blob per command), and agent
    unsealing from its config file. Until then the Phase A wipe above
    (payload cleared at terminal state, never readable through the SSL
    APIs, never in any log) is the honest bound on exposure.
    """
    conn = get_safe_conn()
    try:
        conn.execute(
            "UPDATE command_queue SET payload='{}' WHERE action IN ('ssl_install', 'ssl_selfsigned', 'ssl_pem_to_pfx')"
            " AND status IN ('COMPLETED', 'FAILED', 'EXPIRED', 'TIMEOUT') AND payload != '{}'")
        conn.commit()
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _reap_staging_sync():
    """Delete staging directories and token/staging rows older than 24 h
    (design §8.4)."""
    cutoff = _now_utc() - datetime.timedelta(seconds=STAGING_TTL_SECONDS)
    cutoff_str = cutoff.strftime("%Y-%m-%d %H:%M:%S")
    conn = get_safe_conn()
    try:
        rows = conn.execute(
            "SELECT staged_id FROM ssl_staging WHERE expires_at IS NOT NULL AND expires_at < ?",
            (cutoff_str,)).fetchall()
        for r in rows:
            _delete_staging(r[0])
        conn.execute("DELETE FROM ssl_staging WHERE expires_at IS NOT NULL AND expires_at < ?",
                     (cutoff_str,))
        conn.execute("DELETE FROM ssl_download_tokens WHERE expires_at IS NOT NULL AND expires_at < ?",
                     (cutoff_str,))
        conn.execute("DELETE FROM ssl_download_tokens WHERE used_at IS NOT NULL")
        conn.commit()
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def ssl_expiry_check():
    """Daily job (design §7.1): live-probe every tracked certificate,
    refresh its fields, evaluate the alert ladder, reap staging, wipe
    terminal SSL payloads. One TLS handshake per cert; nothing is added to
    the agent heartbeat."""
    try:
        conn = get_safe_conn()
        rows = conn.execute("SELECT id FROM ssl_certificates ORDER BY id").fetchall()
        conn.close()
        for r in rows:
            try:
                _probe_and_evaluate_sync(r[0])
            except Exception:
                continue
    except Exception:
        pass
    # Phase B: opt-in ACME auto-renew evaluation (renewals start only
    # for certificates with auto_renew=1, near expiry, with failures
    # below the cap). No new per-heartbeat work; one pass per day.
    try:
        _evaluate_auto_renew_sync()
    except Exception:
        pass
    try:
        _reap_staging_sync()
    except Exception:
        pass
    try:
        _wipe_terminal_ssl_payloads_sync()
    except Exception:
        pass


def _ssl_worker_loop():
    time.sleep(60)  # let the app finish starting before the first pass
    while True:
        try:
            ssl_expiry_check()
        except Exception:
            pass
        time.sleep(24 * 3600)


_ssl_worker_started = False


def ensure_ssl_worker():
    """Start the daily SSL expiry worker (daemon thread, same pattern as the
    alert aggregator worker). Idempotent; called from app lifespan."""
    global _ssl_worker_started
    if _ssl_worker_started:
        return
    _ssl_worker_started = True
    try:
        threading.Thread(target=_ssl_worker_loop, daemon=True).start()
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Phase B — ACME auto-renew engine (design §13).
#
# All synchronous, driven from a daemon thread per renewal (started by
# the renew-acme endpoint or by the daily scheduler). The thread talks
# to the agent only through the existing command_queue (same binding as
# _ssl_dispatch) and polls command_queue / ssl_installs for results —
# the receiver's command_result hook is what marks those rows, so the
# worker never assumes a command worked until the agent's result is
# on record. Nothing here runs on the agent heartbeat and nothing here
# adds per-heartbeat work: a renewal runs once, near expiry only.
# ---------------------------------------------------------------------------

def _acme_account_key_path():
    """Path of the ACME account private key file (one per Master).
    Mode 0600, created on first use by app/core/acme.py. Never in the
    DB, never returned to any caller."""
    return os.path.join(os.path.expanduser("~"), "server-doctor", "acme_account_key.pem")


def _ssl_dispatch_sync(node_id, action, payload, ttl_seconds=600):
    """Synchronous twin of _ssl_dispatch, for the renewal worker thread
    (which has no event loop). Same checks, same install_id binding,
    same return shape: (cmd_id, None) or (None, error)."""
    node = REALTIME_NODES.get(node_id)
    if not node or not node.get("is_online"):
        return None, "node_offline"
    install_id = node.get("install_id")
    cmd_id = str(uuid.uuid4())
    conn = get_safe_conn()
    if conn is None:
        return None, "dispatch_failed: database unavailable"
    try:
        conn.execute(
            "INSERT INTO command_queue (cmd_id, node_id, action, payload, sealed, status, install_id, expires_at)"
            " VALUES (?, ?, ?, ?, ?, 'PENDING', ?, ?)",
            (cmd_id, node_id, action, *_seal(node_id, payload), install_id,
             int(time.time()) + int(ttl_seconds)))
        conn.commit()
        return cmd_id, None
    except Exception as exc:
        return None, "dispatch_failed: %s" % str(exc)[:200]
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _wait_command_result_sync(cmd_id, timeout_seconds, poll_seconds=2):
    """Wait for a dispatched command to reach a terminal state in
    command_queue (written by the receiver's command_result handler).
    Returns (status, result): status is COMPLETED / FAILED / EXPIRED /
    TIMEOUT, result is the agent's result string (possibly '')."""
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        conn = get_safe_conn()
        try:
            if conn is None:
                time.sleep(poll_seconds)
                continue
            row = conn.execute(
                "SELECT status, result FROM command_queue WHERE cmd_id=?",
                (cmd_id,)).fetchone()
            if row and str(row[0]) in TERMINAL_CMD_STATUS:
                return str(row[0]), str(row[1] or "")
        except Exception:
            pass
        finally:
            try:
                if conn is not None:
                    conn.close()
            except Exception:
                pass
        time.sleep(poll_seconds)
    return "TIMEOUT", ""


def _wait_install_status_sync(install_row_id, timeout_seconds, poll_seconds=2):
    """Wait for an ssl_installs row to reach verified / failed / expired.
    Returns the row dict, or None on timeout."""
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        conn = get_safe_conn()
        try:
            if conn is None:
                time.sleep(poll_seconds)
                continue
            row = conn.execute(
                "SELECT * FROM ssl_installs WHERE id=?", (install_row_id,)).fetchone()
            if row:
                inst = dict(row)
                if str(inst.get("status")) in ("verified", "failed", "expired"):
                    return inst
        except Exception:
            pass
        finally:
            try:
                if conn is not None:
                    conn.close()
            except Exception:
                pass
        time.sleep(poll_seconds)
    return None


def _claim_renewal(cert_id):
    with _RENEWAL_LOCK:
        if cert_id in _RENEWAL_IN_PROGRESS:
            return False
        _RENEWAL_IN_PROGRESS.add(cert_id)
        return True


def _release_renewal(cert_id):
    with _RENEWAL_LOCK:
        _RENEWAL_IN_PROGRESS.discard(cert_id)


def _renewal_running_in_db(cert_id):
    """True when a renewal for this cert is already pending/sent (the
    agent has not reported yet). Prevents double renewal across a
    restart, where the in-memory set is empty."""
    conn = get_safe_conn()
    try:
        if conn is None:
            return False
        row = conn.execute(
            "SELECT COUNT(*) FROM ssl_installs WHERE cert_id=? AND action='renew'"
            " AND method='acme' AND status IN ('pending', 'sent', 'completed')",
            (cert_id,)).fetchone()
        return bool(row and row[0])
    except Exception:
        return False
    finally:
        try:
            if conn is not None:
                conn.close()
        except Exception:
            pass


def _alert_renewal_failure_sync(cert, error_text, failures):
    """Renewal-health alerting (design §13): a failed renewal must alert
    loudly well before expiry. Escalation rule, so a daily scheduler
    cannot spam the operator: the 1st failure alerts at WARNING, the
    3rd at CRITICAL, every failure is recorded as an incident, and
    failures 2/4/5+ do not re-alert. The expiry ladder still escalates
    independently as the deadline approaches."""
    hostname = cert.get("hostname") or ""
    node_id = cert.get("node_id") or ""
    display = cert.get("display_name") or hostname
    days = _days_left(cert.get("not_after"))
    message = ("Automatic renewal failed for %s (attempt %d). %s"
               % (display, failures, error_text))
    save_incident(node_id, hostname, "SSL", "SSL_RENEWAL_FAILED", message,
                  status="WARNING")
    if failures in (1, 3):
        severity = "CRITICAL" if failures >= 3 else "WARNING"
        header = ("SSL AUTO-RENEWAL FAILED" if failures == 1
                  else "SSL AUTO-RENEWAL FAILING REPEATEDLY")
        queue_alert(hostname, "SSL_RENEWAL", header, "Renew the certificate manually",
                    "%s | Node: %s | Expires: %s (%s days left) | Error: %s"
                    % (message, node_id or "external",
                       cert.get("not_after") or "unknown", days, error_text),
                    _alert_channel(node_id), node_id=node_id)


def _fail_renewal_sync(cert, install_row_id, error_text, failures_before):
    """Record a failed renewal: increment the failure counter, store the
    error, alert per the escalation rule. Returns the new failure count."""
    failures = int(failures_before or 0) + 1
    now = _now_str()
    conn = get_safe_conn()
    try:
        if conn is not None:
            conn.execute(
                "UPDATE ssl_certificates SET renewal_failures=?, last_renewal_error=?, updated_at=? WHERE id=?",
                (failures, str(error_text)[:500], now, cert["id"]))
            if install_row_id:
                conn.execute(
                    "UPDATE ssl_installs SET status='failed', error=?, completed_at=? WHERE id=? AND status NOT IN ('verified', 'failed')",
                    (str(error_text)[:500], now, install_row_id))
            conn.commit()
    except Exception:
        pass
    finally:
        try:
            if conn is not None:
                conn.close()
        except Exception:
            pass
    cert = dict(cert)
    cert["renewal_failures"] = failures
    try:
        _alert_renewal_failure_sync(cert, str(error_text)[:500], failures)
    except Exception:
        pass
    return failures


def _record_renewal_success_sync(cert, install_row_id, failures_before):
    """Record a successful ACME renewal: reset the failure counter, stamp
    the renewal times, mark the source as Let's Encrypt. A success is
    NOT sent as an alert (no spam); when it follows failures it is
    recorded as a RESOLVED incident so the recovery is visible on the
    Alerts page and in the install history."""
    conn = get_safe_conn()
    try:
        if conn is None:
            return
        row = conn.execute(
            "SELECT * FROM ssl_certificates WHERE id=?", (cert["id"],)).fetchone()
        cert_now = dict(row) if row else dict(cert)
        now = _now_str()
        next_renewal = None
        na = _parse_dt(cert_now.get("not_after"))
        if na is not None:
            next_renewal = _dt_to_str(na - datetime.timedelta(days=ACME_RENEW_WITHIN_DAYS))
        conn.execute(
            "UPDATE ssl_certificates SET renewal_failures=0, last_renewal_error=NULL,"
            " last_renewal_at=?, next_renewal_at=?, source='letsencrypt', updated_at=? WHERE id=?",
            (now, next_renewal, now, cert["id"]))
        conn.commit()
    except Exception:
        pass
    finally:
        try:
            if conn is not None:
                conn.close()
        except Exception:
            pass
    if int(failures_before or 0) > 0:
        try:
            save_incident(cert.get("node_id") or "", cert.get("hostname") or "", "SSL",
                          "SSL_RENEWAL_RECOVERED",
                          "Automatic renewal succeeded for %s after %d failed attempt(s)."
                          % (cert.get("display_name") or cert.get("hostname") or "",
                             failures_before),
                          status="RESOLVED")
        except Exception:
            pass


def _run_acme_renewal_sync(cert_id, install_row_id, actor, trigger):
    """One full ACME renewal, in a worker thread. Never raises: every
    failure is recorded on the install row and the cert row (see
    _fail_renewal_sync) and the in-progress claim is always released.
    Steps: CSR on the agent (key stays there) -> ACME order -> http-01
    challenge served by the agent -> finalize with the CSR -> download
    the chain -> stage it -> install through the existing Phase A path
    (validation + verification loop)."""
    try:
        conn = get_safe_conn()
        try:
            row = conn.execute(
                "SELECT * FROM ssl_certificates WHERE id=?", (cert_id,)).fetchone()
            cert = dict(row) if row else None
        finally:
            try:
                if conn is not None:
                    conn.close()
            except Exception:
                pass
        if not cert:
            _fail_renewal_sync({"id": cert_id, "hostname": "", "node_id": ""},
                               install_row_id, "Certificate no longer exists.", 0)
            return
        failures_before = int(cert.get("renewal_failures") or 0)
        node_id = cert.get("node_id") or ""
        hostname = cert.get("hostname") or ""

        def fail(msg):
            _fail_renewal_sync(cert, install_row_id, msg, failures_before)

        # Guards, all honest failures (never a silent skip).
        if not _acme._HAS_CRYPTO:
            fail("The cryptography package is required on the Master for ACME renewals. Install it with: pip install cryptography")
            return
        if _is_master_target(hostname, cert.get("port") or 443):
            fail("Refusing to renew a certificate on the Master dashboard binding.")
            return
        if not node_id:
            fail("Automatic renewal needs a node agent; this certificate has no node.")
            return
        if not HOSTNAME_RE.match(hostname) or hostname.startswith("*."):
            fail("Automatic renewal (http-01) cannot renew a wildcard or invalid hostname.")
            return
        node = REALTIME_NODES.get(node_id)
        if not node or not node.get("is_online"):
            fail("Node went offline before the renewal could start.")
            return
        directory = (cert.get("acme_directory") or "").strip() or _acme.LE_STAGING_DIRECTORY
        if not _acme.is_allowed_directory(directory):
            fail("The stored ACME directory is not allowed: %s" % directory)
            return

        # Step 1: CSR on the agent. The private key is generated where it
        # will live and never leaves the node; only the public CSR comes
        # back (stored by the command-result hook on the cert row).
        cmd_id, err = _ssl_dispatch_sync(
            node_id, "ssl_csr", {"hostname": hostname, "cert_id": cert["id"]},
            ttl_seconds=ACME_CSR_TIMEOUT_SECONDS + 60)
        if not cmd_id:
            fail("Could not dispatch the CSR request to the agent: %s" % (err or "dispatch_failed"))
            return
        status, result = _wait_command_result_sync(cmd_id, ACME_CSR_TIMEOUT_SECONDS)
        if status != "COMPLETED" or not str(result or "").startswith("OK:"):
            fail("The agent did not return a certificate signing request (%s: %s)."
                 % (status, (str(result or "")[:200] or "no result")))
            return
        csr_pem = None
        m = re.search(r"-----BEGIN CERTIFICATE REQUEST-----.*?-----END CERTIFICATE REQUEST-----",
                      str(result), re.DOTALL)
        if m:
            csr_pem = m.group(0)
        if not csr_pem:
            fail("The agent reported success but returned no certificate signing request.")
            return
        try:
            csr_der = _acme.csr_der_from_pem(csr_pem)
        except _acme.AcmeError as exc:
            fail(str(exc))
            return

        # Step 2: ACME order + http-01 challenge, served by the agent.
        try:
            client = _acme.AcmeClient(directory, _acme_account_key_path())
            client.load_directory()
            client.ensure_account()
            order = client.new_order(hostname)
            auth_url = (order.get("authorizations") or [None])[0]
            if not auth_url:
                raise _acme.AcmeError("The ACME order has no authorizations.")
            auth = client.get_authorization(auth_url)
            challenge, key_auth = client.http01_challenge(auth)
        except _acme.AcmeError as exc:
            fail("ACME order failed: %s" % exc)
            return
        ch_cmd, ch_err = _ssl_dispatch_sync(
            node_id, "ssl_acme_challenge",
            {"hostname": hostname, "token": challenge["token"],
             "key_authorization": key_auth,
             "duration_seconds": ACME_CHALLENGE_SERVE_SECONDS,
             "challenge_port": ACME_CHALLENGE_PORT},
            ttl_seconds=ACME_CHALLENGE_SERVE_SECONDS + 120)
        if not ch_cmd:
            fail("Could not dispatch the challenge to the agent: %s" % (ch_err or "dispatch_failed"))
            return
        ch_status, ch_result = _wait_command_result_sync(ch_cmd, 120)
        if ch_status != "COMPLETED" or not str(ch_result or "").startswith("OK:"):
            fail("The agent could not serve the ACME challenge (%s: %s)."
                 % (ch_status, (str(ch_result or "")[:200] or "no result")))
            return
        try:
            client.respond_to_challenge(challenge["url"])
            client.poll_authorization(auth_url, timeout_seconds=ACME_CHALLENGE_TIMEOUT_SECONDS)
        except _acme.AcmeError as exc:
            fail("ACME challenge validation failed: %s" % exc)
            return
        finally:
            # Best effort: stop the transient challenge server. NB-SSLB-2:
            # this dispatch is deliberately fire-and-forget — do NOT wait
            # for the agent to confirm the stop. Waiting here held the
            # renewal claim for up to 60 seconds AFTER the install row
            # already said "failed", so an immediate retry was refused
            # with 409 renewal_already_running. The agent's auto-stop
            # timer (300 s) is the backstop; a late stop is harmless.
            try:
                _ssl_dispatch_sync(
                    node_id, "ssl_acme_challenge_stop",
                    {"hostname": hostname, "token": challenge["token"]},
                    ttl_seconds=120)
            except Exception:
                pass

        # Step 3: finalize with the CSR, download the issued chain.
        try:
            cert_url = client.finalize_order(order, csr_der)
            chain_pem = client.download_certificate(cert_url)
        except _acme.AcmeError as exc:
            fail("ACME issuance failed: %s" % exc)
            return
        info = None
        try:
            info = _openssl_cert_info_pem(chain_pem.encode("utf-8"))
        except Exception:
            info = None
        if not info:
            fail("The certificate returned by the ACME server could not be read.")
            return
        if not _domain_matches(hostname, info.get("san") or [], info.get("cn") or "", info.get("ip_san") or []):
            fail("The certificate returned by the ACME server does not cover %s." % hostname)
            return
        na = _parse_dt(info.get("not_after"))
        if na is not None and na <= _now_utc():
            fail("The certificate returned by the ACME server is already expired.")
            return

        # Step 4: stage the chain and install through the Phase A path.
        # The private key already lives on the agent (written by ssl_csr
        # into the managed directory), so the bundle carries the chain
        # only and the agent installs with use_agent_key.
        staged_id = uuid.uuid4().hex
        try:
            sha256, _names = _stage_bundle(
                staged_id, {"fullchain.pem": chain_pem.encode("utf-8")}, "pem")
        except Exception as exc:
            fail("Could not stage the issued certificate: %s" % exc)
            return
        conn = get_safe_conn()
        try:
            if conn is None:
                fail("Database unavailable while staging the issued certificate.")
                return
            expires_at = (_now_utc() + datetime.timedelta(seconds=STAGING_TTL_SECONDS)).strftime("%Y-%m-%d %H:%M:%S")
            conn.execute(
                "INSERT INTO ssl_staging (staged_id, cert_id, node_id, format, file_names, sha256, expires_at)"
                " VALUES (?, ?, ?, 'pem', ?, ?, ?)",
                (staged_id, cert["id"], node_id, json.dumps(["fullchain.pem"]), sha256, expires_at))
            token = _new_download_token()
            install_id = (REALTIME_NODES.get(node_id) or {}).get("install_id")
            conn.execute(
                "INSERT INTO ssl_download_tokens (token_hash, install_row_id, node_id, install_id,"
                " staged_id, cert_id, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (_token_hash(token), install_row_id, node_id, install_id, staged_id,
                 cert["id"], expires_at))
            conn.commit()
        except Exception as exc:
            fail("Could not stage the issued certificate: %s" % exc)
            return
        finally:
            try:
                if conn is not None:
                    conn.close()
            except Exception:
                pass
        payload = {
            # Relative download URL: the agent resolves it against its
            # own Master base URL, so the worker needs no request
            # context (the daily scheduler has none).
            "download_url": "/api/v1/ssl/download/%s" % token,
            "download_token": token,
            "sha256": sha256,
            "format": "pem",
            "target_type": cert.get("target_type"),
            "target_site": cert.get("target_site"),
            "hostname": hostname,
            "port": cert.get("port") or 443,
            "cert_id": cert["id"],
            "use_agent_key": True,
        }
        inst_cmd, inst_err = _ssl_dispatch_sync(node_id, "ssl_install", payload, ttl_seconds=600)
        if not inst_cmd:
            fail("Could not dispatch the install to the agent: %s" % (inst_err or "dispatch_failed"))
            return
        conn = get_safe_conn()
        try:
            if conn is not None:
                conn.execute(
                    "UPDATE ssl_installs SET cmd_id=?, status='sent' WHERE id=?",
                    (inst_cmd, install_row_id))
                conn.commit()
        except Exception:
            pass
        finally:
            try:
                if conn is not None:
                    conn.close()
            except Exception:
                pass
        final = _wait_install_status_sync(install_row_id, ACME_INSTALL_TIMEOUT_SECONDS)
        if final is None:
            fail("The install did not finish within %s seconds; check the operation history."
                 % ACME_INSTALL_TIMEOUT_SECONDS)
            return
        if str(final.get("status")) != "verified":
            fail("Install failed: %s" % (final.get("error") or "agent reported failure"))
            return
        _record_renewal_success_sync(cert, install_row_id, failures_before)
    except Exception as exc:  # never let the worker thread die silently
        try:
            _fail_renewal_sync({"id": cert_id, "hostname": "", "node_id": ""},
                               install_row_id, "Renewal failed: %s" % str(exc)[:300], 0)
        except Exception:
            pass
    finally:
        _release_renewal(cert_id)


def _start_acme_renewal(cert, actor, trigger):
    """Create the ssl_installs row (action 'renew', method 'acme') and
    start the renewal worker thread. Returns (install_row_id, error):
    (row, None) on success, (None, error) when the renewal cannot start.
    A manual trigger resets the failure counter (the operator stepped
    in); an automatic trigger does not. The in-progress claim is held
    by the worker until it finishes, and released here on every path
    where no worker was started."""
    cert_id = cert["id"]
    if not _claim_renewal(cert_id):
        return None, "renewal_already_running"
    try:
        if _renewal_running_in_db(cert_id):
            _release_renewal(cert_id)
            return None, "renewal_already_running"
        conn = get_safe_conn()
        if conn is None:
            _release_renewal(cert_id)
            return None, "database_unavailable"
        try:
            now = _now_str()
            cur = conn.execute(
                "INSERT INTO ssl_installs (cert_id, node_id, action, method, actor, status, old_thumbprint)"
                " VALUES (?, ?, 'renew', 'acme', ?, 'pending', ?)",
                (cert_id, cert.get("node_id") or "", actor, cert.get("thumbprint")))
            install_row_id = cur.lastrowid
            if trigger == "manual":
                conn.execute(
                    "UPDATE ssl_certificates SET renewal_failures=0, last_renewal_error=NULL, updated_at=? WHERE id=?",
                    (now, cert_id))
            conn.commit()
        finally:
            try:
                conn.close()
            except Exception:
                pass
        try:
            threading.Thread(
                target=_run_acme_renewal_sync,
                args=(cert_id, install_row_id, actor, trigger),
                daemon=True).start()
        except Exception as exc:
            _release_renewal(cert_id)
            return None, "renewal_start_failed: %s" % str(exc)[:200]
        return install_row_id, None
    except Exception as exc:
        _release_renewal(cert_id)
        return None, "renewal_start_failed: %s" % str(exc)[:200]


def _evaluate_auto_renew_sync():
    """Daily scheduler (called from ssl_expiry_check): find opt-in
    certificates near expiry and start their renewal. Opt-in only —
    a certificate without auto_renew=1 is never touched. Skips certs
    with no node, with too many failures (needs a human), and certs
    whose renewal is already running. One renewal per cert per day at
    most: a cert that failed today is not retried until tomorrow."""
    try:
        conn = get_safe_conn()
        if conn is None:
            return
        try:
            rows = conn.execute(
                "SELECT * FROM ssl_certificates WHERE auto_renew=1 AND managed=1"
                " AND node_id IS NOT NULL AND node_id != ''").fetchall()
            certs = [dict(r) for r in rows]
        finally:
            try:
                conn.close()
            except Exception:
                pass
        for cert in certs:
            try:
                if int(cert.get("renewal_failures") or 0) >= ACME_MAX_AUTO_FAILURES:
                    continue
                days = _days_left(cert.get("not_after"))
                if days is None or days > ACME_RENEW_WITHIN_DAYS:
                    continue
                if cert.get("hostname", "").startswith("*."):
                    continue
                install_row_id, error = _start_acme_renewal(cert, "auto-renew", "auto")
                if error == "renewal_already_running":
                    continue
                if error:
                    # The start itself failed (e.g. DB): record it as a
                    # renewal failure so it is visible, not silent.
                    _fail_renewal_sync(cert, install_row_id, error,
                                       int(cert.get("renewal_failures") or 0))
            except Exception:
                continue
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Command-result hook (called from receiver.receive_command_result).
# ---------------------------------------------------------------------------

def _handle_ssl_command_result_sync(cmd_id, action, node_id, result, cmd_status):
    """Map an agent result for an ssl_* command onto ssl_installs, wipe the
    PFX password payload at terminal state, and run the verification loop
    for installs. Never raises."""
    try:
        if action == "ssl_scan":
            _handle_ssl_scan_result_sync(node_id, result)
            return
        if action in ("ssl_acme_challenge", "ssl_acme_challenge_stop"):
            # Challenge serve/stop has no ssl_installs row: the renewal
            # worker polls command_queue directly for the result. The
            # hook has nothing to store, so return before the lookup.
            return
        if action == "ssl_csr":
            _handle_ssl_csr_result_sync(node_id, result)
            return
        if action == "ssl_pem_to_pfx":
            _handle_ssl_convert_result_sync(cmd_id, result, cmd_status)
            return
        conn = get_safe_conn()
        try:
            row = conn.execute(
                "SELECT * FROM ssl_installs WHERE cmd_id=? ORDER BY id DESC LIMIT 1",
                (cmd_id,)).fetchone()
            if action in ("ssl_install", "ssl_selfsigned") and cmd_status in TERMINAL_CMD_STATUS:
                conn.execute("UPDATE command_queue SET payload='{}' WHERE cmd_id=?", (cmd_id,))
                conn.commit()
            if not row:
                return
            inst = dict(row)
            install_row_id = inst["id"]
            ok = str(result or "").startswith("OK:")
            now = _now_str()
            if action in ("ssl_install", "ssl_selfsigned"):
                if not ok:
                    conn.execute(
                        "UPDATE ssl_installs SET status='failed', error=?, completed_at=? WHERE id=?",
                        (str(result or "Agent reported failure.")[:500], now, install_row_id))
                    conn.commit()
                    trow = conn.execute(
                        "SELECT staged_id FROM ssl_download_tokens WHERE install_row_id=?",
                        (install_row_id,)).fetchone()
                    if trow and trow[0]:
                        _delete_staging(trow[0])
                    return
                # NB-SSL-1/2: parse the agent's thumbprint with
                # normalisation (colon-separated SHA-256 from Linux, plain
                # SHA-256 or SHA-1 from Windows). An OK result with no
                # parseable thumbprint is a failure, never a skipped
                # comparison: mark it failed here so _verify_install_sync
                # is not asked to verify against an empty thumbprint.
                thumb, _agent_sha1 = _parse_agent_thumbprints(result)
                if not thumb:
                    conn.execute(
                        "UPDATE ssl_installs SET status='failed', error=?, completed_at=? WHERE id=?",
                        ("Agent reported success but the result did not include a parseable certificate thumbprint; verification was not skipped, the install was marked failed.", now, install_row_id))
                    conn.commit()
                    return
                conn.execute(
                    "UPDATE ssl_installs SET status='completed', new_thumbprint=?, completed_at=? WHERE id=?",
                    (thumb.lower(), now, install_row_id))
                conn.commit()
                _verify_install_sync(install_row_id)
            elif action == "ssl_remove":
                if ok:
                    conn.execute(
                        "UPDATE ssl_installs SET status='completed', completed_at=? WHERE id=?",
                        (now, install_row_id))
                    conn.execute("DELETE FROM ssl_certificates WHERE id=?", (inst["cert_id"],))
                    conn.commit()
                else:
                    conn.execute(
                        "UPDATE ssl_installs SET status='failed', error=?, completed_at=? WHERE id=?",
                        (str(result or "Agent reported failure.")[:500], now, install_row_id))
                    conn.commit()
        finally:
            try:
                conn.close()
            except Exception:
                pass
    except Exception:
        pass


def _handle_ssl_scan_result_sync(node_id, result):
    """Upsert discovered certificates from an ssl_scan agent result (JSON
    array). Rows are monitor-only (source='discovered', managed=0)."""
    try:
        data = json.loads(result) if isinstance(result, str) else result
    except Exception:
        return
    if not isinstance(data, list):
        return
    conn = get_safe_conn()
    try:
        for entry in data:
            if not isinstance(entry, dict):
                continue
            hostnames = entry.get("hostname") or entry.get("hostnames") or []
            if isinstance(hostnames, str):
                hostnames = [hostnames]
            bound = entry.get("bound_sites") or []
            # NB-SSL-4: try every candidate hostname in order — the
            # reported hostname(s), then the bound sites with scheme/port
            # stripped (e.g. 'https://shop.example.com:443'), then the
            # subject CN. The CN fallback must be reached even when bound
            # sites exist but fail validation (e.g. 'https://*:443'), so
            # candidates are collected first and validated one by one
            # instead of skipping the row on the first bad value.
            candidates = []
            for h in hostnames:
                candidates.append(_strip_bound_host(h))
            for b in bound:
                candidates.append(_strip_bound_host(b))
            subject = str(entry.get("subject") or "")
            cn = re.search(r"CN\s*=\s*([^,]+)", subject)
            if cn:
                candidates.append(cn.group(1).strip())
            hostname = ""
            for cand in candidates:
                if cand and HOSTNAME_RE.match(cand):
                    hostname = cand
                    break
            if not hostname:
                continue
            # Prefer the SHA-256 fingerprint when the agent reports one
            # (Windows scan now includes sha256_thumbprint); fall back to
            # the native thumbprint (SHA-1 on Windows). Store plain
            # lowercase hex, the same form the live probe uses.
            thumb = _normalize_thumbprint(
                entry.get("sha256_thumbprint") or entry.get("thumbprint") or "")
            thumbprint = thumb.lower() if thumb else entry.get("thumbprint")
            not_after = entry.get("not_after")
            na_dt = _parse_dt(not_after)
            port = 443
            try:
                port = int(entry.get("port") or 443)
            except (TypeError, ValueError):
                port = 443
            existing = conn.execute(
                "SELECT id FROM ssl_certificates WHERE node_id=? AND hostname=? AND port=?",
                (node_id, hostname, port)).fetchone()
            san = hostnames if hostnames else [hostname]
            if existing:
                conn.execute(
                    "UPDATE ssl_certificates SET issuer=?, subject=?, san=?, serial=?,"
                    " thumbprint=?, not_after=?, source='discovered', updated_at=? WHERE id=?",
                    (entry.get("issuer"), entry.get("subject"), json.dumps(san),
                     entry.get("serial"), thumbprint,
                     _dt_to_str(na_dt) if na_dt else (str(not_after) if not_after else None),
                     _now_str(), existing[0]))
            else:
                conn.execute(
                    "INSERT INTO ssl_certificates (node_id, hostname, port, source, managed,"
                    " issuer, subject, san, serial, thumbprint, not_after, last_alert_level)"
                    " VALUES (?, ?, ?, 'discovered', 0, ?, ?, ?, ?, ?, ?, 'none')",
                    (node_id, hostname, port, entry.get("issuer"), entry.get("subject"),
                     json.dumps(san), entry.get("serial"), thumbprint,
                     _dt_to_str(na_dt) if na_dt else (str(not_after) if not_after else None)))
        conn.commit()
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _handle_ssl_csr_result_sync(node_id, result):
    """Store a CSR returned by the agent (``ssl_csr`` action) on the
    certificate row. A CSR is public data — it contains no private key —
    so storing it is safe; the key itself never leaves the agent. The
    result format is ``OK: CSR for <hostname>:`` followed by the PEM
    block. A FAILED result stores nothing."""
    try:
        text = str(result or "")
        if not text.startswith("OK:"):
            return
        m = re.search(r"OK:\s*CSR for\s+([A-Za-z0-9._-]+)", text)
        if not m:
            return
        hostname = m.group(1)
        csr = re.search(
            r"-----BEGIN CERTIFICATE REQUEST-----.*?-----END CERTIFICATE REQUEST-----",
            text, re.DOTALL)
        if not csr:
            return
        conn = get_safe_conn()
        try:
            row = conn.execute(
                "SELECT id FROM ssl_certificates WHERE node_id=? AND hostname=?",
                (node_id, hostname)).fetchone()
            if row:
                conn.execute(
                    "UPDATE ssl_certificates SET csr_pem=?, csr_created_at=?, updated_at=? WHERE id=?",
                    (csr.group(0), _now_str(), _now_str(), row[0]))
                conn.commit()
        finally:
            try:
                conn.close()
            except Exception:
                pass
    except Exception:
        pass


def _handle_ssl_convert_result_sync(cmd_id, result, cmd_status):
    """Map an agent result for ``ssl_pem_to_pfx`` onto its ssl_installs
    row (action 'convert'). Wipes the PFX password payload at terminal
    state, exactly like the install path. The converted PFX stays on the
    agent (managed directory); only its thumbprint is recorded here."""
    try:
        conn = get_safe_conn()
        try:
            if cmd_status in TERMINAL_CMD_STATUS:
                conn.execute("UPDATE command_queue SET payload='{}' WHERE cmd_id=?", (cmd_id,))
                conn.commit()
            row = conn.execute(
                "SELECT * FROM ssl_installs WHERE cmd_id=? ORDER BY id DESC LIMIT 1",
                (cmd_id,)).fetchone()
            if not row:
                return
            inst = dict(row)
            now = _now_str()
            text = str(result or "")
            if not text.startswith("OK:"):
                conn.execute(
                    "UPDATE ssl_installs SET status='failed', error=?, completed_at=? WHERE id=?",
                    (text[:500] or "Agent reported failure.", now, inst["id"]))
                conn.commit()
                return
            thumb = ""
            tm = re.search(r"thumbprint\s+([0-9A-Fa-f][0-9A-Fa-f:]{39,94})", text)
            if tm:
                thumb = _normalize_thumbprint(tm.group(1)).lower()
                if len(thumb) not in (40, 64):
                    thumb = ""
            conn.execute(
                "UPDATE ssl_installs SET status='completed', new_thumbprint=?, completed_at=? WHERE id=?",
                (thumb, now, inst["id"]))
            conn.commit()
        finally:
            try:
                conn.close()
            except Exception:
                pass
    except Exception:
        pass


async def handle_ssl_command_result(cmd_id, action, node_id, result, cmd_status):
    """Async wrapper for the receiver hook. Runs the sync handler in a
    worker thread so the event loop is never blocked."""
    await asyncio.to_thread(
        _handle_ssl_command_result_sync, cmd_id, action, node_id, result, cmd_status)


# ---------------------------------------------------------------------------
# Endpoints (design §5.2). Read: servers. Write: servers_control.
# Download: agent token + secret only, never a user JWT.
# ---------------------------------------------------------------------------

@router.get("")
async def list_certs(node_id: str = "", status: str = "", managed: str = "",
                     _auth=Depends(require_permission("servers"))):
    await _ssl_ensure_tables()
    conn = await get_async_db()
    if conn is None:
        return []
    try:
        q = "SELECT * FROM ssl_certificates WHERE 1=1"
        args = []
        if node_id:
            q += " AND node_id=?"
            args.append(node_id)
        if managed != "":
            q += " AND managed=?"
            args.append(1 if managed in ("1", "true", "True") else 0)
        q += " ORDER BY not_after ASC"
        rows = []
        async with conn.execute(q, args) as cur:
            async for r in cur:
                d = _cert_to_dict(r)
                if status == "ok" and not (d["days_left"] is None or d["days_left"] > 30):
                    continue
                if status == "expiring" and not (d["days_left"] is not None and 0 < d["days_left"] <= 30):
                    continue
                if status == "expired" and not (d["days_left"] is not None and d["days_left"] <= 0):
                    continue
                rows.append(d)
        rows.sort(key=lambda d: (d["days_left"] is None, d["days_left"] if d["days_left"] is not None else 0))
        return rows
    finally:
        try:
            await conn.close()
        except Exception:
            pass


@router.get("/download/{token}")
async def download_bundle(token: str, request: Request, node_id: str = "",
                          agent_token: str = "", agent_secret: str = ""):
    """One-time staged-bundle download for the agent. Agent auth only
    (per-agent secret or fleet token, same as /command_result). Single-use,
    24 h expiry, bound to one node install_id. 404 after use/expiry."""
    await _ssl_ensure_tables()
    agent_token = request.headers.get("x-agent-token") or agent_token
    agent_secret = request.headers.get("x-agent-secret") or agent_secret
    node_id = request.headers.get("x-node-id") or node_id
    if not node_id or (not agent_token and not agent_secret):
        return JSONResponse(status_code=404, content={"error": "not_found"})
    auth_ok = False
    conn = await get_async_db()
    if conn is None:
        return JSONResponse(status_code=404, content={"error": "not_found"})
    try:
        if agent_secret:
            row = None
            async with conn.execute(
                    "SELECT secret_hash, revoked_at FROM agent_credentials WHERE node_id=?",
                    (node_id,)) as cur:
                row = await cur.fetchone()
            if row and not row[1] and row[0]:
                from app.api.enrollment import verify_agent_secret_hash as _verify
                if await asyncio.to_thread(_verify, agent_secret, row[0]):
                    auth_ok = True
        if not auth_ok and agent_token:
            from app.api.installers import get_valid_agent_tokens as _valid_tokens
            valid = await asyncio.to_thread(_valid_tokens)
            for vt in valid:
                if hmac.compare_digest(str(vt), str(agent_token)):
                    auth_ok = True
                    break
        if not auth_ok:
            return JSONResponse(status_code=404, content={"error": "not_found"})
        trow = None
        async with conn.execute(
                "SELECT * FROM ssl_download_tokens WHERE token_hash=?",
                (_token_hash(token),)) as cur:
            trow = await cur.fetchone()
        if not trow:
            return JSONResponse(status_code=404, content={"error": "not_found"})
        t = dict(trow)
        if t.get("used_at"):
            return JSONResponse(status_code=404, content={"error": "not_found"})
        exp = _parse_dt(t.get("expires_at"))
        if exp and exp <= _now_utc():
            return JSONResponse(status_code=404, content={"error": "not_found"})
        if str(t.get("node_id") or "") != node_id:
            return JSONResponse(status_code=404, content={"error": "not_found"})
        # Bound to the node's current install_id: a token issued to a
        # reinstalled agent must not serve the old install.
        current_iid = None
        node = REALTIME_NODES.get(node_id)
        if node:
            current_iid = node.get("install_id")
        if not current_iid:
            async with conn.execute(
                    "SELECT install_id FROM installs WHERE node_id=? AND status='active' LIMIT 1",
                    (node_id,)) as cur:
                irow = await cur.fetchone()
                if irow:
                    current_iid = irow[0]
        if t.get("install_id") and current_iid and str(t["install_id"]) != str(current_iid):
            return JSONResponse(status_code=404, content={"error": "not_found"})
        srow = None
        async with conn.execute(
                "SELECT * FROM ssl_staging WHERE staged_id=?", (t.get("staged_id"),)) as cur:
            srow = await cur.fetchone()
        if not srow:
            return JSONResponse(status_code=404, content={"error": "not_found"})
        zip_path = os.path.join(STAGING_ROOT, str(t["staged_id"]), "bundle.zip")
        if not os.path.isfile(zip_path):
            return JSONResponse(status_code=404, content={"error": "not_found"})
        await conn.execute(
            "UPDATE ssl_download_tokens SET used_at=? WHERE token_hash=?",
            (_now_str(), _token_hash(token)))
        await conn.commit()
        return FileResponse(zip_path, filename="ssl-bundle.zip",
                            media_type="application/zip")
    finally:
        try:
            await conn.close()
        except Exception:
            pass


@router.get("/{cert_id}")
async def get_cert(cert_id: int, _auth=Depends(require_permission("servers"))):
    await _ssl_ensure_tables()
    conn = await get_async_db()
    if conn is None:
        return JSONResponse(status_code=500, content={"error": "database_unavailable"})
    try:
        row = None
        async with conn.execute("SELECT * FROM ssl_certificates WHERE id=?", (cert_id,)) as cur:
            row = await cur.fetchone()
        if not row:
            return JSONResponse(status_code=404, content={"error": "cert_not_found"})
        d = _cert_to_dict(row)
        ops = []
        async with conn.execute(
                "SELECT * FROM ssl_installs WHERE cert_id=? ORDER BY created_at DESC",
                (cert_id,)) as cur:
            async for r in cur:
                ops.append(_install_to_dict(r))
        d["operations"] = ops
        return d
    finally:
        try:
            await conn.close()
        except Exception:
            pass


@router.patch("/{cert_id}")
async def update_cert(cert_id: int, payload: dict = None,
                      _auth=Depends(require_permission("servers_control"))):
    """Update mutable metadata of a tracked certificate (NB-SSL-1 mismatch
    #1: the owner's explicit edit requirement). Only display_name,
    target_type, target_site, port and node_id may change. Hostname is the
    certificate identity and thumbprint/expiry are probe-derived, so they
    are read-only here and rejected if sent. Returns the updated row;
    404 on an unknown id; 400 on an invalid port or value."""
    payload = payload or {}
    await _ssl_ensure_tables()
    readonly = ("hostname", "thumbprint", "not_after", "not_before",
                "issuer", "subject", "san", "serial", "source", "managed",
                "live_ok", "last_alert_level")
    bad = [k for k in readonly if k in payload]
    if bad:
        return JSONResponse(status_code=400, content={
            "error": "invalid_field",
            "message": "Read-only field(s) cannot be changed here: %s." % ", ".join(bad)})
    updates = {}
    if "display_name" in payload:
        name = str(payload.get("display_name") or "").strip()
        if len(name) > 200:
            return JSONResponse(status_code=400, content={
                "error": "invalid_display_name",
                "message": "Display name must be 200 characters or fewer."})
        updates["display_name"] = name or None
    if "target_type" in payload:
        target_type = str(payload.get("target_type") or "").strip() or None
        if target_type and target_type not in TARGET_TYPES:
            return JSONResponse(status_code=400, content={
                "error": "invalid_target_type",
                "message": "Server type must be one of: %s." % ", ".join(TARGET_TYPES)})
        updates["target_type"] = target_type
    if "target_site" in payload:
        site = str(payload.get("target_site") or "").strip()
        if len(site) > 253:
            return JSONResponse(status_code=400, content={
                "error": "invalid_target_site",
                "message": "Site / binding must be 253 characters or fewer."})
        updates["target_site"] = site or None
    if "port" in payload:
        try:
            port = int(payload.get("port"))
        except (TypeError, ValueError):
            return JSONResponse(status_code=400, content={
                "error": "invalid_port", "message": "Port must be a number from 1 to 65535."})
        if not 1 <= port <= 65535:
            return JSONResponse(status_code=400, content={
                "error": "invalid_port", "message": "Port must be between 1 and 65535."})
        updates["port"] = port
    if "node_id" in payload:
        node_id = str(payload.get("node_id") or "").strip()
        if len(node_id) > 128:
            return JSONResponse(status_code=400, content={
                "error": "invalid_node_id",
                "message": "Node id must be 128 characters or fewer."})
        updates["node_id"] = node_id
    if not updates:
        return JSONResponse(status_code=400, content={
            "error": "no_updatable_fields",
            "message": "Provide at least one of: display_name, target_type, target_site, port, node_id."})
    conn = await get_async_db()
    if conn is None:
        return JSONResponse(status_code=500, content={"error": "database_unavailable"})
    try:
        row = None
        async with conn.execute("SELECT * FROM ssl_certificates WHERE id=?", (cert_id,)) as cur:
            row = await cur.fetchone()
        if not row:
            return JSONResponse(status_code=404, content={"error": "cert_not_found"})
        updates["updated_at"] = _now_str()
        columns = ", ".join("%s=?" % key for key in updates)
        values = list(updates.values())
        values.append(cert_id)
        await conn.execute(
            "UPDATE ssl_certificates SET %s WHERE id=?" % columns, values)
        await conn.commit()
        async with conn.execute("SELECT * FROM ssl_certificates WHERE id=?", (cert_id,)) as cur:
            row = await cur.fetchone()
        return _cert_to_dict(row)
    finally:
        try:
            await conn.close()
        except Exception:
            pass


@router.get("/{cert_id}/operations")
async def get_operations(cert_id: int, _auth=Depends(require_permission("servers"))):
    await _ssl_ensure_tables()
    conn = await get_async_db()
    if conn is None:
        return []
    try:
        ops = []
        async with conn.execute(
                "SELECT * FROM ssl_installs WHERE cert_id=? ORDER BY created_at DESC",
                (cert_id,)) as cur:
            async for r in cur:
                ops.append(_install_to_dict(r))
        return ops
    finally:
        try:
            await conn.close()
        except Exception:
            pass


@router.post("/check")
async def add_monitor(payload: dict, _auth=Depends(require_permission("servers_control"))):
    """Add an endpoint to monitor (monitor-only, managed=0). The master
    probes it once immediately and creates the row."""
    await _ssl_ensure_tables()
    hostname = str(payload.get("hostname") or "").strip().lower()
    if not hostname or not HOSTNAME_RE.match(hostname):
        return JSONResponse(status_code=400, content={"error": "invalid_hostname"})
    try:
        port = int(payload.get("port") or 443)
    except (TypeError, ValueError):
        return JSONResponse(status_code=400, content={"error": "invalid_port"})
    if not 1 <= port <= 65535:
        return JSONResponse(status_code=400, content={"error": "invalid_port"})
    node_id = str(payload.get("node_id") or "")
    display_name = str(payload.get("display_name") or "")
    probe = await asyncio.to_thread(_probe_cert, hostname, port)
    conn = await get_async_db()
    if conn is None:
        return JSONResponse(status_code=500, content={"error": "database_unavailable"})
    try:
        row = None
        async with conn.execute(
                "SELECT * FROM ssl_certificates WHERE node_id=? AND hostname=? AND port=?",
                (node_id, hostname, port)) as cur:
            row = await cur.fetchone()
        now = _now_str()
        if row:
            cert_id = row[0]
            if probe.get("ok"):
                await conn.execute(
                    "UPDATE ssl_certificates SET issuer=?, subject=?, san=?, serial=?,"
                    " thumbprint=?, not_before=?, not_after=?, live_ok=1, last_checked_at=?,"
                    " updated_at=? WHERE id=?",
                    (probe.get("issuer"), probe.get("subject"),
                     json.dumps(probe.get("san") or []), probe.get("serial"),
                     probe.get("thumbprint"), _dt_to_str(probe.get("not_before")),
                     _dt_to_str(probe.get("not_after")), now, now, cert_id))
            else:
                await conn.execute(
                    "UPDATE ssl_certificates SET live_ok=0, last_checked_at=?, updated_at=? WHERE id=?",
                    (now, now, cert_id))
        else:
            cur = await conn.execute(
                "INSERT INTO ssl_certificates (node_id, hostname, port, display_name,"
                " source, managed, issuer, subject, san, serial, thumbprint, not_before,"
                " not_after, live_ok, last_checked_at, last_alert_level, created_by)"
                " VALUES (?, ?, ?, ?, 'manual_upload', 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'none', ?)",
                (node_id, hostname, port, display_name or None,
                 probe.get("issuer"), probe.get("subject"),
                 json.dumps(probe.get("san") or []), probe.get("serial"),
                 probe.get("thumbprint"), _dt_to_str(probe.get("not_before")),
                 _dt_to_str(probe.get("not_after")), 1 if probe.get("ok") else 0, now,
                 _actor(_auth)))
            cert_id = cur.lastrowid
        await conn.commit()
        updated = await asyncio.to_thread(_probe_and_evaluate_sync, cert_id) \
            if probe.get("ok") else None
        if updated:
            return updated
        async with conn.execute("SELECT * FROM ssl_certificates WHERE id=?", (cert_id,)) as cur:
            row = await cur.fetchone()
        return _cert_to_dict(row)
    finally:
        try:
            await conn.close()
        except Exception:
            pass


async def _read_upload_form(request):
    """Read a multipart upload form. Returns (fields, files) where files maps
    name -> bytes. Enforces the 1 MB per file / 3 files max caps."""
    form = await request.form()
    fields = {}
    files = {}
    for key, value in form.multi_items():
        if hasattr(value, "read"):
            data = await value.read()
            if len(data) > MAX_FILE_BYTES:
                raise ValueError("file_too_large:%s" % key)
            files[key] = data
        else:
            fields[key] = value
    if len(files) > MAX_FILES_PER_UPLOAD:
        raise ValueError("too_many_files")
    return fields, files


async def _upsert_cert_for_upload(conn, node_id, hostname, port, target_type,
                                  target_site, info, actor):
    """Create or update the ssl_certificates row for an upload. Returns the
    cert id."""
    row = None
    async with conn.execute(
            "SELECT id FROM ssl_certificates WHERE node_id=? AND hostname=? AND port=?",
            (node_id, hostname, port)) as cur:
        row = await cur.fetchone()
    now = _now_str()
    if row:
        cert_id = row[0]
        await conn.execute(
            "UPDATE ssl_certificates SET issuer=?, subject=?, san=?, serial=?,"
            " thumbprint=?, not_before=?, not_after=?, target_type=?, target_site=?,"
            " source='manual_upload', updated_at=? WHERE id=?",
            (info.get("issuer"), info.get("subject"), json.dumps(info.get("san") or []),
             info.get("serial"), info.get("thumbprint"), info.get("not_before"),
             info.get("not_after"), target_type, target_site, now, cert_id))
    else:
        cur = await conn.execute(
            "INSERT INTO ssl_certificates (node_id, hostname, port, source, managed,"
            " issuer, subject, san, serial, thumbprint, not_before, not_after,"
            " last_alert_level, target_type, target_site, created_by)"
            " VALUES (?, ?, ?, 'manual_upload', 0, ?, ?, ?, ?, ?, ?, ?, 'none', ?, ?, ?)",
            (node_id, hostname, port, info.get("issuer"), info.get("subject"),
             json.dumps(info.get("san") or []), info.get("serial"),
             info.get("thumbprint"), info.get("not_before"), info.get("not_after"),
             target_type, target_site, actor))
        cert_id = cur.lastrowid
    return cert_id


@router.post("/upload")
async def upload_cert(request: Request, _auth=Depends(require_permission("servers_control"))):
    """Multipart upload of a cert bundle. Validates (§5.4) and stages the
    files; does NOT install. Fail = no staged bundle, install stays blocked.
    Never returns key material, PFX bytes, or the PFX password."""
    await _ssl_ensure_tables()
    try:
        fields, files = await _read_upload_form(request)
    except ValueError as exc:
        msg = str(exc)
        if msg.startswith("file_too_large"):
            return JSONResponse(status_code=400, content={"error": "file_too_large", "message": "Each file must be 1 MB or smaller."})
        return JSONResponse(status_code=400, content={"error": "too_many_files", "message": "At most 3 files per upload."})
    except Exception:
        return JSONResponse(status_code=400, content={"error": "bad_upload", "message": "Multipart form could not be read."})
    hostname = str(fields.get("hostname") or "").strip().lower()
    if not hostname or not HOSTNAME_RE.match(hostname):
        return JSONResponse(status_code=400, content={"error": "invalid_hostname"})
    try:
        port = int(fields.get("port") or 443)
    except (TypeError, ValueError):
        return JSONResponse(status_code=400, content={"error": "invalid_port"})
    if not 1 <= port <= 65535:
        return JSONResponse(status_code=400, content={"error": "invalid_port"})
    node_id = str(fields.get("node_id") or "")
    target_type = str(fields.get("target_type") or "") or None
    if target_type and target_type not in TARGET_TYPES:
        return JSONResponse(status_code=400, content={"error": "invalid_target_type"})
    target_site = str(fields.get("target_site") or "") or None
    pfx_password = str(fields.get("pfx_password") or "")
    if len(pfx_password) > 128:
        return JSONResponse(status_code=400, content={"error": "pfx_password_too_long"})

    fmt = None
    stage_files = {}
    checks = []
    info = {}
    if files.get("pfx_file"):
        fmt = "pfx"
        checks, info, cert_pem, key_pem, _chain = await asyncio.to_thread(
            _validate_pfx, files["pfx_file"], pfx_password, hostname)
        if _validation_passed(checks):
            stage_files = {"bundle.pfx": files["pfx_file"]}
    else:
        if not files.get("cert_file") or not files.get("key_file"):
            return JSONResponse(status_code=400, content={
                "error": "missing_files",
                "message": "Provide a certificate file and a key file, or a single PFX file."})
        fmt = "pem"
        checks, info = await asyncio.to_thread(
            _validate_pair, files["cert_file"], files["key_file"],
            files.get("chain_file"), hostname)
        if _validation_passed(checks):
            stage_files = {"cert.pem": files["cert_file"], "key.pem": files["key_file"]}
            if files.get("chain_file"):
                stage_files["chain.pem"] = files["chain_file"]
    validation = {"checks": checks, "passed": _validation_passed(checks)}
    if not validation["passed"]:
        return JSONResponse(status_code=400, content={
            "error": "validation_failed", "validation": validation})
    staged_id = uuid.uuid4().hex
    sha256, names = await asyncio.to_thread(_stage_bundle, staged_id, stage_files, fmt)
    expires_at = (_now_utc() + datetime.timedelta(seconds=STAGING_TTL_SECONDS)).strftime("%Y-%m-%d %H:%M:%S")
    conn = await get_async_db()
    if conn is None:
        _delete_staging(staged_id)
        return JSONResponse(status_code=500, content={"error": "database_unavailable"})
    try:
        cert_id = await _upsert_cert_for_upload(
            conn, node_id, hostname, port, target_type, target_site, info, _actor(_auth))
        await conn.execute(
            "INSERT INTO ssl_staging (staged_id, cert_id, node_id, format, file_names, sha256, expires_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (staged_id, cert_id, node_id, fmt, json.dumps(names), sha256, expires_at))
        await conn.commit()
        return {"staged_id": staged_id, "cert_id": cert_id, "sha256": sha256,
                "format": fmt, "validation": validation}
    finally:
        try:
            await conn.close()
        except Exception:
            pass


async def _dispatch_install(conn, cert, node_id, staged_id, fmt, sha256,
                            target_type, target_site, pfx_password, actor,
                            action_label, request):
    """Create the ssl_installs row, the one-time download token, and the
    agent command. Returns (install_row_id, cmd_id) or (None, error)."""
    node = REALTIME_NODES.get(node_id)
    if not node or not node.get("is_online"):
        return None, "node_offline"
    install_id = node.get("install_id")
    token = _new_download_token()
    expires_at = (_now_utc() + datetime.timedelta(seconds=TOKEN_TTL_SECONDS)).strftime("%Y-%m-%d %H:%M:%S")
    now = _now_str()
    cur = await conn.execute(
        "INSERT INTO ssl_installs (cert_id, node_id, action, actor, status, old_thumbprint)"
        " VALUES (?, ?, ?, ?, 'pending', ?)",
        (cert["id"], node_id, action_label, actor, cert.get("thumbprint")))
    install_row_id = cur.lastrowid
    await conn.execute(
        "INSERT INTO ssl_download_tokens (token_hash, install_row_id, node_id, install_id,"
        " staged_id, cert_id, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (_token_hash(token), install_row_id, node_id, install_id, staged_id,
         cert["id"], expires_at))
    await conn.commit()
    base = str(request.base_url).rstrip("/") if request is not None else ""
    payload = {
        "download_url": "%s/api/v1/ssl/download/%s" % (base, token),
        "download_token": token,
        "sha256": sha256,
        "format": fmt,
        "target_type": target_type,
        "target_site": target_site,
        "hostname": cert["hostname"],
        "port": cert.get("port") or 443,
        "cert_id": cert["id"],
    }
    if fmt == "pfx" and pfx_password:
        payload["pfx_password"] = pfx_password
    cmd_id, dispatch_error = await _ssl_dispatch(node_id, "ssl_install", payload, ttl_seconds=600)
    if not cmd_id:
        if dispatch_error == "node_offline":
            msg = "Node went offline before the command could be queued."
            code = "node_offline"
        else:
            msg = "Command could not be queued: %s" % (dispatch_error or "dispatch_failed")
            code = "dispatch_failed"
        await conn.execute(
            "UPDATE ssl_installs SET status='failed', error=?, completed_at=? WHERE id=?",
            (msg, now, install_row_id))
        await conn.commit()
        return None, code
    await conn.execute(
        "UPDATE ssl_installs SET cmd_id=?, status='sent' WHERE id=?",
        (cmd_id, install_row_id))
    await conn.commit()
    return install_row_id, cmd_id


@router.post("/{cert_id}/install")
async def install_cert(cert_id: int, request: Request, payload: dict = None,
                       _auth=Depends(require_permission("servers_control"))):
    """Dispatch ssl_install for a previously staged bundle. The PFX password
    (when needed) is supplied here, never stored; it travels only in the
    command payload and is wiped at terminal state."""
    payload = payload or {}
    await _ssl_ensure_tables()
    conn = await get_async_db()
    if conn is None:
        return JSONResponse(status_code=500, content={"error": "database_unavailable"})
    try:
        row = None
        async with conn.execute("SELECT * FROM ssl_certificates WHERE id=?", (cert_id,)) as cur:
            row = await cur.fetchone()
        if not row:
            return JSONResponse(status_code=404, content={"error": "cert_not_found"})
        cert = _cert_to_dict(row)
        if _is_master_target(cert["hostname"], cert.get("port") or 443, request):
            return JSONResponse(status_code=403, content={
                "error": "refused_master_target",
                "message": "Refusing to install a certificate on the Master dashboard binding."})
        node_id = str(payload.get("node_id") or cert.get("node_id") or "")
        if not node_id:
            return JSONResponse(status_code=400, content={"error": "node_required"})
        staged_id = str(payload.get("staged_id") or "")
        srow = None
        if staged_id:
            async with conn.execute(
                    "SELECT * FROM ssl_staging WHERE staged_id=? AND cert_id=?",
                    (staged_id, cert_id)) as cur:
                srow = await cur.fetchone()
        else:
            async with conn.execute(
                    "SELECT * FROM ssl_staging WHERE cert_id=? AND (expires_at IS NULL OR expires_at > datetime('now'))"
                    " ORDER BY created_at DESC LIMIT 1", (cert_id,)) as cur:
                srow = await cur.fetchone()
        if not srow:
            return JSONResponse(status_code=400, content={
                "error": "no_staged_bundle",
                "message": "No staged bundle for this certificate. Upload the files first."})
        s = dict(srow)
        pfx_password = str(payload.get("pfx_password") or "")
        if len(pfx_password) > 128:
            return JSONResponse(status_code=400, content={"error": "pfx_password_too_long"})
        if s.get("format") == "pfx" and not pfx_password:
            return JSONResponse(status_code=400, content={
                "error": "pfx_password_required",
                "message": "This bundle is a PFX file; its password is required to install."})
        install_row_id, cmd_id = await _dispatch_install(
            conn, cert, node_id, s["staged_id"], s["format"], s.get("sha256"),
            cert.get("target_type"), cert.get("target_site"), pfx_password,
            _actor(_auth), "install", request)
        if install_row_id is None:
            return JSONResponse(status_code=400, content={"error": cmd_id or "dispatch_failed"})
        return {"install_id": install_row_id, "cmd_id": cmd_id, "status": "sent"}
    finally:
        try:
            await conn.close()
        except Exception:
            pass


@router.post("/{cert_id}/check-now")
async def check_now(cert_id: int, _auth=Depends(require_permission("servers_control"))):
    """Immediate re-probe of the live endpoint; refreshes the row and
    re-evaluates the alert ladder."""
    await _ssl_ensure_tables()
    updated = await asyncio.to_thread(_probe_and_evaluate_sync, cert_id)
    if updated is None:
        return JSONResponse(status_code=404, content={"error": "cert_not_found"})
    return updated


@router.post("/{cert_id}/renew")
async def renew_cert(cert_id: int, request: Request,
                     _auth=Depends(require_permission("servers_control"))):
    """Phase A meaning: re-upload — same as upload + install for an existing
    cert row (new files replace the old). The PFX password is supplied in
    the multipart form and never stored."""
    await _ssl_ensure_tables()
    try:
        fields, files = await _read_upload_form(request)
    except ValueError as exc:
        msg = str(exc)
        if msg.startswith("file_too_large"):
            return JSONResponse(status_code=400, content={"error": "file_too_large", "message": "Each file must be 1 MB or smaller."})
        return JSONResponse(status_code=400, content={"error": "too_many_files", "message": "At most 3 files per upload."})
    except Exception:
        return JSONResponse(status_code=400, content={"error": "bad_upload", "message": "Multipart form could not be read."})
    conn = await get_async_db()
    if conn is None:
        return JSONResponse(status_code=500, content={"error": "database_unavailable"})
    try:
        row = None
        async with conn.execute("SELECT * FROM ssl_certificates WHERE id=?", (cert_id,)) as cur:
            row = await cur.fetchone()
        if not row:
            return JSONResponse(status_code=404, content={"error": "cert_not_found"})
        cert = _cert_to_dict(row)
        hostname = cert["hostname"]
        node_id = str(fields.get("node_id") or cert.get("node_id") or "")
        if not node_id:
            return JSONResponse(status_code=400, content={"error": "node_required"})
        target_type = str(fields.get("target_type") or cert.get("target_type") or "") or None
        if target_type and target_type not in TARGET_TYPES:
            return JSONResponse(status_code=400, content={"error": "invalid_target_type"})
        target_site = str(fields.get("target_site") or cert.get("target_site") or "") or None
        pfx_password = str(fields.get("pfx_password") or "")
        if len(pfx_password) > 128:
            return JSONResponse(status_code=400, content={"error": "pfx_password_too_long"})
        fmt = None
        stage_files = {}
        checks = []
        info = {}
        if files.get("pfx_file"):
            fmt = "pfx"
            checks, info, _cp, _kp, _ch = await asyncio.to_thread(
                _validate_pfx, files["pfx_file"], pfx_password, hostname)
            if _validation_passed(checks):
                stage_files = {"bundle.pfx": files["pfx_file"]}
        else:
            if not files.get("cert_file") or not files.get("key_file"):
                return JSONResponse(status_code=400, content={
                    "error": "missing_files",
                    "message": "Provide a certificate file and a key file, or a single PFX file."})
            fmt = "pem"
            checks, info = await asyncio.to_thread(
                _validate_pair, files["cert_file"], files["key_file"],
                files.get("chain_file"), hostname)
            if _validation_passed(checks):
                stage_files = {"cert.pem": files["cert_file"], "key.pem": files["key_file"]}
                if files.get("chain_file"):
                    stage_files["chain.pem"] = files["chain_file"]
        validation = {"checks": checks, "passed": _validation_passed(checks)}
        if not validation["passed"]:
            return JSONResponse(status_code=400, content={
                "error": "validation_failed", "validation": validation})
        staged_id = uuid.uuid4().hex
        sha256, names = await asyncio.to_thread(_stage_bundle, staged_id, stage_files, fmt)
        expires_at = (_now_utc() + datetime.timedelta(seconds=STAGING_TTL_SECONDS)).strftime("%Y-%m-%d %H:%M:%S")
        await _upsert_cert_for_upload(
            conn, node_id, hostname, cert.get("port") or 443, target_type,
            target_site, info, _actor(_auth))
        await conn.execute(
            "INSERT INTO ssl_staging (staged_id, cert_id, node_id, format, file_names, sha256, expires_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (staged_id, cert_id, node_id, fmt, json.dumps(names), sha256, expires_at))
        await conn.commit()
        install_row_id, cmd_id = await _dispatch_install(
            conn, cert, node_id, staged_id, fmt, sha256, target_type,
            target_site, pfx_password, _actor(_auth), "renew", request)
        if install_row_id is None:
            return JSONResponse(status_code=400, content={
                "error": cmd_id or "dispatch_failed",
                "staged_id": staged_id, "cert_id": cert_id, "validation": validation})
        return {"install_id": install_row_id, "cmd_id": cmd_id, "status": "sent",
                "staged_id": staged_id, "cert_id": cert_id, "validation": validation}
    finally:
        try:
            await conn.close()
        except Exception:
            pass


@router.post("/{cert_id}/auto-renew")
async def set_auto_renew(cert_id: int, request: Request, payload: dict = None,
                         _auth=Depends(require_permission("servers_control"))):
    """Opt-in ACME auto-renew for one certificate (design §13). Auto-renew
    is NEVER on by default: the owner turns it on per certificate, and
    turning it on requires a node (the agent serves the challenge and
    holds the key). The ACME directory defaults to Let's Encrypt staging;
    production is used only when the operator explicitly stores that URL.
    Wildcards are refused: http-01 cannot prove a wildcard domain."""
    payload = payload or {}
    await _ssl_ensure_tables()
    conn = await get_async_db()
    if conn is None:
        return JSONResponse(status_code=500, content={"error": "database_unavailable"})
    try:
        row = None
        async with conn.execute("SELECT * FROM ssl_certificates WHERE id=?", (cert_id,)) as cur:
            row = await cur.fetchone()
        if not row:
            return JSONResponse(status_code=404, content={"error": "cert_not_found"})
        cert = _cert_to_dict(row)
        enabled = payload.get("enabled")
        if not isinstance(enabled, bool):
            return JSONResponse(status_code=400, content={
                "error": "invalid_enabled",
                "message": "Provide enabled as true or false."})
        directory = str(payload.get("directory") or "").strip()
        if directory and not _acme.is_allowed_directory(directory):
            return JSONResponse(status_code=400, content={
                "error": "invalid_directory",
                "message": "Only the Let's Encrypt staging/production directories are allowed."})
        if enabled:
            if _is_master_target(cert["hostname"], cert.get("port") or 443, request):
                return JSONResponse(status_code=403, content={
                    "error": "refused_master_target",
                    "message": "Refusing auto-renew on the Master dashboard binding."})
            if not (cert.get("node_id") or ""):
                return JSONResponse(status_code=400, content={
                    "error": "node_required",
                    "message": "Automatic renewal needs a node agent; this certificate has no node."})
            if str(cert.get("hostname") or "").startswith("*."):
                return JSONResponse(status_code=400, content={
                    "error": "wildcard_not_supported",
                    "message": "Automatic renewal (http-01) cannot renew a wildcard domain. Use a CSR for a paid wildcard certificate."})
            if not directory:
                directory = (cert.get("acme_directory") or "").strip() or _acme.LE_STAGING_DIRECTORY
            next_renewal = None
            na = _parse_dt(cert.get("not_after"))
            if na is not None:
                next_renewal = _dt_to_str(na - datetime.timedelta(days=ACME_RENEW_WITHIN_DAYS))
            await conn.execute(
                "UPDATE ssl_certificates SET auto_renew=1, acme_directory=?, next_renewal_at=?, updated_at=? WHERE id=?",
                (directory, next_renewal, _now_str(), cert_id))
        else:
            await conn.execute(
                "UPDATE ssl_certificates SET auto_renew=0, next_renewal_at=NULL, updated_at=? WHERE id=?",
                (_now_str(), cert_id))
        await conn.commit()
        async with conn.execute("SELECT * FROM ssl_certificates WHERE id=?", (cert_id,)) as cur:
            row = await cur.fetchone()
        return _cert_to_dict(row)
    finally:
        try:
            await conn.close()
        except Exception:
            pass


@router.post("/{cert_id}/renew-acme")
async def renew_acme(cert_id: int, request: Request,
                     _auth=Depends(require_permission("servers_control"))):
    """Start one ACME renewal now (manual trigger, design §13). The work
    runs in a background thread; this call returns 202 immediately with
    the operation id, and the frontend polls the operations endpoint
    until the status is verified or failed. A manual trigger resets the
    failure counter first (the operator stepped in)."""
    await _ssl_ensure_tables()
    if not _acme._HAS_CRYPTO:
        return JSONResponse(status_code=400, content={
            "error": "crypto_required",
            "message": "The cryptography package is required on the Master for ACME renewals. Install it with: pip install cryptography"})
    conn = await get_async_db()
    if conn is None:
        return JSONResponse(status_code=500, content={"error": "database_unavailable"})
    try:
        row = None
        async with conn.execute("SELECT * FROM ssl_certificates WHERE id=?", (cert_id,)) as cur:
            row = await cur.fetchone()
        if not row:
            return JSONResponse(status_code=404, content={"error": "cert_not_found"})
        cert = _cert_to_dict(row)
        if _is_master_target(cert["hostname"], cert.get("port") or 443, request):
            return JSONResponse(status_code=403, content={
                "error": "refused_master_target",
                "message": "Refusing to renew a certificate on the Master dashboard binding."})
        if not (cert.get("node_id") or ""):
            return JSONResponse(status_code=400, content={
                "error": "node_required",
                "message": "Automatic renewal needs a node agent; this certificate has no node."})
        if str(cert.get("hostname") or "").startswith("*."):
            return JSONResponse(status_code=400, content={
                "error": "wildcard_not_supported",
                "message": "Automatic renewal (http-01) cannot renew a wildcard domain. Use a CSR for a paid wildcard certificate."})
        install_row_id, error = await asyncio.to_thread(
            _start_acme_renewal, cert, _actor(_auth), "manual")
        if install_row_id is None:
            return JSONResponse(status_code=400, content={"error": error or "renewal_start_failed"})
        return JSONResponse(status_code=202, content={
            "install_id": install_row_id, "status": "started",
            "message": "ACME renewal started. Poll the operations endpoint for verified or failed."})
    finally:
        try:
            await conn.close()
        except Exception:
            pass


@router.post("/{cert_id}/csr")
async def generate_csr(cert_id: int,
                       _auth=Depends(require_permission("servers_control"))):
    """Ask the agent to generate a Certificate Signing Request for a
    paid-CA certificate (design §13). The private key is generated on
    the agent, where it will live, and NEVER leaves the node: only the
    public CSR comes back, and it is stored on the certificate row for
    the owner to paste into the CA's portal. The issued certificate is
    then uploaded through the existing upload flow."""
    await _ssl_ensure_tables()
    conn = await get_async_db()
    if conn is None:
        return JSONResponse(status_code=500, content={"error": "database_unavailable"})
    try:
        row = None
        async with conn.execute("SELECT * FROM ssl_certificates WHERE id=?", (cert_id,)) as cur:
            row = await cur.fetchone()
        if not row:
            return JSONResponse(status_code=404, content={"error": "cert_not_found"})
        cert = _cert_to_dict(row)
        node_id = str(cert.get("node_id") or "")
        if not node_id:
            return JSONResponse(status_code=400, content={
                "error": "node_required",
                "message": "CSR generation needs a node agent; this certificate has no node."})
        cmd_id, dispatch_error = await _ssl_dispatch(
            node_id, "ssl_csr", {"hostname": cert["hostname"], "cert_id": cert["id"]},
            ttl_seconds=ACME_CSR_TIMEOUT_SECONDS + 60)
        if not cmd_id:
            return JSONResponse(status_code=400, content={"error": dispatch_error or "dispatch_failed"})
        return {"cmd_id": cmd_id, "status": "sent",
                "message": "CSR requested. Poll the certificate details; the CSR appears there when the agent returns it."}
    finally:
        try:
            await conn.close()
        except Exception:
            pass


@router.post("/{cert_id}/convert-pfx")
async def convert_pfx(cert_id: int, payload: dict = None,
                      _auth=Depends(require_permission("servers_control"))):
    """Convert the agent's managed PEM certificate + key to PFX on the
    agent (design §13), for Windows targets where IIS needs PFX. The
    PFX password is supplied here, never stored; it travels only in the
    command payload and is wiped at terminal state. The converted PFX
    stays on the agent; only its thumbprint is recorded here."""
    payload = payload or {}
    await _ssl_ensure_tables()
    conn = await get_async_db()
    if conn is None:
        return JSONResponse(status_code=500, content={"error": "database_unavailable"})
    try:
        row = None
        async with conn.execute("SELECT * FROM ssl_certificates WHERE id=?", (cert_id,)) as cur:
            row = await cur.fetchone()
        if not row:
            return JSONResponse(status_code=404, content={"error": "cert_not_found"})
        cert = _cert_to_dict(row)
        node_id = str(cert.get("node_id") or "")
        if not node_id:
            return JSONResponse(status_code=400, content={
                "error": "node_required",
                "message": "PFX conversion needs a node agent; this certificate has no node."})
        pfx_password = str(payload.get("pfx_password") or "")
        if not pfx_password:
            return JSONResponse(status_code=400, content={
                "error": "pfx_password_required",
                "message": "Provide a password to protect the converted PFX file."})
        if len(pfx_password) > 128:
            return JSONResponse(status_code=400, content={"error": "pfx_password_too_long"})
        now = _now_str()
        cur = await conn.execute(
            "INSERT INTO ssl_installs (cert_id, node_id, action, method, actor, status, old_thumbprint)"
            " VALUES (?, ?, 'convert', 'manual', ?, 'pending', ?)",
            (cert_id, node_id, _actor(_auth), cert.get("thumbprint")))
        install_row_id = cur.lastrowid
        await conn.commit()
        cmd_id, dispatch_error = await _ssl_dispatch(
            node_id, "ssl_pem_to_pfx",
            {"hostname": cert["hostname"], "target_type": cert.get("target_type"),
             "pfx_password": pfx_password, "cert_id": cert["id"]},
            ttl_seconds=300)
        if not cmd_id:
            await conn.execute(
                "UPDATE ssl_installs SET status='failed', error=?, completed_at=? WHERE id=?",
                ("Command could not be queued: %s" % (dispatch_error or "dispatch_failed"), now, install_row_id))
            await conn.commit()
            return JSONResponse(status_code=400, content={"error": dispatch_error or "dispatch_failed"})
        await conn.execute(
            "UPDATE ssl_installs SET cmd_id=?, status='sent' WHERE id=?",
            (cmd_id, install_row_id))
        await conn.commit()
        return {"install_id": install_row_id, "cmd_id": cmd_id, "status": "sent"}
    finally:
        try:
            await conn.close()
        except Exception:
            pass


@router.post("/{cert_id}/remove")
async def remove_cert(cert_id: int, request: Request, payload: dict = None,
                      _auth=Depends(require_permission("servers_control"))):
    """Dispatch ssl_remove to the agent (unbind + optionally delete the
    cert). Refuses the binding the Master dashboard is served on."""
    payload = payload or {}
    await _ssl_ensure_tables()
    conn = await get_async_db()
    if conn is None:
        return JSONResponse(status_code=500, content={"error": "database_unavailable"})
    try:
        row = None
        async with conn.execute("SELECT * FROM ssl_certificates WHERE id=?", (cert_id,)) as cur:
            row = await cur.fetchone()
        if not row:
            return JSONResponse(status_code=404, content={"error": "cert_not_found"})
        cert = _cert_to_dict(row)
        if _is_master_target(cert["hostname"], cert.get("port") or 443, request):
            return JSONResponse(status_code=403, content={
                "error": "refused_master_binding",
                "message": "Refusing to remove the certificate the Master dashboard is served on."})
        node_id = str(payload.get("node_id") or cert.get("node_id") or "")
        if not node_id:
            return JSONResponse(status_code=400, content={"error": "node_required"})
        cmd_id, dispatch_error = await _ssl_dispatch(node_id, "ssl_remove", {
            "hostname": cert["hostname"], "port": cert.get("port") or 443,
            "target_type": cert.get("target_type"),
            "target_site": cert.get("target_site"), "cert_id": cert["id"]},
            ttl_seconds=300)
        if not cmd_id:
            code = "node_offline" if dispatch_error == "node_offline" else "dispatch_failed"
            msg = "Node went offline before the command could be queued." if code == "node_offline" \
                else "Command could not be queued: %s" % (dispatch_error or "dispatch_failed")
            return JSONResponse(status_code=400, content={"error": code, "message": msg})
        now = _now_str()
        cur = await conn.execute(
            "INSERT INTO ssl_installs (cert_id, node_id, action, actor, cmd_id, status, old_thumbprint)"
            " VALUES (?, ?, 'remove', ?, ?, 'sent', ?)",
            (cert["id"], node_id, _actor(_auth), cmd_id, cert.get("thumbprint")))
        await conn.commit()
        return {"install_id": cur.lastrowid, "cmd_id": cmd_id, "status": "sent"}
    finally:
        try:
            await conn.close()
        except Exception:
            pass


@router.post("/self-signed")
async def self_signed(payload: dict, request: Request,
                      _auth=Depends(require_permission("servers_control"))):
    """Dispatch ssl_selfsigned to the agent: generate + install a self-signed
    cert. No upload needed. Default validity 365 days (owner decision 4)."""
    await _ssl_ensure_tables()
    node_id = str(payload.get("node_id") or "")
    if not node_id:
        return JSONResponse(status_code=400, content={"error": "node_required"})
    hostname = str(payload.get("hostname") or "").strip().lower()
    hostnames = payload.get("hostnames") or ([hostname] if hostname else [])
    hostnames = [str(h).strip().lower() for h in hostnames if str(h).strip()]
    if not hostnames or not all(HOSTNAME_RE.match(h) for h in hostnames):
        return JSONResponse(status_code=400, content={"error": "invalid_hostname"})
    hostname = hostnames[0]
    try:
        port = int(payload.get("port") or 443)
    except (TypeError, ValueError):
        return JSONResponse(status_code=400, content={"error": "invalid_port"})
    if not 1 <= port <= 65535:
        return JSONResponse(status_code=400, content={"error": "invalid_port"})
    try:
        validity_days = int(payload.get("validity_days") or 365)
    except (TypeError, ValueError):
        validity_days = 365
    validity_days = max(1, min(3650, validity_days))
    target_type = str(payload.get("target_type") or "") or None
    if target_type and target_type not in TARGET_TYPES:
        return JSONResponse(status_code=400, content={"error": "invalid_target_type"})
    target_site = str(payload.get("target_site") or "") or None
    if _is_master_target(hostname, port, request):
        return JSONResponse(status_code=403, content={
            "error": "refused_master_target",
            "message": "Refusing to install a certificate on the Master dashboard binding."})
    conn = await get_async_db()
    if conn is None:
        return JSONResponse(status_code=500, content={"error": "database_unavailable"})
    try:
        row = None
        async with conn.execute(
                "SELECT * FROM ssl_certificates WHERE node_id=? AND hostname=? AND port=?",
                (node_id, hostname, port)) as cur:
            row = await cur.fetchone()
        now = _now_str()
        if row:
            cert_id = row[0]
            await conn.execute(
                "UPDATE ssl_certificates SET source='self_signed', target_type=?,"
                " target_site=?, updated_at=? WHERE id=?",
                (target_type, target_site, now, cert_id))
        else:
            cur = await conn.execute(
                "INSERT INTO ssl_certificates (node_id, hostname, port, source, managed,"
                " last_alert_level, target_type, target_site, created_by)"
                " VALUES (?, ?, ?, 'self_signed', 0, 'none', ?, ?, ?)",
                (node_id, hostname, port, target_type, target_site, _actor(_auth)))
            cert_id = cur.lastrowid
        async with conn.execute("SELECT * FROM ssl_certificates WHERE id=?", (cert_id,)) as cur:
            row = await cur.fetchone()
        cert = _cert_to_dict(row)
        cur = await conn.execute(
            "INSERT INTO ssl_installs (cert_id, node_id, action, actor, status, old_thumbprint)"
            " VALUES (?, ?, 'self_signed', ?, 'pending', ?)",
            (cert_id, node_id, _actor(_auth), cert.get("thumbprint")))
        install_row_id = cur.lastrowid
        await conn.commit()
        cmd_id, dispatch_error = await _ssl_dispatch(node_id, "ssl_selfsigned", {
            "hostname": hostname, "hostnames": hostnames,
            "validity_days": validity_days, "target_type": target_type,
            "target_site": target_site, "cert_id": cert_id},
            ttl_seconds=600)
        if not cmd_id:
            code = "node_offline" if dispatch_error == "node_offline" else "dispatch_failed"
            msg = "Node went offline before the command could be queued." if code == "node_offline" \
                else "Command could not be queued: %s" % (dispatch_error or "dispatch_failed")
            await conn.execute(
                "UPDATE ssl_installs SET status='failed', error=?, completed_at=? WHERE id=?",
                (msg, now, install_row_id))
            await conn.commit()
            return JSONResponse(status_code=400, content={"error": code, "message": msg})
        await conn.execute(
            "UPDATE ssl_installs SET cmd_id=?, status='sent' WHERE id=?",
            (cmd_id, install_row_id))
        await conn.commit()
        return {"install_id": install_row_id, "cmd_id": cmd_id, "status": "sent",
                "cert_id": cert_id}
    finally:
        try:
            await conn.close()
        except Exception:
            pass


@router.post("/scan/{node_id}")
async def scan_node(node_id: str, _auth=Depends(require_permission("servers_control"))):
    """Dispatch ssl_scan (inventory discovery). The agent result is upserted
    as monitor-only rows (source='discovered') by the command-result hook."""
    await _ssl_ensure_tables()
    cmd_id, dispatch_error = await _ssl_dispatch(node_id, "ssl_scan", {"node_id": node_id},
                                 ttl_seconds=300)
    if not cmd_id:
        code = "node_offline" if dispatch_error == "node_offline" else "dispatch_failed"
        msg = "Node went offline before the command could be queued." if code == "node_offline" \
            else "Command could not be queued: %s" % (dispatch_error or "dispatch_failed")
        return JSONResponse(status_code=400, content={"error": code, "message": msg})
    return {"cmd_id": cmd_id, "status": "sent"}
