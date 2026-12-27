"""Minimal ACME (RFC 8555) client for SSL Manager Phase B.

Purpose: obtain a free Let's Encrypt DV certificate for a domain the
agent serves, using the http-01 challenge, with no new dependency
(standard library + the ``cryptography`` package the SSL validator
already uses when it is installed).

Design (honest minimal path):
- The MASTER drives the ACME protocol: account, order, challenge
  response, finalize, certificate download. The master holds the ACME
  account key (one per Master, stored as a file, mode 0600) and the
  issued certificate chain. No account key or private key ever goes
  into the database.
- The AGENT only serves the http-01 challenge token: it runs a
  transient HTTP server on port 80 for the single path
  ``/.well-known/acme-challenge/<token>`` and stops it when told to
  (or when its timer expires). The agent never talks to the ACME
  server and never sees the account key.
- The private key for the certificate is generated ON THE AGENT by
  the ``ssl_csr`` action and never leaves the node. The master only
  ever receives the public CSR.
- http-01 can only prove control of a single hostname, never a
  wildcard (``*.example.com`` needs dns-01, which needs DNS API
  credentials — deliberately out of scope for this phase). Wildcard
  hostnames are refused with an honest error before any ACME call.
- Default directory is the Let's Encrypt STAGING environment, so a
  misconfiguration can never issue a real certificate by accident.
  Production is used only when the operator explicitly stores the
  production directory URL on the certificate row.

This module never touches the database, the agent, or the UI: the
caller in ``app/api/ssl.py`` owns the workflow (dispatch challenge,
install the issued chain). Every function raises ``AcmeError`` with a
plain-language message on any failure; nothing here fakes success.
"""

import base64
import hashlib
import json
import os
import time
import urllib.error
import urllib.request

try:
    from cryptography.hazmat.primitives import hashes as _chashes
    from cryptography.hazmat.primitives import serialization as _cser
    from cryptography.hazmat.primitives.asymmetric import ec as _cec
    from cryptography.hazmat.primitives.asymmetric import padding as _cpadding
    from cryptography.hazmat.primitives.asymmetric import rsa as _crsa
    _HAS_CRYPTO = True
except Exception:  # pragma: no cover - exercised by the crypto-missing test
    _HAS_CRYPTO = False

# Let's Encrypt ACME directories. Staging is the default everywhere in
# this product; production is opt-in per certificate, never the default.
LE_STAGING_DIRECTORY = "https://acme-staging-v02.api.letsencrypt.org/directory"
LE_PRODUCTION_DIRECTORY = "https://acme-v02.api.letsencrypt.org/directory"

# A directory URL is accepted only when it is one of the two Let's
# Encrypt directories, or a loopback URL (the local mock ACME server
# used by the test harness). Anything else is refused: the operator
# must not be able to point renewals at an arbitrary server by mistake.
_ALLOWED_DIRECTORY_PREFIXES = (
    LE_STAGING_DIRECTORY,
    LE_PRODUCTION_DIRECTORY,
    "http://127.0.0.1",
    "http://localhost",
)


class AcmeError(Exception):
    """Any ACME failure, with a plain-language message for the operator."""


def is_allowed_directory(url):
    """True when the directory URL is a known Let's Encrypt directory or
    a loopback test server. Refuses anything else."""
    if not isinstance(url, str):
        return False
    url = url.strip()
    if not url:
        return False
    for prefix in _ALLOWED_DIRECTORY_PREFIXES:
        if url == prefix or url.startswith(prefix + ":") or url.startswith(prefix + "/"):
            return True
    return False


def directory_is_production(url):
    return isinstance(url, str) and url.strip() == LE_PRODUCTION_DIRECTORY


def _b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_json(obj):
    return _b64url(json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8"))


class AcmeClient:
    """One ACME session: one directory, one account key.

    ``account_key_path`` is a PEM file holding the account private key
    (EC P-256). It is created on first use (mode 0600) and reused
    afterwards, so the ACME account survives restarts. The key file is
    never copied, logged, or returned to any caller.
    """

    def __init__(self, directory_url, account_key_path, timeout=30):
        if not _HAS_CRYPTO:
            raise AcmeError(
                "The cryptography package is required on the Master for "
                "ACME renewals. Install it with: pip install cryptography")
        if not is_allowed_directory(directory_url):
            raise AcmeError(
                "Refusing ACME directory %r: only the Let's Encrypt "
                "staging/production directories (or a local test server) "
                "are allowed." % (directory_url or "",))
        self.directory_url = directory_url.strip()
        self.account_key_path = account_key_path
        self.timeout = timeout
        self._directory = None
        self._nonce = None
        self._account_url = None
        self._key = None  # cryptography private key object (never logged)
        self._jwk = None

    # -- HTTP ---------------------------------------------------------
    def _http(self, url, data=None, headers=None, method=None):
        req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = resp.read()
                nonce = resp.headers.get("Replay-Nonce")
                if nonce:
                    self._nonce = nonce
                return resp.status, resp.headers, body
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                raw = exc.read().decode("utf-8", "replace")
                parsed = json.loads(raw)
                detail = str(parsed.get("detail") or parsed.get("type") or raw)[:300]
            except Exception:
                detail = ""
            raise AcmeError(
                "ACME server returned HTTP %s for %s%s"
                % (exc.code, url, (": " + detail) if detail else ""))
        except urllib.error.URLError as exc:
            raise AcmeError("Could not reach the ACME server at %s: %s" % (url, exc.reason))
        except TimeoutError:
            raise AcmeError("Timed out talking to the ACME server at %s" % url)

    # -- Account key --------------------------------------------------
    def _load_or_create_key(self):
        if self._key is not None:
            return self._key
        path = self.account_key_path
        if path and os.path.exists(path):
            try:
                with open(path, "rb") as fh:
                    self._key = _cser.load_pem_private_key(fh.read(), password=None)
            except Exception as exc:
                raise AcmeError("Could not read the ACME account key file: %s" % exc)
        else:
            self._key = _cec.generate_private_key(_cec.SECP256R1())
            if path:
                try:
                    parent = os.path.dirname(path)
                    if parent:
                        os.makedirs(parent, exist_ok=True)
                    with open(path, "wb") as fh:
                        fh.write(self._key.private_bytes(
                            _cser.Encoding.PEM,
                            _cser.PrivateFormat.PKCS8,
                            _cser.NoEncryption()))
                    os.chmod(path, 0o600)
                except Exception as exc:
                    raise AcmeError("Could not save the ACME account key file: %s" % exc)
        numbers = self._key.public_key().public_numbers()
        coord_len = (self._key.curve.key_size + 7) // 8
        self._jwk = {
            "kty": "EC",
            "crv": "P-256",
            "x": _b64url(numbers.x.to_bytes(coord_len, "big")),
            "y": _b64url(numbers.y.to_bytes(coord_len, "big")),
        }
        return self._key

    def thumbprint(self):
        """RFC 7638 JWK thumbprint of the account key (used for the
        http-01 key authorization)."""
        self._load_or_create_key()
        canonical = json.dumps(self._jwk, separators=(",", ":"), sort_keys=True)
        return _b64url(hashlib.sha256(canonical.encode("utf-8")).digest())

    # -- JWS ----------------------------------------------------------
    def _ensure_nonce(self):
        if self._nonce:
            return
        status, _headers, _body = self._http(self._directory["newNonce"], method="HEAD")
        if not self._nonce:
            raise AcmeError("ACME server did not return a replay nonce.")

    def _jws_post(self, url, payload, include_jwk=False):
        self._load_or_create_key()
        self._ensure_nonce()
        protected = {
            "alg": "ES256",
            "nonce": self._nonce,
            "url": url,
        }
        if include_jwk:
            protected["jwk"] = self._jwk
        else:
            if not self._account_url:
                raise AcmeError("No ACME account URL yet; create the account first.")
            protected["kid"] = self._account_url
        payload64 = "" if payload is None else _b64url_json(payload)
        signing_input = ("%s.%s" % (_b64url_json(protected), payload64)).encode("ascii")
        signature = self._key.sign(signing_input, _cec.ECDSA(_chashes.SHA256()))
        # cryptography returns ASN.1 DER; JWS needs raw r||s.
        r, s = _der_to_raw(signature, 32)
        body = json.dumps({
            "protected": _b64url_json(protected),
            "payload": payload64,
            "signature": _b64url(r + s),
        }).encode("utf-8")
        status, headers, raw = self._http(
            url, data=body,
            headers={"Content-Type": "application/jose+json"})
        if status not in (200, 201, 204):
            raise AcmeError("ACME server returned HTTP %s for %s" % (status, url))
        location = headers.get("Location")
        parsed = None
        if raw:
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except Exception:
                parsed = None
        return status, location, parsed

    # -- Directory / account / order ----------------------------------
    def load_directory(self):
        status, _headers, raw = self._http(self.directory_url, method="GET")
        try:
            self._directory = json.loads(raw.decode("utf-8"))
        except Exception:
            raise AcmeError("ACME directory at %s did not return valid JSON." % self.directory_url)
        for needed in ("newNonce", "newAccount", "newOrder"):
            if needed not in self._directory:
                raise AcmeError("ACME directory at %s is missing %r." % (self.directory_url, needed))
        return self._directory

    def ensure_account(self):
        """Create the ACME account if needed. An existing account (same
        key) is returned by the server as 200 with its URL; a new one
        is 201. Either way self._account_url is set."""
        if self._directory is None:
            self.load_directory()
        status, location, _parsed = self._jws_post(
            self._directory["newAccount"],
            {"termsOfServiceAgreed": True},
            include_jwk=True)
        if location:
            self._account_url = location
        elif status == 200:
            # Server returned the existing account without a Location
            # header; the kid for later calls is unknown, so fail
            # honestly instead of guessing.
            raise AcmeError("ACME server accepted the account but did not return its URL.")
        return self._account_url

    def new_order(self, hostname):
        """Start an order for one hostname. Returns the order object
        (dict) with its URL in ``_url``."""
        if self._directory is None:
            self.load_directory()
        if not self._account_url:
            self.ensure_account()
        if not hostname or "*" in hostname:
            raise AcmeError(
                "Wildcard hostnames cannot use the http-01 challenge. "
                "Use a single hostname, or obtain a wildcard certificate "
                "from a paid CA with a CSR (see the CSR action).")
        _status, location, order = self._jws_post(
            self._directory["newOrder"],
            {"identifiers": [{"type": "dns", "value": hostname}]})
        if not isinstance(order, dict) or "authorizations" not in order:
            raise AcmeError("ACME server returned an order without authorizations.")
        order["_url"] = location
        return order

    def get_authorization(self, url):
        status, _headers, raw = self._http(url, method="GET")
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            raise AcmeError("ACME server returned an unreadable authorization.")

    def http01_challenge(self, authorization):
        """Pick the http-01 challenge from an authorization object.
        Returns (challenge, key_authorization)."""
        for ch in authorization.get("challenges", []):
            if ch.get("type") == "http-01":
                token = ch.get("token")
                url = ch.get("url")
                if not token or not url:
                    continue
                key_auth = "%s.%s" % (token, self.thumbprint())
                return {"type": "http-01", "token": token, "url": url,
                        "status": ch.get("status")}, key_auth
        raise AcmeError(
            "The ACME server offered no http-01 challenge for %s."
            % authorization.get("identifier", {}).get("value", "this domain"))

    def respond_to_challenge(self, challenge_url):
        """Tell the ACME server the challenge token is ready to check."""
        _status, _location, parsed = self._jws_post(challenge_url, {})
        return parsed or {}

    def poll_authorization(self, url, timeout_seconds=120, interval_seconds=2):
        """Poll an authorization until it is valid or invalid.
        Returns the final authorization dict; raises on invalid/timeout."""
        deadline = time.time() + timeout_seconds
        last = None
        while time.time() < deadline:
            last = self.get_authorization(url)
            status = last.get("status")
            if status == "valid":
                return last
            if status == "invalid":
                reason = ""
                for ch in last.get("challenges", []):
                    err = ch.get("error") or {}
                    if err:
                        reason = str(err.get("detail") or err.get("type") or "")[:300]
                        break
                raise AcmeError(
                    "The ACME server could not validate this domain%s."
                    % (": " + reason if reason else ""))
            time.sleep(interval_seconds)
        raise AcmeError(
            "The ACME server did not validate this domain within %s seconds."
            % timeout_seconds)

    def finalize_order(self, order, csr_der):
        """Submit the CSR (DER bytes) and wait for the order to become
        valid. Returns the certificate URL."""
        finalize_url = order.get("finalize")
        if not finalize_url:
            raise AcmeError("The ACME order has no finalize URL.")
        _status, _location, _parsed = self._jws_post(
            finalize_url, {"csr": _b64url(csr_der)})
        deadline = time.time() + 180
        last = None
        while time.time() < deadline:
            status, _headers, raw = self._http(order["_url"], method="GET")
            try:
                last = json.loads(raw.decode("utf-8"))
            except Exception:
                raise AcmeError("ACME server returned an unreadable order.")
            state = last.get("status")
            if state == "valid":
                cert_url = last.get("certificate")
                if not cert_url:
                    raise AcmeError("The ACME order is valid but has no certificate URL.")
                return cert_url
            if state == "invalid":
                err = last.get("error") or {}
                raise AcmeError(
                    "The ACME server rejected the order%s."
                    % ((": " + str(err.get("detail") or err.get("type") or "")[:300])
                       if err else ""))
            time.sleep(2)
        raise AcmeError("The ACME order did not become valid within 180 seconds.")

    def download_certificate(self, cert_url):
        """Download the issued certificate chain (PEM text). The chain
        is public data; it contains no private key."""
        status, _headers, raw = self._http(
            cert_url, method="GET",
            headers={"Accept": "application/pem-certificate-chain"})
        try:
            text = raw.decode("utf-8")
        except Exception:
            raise AcmeError("The ACME server returned an unreadable certificate.")
        if "-----BEGIN CERTIFICATE-----" not in text:
            raise AcmeError("The ACME server did not return a PEM certificate chain.")
        return text


def _der_to_raw(der_signature, coord_len):
    """Convert an ASN.1 DER ECDSA signature to raw r||s bytes."""
    data = der_signature
    if not data or data[0] != 0x30:
        raise AcmeError("Unexpected ECDSA signature encoding from the signer.")
    idx = 2
    if data[1] & 0x80:
        length_bytes = data[1] & 0x7F
        idx = 2 + length_bytes
    if data[idx] != 0x02:
        raise AcmeError("Unexpected ECDSA signature encoding from the signer.")
    idx += 1
    r_len = data[idx]
    idx += 1
    r = int.from_bytes(data[idx:idx + r_len], "big")
    idx += r_len
    if data[idx] != 0x02:
        raise AcmeError("Unexpected ECDSA signature encoding from the signer.")
    idx += 1
    s_len = data[idx]
    idx += 1
    s = int.from_bytes(data[idx:idx + s_len], "big")
    return (r.to_bytes(coord_len, "big"), s.to_bytes(coord_len, "big"))


def csr_der_from_pem(csr_pem):
    """Extract DER bytes from a PEM CSR. Raises AcmeError when the CSR
    does not parse (the agent sent garbage, or the result was cut)."""
    if not _HAS_CRYPTO:
        raise AcmeError("The cryptography package is required to read a CSR.")
    if not isinstance(csr_pem, str) or "-----BEGIN CERTIFICATE REQUEST-----" not in csr_pem:
        raise AcmeError("No certificate signing request was received from the agent.")
    try:
        from cryptography import x509 as _cx509
        csr = _cx509.load_pem_x509_csr(csr_pem.encode("utf-8"))
        return csr.public_bytes(_cser.Encoding.DER)
    except AcmeError:
        raise
    except Exception as exc:
        raise AcmeError("The certificate signing request from the agent could not be read: %s" % exc)
