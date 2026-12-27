"""SSL Manager Phase B — unit tests (design §13).

Run: cd code-final && ~/workspace/.sd-test-venv/bin/python tests/test_ssl_phaseb.py
Temp DBs/files only; nothing is pushed, no real ACME server is ever
contacted (the mock ACME server below is a local stand-in that speaks
enough RFC 8555 for the client: directory, account, order, http-01
challenge with a real HTTP fetch of the token, finalize, certificate).
No real certificates for real domains are issued anywhere in this file.
"""
import base64
import datetime
import hashlib
import importlib.util
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

TMP = tempfile.mkdtemp(prefix="sd-ssl-phaseb-unit-")
DB = os.path.join(TMP, "unit.db")

import app.core.db as dbmod
dbmod.DB_PATH = DB
dbmod.init_db()

import app.core.acme as acme
import app.api.ssl as sslmod

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    print(("PASS " if ok else "FAIL ") + name + ((" — " + str(detail)[:200]) if detail else ""), flush=True)


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


# ---------------------------------------------------------------------------
# Mock ACME server (RFC 8555 subset, no signature verification — the mock
# trusts the caller; it DOES validate the http-01 challenge by fetching
# the token over HTTP, which is the part that proves the challenge path).
# ---------------------------------------------------------------------------

_MOCK_CA_KEY = None


def _mock_ca_key():
    """One stable mock CA key per test process. A real ACME server
    issues from a CA the system trusts; the mock must do the same, or
    the Master's chain validation (against system roots) can never
    pass. The key is ephemeral (never written to disk) and the CA
    cert is installed into the system store only for the live run
    (see sslb-live-test.py) and removed afterwards."""
    global _MOCK_CA_KEY
    if _MOCK_CA_KEY is None:
        from cryptography.hazmat.primitives.asymmetric import rsa as crsa
        _MOCK_CA_KEY = crsa.generate_private_key(public_exponent=65537, key_size=2048)
    return _MOCK_CA_KEY


def _mock_ca_cert_pem():
    """Self-signed CA certificate for the stable mock CA key — the
    test-only trust anchor the live driver installs."""
    from cryptography import x509 as cx509
    from cryptography.hazmat.primitives import hashes as chashes
    from cryptography.hazmat.primitives import serialization as cser
    from cryptography.x509.oid import NameOID
    key = _mock_ca_key()
    now = datetime.datetime.now(datetime.timezone.utc)
    name = cx509.Name([cx509.NameAttribute(NameOID.COMMON_NAME, "Mock ACME CA")])
    cert = (cx509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(cx509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=2))
            .add_extension(cx509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(cx509.KeyUsage(digital_signature=False, content_commitment=False,
                                          key_encipherment=False, data_encipherment=False,
                                          key_agreement=False, key_cert_sign=True, crl_sign=True,
                                          encipher_only=False, decipher_only=False), critical=True)
            .add_extension(cx509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, chashes.SHA256()))
    return cert.public_bytes(cser.Encoding.PEM).decode("utf-8")


def _mock_cert_pem(hostname, days=90, public_key=None):
    """Issue a mock certificate. A real ACME server signs the public key
    in the submitted CSR — the mock must do the same, or the issued
    certificate never matches the private key on the agent and every
    install fails its verification probe with a key mismatch. When no
    public key is given (old callers), a fresh key is used instead.
    The certificate is signed by the stable mock CA key, so a test
    that installs the mock CA cert into the system store sees a chain
    that validates exactly like a real Let's Encrypt chain."""
    from cryptography import x509 as cx509
    from cryptography.hazmat.primitives import hashes as chashes
    from cryptography.hazmat.primitives import serialization as cser
    from cryptography.hazmat.primitives.asymmetric import rsa as crsa
    from cryptography.x509.oid import NameOID
    ca_key = _mock_ca_key()
    subject_key = public_key if public_key is not None else crsa.generate_private_key(
        public_exponent=65537, key_size=2048).public_key()
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (cx509.CertificateBuilder()
            .subject_name(cx509.Name([cx509.NameAttribute(NameOID.COMMON_NAME, hostname)]))
            .issuer_name(cx509.Name([cx509.NameAttribute(NameOID.COMMON_NAME, "Mock ACME CA")]))
            .public_key(subject_key)
            .serial_number(cx509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=days))
            .add_extension(cx509.SubjectAlternativeName([cx509.DNSName(hostname)]), critical=False)
            .sign(ca_key, chashes.SHA256()))
    return cert.public_bytes(cser.Encoding.PEM).decode("utf-8")


def _expected_key_auth_from_account_key(token):
    """Live-test helper: the mock ACME server does not know the ACME
    account key, so it reads the Master's account key file (same VM,
    test only) and computes the RFC 7638 JWK thumbprint. Returns None
    when the file does not exist yet. Unit tests set
    ``expected_key_auth`` explicitly and never need this."""
    path = os.path.expanduser("~/server-doctor/acme_account_key.pem")
    try:
        from cryptography.hazmat.primitives import serialization as cser
        with open(path, "rb") as fh:
            key = cser.load_pem_private_key(fh.read(), password=None)
        numbers = key.public_key().public_numbers()
        coord_len = (key.curve.key_size + 7) // 8
        jwk = {"kty": "EC", "crv": "P-256",
               "x": b64url(numbers.x.to_bytes(coord_len, "big")),
               "y": b64url(numbers.y.to_bytes(coord_len, "big"))}
        canonical = json.dumps(jwk, separators=(",", ":"), sort_keys=True)
        thumb = b64url(hashlib.sha256(canonical.encode("utf-8")).digest())
        return "%s.%s" % (token, thumb)
    except Exception:
        return None


class MockAcmeHandler(BaseHTTPRequestHandler):
    server_version = "MockACME/1.0"

    def log_message(self, *args):
        pass

    def _send_json(self, status, obj, extra=None):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Replay-Nonce", "mock-nonce-%d" % int(time.time() * 1000))
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            return json.loads(raw.decode("utf-8")) if raw else {}
        except Exception:
            return {}

    def _base(self):
        return "http://127.0.0.1:%d" % self.server.server_address[1]

    def do_HEAD(self):
        if self.path == "/new-nonce":
            self.send_response(200)
            self.send_header("Replay-Nonce", "mock-nonce-%d" % int(time.time() * 1000))
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    def do_GET(self):
        st = self.server.state
        if self.path == "/directory":
            self._send_json(200, {
                "newNonce": self._base() + "/new-nonce",
                "newAccount": self._base() + "/new-account",
                "newOrder": self._base() + "/new-order",
            })
        elif self.path == "/authz/1":
            self._send_json(200, st["authz"])
        elif self.path == "/order/1":
            self._send_json(200, st["order"])
        elif self.path == "/cert/1":
            body = st["cert_pem"].encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/pem-certificate-chain")
            self.send_header("Replay-Nonce", "mock-nonce")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    def do_POST(self):
        st = self.server.state
        body = self._read_json()
        if self.path == "/new-account":
            self._send_json(201, {"status": "valid"},
                            extra={"Location": self._base() + "/account/1"})
        elif self.path == "/new-order":
            # The JWS payload is base64url JSON inside "payload".
            payload = {}
            try:
                payload = json.loads(base64.urlsafe_b64decode(
                    body.get("payload", "") + "==").decode("utf-8"))
            except Exception:
                pass
            ident = (payload.get("identifiers") or [{}])[0].get("value", "example.com")
            st["hostname"] = ident
            st["authz"] = {
                "status": "pending",
                "identifier": {"type": "dns", "value": ident},
                "challenges": [{"type": "http-01", "token": "mock-token-abc123",
                                "url": self._base() + "/challenge/1", "status": "pending"}],
            }
            st["order"] = {
                "status": "pending",
                "authorizations": [self._base() + "/authz/1"],
                "finalize": self._base() + "/finalize/1",
                "certificate": self._base() + "/cert/1",
            }
            self._send_json(201, st["order"], extra={"Location": self._base() + "/order/1"})
        elif self.path == "/challenge/1":
            # Validate the challenge for real: fetch the token over HTTP
            # from the challenge server the test runs (port stored in
            # server state) and compare with the expected key auth. The
            # expected value is either set explicitly by the test or
            # derived from the Master's account key file.
            expected = st.get("expected_key_auth", "") or (
                _expected_key_auth_from_account_key("mock-token-abc123") or "")
            fetched = None
            try:
                with urllib.request.urlopen(
                        "http://127.0.0.1:%d/.well-known/acme-challenge/mock-token-abc123"
                        % st["challenge_port"], timeout=10) as resp:
                    fetched = resp.read().decode("utf-8")
            except Exception as exc:
                fetched = None
                st["fetch_error"] = str(exc)
            if st.get("fail_validation") or fetched != expected:
                st["authz"]["status"] = "invalid"
                st["authz"]["challenges"][0]["status"] = "invalid"
                st["authz"]["challenges"][0]["error"] = {
                    "type": "urn:ietf:params:acme:error:unauthorized",
                    "detail": "Challenge fetch failed or key authorization did not match."}
                self._send_json(200, {"type": "http-01", "status": "invalid", "token": "mock-token-abc123",
                                       "url": self._base() + "/challenge/1"})
            else:
                st["authz"]["status"] = "valid"
                st["authz"]["challenges"][0]["status"] = "valid"
                self._send_json(200, {"type": "http-01", "status": "valid", "token": "mock-token-abc123",
                                       "url": self._base() + "/challenge/1"})
        elif self.path == "/finalize/1":
            payload = {}
            try:
                payload = json.loads(base64.urlsafe_b64decode(
                    body.get("payload", "") + "==").decode("utf-8"))
            except Exception:
                pass
            csr_der = base64.urlsafe_b64decode(payload.get("csr", "") + "==")
            try:
                from cryptography import x509 as cx509
                csr = cx509.load_der_x509_csr(csr_der)
                names = []
                try:
                    names = csr.extensions.get_extension_for_class(
                        cx509.SubjectAlternativeName).value.get_values_for_type(cx509.DNSName)
                except Exception:
                    pass
                host = names[0] if names else "example.com"
            except Exception:
                self._send_json(400, {"type": "urn:ietf:params:acme:error:malformed",
                                      "detail": "CSR could not be read."})
                return
            st["cert_pem"] = _mock_cert_pem(host, public_key=csr.public_key())
            st["order"]["status"] = "valid"
            self._send_json(200, {"status": "valid"})
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()


def start_mock(fail_validation=False, challenge_port=18080):
    server = ThreadingHTTPServer(("127.0.0.1", 0), MockAcmeHandler)
    server.state = {"authz": {}, "order": {}, "cert_pem": "",
                    "fail_validation": fail_validation,
                    "challenge_port": challenge_port,
                    "expected_key_auth": "", "hostname": ""}
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def start_challenge_server(port, token, key_auth):
    """Tiny stand-in for the agent's transient challenge server."""
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path == "/.well-known/acme-challenge/" + token:
                data = key_auth.encode("ascii")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def make_csr(hostname):
    """A real RSA key + CSR for the hostname (cryptography). Returns
    (key_pem, csr_pem). The key never leaves this function in the tests
    except into a local variable — it is never stored or sent."""
    from cryptography import x509 as cx509
    from cryptography.hazmat.primitives import hashes as chashes
    from cryptography.hazmat.primitives import serialization as cser
    from cryptography.hazmat.primitives.asymmetric import rsa as crsa
    from cryptography.x509.oid import NameOID
    key = crsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr = (cx509.CertificateSigningRequestBuilder()
           .subject_name(cx509.Name([cx509.NameAttribute(NameOID.COMMON_NAME, hostname)]))
           .add_extension(cx509.SubjectAlternativeName([cx509.DNSName(hostname)]), critical=False)
           .sign(key, chashes.SHA256()))
    return (key.private_bytes(cser.Encoding.PEM, cser.PrivateFormat.PKCS8, cser.NoEncryption()).decode("utf-8"),
            csr.public_bytes(cser.Encoding.PEM).decode("utf-8"))


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_db_columns():
    conn = sqlite3.connect(DB)
    try:
        cert_cols = {r[1] for r in conn.execute("PRAGMA table_info(ssl_certificates)")}
        inst_cols = {r[1] for r in conn.execute("PRAGMA table_info(ssl_installs)")}
    finally:
        conn.close()
    for col in ("auto_renew", "acme_directory", "last_renewal_at", "next_renewal_at",
                "renewal_failures", "last_renewal_error", "csr_pem", "csr_created_at"):
        check("db: ssl_certificates has %s" % col, col in cert_cols)
    check("db: ssl_installs has method", "method" in inst_cols)


def test_directory_allowlist():
    check("acme: staging allowed", acme.is_allowed_directory(acme.LE_STAGING_DIRECTORY))
    check("acme: production allowed", acme.is_allowed_directory(acme.LE_PRODUCTION_DIRECTORY))
    check("acme: loopback mock allowed", acme.is_allowed_directory("http://127.0.0.1:14000/directory"))
    check("acme: evil directory refused", not acme.is_allowed_directory("https://evil.example.com/directory"))
    check("acme: empty refused", not acme.is_allowed_directory(""))
    try:
        acme.AcmeClient("https://evil.example.com/directory", os.path.join(TMP, "k.pem"))
        check("acme: client refuses evil directory", False, "no error raised")
    except acme.AcmeError:
        check("acme: client refuses evil directory", True)


def test_acme_happy_path():
    """Full ACME dance against the mock: account, order, http-01
    challenge validated by a real HTTP fetch, finalize, download."""
    mock = start_mock()
    base = "http://127.0.0.1:%d" % mock.server_address[1]
    try:
        key_path = os.path.join(TMP, "acme_account_key.pem")
        client = acme.AcmeClient(base + "/directory", key_path)
        directory = client.load_directory()
        check("acme: directory loads", "newOrder" in directory)
        account = client.ensure_account()
        check("acme: account created", account is not None and account.endswith("/account/1"))
        check("acme: account key file created mode 0600",
              os.path.exists(key_path) and (os.stat(key_path).st_mode & 0o777) == 0o600)
        order = client.new_order("shop.example.com")
        check("acme: order created", order.get("status") == "pending" and bool(order.get("authorizations")))
        auth = client.get_authorization(order["authorizations"][0])
        challenge, key_auth = client.http01_challenge(auth)
        check("acme: http-01 challenge offered", challenge["type"] == "http-01" and challenge["token"] == "mock-token-abc123")
        check("acme: key authorization has account thumbprint", key_auth.endswith("." + client.thumbprint()))
        # Serve the token exactly like the agent's challenge server does.
        mock.state["expected_key_auth"] = key_auth
        chal = start_challenge_server(18080, challenge["token"], key_auth)
        try:
            client.respond_to_challenge(challenge["url"])
            final_auth = client.poll_authorization(order["authorizations"][0], timeout_seconds=30)
            check("acme: authorization valid after real challenge fetch", final_auth.get("status") == "valid")
        finally:
            chal.shutdown()
        _key_pem, csr_pem = make_csr("shop.example.com")
        check("acme: CSR contains no private key", "PRIVATE KEY" not in csr_pem)
        csr_der = acme.csr_der_from_pem(csr_pem)
        check("acme: CSR DER parses", len(csr_der) > 100)
        cert_url = client.finalize_order(order, csr_der)
        check("acme: order finalized", cert_url.endswith("/cert/1"))
        chain = client.download_certificate(cert_url)
        check("acme: certificate chain downloaded", "-----BEGIN CERTIFICATE-----" in chain)
        # The mock must sign the CSR's public key (like a real ACME
        # server); otherwise the issued cert never matches the agent's
        # pending key and the install fails its verification probe.
        from cryptography import x509 as _cx509
        _issued = _cx509.load_pem_x509_certificate(chain.encode("utf-8"))
        _csr_obj = _cx509.load_pem_x509_csr(csr_pem.encode("utf-8"))
        check("acme: issued cert carries the CSR public key",
              _issued.public_key().public_numbers() == _csr_obj.public_key().public_numbers())
        # The issued cert must be signed by the stable mock CA, so a
        # test that trusts the mock CA sees a validating chain.
        _ca = _cx509.load_pem_x509_certificate(_mock_ca_cert_pem().encode("utf-8"))
        from cryptography.hazmat.primitives.asymmetric import padding as _cpad
        _ca.public_key().verify(_issued.signature, _issued.tbs_certificate_bytes,
                                _cpad.PKCS1v15(), _issued.signature_hash_algorithm)
        check("acme: issued cert is signed by the mock CA",
              _issued.issuer == _ca.subject)
        info = sslmod._openssl_cert_info_pem(chain.encode("utf-8"))
        check("acme: issued cert covers the hostname",
              info is not None and "shop.example.com" in (info.get("san") or []), info)
        days_left = None
        if info and info.get("not_after"):
            days_left = (info["not_after"] - datetime.datetime.now(datetime.timezone.utc)).days
        check("acme: issued cert is 90 days", days_left is not None and 85 <= days_left <= 90,
              days_left)
    finally:
        mock.shutdown()


def test_acme_failure_paths():
    mock = start_mock(fail_validation=True)
    base = "http://127.0.0.1:%d" % mock.server_address[1]
    try:
        client = acme.AcmeClient(base + "/directory", os.path.join(TMP, "k2.pem"))
        client.load_directory()
        client.ensure_account()
        order = client.new_order("fail.example.com")
        auth = client.get_authorization(order["authorizations"][0])
        challenge, key_auth = client.http01_challenge(auth)
        mock.state["expected_key_auth"] = key_auth
        # No challenge server running at all: the mock fetch fails.
        client.respond_to_challenge(challenge["url"])
        try:
            client.poll_authorization(order["authorizations"][0], timeout_seconds=15)
            check("acme: failed validation raises", False, "no error raised")
        except acme.AcmeError as exc:
            check("acme: failed validation raises", True, str(exc)[:120])
        try:
            client.new_order("*.example.com")
            check("acme: wildcard refused", False, "no error raised")
        except acme.AcmeError:
            check("acme: wildcard refused", True)
        try:
            acme.csr_der_from_pem("not a csr")
            check("acme: garbage CSR refused", False, "no error raised")
        except acme.AcmeError:
            check("acme: garbage CSR refused", True)
    finally:
        mock.shutdown()


def test_cert_to_dict_renewal_fields():
    row = {"id": 1, "hostname": "shop.example.com", "port": 443, "managed": 1,
           "live_ok": 1, "san": '["shop.example.com"]',
           "not_after": (datetime.datetime.now(datetime.timezone.utc)
                         + datetime.timedelta(days=90)).strftime("%Y-%m-%d %H:%M:%S"),
           "auto_renew": 1, "renewal_failures": 0, "next_renewal_at": None}
    d = sslmod._cert_to_dict(row)
    check("dict: auto_renew is bool True", d["auto_renew"] is True)
    check("dict: next renewal derived as expiry minus 30 days", d.get("next_renewal_at") is not None)
    expected = (datetime.datetime.now(datetime.timezone.utc)
                + datetime.timedelta(days=60)).strftime("%Y-%m-%d")
    check("dict: next renewal date is ~60 days out",
          d["next_renewal_at"].startswith(expected[:10]), d.get("next_renewal_at"))
    row2 = dict(row, auto_renew=0)
    check("dict: auto_renew off stays False", sslmod._cert_to_dict(row2)["auto_renew"] is False)


def _insert_cert(hostname, days_left, auto_renew=0, managed=1, node_id="NODE-TEST-01",
                 failures=0, directory=None):
    na = (datetime.datetime.now(datetime.timezone.utc)
          + datetime.timedelta(days=days_left)).strftime("%Y-%m-%d %H:%M:%S")
    conn = sqlite3.connect(DB)
    try:
        cur = conn.execute(
            "INSERT INTO ssl_certificates (node_id, hostname, port, managed, auto_renew,"
            " not_after, renewal_failures, acme_directory) VALUES (?, ?, 443, ?, ?, ?, ?, ?)",
            (node_id, hostname, managed, auto_renew, na, failures, directory))
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def test_scheduler_decisions():
    """Scheduler starts renewals only for opt-in certs near expiry."""
    started = []

    def fake_start(cert, actor, trigger):
        started.append((cert["hostname"], actor, trigger))
        return 999, None

    real_start = sslmod._start_acme_renewal
    sslmod._start_acme_renewal = fake_start
    try:
        _insert_cert("optin-20.example.com", 20, auto_renew=1)
        # NOTE: _days_left floors via timedelta.days (Phase A finding), so
        # a cert at exactly now+31d reads as 30d and IS in the window.
        # The outside-window fixture therefore uses +32d (reads as 31d).
        _insert_cert("optin-32.example.com", 32, auto_renew=1)
        _insert_cert("optout-10.example.com", 10, auto_renew=0)
        _insert_cert("optin-failed.example.com", 10, auto_renew=1, failures=5)
        _insert_cert("optin-nonode.example.com", 10, auto_renew=1, node_id="")
        _insert_cert("optin-unmanaged.example.com", 10, auto_renew=1, managed=0)
        _insert_cert("optin-wild.example.com", 10, auto_renew=1)
        conn = sqlite3.connect(DB)
        try:
            conn.execute("UPDATE ssl_certificates SET hostname='*.example.com' WHERE hostname='optin-wild.example.com'")
            conn.commit()
        finally:
            conn.close()
        sslmod._evaluate_auto_renew_sync()
        names = [s[0] for s in started]
        check("scheduler: renews opt-in cert at 20 days", "optin-20.example.com" in names, names)
        check("scheduler: skips opt-in cert at 32 days (reads as 31)", "optin-32.example.com" not in names, names)
        check("scheduler: never touches opt-out cert", "optout-10.example.com" not in names, names)
        check("scheduler: stops after 5 failures", "optin-failed.example.com" not in names, names)
        check("scheduler: skips cert with no node", "optin-nonode.example.com" not in names, names)
        check("scheduler: skips unmanaged cert", "optin-unmanaged.example.com" not in names, names)
        check("scheduler: skips wildcard", "*.example.com" not in names, names)
        check("scheduler: trigger is auto", all(t == "auto" for _h, _a, t in started))
    finally:
        sslmod._start_acme_renewal = real_start


def test_renewal_alert_escalation():
    """1st failure alerts WARNING, 3rd alerts CRITICAL, 2nd alerts
    nothing (incident only) — no spam from a daily scheduler."""
    alerts = []
    incidents = []

    def fake_alert(hostname, metric, header, action, message, channel, node_id=""):
        alerts.append((header, channel, node_id))
        return "queued"

    def fake_incident(node_id, hostname, service, itype, message, status="ACTIVE"):
        incidents.append((itype, status))
        return 1

    real_alert, real_incident = sslmod.queue_alert, sslmod.save_incident
    sslmod.queue_alert, sslmod.save_incident = fake_alert, fake_incident
    try:
        cert = {"id": 1, "hostname": "shop.example.com", "node_id": "NODE-TEST-01",
                "display_name": "Shop", "not_after": "2026-12-01 00:00:00"}
        sslmod._alert_renewal_failure_sync(cert, "challenge failed", 1)
        check("alerts: 1st failure sends a WARNING alert",
              len(alerts) == 1 and "FAILED" in alerts[0][0] and len(incidents) == 1, alerts)
        sslmod._alert_renewal_failure_sync(cert, "challenge failed", 2)
        check("alerts: 2nd failure sends no new alert (incident only)",
              len(alerts) == 1 and len(incidents) == 2, (alerts, incidents))
        sslmod._alert_renewal_failure_sync(cert, "challenge failed", 3)
        check("alerts: 3rd failure escalates to a CRITICAL alert",
              len(alerts) == 2 and "REPEATEDLY" in alerts[1][0], alerts)
        check("alerts: incident type is SSL_RENEWAL_FAILED",
              all(i[0] == "SSL_RENEWAL_FAILED" for i in incidents))
    finally:
        sslmod.queue_alert, sslmod.save_incident = real_alert, real_incident


def test_csr_and_convert_hooks():
    """CSR results land on the cert row (public CSR only); a FAILED CSR
    stores nothing; convert results land on the install row."""
    cert_id = _insert_cert("csr.example.com", 60, auto_renew=0)
    _key_pem, csr_pem = make_csr("csr.example.com")
    result = "OK: CSR for csr.example.com:\n" + csr_pem
    sslmod._handle_ssl_csr_result_sync("NODE-TEST-01", result)
    conn = sqlite3.connect(DB)
    try:
        row = conn.execute("SELECT csr_pem FROM ssl_certificates WHERE id=?", (cert_id,)).fetchone()
    finally:
        conn.close()
    check("hook: CSR stored on the cert row", row and row[0] and "BEGIN CERTIFICATE REQUEST" in row[0])
    check("hook: stored CSR has no private key", row and "PRIVATE KEY" not in (row[0] or ""))
    sslmod._handle_ssl_csr_result_sync("NODE-TEST-01", "FAILED: generate: openssl missing")
    conn = sqlite3.connect(DB)
    try:
        row2 = conn.execute("SELECT csr_pem FROM ssl_certificates WHERE id=?", (cert_id,)).fetchone()
    finally:
        conn.close()
    check("hook: FAILED CSR does not wipe the stored CSR", row2 and row2[0] == row[0])

    conn = sqlite3.connect(DB)
    try:
        cur = conn.execute(
            "INSERT INTO ssl_installs (cert_id, node_id, action, method, actor, status, cmd_id)"
            " VALUES (?, 'NODE-TEST-01', 'convert', 'manual', 'test', 'sent', 'cmd-conv-1')",
            (cert_id,))
        install_id = cur.lastrowid
        conn.execute("INSERT INTO command_queue (cmd_id, node_id, action, payload, status, install_id)"
                     " VALUES ('cmd-conv-1', 'NODE-TEST-01', 'ssl_pem_to_pfx', '{\"pfx_password\": \"secret123\"}', 'COMPLETED', 'INSTALL-TEST-01')")
        conn.commit()
    finally:
        conn.close()
    sslmod._handle_ssl_convert_result_sync(
        "cmd-conv-1",
        "OK: csr.example.com PFX ready, thumbprint AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99, path C:\\x\\cert.pfx.",
        "COMPLETED")
    conn = sqlite3.connect(DB)
    try:
        inst = conn.execute("SELECT status, new_thumbprint FROM ssl_installs WHERE id=?", (install_id,)).fetchone()
        payload = conn.execute("SELECT payload FROM command_queue WHERE cmd_id='cmd-conv-1'").fetchone()
    finally:
        conn.close()
    check("hook: convert completed with thumbprint",
          inst and inst[0] == "completed" and inst[1] and len(inst[1]) == 64, inst)
    check("hook: PFX password wiped from payload at terminal state",
          payload and payload[0] == "{}" and "secret123" not in (payload[0] or ""), payload)


# ---------------------------------------------------------------------------
# Linux agent handlers (real code, extracted from the template)
# ---------------------------------------------------------------------------

_AGENT_MOD = None


def load_agent():
    """Load the extracted agent module ONCE: the agent takes a singleton
    PID lock (/tmp/server-doctor-agent.pid) at import time and calls
    sys.exit(0) when the lock is already held — a second exec in the
    same process would silently end the test run."""
    global _AGENT_MOD
    if _AGENT_MOD is not None:
        return _AGENT_MOD
    lines = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                              "app", "templates", "linux_agent.sh")).read().splitlines()
    start = next(i for i, l in enumerate(lines) if l.startswith("cat << 'PY_EOF'"))
    end = next(i for i, l in enumerate(lines) if l == "PY_EOF")
    cut = next(i for i, l in enumerate(lines) if l.startswith("def watchdog_engine():"))
    code = "\n".join(lines[start + 1:cut])
    path = os.path.join(TMP, "agent_phaseb.py")
    with open(path, "w") as fh:
        fh.write(code)
    spec = importlib.util.spec_from_file_location("agent_phaseb", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    # AFTER exec_module: the module assigns the literal template
    # placeholder at import, which would overwrite a pre-set value.
    mod.MASTER_RESULT_URL = "http://127.0.0.1:8008/api/v1/agent/command_result"
    _AGENT_MOD = mod
    return mod


def test_agent_csr():
    agent = load_agent()
    host = "agent-csr.example.com"
    shutil.rmtree(os.path.join("/etc/ssl/server-doctor", host), ignore_errors=True)
    os.makedirs(os.path.join("/etc/ssl/server-doctor", host), exist_ok=True)
    # Seed a LIVE key + cert first: NB-SSLB-1 — a CSR must never clobber
    # the key of the certificate currently serving traffic.
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                    "-keyout", os.path.join("/etc/ssl/server-doctor", host, "privkey.pem"),
                    "-out", os.path.join("/etc/ssl/server-doctor", host, "fullchain.pem"),
                    "-days", "90", "-nodes", "-subj", "/CN=" + host,
                    "-addext", "subjectAltName=DNS:" + host],
                   capture_output=True, check=True, timeout=30)
    with open(os.path.join("/etc/ssl/server-doctor", host, "privkey.pem"), "rb") as fh:
        live_key_before = fh.read()
    try:
        result = agent._ssl_handle_csr({"hostname": host})
        check("agent: CSR returns OK with a PEM CSR",
              result.startswith("OK: CSR for %s:" % host) and "BEGIN CERTIFICATE REQUEST" in result,
              result[:120])
        check("agent: CSR result never contains the private key", "PRIVATE KEY" not in result)
        pending = os.path.join("/etc/ssl/server-doctor", host, "pending_privkey.pem")
        check("agent: new key goes to pending_privkey.pem, mode 0600 (NB-SSLB-1)",
              os.path.exists(pending) and (os.stat(pending).st_mode & 0o777) == 0o600)
        with open(os.path.join("/etc/ssl/server-doctor", host, "privkey.pem"), "rb") as fh:
            live_key_after = fh.read()
        check("agent: CSR leaves the live key byte-identical (NB-SSLB-1)",
              live_key_before == live_key_after)
        check("agent: CSR validates against the pending key on the node",
              subprocess.run(["openssl", "req", "-in", os.path.join("/etc/ssl/server-doctor", host, "request.csr.pem"),
                              "-noout", "-verify"], capture_output=True, text=True).returncode == 0)
        bad = agent._ssl_handle_csr({"hostname": "../../etc/passwd"})
        check("agent: CSR refuses a bad hostname", bad.startswith("FAILED: validate:"), bad)
    finally:
        shutil.rmtree(os.path.join("/etc/ssl/server-doctor", host), ignore_errors=True)


def test_agent_relative_download():
    """Live-run regression (Group A): the ACME renewal worker sends a
    RELATIVE download URL (it has no request context); the agent must
    resolve it against its own Master base (MASTER_RESULT_URL). The
    live run failed here because the harness set MASTER_RESULT_URL
    before exec_module and the module's template placeholder overwrote
    it — the harness must set it after (see load_agent)."""
    agent = load_agent()
    payload = b"test-bundle-bytes"
    want = hashlib.sha256(payload).hexdigest()

    class H(BaseHTTPRequestHandler):
        seen = {}

        def do_GET(self):
            H.seen.update(self.headers)
            if self.path.startswith("/api/v1/ssl/download/"):
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        agent.MASTER_RESULT_URL = ("http://127.0.0.1:%d/api/v1/agent/command_result"
                                   % srv.server_address[1])
        # NB-SSLB-3: the download must carry the agent credentials.
        agent.NODE_ID = "NODE-UNIT-01"
        agent.AGENT_TOKEN = "unit-fleet-token"
        agent.AGENT_SECRET = ""
        workdir = tempfile.mkdtemp(prefix="sd_ssl_dl_")
        try:
            got = agent._ssl_download_bundle(
                {"download_url": "/api/v1/ssl/download/test-token",
                 "download_token": "test-token", "sha256": want}, workdir)
            with open(got, "rb") as fh:
                data = fh.read()
            check("agent: relative download URL resolves against the Master base",
                  data == payload)
            check("agent: download carries the agent auth headers (NB-SSLB-3)",
                  H.seen.get("x-node-id") == "NODE-UNIT-01"
                  and H.seen.get("x-agent-token") == "unit-fleet-token")
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
    finally:
        srv.shutdown()
        srv.server_close()


def test_agent_challenge():
    agent = load_agent()
    token = "test-token-xyz789"
    key_auth = "test-token-xyz789.mock-thumbprint"
    result = agent._ssl_handle_acme_challenge({
        "hostname": "challenge.example.com", "token": token,
        "key_authorization": key_auth, "duration_seconds": 60,
        "challenge_port": 18081})
    check("agent: challenge server starts", result.startswith("OK: challenge server running"), result)
    try:
        with urllib.request.urlopen(
                "http://127.0.0.1:18081/.well-known/acme-challenge/" + token, timeout=10) as resp:
            body = resp.read().decode("utf-8")
        check("agent: challenge token served with the key authorization", body == key_auth, body)
        try:
            urllib.request.urlopen("http://127.0.0.1:18081/.well-known/acme-challenge/other", timeout=5)
            check("agent: other challenge paths are 404", False, "unexpected 200")
        except urllib.error.HTTPError as exc:
            check("agent: other challenge paths are 404", exc.code == 404)
        bad = agent._ssl_handle_acme_challenge({
            "hostname": "challenge.example.com", "token": "../escape",
            "key_authorization": key_auth, "duration_seconds": 60, "challenge_port": 18081})
        check("agent: challenge refuses a bad token", bad.startswith("FAILED: validate:"), bad)
    finally:
        stop = agent._ssl_handle_acme_challenge_stop({"token": token})
        check("agent: challenge server stops", stop.startswith("OK:"), stop)
        time.sleep(0.5)
        try:
            urllib.request.urlopen(
                "http://127.0.0.1:18081/.well-known/acme-challenge/" + token, timeout=5)
            check("agent: challenge port closed after stop", False, "still answering")
        except Exception:
            check("agent: challenge port closed after stop", True)


def test_agent_pem_to_pfx_and_extract():
    agent = load_agent()
    host = "pfx.example.com"
    dest = os.path.join("/etc/ssl/server-doctor", host)
    shutil.rmtree(dest, ignore_errors=True)
    os.makedirs(dest, exist_ok=True)
    try:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                        "-keyout", os.path.join(dest, "privkey.pem"),
                        "-out", os.path.join(dest, "fullchain.pem"),
                        "-days", "90", "-nodes", "-subj", "/CN=" + host,
                        "-addext", "subjectAltName=DNS:" + host],
                       capture_output=True, check=True, timeout=30)
        result = agent._ssl_handle_pem_to_pfx({"hostname": host, "pfx_password": "test-pass-123"})
        check("agent: PEM to PFX converts", result.startswith("OK:") and "thumbprint" in result, result[:160])
        check("agent: PFX result never contains the password", "test-pass-123" not in result)
        pfx_path = os.path.join(dest, "cert.pfx")
        check("agent: PFX file exists mode 0600",
              os.path.exists(pfx_path) and (os.stat(pfx_path).st_mode & 0o777) == 0o600)
        probe = subprocess.run(["openssl", "pkcs12", "-in", pfx_path, "-nokeys", "-passin",
                                "pass:test-pass-123"], capture_output=True, text=True, timeout=15)
        check("agent: PFX opens with the password and holds the cert",
              probe.returncode == 0 and "BEGIN CERTIFICATE" in probe.stdout, probe.stderr[:150])
        wrong = subprocess.run(["openssl", "pkcs12", "-in", pfx_path, "-nokeys", "-passin",
                                "pass:wrong"], capture_output=True, text=True, timeout=15)
        check("agent: PFX refuses a wrong password", wrong.returncode != 0)
        # _ssl_extract_cert: zip bundle with chain only (ACME install shape).
        workdir = tempfile.mkdtemp(prefix="sd-ssl-extract-")
        try:
            import zipfile
            bundle = os.path.join(workdir, "bundle.zip")
            with zipfile.ZipFile(bundle, "w") as zf:
                zf.write(os.path.join(dest, "fullchain.pem"), "fullchain.pem")
            cert = agent._ssl_extract_cert(bundle, workdir)
            check("agent: chain-only zip extracts the certificate", os.path.exists(cert))
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
    finally:
        shutil.rmtree(dest, ignore_errors=True)


def main():
    test_db_columns()
    test_directory_allowlist()
    test_acme_happy_path()
    test_acme_failure_paths()
    test_cert_to_dict_renewal_fields()
    test_scheduler_decisions()
    test_renewal_alert_escalation()
    test_csr_and_convert_hooks()
    test_agent_csr()
    test_agent_relative_download()
    test_agent_challenge()
    test_agent_pem_to_pfx_and_extract()
    failed = [r for r in RESULTS if not r[1]]
    print("\nPhase B unit: %d/%d PASS" % (len(RESULTS) - len(failed), len(RESULTS)), flush=True)
    if failed:
        for name, _ok, detail in failed:
            print("FAILED: %s %s" % (name, detail), flush=True)
        sys.exit(1)
    shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    main()
