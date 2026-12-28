#!/bin/bash
set -e
umask 077
MASTER_URL="{{MASTER_URL_BASE}}"
SECURE_TOKEN="{{SECURE_TOKEN}}"

echo -e "\n🚀 [1/6] Initiating Server Doctor V1.0 Enterprise Linux Deployment..."

sudo systemctl stop server-doctor-agent > /dev/null 2>&1 || true
sudo pkill -f "/opt/server-doctor/agent.py" > /dev/null 2>&1 || true

if [ -f /etc/os-release ]; then . /etc/os-release; OS=$ID; else exit 1; fi

echo "🔄 [2/6] Detecting Package Manager for $OS..."
if command -v apt-get >/dev/null; then
    sudo apt-get update -y -q > /dev/null || true
    sudo apt-get install -y -q python3-pip python3-venv > /dev/null || true
elif command -v dnf >/dev/null; then
    sudo dnf install -y -q epel-release > /dev/null || true
    sudo dnf install -y -q python3-pip > /dev/null
elif command -v yum >/dev/null; then
    sudo yum install -y -q epel-release > /dev/null || true
    sudo yum install -y -q python3-pip > /dev/null
else
    echo "⚠️ Unsupported Package Manager. Aborting."
    exit 1
fi

# Pre-flight connectivity check to Master before modifying system
if command -v curl >/dev/null 2>&1; then
    if ! curl -sSf --max-time 8 "${MASTER_URL}/api/health" > /dev/null 2>&1; then
        echo "❌ FAIL: Cannot reach Server Doctor Master at ${MASTER_URL}/api/health"
        exit 1
    fi
fi

sudo install -d -m 700 /opt/server-doctor /etc/server-doctor
cd /opt/server-doctor
if [ ! -d "venv" ]; then python3 -m venv --system-site-packages venv 2>/dev/null || python3 -m venv venv; fi
source venv/bin/activate
# Skip pip install if psutil is already present in venv (offline-safe guard)
if ! /opt/server-doctor/venv/bin/python3 -c "import psutil" > /dev/null 2>&1; then
    pip install psutil==5.9.8 --quiet 2>/dev/null || echo "ℹ️ Offline mode: using native /proc telemetry fallback."
fi

cat << 'PY_EOF' > /opt/server-doctor/agent.py
import time, socket, os, threading, json, subprocess, platform, re, hashlib, zipfile, tempfile, shutil, uuid, secrets
from datetime import datetime, timezone
try:
    import psutil
    _HAS_PSUTIL = True
except ImportError:
    psutil = None
    _HAS_PSUTIL = False
import urllib.request, urllib.error, ssl
# urllib: stdlib, no warnings to disable

NODE_ID = "NODE-LINUX-" + socket.gethostname()
AGENT_TOKEN = "{{SECURE_TOKEN}}"
INSTALL_ID = "{{INSTALL_ID}}"
ENROLL_CODE = "{{ENROLL_CODE}}"
CONFIG_PATH = "/etc/server-doctor/config.json"
AGENT_SECRET = ""

def _log_error(msg):
    """Log agent errors to file. Replaces silent except:pass (P0 fix)."""
    try:
        _lp = "/opt/server-doctor/agent.log"
        if os.path.exists(_lp) and os.path.getsize(_lp) > 5242880: os.remove(_lp)
        with open(_lp, "a") as _lf:
            _lf.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] ERROR: {msg}\n")
    except: pass

def _log_info(msg):
    """Log agent informational lines to the same agent log file
    (backoff waits are information, not errors). Same 5 MB
    rotation as _log_error; a failed write is never fatal."""
    try:
        _lp = "/opt/server-doctor/agent.log"
        if os.path.exists(_lp) and os.path.getsize(_lp) > 5242880: os.remove(_lp)
        with open(_lp, "a") as _lf:
            _lf.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] INFO: {msg}\n")
    except: pass

def _http_post(url, payload, timeout=10):
    """stdlib replacement for requests.post(json=...). Returns (status_code, json_dict)."""
    try:
        _body = json.dumps(payload).encode()
        _req = urllib.request.Request(url, data=_body, headers={"Content-Type": "application/json"}, method="POST")
        _ctx = ssl._create_unverified_context() if not VERIFY_TLS else None
        with urllib.request.urlopen(_req, timeout=timeout, context=_ctx) as _r:
            _code = _r.status
            try: _data = json.loads(_r.read().decode())
            except: _data = {}
            return _code, _data
    except urllib.error.HTTPError as _e:
        try: _d = json.loads(_e.read().decode())
        except: _d = {}
        return _e.code, _d
    except Exception as _e:
        _log_error(f"http post failed: {_e}")
        return None, {}

# --- Sealed commands (Security Round, 2026-11-18) -----------------------
# The agent generates a P-256 keypair ONCE at enrolment (openssl CLI,
# private key 0600, never leaves the node) and sends the public key in
# the enrol request. The master seals command payloads for this node;
# this agent unseals them before executing. Why P-256 + AES-CBC +
# HMAC instead of X25519 + AES-GCM: stdlib Python has no AES and the
# openssl CLI cannot handle a GCM authentication tag (see
# SECURITY-ROUND-DESIGN-2026-11-18.md section 3). One ECDH + one AES
# operation per sealed command; nothing per heartbeat.
SEAL_KEY_DIR = "/etc/server-doctor/keys"
SEAL_PRIV_PATH = "/etc/server-doctor/keys/agent_ec_priv.pem"
SEAL_PUB_PATH = "/etc/server-doctor/keys/agent_ec_pub.pem"
_SEAL_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")

def _seal_ensure_keypair():
    """Return the PEM public key string, generating the keypair first
    when missing. Returns None when openssl is unavailable — the node
    then enrols without a key and stays unsealed (labelled as such)."""
    try:
        if os.path.exists(SEAL_PRIV_PATH) and os.path.exists(SEAL_PUB_PATH):
            with open(SEAL_PUB_PATH, "r") as _f:
                return _f.read()
        _openssl = shutil.which("openssl")
        if not _openssl:
            return None
        os.makedirs(SEAL_KEY_DIR, exist_ok=True)
        _r = subprocess.run([_openssl, "genpkey", "-algorithm", "EC",
                             "-pkeyopt", "ec_paramgen_curve:P-256",
                             "-out", SEAL_PRIV_PATH],
                            capture_output=True, timeout=30)
        if _r.returncode != 0 or not os.path.exists(SEAL_PRIV_PATH):
            return None
        os.chmod(SEAL_PRIV_PATH, 0o600)
        _r = subprocess.run([_openssl, "pkey", "-in", SEAL_PRIV_PATH, "-pubout",
                             "-out", SEAL_PUB_PATH], capture_output=True, timeout=30)
        if _r.returncode != 0 or not os.path.exists(SEAL_PUB_PATH):
            return None
        os.chmod(SEAL_PUB_PATH, 0o600)
        with open(SEAL_PUB_PATH, "r") as _f:
            return _f.read()
    except Exception as _e:
        _log_error(f"sealing keypair setup failed: {_e}")
        return None

def _seal_hkdf(shared_secret):
    import hmac as _hmac
    _salt = b"\x00" * 32
    _prk = _hmac.new(_salt, shared_secret, hashlib.sha256).digest()
    _out = b""
    _block = b""
    _ctr = 1
    while len(_out) < 64:
        _block = _hmac.new(_prk, _block + b"server-doctor-sealed-v1" + bytes([_ctr]), hashlib.sha256).digest()
        _out += _block
        _ctr += 1
    return _out[:64]

def _unseal_command(envelope):
    """Unseal a sealed command envelope. Returns the payload dict, or
    None on ANY failure (tamper, wrong key, bad format) — the caller
    then reports sealed_decrypt_failed and never executes."""
    import base64 as _b64, hmac as _hmac
    _tmp_eph = None
    try:
        if not isinstance(envelope, dict) or envelope.get("v") != 1:
            return None
        if envelope.get("alg") != "ECDH-P256-HKDF-SHA256-AES256-CBC-HMACSHA256":
            return None
        _eph_raw = _b64.b64decode(envelope["eph_pub"])
        if len(_eph_raw) != 65 or _eph_raw[0] != 0x04:
            return None
        _openssl = shutil.which("openssl")
        if not _openssl or not os.path.exists(SEAL_PRIV_PATH):
            return None
        _der = _SEAL_SPKI_PREFIX + _eph_raw
        _pem = ("-----BEGIN PUBLIC KEY-----\n"
                + _b64.b64encode(_der).decode("ascii") + "\n-----END PUBLIC KEY-----\n")
        _fd, _tmp_eph = tempfile.mkstemp(prefix="sd-eph-", suffix=".pem")
        os.write(_fd, _pem.encode("ascii"))
        os.close(_fd)
        _r = subprocess.run([_openssl, "pkeyutl", "-derive",
                             "-inkey", SEAL_PRIV_PATH, "-peerkey", _tmp_eph],
                            capture_output=True, timeout=30)
        if _r.returncode != 0 or not _r.stdout:
            return None
        _keys = _seal_hkdf(_r.stdout)
        _enc_key, _mac_key = _keys[:32], _keys[32:]
        _iv = _b64.b64decode(envelope["iv"])
        _ct = _b64.b64decode(envelope["ct"])
        _tag = _b64.b64decode(envelope["tag"])
        _expected = _hmac.new(_mac_key, _iv + _ct, hashlib.sha256).digest()
        if not _hmac.compare_digest(_expected, _tag):
            return None
        _r = subprocess.run([_openssl, "enc", "-d", "-aes-256-cbc",
                             "-K", _enc_key.hex(), "-iv", _iv.hex()],
                            input=_ct, capture_output=True, timeout=30)
        if _r.returncode != 0 or not _r.stdout:
            return None
        _plain = json.loads(_r.stdout.decode("utf-8"))
        return _plain if isinstance(_plain, dict) else None
    except Exception as _e:
        _log_error(f"sealed command unseal failed: {_e}")
        return None
    finally:
        try:
            if _tmp_eph and os.path.exists(_tmp_eph):
                os.remove(_tmp_eph)
        except Exception:
            pass

def _seal_register_key():
    """Register this node's sealing public key with the master for an
    already-enrolled node (no re-enrolment needed). Best-effort: a
    failure is logged and the node keeps working unsealed."""
    try:
        if not NODE_ID or not AGENT_SECRET:
            return
        _pub = _seal_ensure_keypair()
        if not _pub:
            return
        _code, _d = _http_post(
            "{{MASTER_URL_BASE}}/api/v1/enroll/public-key",
            {"node_id": NODE_ID, "agent_secret": AGENT_SECRET,
             "agent_public_key": _pub},
            timeout=15)
        if _code == 200 and isinstance(_d, dict) and _d.get("status") == "success":
            try:
                _cfg = {}
                if os.path.exists(CONFIG_PATH):
                    with open(CONFIG_PATH, "r") as _f:
                        _cfg = json.load(_f)
                _cfg["sealing_key_registered"] = True
                with os.fdopen(os.open(CONFIG_PATH, os.O_CREAT | os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW, 0o600), "w") as _f:
                    json.dump(_cfg, _f)
                os.chmod(CONFIG_PATH, 0o600)
            except Exception:
                pass
    except Exception as _e:
        _log_error(f"sealing key registration failed: {_e}")

def load_agent_identity():
    global NODE_ID, AGENT_SECRET
    try:
        if os.path.exists(CONFIG_PATH):
            with open(CONFIG_PATH, "r") as _f:
                _cfg = json.load(_f)
                if _cfg.get("node_id") and _cfg.get("secret"):
                    NODE_ID = _cfg["node_id"]
                    AGENT_SECRET = _cfg["secret"]
                    # Security Round (2026-11-18): an already-enrolled
                    # node registers its sealing key once, without
                    # re-enrolling, so its commands can be sealed.
                    if not _cfg.get("sealing_key_registered"):
                        _seal_register_key()
                    return
    except Exception as _e:
        _log_error(f"identity config read failed: {_e}")
    if ENROLL_CODE:
        try:
            # Security Round (2026-11-18): generate the sealing
            # keypair on the node first; only the public key travels
            # in the enrol request. The private key never leaves.
            _seal_pub = _seal_ensure_keypair()
            _enroll_payload = {"code": ENROLL_CODE, "hostname": socket.gethostname(), "os_type": "Linux"}
            if _seal_pub:
                _enroll_payload["agent_public_key"] = _seal_pub
            _code, _d = _http_post(
                "{{MASTER_URL_BASE}}/api/v1/enroll",
                _enroll_payload,
                timeout=15)
            if _code == 200 and _d.get("status") == "success":
                NODE_ID = _d["node_id"]
                AGENT_SECRET = _d["secret"]
                try:
                    os.makedirs("/etc/server-doctor", exist_ok=True)
                    with os.fdopen(os.open(CONFIG_PATH, os.O_CREAT | os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW, 0o600), "w") as _f:
                        json.dump({"node_id": NODE_ID, "secret": AGENT_SECRET,
                                   "sealing_key_registered": bool(_seal_pub and _d.get("sealed_commands"))}, _f)
                    os.chmod(CONFIG_PATH, 0o600)
                except Exception as _e:
                    raise SystemExit("Cannot persist agent credentials")
                return
        except Exception as _e:
            _log_error(f"enrollment failed: {_e}")

# Singleton: prevent duplicate agent instances (Prometheus/Zabbix pattern)
import fcntl as _fcntlsingle, sys as _syssingle
try:
    _pidf = open("/tmp/server-doctor-agent.pid", "w")
    _fcntlsingle.flock(_pidf, _fcntlsingle.LOCK_EX | _fcntlsingle.LOCK_NB)
    _pidf.write(str(os.getpid())); _pidf.flush()
except Exception:
    _syssingle.exit(0)
# TLS certificate verification. Secure by default; ignored for HTTP URLs.
# Set to False only for self-signed certificates (not recommended).
# Defined BEFORE load_agent_identity() — enrollment uses it (Bug 2 fix).
VERIFY_TLS = True
load_agent_identity()
AGENT_VERSION = "{{AGENT_VERSION}}"
MASTER_ALERT_URL = "{{MASTER_ALERT_API}}"
MASTER_HEARTBEAT_URL = "{{MASTER_HEARTBEAT}}"
MASTER_RESULT_URL = "{{MASTER_RESULT_API}}"
MASTER_POLL_URL = "{{MASTER_POLL}}"

WATCHDOG_RULES = {}
RULES_VERSION = 0
RULES_PATH = "/etc/server-doctor/rules.json"
_LAST_SVC_STATUS = {}
# Roadmap Phase 1 (M4): a service that recovers and stays running for
# this long earns a fresh retry budget. Shorter, and a flapping
# service would earn a fresh budget every time it stayed up for a few
# seconds; longer, and a genuinely fixed service would sit on an
# exhausted budget for no reason. The master uses the same number
# (app/core/watchdog_v2.py STABLE_PERIOD_SEC).
STABLE_PERIOD_SEC = 300
# Backoff-aware auto-heal (2026-11-18): the stored per-service
# schedule (``backoff_json`` on the rule, master-owned, delivered
# in the heartbeat rules_sync snapshot and in set_rule payloads).
# The first restart of a failure episode is immediate; after
# attempt N the next attempt waits schedule[N-1] seconds
# (30/60/120/300 by default, last value repeats). Parsed once
# per rule sync, never per tick: the evaluator only compares
# ``next_retry_at`` against the clock, so the per-tick cost is
# one float compare — no new scans, no new network calls.
DEFAULT_BACKOFF_SECONDS = [30, 60, 120, 300]


def _parse_backoff_schedule(raw):
    """Validate a stored backoff schedule into a list of seconds.

    Accepts the stored JSON string ("[30,60,120,300]"), a list,
    or anything else. Returns the default schedule on any bad
    data — empty, unparseable, no positive numbers — so a corrupt
    stored value can never break the evaluator. At most 8
    entries, each clamped to 1..3600 seconds.
    """
    try:
        if isinstance(raw, str):
            if not raw.strip():
                return list(DEFAULT_BACKOFF_SECONDS)
            parsed = json.loads(raw)
        elif isinstance(raw, (list, tuple)):
            parsed = list(raw)
        else:
            return list(DEFAULT_BACKOFF_SECONDS)
        out = []
        for v in parsed:
            try:
                n = float(v)
            except (TypeError, ValueError):
                continue
            if n > 0:
                out.append(int(min(max(n, 1), 3600)))
            if len(out) >= 8:
                break
        if out:
            return out
    except Exception:
        pass
    return list(DEFAULT_BACKOFF_SECONDS)


def _backoff_delay_seconds(schedule, attempt):
    """Wait after restart attempt N (1-based) from a schedule list.

    Attempt 1 waits schedule[0] (30 s), attempt 2 waits schedule[1]
    (60 s), attempt 3 schedule[2] (120 s), attempt 4 and later the
    last value (300 s). Attempts below 1 count as attempt 1.
    """
    try:
        sched = list(schedule) or list(DEFAULT_BACKOFF_SECONDS)
    except Exception:
        sched = list(DEFAULT_BACKOFF_SECONDS)
    index = max(0, int(attempt) - 1)
    if index >= len(sched):
        index = len(sched) - 1
    return sched[index]
_SERVICE_NAME_RE = re.compile(r"^[A-Za-z0-9_.@:-]{1,64}$")


def _valid_service_name(name):
    """Allowlist for a service name from any source (master payload,
    discovery output, rule sync). Rejects shell metacharacters
    (``;``, ``$()``, backticks, ``&&``, ``|``, quotes, whitespace,
    ``/``) by construction: only letters, digits and ``_.@:-`` are
    allowed, at most 64 characters, never starting with ``.`` or
    ``-``, never containing ``..``. Anything failing this check is
    never handed to systemctl, journalctl or a shell.
    """
    if not isinstance(name, str):
        return False
    if not _SERVICE_NAME_RE.match(name):
        return False
    if ".." in name or name.startswith((".", "-")):
        return False
    return True


def _save_rules():
    """Persist the cached watchdog rules to disk (Roadmap Phase 1, 1a).

    The master is the authority, but the agent's copy is a cache that
    must survive an agent restart: without this, a restarted agent
    forgot every rule until an admin re-saved one, and a service that
    was crashing kept running unhealed in the meantime. File is 0600,
    same as the identity config. A failed save is logged, never fatal.
    """
    try:
        os.makedirs(os.path.dirname(RULES_PATH), exist_ok=True)
        with open(RULES_PATH, "w") as _f:
            json.dump({"version": RULES_VERSION, "rules": WATCHDOG_RULES}, _f)
        os.chmod(RULES_PATH, 0o600)
    except Exception as _e:
        _log_error(f"rules save failed: {_e}")


def _load_rules():
    """Load the persisted rule cache at startup (best effort)."""
    global RULES_VERSION
    try:
        if not os.path.exists(RULES_PATH):
            return
        with open(RULES_PATH, "r") as _f:
            _data = json.load(_f)
        if not isinstance(_data, dict):
            return
        _rules = _data.get("rules") or {}
        if not isinstance(_rules, dict):
            return
        for _svc, _rule in _rules.items():
            if _valid_service_name(_svc) and isinstance(_rule, dict):
                WATCHDOG_RULES[_svc] = _rule
        try:
            RULES_VERSION = int(_data.get("version") or 0)
        except Exception:
            RULES_VERSION = 0
    except Exception as _e:
        _log_error(f"rules load failed: {_e}")


# --- Telephony Pack v1 (Roadmap Phase 3, roadmap section 8) -----------------
# The agent view: this node talks to AMI on localhost (127.0.0.1:5038)
# and reports the snapshot inside the heartbeat it already sends.
# The collector runs ONLY when the admin has placed AMI credentials
# at /etc/server-doctor/ami.json ({"username": ..., "secret": ...},
# 0600). Without that file the collector returns None and the
# heartbeat carries no telephony field at all — zero new work for a
# node that is not a PBX. The AMI client here is a small socket
# client (stdlib only), mirroring app/core/telephony.py on the
# master; the parsers are the same shapes, kept in sync by the
# Phase 3 test suite (which executes these exact functions).
#
# Reload-before-restart and call-aware restart live in the command
# handlers below (telephony_reload / telephony_restart): a reload
# runs "asterisk -rx" with a fixed allowlisted command (never a
# master-supplied string), and a restart waits for active calls to
# finish, in a background thread so the heartbeat never stalls, and
# aborts after the timeout instead of dropping live calls.

AMI_CREDS_PATH = "/etc/server-doctor/ami.json"
TELEPHONY_RELOAD_ALLOWLIST = ("module reload res_pjsip.so", "core reload")


def _telephony_load_ami_creds():
    """AMI credentials from the local file, or (None, None).

    The file is created by the PBX admin (an AMI user with read-only
    command permission is enough for the checks). No credentials are
    ever fetched from the master: the master must not know the PBX
    login, and the agent must not trust a login the master sends it.
    """
    try:
        if not os.path.exists(AMI_CREDS_PATH):
            return (None, None)
        with open(AMI_CREDS_PATH, "r") as _f:
            _data = json.load(_f)
        if not isinstance(_data, dict):
            return (None, None)
        _user = str(_data.get("username") or "").strip()
        _secret = str(_data.get("secret") or "")
        if not _user or not _secret:
            return (None, None)
        return (_user, _secret)
    except Exception:
        return (None, None)


def _telephony_ami_command(username, secret, cli_command, timeout=5):
    """Run one Asterisk CLI command over AMI on localhost.

    Returns the command output text, or None on any failure
    (unreachable, refused login, timeout). Raises nothing: a failed
    AMI call is a reportable state, not an agent crash.
    """
    try:
        _sock = socket.create_connection(("127.0.0.1", 5038),
                                         timeout=timeout)
        _sock.settimeout(timeout)
        _buf = b""

        def _read_line(deadline):
            nonlocal _buf
            while b"\r\n" not in _buf and b"\n" not in _buf:
                if time.time() > deadline:
                    raise TimeoutError("AMI read timed out")
                _chunk = _sock.recv(4096)
                if not _chunk:
                    raise ConnectionError("AMI closed the connection")
                _buf += _chunk
            _line, _sep, _rest = _buf.partition(b"\r\n")
            if not _sep:
                _line, _sep, _rest = _buf.partition(b"\n")
            _buf = _rest
            return _line.decode("utf-8", "replace").strip()

        def _read_packet(deadline):
            _packet = {}
            while True:
                _line = _read_line(deadline)
                if _line == "":
                    return _packet
                if ":" not in _line:
                    continue
                _k, _v = _line.split(":", 1)
                _k = _k.strip()
                _v = _v.strip()
                if _k in _packet:
                    _old = _packet[_k]
                    _packet[_k] = _old + [_v] if isinstance(_old, list) else [_old, _v]
                else:
                    _packet[_k] = _v

        def _send(action, params, deadline):
            _lines = ["Action: %s" % action]
            for _k, _v in params.items():
                _lines.append("%s: %s" % (_k, _v))
            _lines.append("")
            _sock.sendall(("\r\n".join(_lines) + "\r\n").encode("utf-8"))

        _deadline = time.time() + timeout
        _banner = _read_line(_deadline)
        if "Asterisk Call Manager" not in _banner:
            _sock.close()
            return None
        _send("Login", {"Username": username, "Secret": secret,
                        "Events": "off"}, _deadline)
        _login_ok = False
        while True:
            _packet = _read_packet(_deadline)
            if str(_packet.get("Response", "")).lower() == "success" and \
                    "authentication accepted" in str(
                        _packet.get("Message", "")).lower():
                _login_ok = True
            if "Response" in _packet:
                break
        if not _login_ok:
            _sock.close()
            return None
        _send("Command", {"Command": cli_command}, _deadline)
        _outputs = []
        while True:
            _packet = _read_packet(_deadline)
            _vals = _packet.get("Output")
            if _vals is None:
                _vals = []
            elif not isinstance(_vals, list):
                _vals = [_vals]
            for _v in _vals:
                if _v.strip() != "--END COMMAND--":
                    _outputs.append(_v)
            if any(_v.strip() == "--END COMMAND--" for _v in _vals):
                break
            if str(_packet.get("Response", "")).lower() == "error":
                break
            if time.time() > _deadline:
                break
        try:
            _send("Logoff", {}, time.time() + 2)
        except Exception:
            pass
        _sock.close()
        return "\n".join(_outputs)
    except Exception:
        try:
            _sock.close()
        except Exception:
            pass
        return None


def _telephony_parse_registrations(text):
    """Parse "pjsip show registrations" (same shape as the master)."""
    _trunks = []
    for _raw in (text or "").splitlines():
        _line = _raw.strip()
        if not _line or _line.startswith("<") or set(_line) <= set("= "):
            continue
        if _line.lower().startswith("objects found"):
            continue
        _parts = _line.split()
        if len(_parts) < 2:
            continue
        _state = _parts[-1]
        if _state.lower() not in ("registered", "unregistered",
                                  "rejected", "request sent",
                                  "auth. sent", "timeout"):
            continue
        _first = _parts[0]
        if "/" in _first:
            _name, _server = _first.split("/", 1)
        else:
            _name, _server = _first, ""
        _trunks.append({"name": _name, "server": _server,
                        "auth": _parts[1] if len(_parts) > 2 else "",
                        "state": _state,
                        "registered": _state.lower() == "registered"})
    return _trunks


def _telephony_parse_endpoints(text):
    """Parse "pjsip show endpoints" (same shape as the master)."""
    _endpoints = []
    for _raw in (text or "").splitlines():
        _line = _raw.strip()
        if not _line.startswith("Endpoint:"):
            continue
        _rest = _line[len("Endpoint:"):].strip()
        _bits = _rest.split(None, 1)
        if len(_bits) < 2:
            continue
        _name = _bits[0].split("/")[0]
        _state = re.sub(r"\s+\d+\s+of\s+.*$", "", _bits[1]).strip()
        _endpoints.append({"name": _name, "state": _state,
                           "online": _state.lower() not in (
                               "unavailable", "unknown")})
    _online = sum(1 for _e in _endpoints if _e["online"])
    return {"total": len(_endpoints), "online": _online,
            "list": _endpoints}


def _telephony_parse_channels(text):
    """Parse "core show channels" (same shape as the master)."""
    _active = 0
    _calls = 0
    for _raw in (text or "").splitlines():
        _line = _raw.strip()
        _m = re.search(r"(\d+)\s+active channels?", _line, re.IGNORECASE)
        if _m:
            _active = int(_m.group(1))
        _m = re.search(r"(\d+)\s+active calls?", _line, re.IGNORECASE)
        if _m:
            _calls = int(_m.group(1))
    return {"active": _active, "active_calls": _calls}


def _telephony_parse_queues(text):
    """Parse "queue show" (same shape as the master)."""
    _queues = []
    _current = None
    _section = None
    for _raw in (text or "").splitlines():
        _line = _raw.strip()
        if not _line:
            continue
        _header = re.match(r"^(\S+)\s+has\s+(\d+)\s+calls?\b", _line)
        if _header:
            _current = {"queue": _header.group(1),
                        "calls_waiting": int(_header.group(2)),
                        "agents_logged_in": 0, "agents_available": 0}
            _queues.append(_current)
            _section = None
            continue
        if _line.lower().startswith("members:"):
            _section = "members"
            continue
        if _line.lower().startswith("callers:"):
            _section = "callers"
            continue
        if _current is None or _section != "members":
            continue
        if re.match(r"^(?:SIP|PJSIP|IAX2|Local)/\S+", _line):
            _current["agents_logged_in"] += 1
            if "(not in use)" in _line.lower():
                _current["agents_available"] += 1
    return _queues


def _telephony_dir_size_bytes(path):
    """Directory size in bytes via du (bounded, arg list, no shell)."""
    try:
        _proc = subprocess.run(["du", "-sb", path], capture_output=True,
                               text=True, timeout=10)
        _out = (_proc.stdout or "").strip().split()
        if _out:
            return int(_out[0])
    except Exception:
        pass
    return None


def _telephony_db_status():
    """MySQL/MariaDB connections + replication, via the mysql CLI.

    Uses the local defaults file / login path only (no credentials
    in the agent, no password on any command line): when the CLI is
    absent or the login fails, returns None and the master reports
    the DB check as unknown instead of inventing numbers.
    """
    try:
        _proc = subprocess.run(
            ["mysql", "-N", "-B", "-e",
             "SHOW GLOBAL STATUS LIKE 'Threads_connected';"
             " SHOW GLOBAL VARIABLES LIKE 'max_connections';"],
            capture_output=True, text=True, timeout=5)
        if _proc.returncode != 0 or not (_proc.stdout or "").strip():
            return None
        _values = {}
        for _line in _proc.stdout.splitlines():
            _parts = _line.split()
            if len(_parts) >= 2:
                _values[_parts[0].lower()] = _parts[1]
        if "threads_connected" not in _values:
            return None
        _db = {"connections": int(_values["threads_connected"]),
               "max_connections": int(_values.get("max_connections") or 0),
               "replication": None, "replication_lag_sec": None}
        _slave = subprocess.run(
            ["mysql", "-N", "-B", "-e", "SHOW SLAVE STATUS;"],
            capture_output=True, text=True, timeout=5)
        if _slave.returncode == 0 and (_slave.stdout or "").strip():
            _cols = _slave.stdout.splitlines()[0].split("\t")
            _db["replication"] = True
            # Seconds_Behind_Master is column 32 in SHOW SLAVE STATUS;
            # when it is NULL the replica is not keeping up.
            try:
                _lag = _cols[32] if len(_cols) > 32 else None
                _db["replication_lag_sec"] = (
                    None if _lag in (None, "NULL", "") else int(_lag))
            except Exception:
                _db["replication_lag_sec"] = None
        return _db
    except Exception:
        return None


def _telephony_collect_fresh():
    """One telephony snapshot for the heartbeat, or None.

    None means "this node is not a PBX for us": no AMI credentials
    file, so nothing is collected and the heartbeat carries no
    telephony field. When credentials exist, one AMI login collects
    registrations, endpoints, channels and queues; the database,
    recordings size and SIP TLS certificate expiry are measured
    locally with the same bounded helpers the agent already has.
    Every sub-collection is best-effort: a failed part leaves its
    field as "unavailable" (None) instead of breaking the snapshot.
    """
    _user, _secret = _telephony_load_ami_creds()
    if not _user:
        return None
    _snapshot = {"ami_reachable": False, "ami_logged_in": False,
                 "error": "", "version": "", "trunks": [],
                 "endpoints": {"total": 0, "online": 0, "list": []},
                 "channels": {"active": 0, "active_calls": 0},
                 "queues": [], "db": None, "recordings": None,
                 "certs": None, "ts": int(time.time())}
    # A bare TCP connect proves reachability even before the login.
    try:
        _probe = socket.create_connection(("127.0.0.1", 5038), timeout=3)
        _probe.close()
        _snapshot["ami_reachable"] = True
    except Exception as _e:
        _snapshot["error"] = "Could not reach AMI on localhost: %s" % _e
        return _snapshot
    _version = _telephony_ami_command(_user, _secret,
                                      "core show version")
    if _version is None:
        _snapshot["error"] = "AMI reachable but login refused."
        return _snapshot
    _snapshot["ami_logged_in"] = True
    for _line in (_version or "").splitlines():
        if _line.strip():
            _snapshot["version"] = _line.strip()
            break
    _regs = _telephony_ami_command(_user, _secret,
                                   "pjsip show registrations")
    if _regs is not None:
        _snapshot["trunks"] = _telephony_parse_registrations(_regs)
        if not _snapshot["trunks"]:
            _legacy = _telephony_ami_command(_user, _secret,
                                             "sip show registry")
            if _legacy is not None:
                _snapshot["trunks"] = _telephony_parse_registrations(
                    _legacy)
    _eps = _telephony_ami_command(_user, _secret, "pjsip show endpoints")
    if _eps is not None:
        _snapshot["endpoints"] = _telephony_parse_endpoints(_eps)
    _chs = _telephony_ami_command(_user, _secret, "core show channels")
    if _chs is not None:
        _snapshot["channels"] = _telephony_parse_channels(_chs)
    _qs = _telephony_ami_command(_user, _secret, "queue show")
    if _qs is not None:
        _snapshot["queues"] = _telephony_parse_queues(_qs)
    _snapshot["db"] = _telephony_db_status()
    _total = 0
    _seen_any = False
    for _path in ("/var/spool/asterisk/monitor",
                  "/var/spool/asterisk/voicemail",
                  "/var/log/asterisk"):
        _size = _telephony_dir_size_bytes(_path)
        if _size is not None:
            _total += _size
            _seen_any = True
    if _seen_any:
        _snapshot["recordings"] = {"size_bytes": _total,
                                   "ts": int(time.time())}
    _certs = []
    try:
        _keys_dir = "/etc/asterisk/keys"
        if os.path.isdir(_keys_dir):
            for _name in sorted(os.listdir(_keys_dir)):
                if not _name.endswith(".pem"):
                    continue
                _info = _ssl_cert_info(os.path.join(_keys_dir, _name))
                if _info:
                    _certs.append({"name": _name,
                                   "days_left": _info.get("days_left")})
    except Exception:
        pass
    _snapshot["certs"] = _certs
    return _snapshot


# The telephony snapshot is collected at most once a minute and
# cached in between: a recordings "du" over gigabytes of files and
# five AMI commands on every 15-second heartbeat would be exactly
# the kind of per-heartbeat load the architecture rules forbid. The
# heartbeat still sends the cached snapshot each time, so the
# master always has fresh-enough data without paying per beat.
_TELEPHONY_CACHE_AT = 0
_TELEPHONY_CACHE = None


def _telephony_collect():
    """Cached wrapper around _telephony_collect_fresh (60 s TTL)."""
    global _TELEPHONY_CACHE_AT, _TELEPHONY_CACHE
    _now = time.time()
    if _TELEPHONY_CACHE is not None and \
            _now - _TELEPHONY_CACHE_AT < 60:
        return _TELEPHONY_CACHE
    _fresh = _telephony_collect_fresh()
    if _fresh is not None:
        _TELEPHONY_CACHE = _fresh
        _TELEPHONY_CACHE_AT = _now
    return _fresh



# --- Backup Manager Level 1 (Roadmap Phase 5 L1) -------------------------
# The Master sends the backup jobs for this node in the heartbeat
# response (``backup_jobs``) only when the job list changed. The agent
# caches the list in BACKUP_JOBS_PATH and checks each target at most
# once a minute (60 s TTL, same pattern as the Telephony Pack), so a
# node with jobs pays one bounded scan a minute and a node with no
# jobs pays nothing at all: _backup_collect() returns None without
# jobs, and the heartbeat carries no ``backups`` field.
#
# Observation modes:
# - newest_file: the newest file under the target (a file itself, or
#   a directory scanned to depth 3, at most 5000 entries) gives the
#   last good backup time; the total size of the files found is the
#   reported size. A missing target is an error, never a guess.
# - status_file: the last 200 lines of a status/log file are searched
#   for the success and failure markers. A failure marker after the
#   last success marker means the backup failed; a success marker
#   with no later failure means the backup is good as of the status
#   file's own modification time; neither marker means unknown.
# The Master decides RPO breach from the reported last-good time —
# the agent only reports what it observed.
BACKUP_JOBS_PATH = "/etc/server-doctor/backup_jobs.json"
_BACKUP_CACHE_AT = 0
_BACKUP_CACHE = None
_BACKUP_JOBS = []
_BACKUP_JOBS_VERSION = 0


def _backup_load_jobs():
    """Load the cached job list from disk (master-supplied)."""
    global _BACKUP_JOBS, _BACKUP_JOBS_VERSION
    try:
        with open(BACKUP_JOBS_PATH, "r") as _f:
            _data = json.load(_f)
        if isinstance(_data, dict) and isinstance(_data.get("jobs"), list):
            _BACKUP_JOBS = _data["jobs"]
            _BACKUP_JOBS_VERSION = int(_data.get("version") or 0)
    except Exception:
        _BACKUP_JOBS = []
        _BACKUP_JOBS_VERSION = 0


def _backup_apply_jobs(payload):
    """Replace the cached job list from a heartbeat response.

    The payload is written only when it differs from the cache, so a
    steady fleet costs no disk write per heartbeat. A job list with
    a root path or a '..' segment is refused whole: the Master is
    trusted, but a corrupted cache must never turn into a scan of
    the filesystem root.
    """
    global _BACKUP_JOBS, _BACKUP_JOBS_VERSION
    if not isinstance(payload, dict):
        return
    _jobs = payload.get("jobs")
    if not isinstance(_jobs, list):
        return
    _version = 0
    try:
        _version = int(payload.get("version") or 0)
    except Exception:
        _version = 0
    for _job in _jobs:
        if not isinstance(_job, dict):
            return
        _target = str(_job.get("target_path") or "")
        if not _target or ".." in _target.replace("\\", "/").split("/"):
            return
        if _target in ("/", "\\"):
            return
        if str(_job.get("observation_mode") or "") not in ("newest_file", "status_file"):
            return
    if _jobs == _BACKUP_JOBS and _version == _BACKUP_JOBS_VERSION:
        return
    _BACKUP_JOBS = _jobs
    _BACKUP_JOBS_VERSION = _version
    try:
        os.makedirs("/etc/server-doctor", exist_ok=True)
        _tmp = BACKUP_JOBS_PATH + ".tmp"
        with open(_tmp, "w") as _f:
            json.dump({"version": _version, "jobs": _jobs}, _f)
        os.replace(_tmp, BACKUP_JOBS_PATH)
    except Exception:
        pass


def _backup_newest(path):
    """(newest_mtime_epoch, total_size_bytes) under path, bounded.

    A file: its own mtime and size. A directory: a walk to depth 3
    with at most 5000 entries; symlinked directories are not
    followed, so a stray link cannot turn this into a full-disk
    walk. Returns (None, 0) when the path does not exist or holds
    no files.
    """
    try:
        if os.path.isfile(path):
            _st = os.stat(path)
            return _st.st_mtime, _st.st_size
        if not os.path.isdir(path):
            return None, 0
        _newest = None
        _total = 0
        _seen = 0
        for _root, _dirs, _files in os.walk(path, followlinks=False):
            _depth = _root[len(path):].count(os.sep)
            if _depth > 3:
                _dirs[:] = []
                continue
            for _name in _files:
                _seen += 1
                if _seen > 5000:
                    return _newest, _total
                try:
                    _st = os.stat(os.path.join(_root, _name))
                except Exception:
                    continue
                _total += _st.st_size
                if _newest is None or _st.st_mtime > _newest:
                    _newest = _st.st_mtime
        return _newest, _total
    except Exception:
        return None, 0


def _backup_status_file(job):
    """(last_good_epoch, size_bytes, status, error) from a status file.

    Reads at most the last 200 lines. The size reported is the
    target's size when the target exists, else the status file's own
    size — the Master only uses size for the anomaly rule, so the
    honest value is the backup data size when it can be measured.
    """
    _status_path = str(job.get("status_file_path") or "")
    _success = str(job.get("success_marker") or "")
    _failure = str(job.get("failure_marker") or "")
    try:
        _st = os.stat(_status_path)
        _size = _st.st_size
    except Exception:
        return None, 0, "error", "Status file not found: %s" % _status_path
    _lines = []
    try:
        with open(_status_path, "r", errors="replace") as _f:
            _all = _f.readlines()
        _lines = _all[-200:]
    except Exception as _e:
        return None, _size, "error", "Status file unreadable: %s" % _e
    _last_success = -1
    _last_failure = -1
    for _i, _line in enumerate(_lines):
        if _success and _success in _line:
            _last_success = _i
        if _failure and _failure in _line:
            _last_failure = _i
    _target = str(job.get("target_path") or "")
    _newest, _total = _backup_newest(_target) if _target else (None, 0)
    if _total:
        _size = _total
    if _last_failure > _last_success:
        return None, _size, "fail", "Failure marker found in the status file."
    if _last_success >= 0:
        return _st.st_mtime, _size, "ok", ""
    return None, _size, "unknown", "No success marker found in the status file."


def _backup_check_job(job):
    """Check one job. Returns the report dict for the heartbeat."""
    _job_id = job.get("job_id")
    _mode = str(job.get("observation_mode") or "newest_file")
    _target = str(job.get("target_path") or "")
    _rpo_hours = 24.0
    try:
        _rpo_hours = float(job.get("rpo_hours") or 24)
    except Exception:
        _rpo_hours = 24.0
    if _mode == "status_file":
        _good, _size, _status, _error = _backup_status_file(job)
    else:
        if not os.path.exists(_target):
            return {"job_id": _job_id, "last_good_at": None, "size_bytes": 0,
                    "status": "error", "error": "Target not found: %s" % _target}
        _good, _size = _backup_newest(_target)
        if _good is None:
            return {"job_id": _job_id, "last_good_at": None, "size_bytes": _size,
                    "status": "unknown", "error": "No backup files found under the target."}
        _age_hours = (time.time() - _good) / 3600.0
        _status = "ok" if _age_hours <= _rpo_hours else "stale"
        _error = ""
    return {"job_id": _job_id,
            "last_good_at": int(_good) if _good is not None else None,
            "size_bytes": int(_size), "status": _status, "error": _error}


def _backup_collect_fresh():
    """One backup report for the heartbeat, or None.

    None when no jobs are cached: a node with no backup jobs sends
    nothing extra at all. The report carries one entry per job.
    """
    if not _BACKUP_JOBS:
        return None
    _jobs = []
    for _job in _BACKUP_JOBS:
        try:
            _jobs.append(_backup_check_job(_job))
        except Exception:
            _jobs.append({"job_id": _job.get("job_id"), "last_good_at": None,
                          "size_bytes": 0, "status": "error",
                          "error": "Backup check failed."})
    return {"jobs": _jobs}


def _backup_collect():
    """Cached wrapper around _backup_collect_fresh (60 s TTL)."""
    global _BACKUP_CACHE_AT, _BACKUP_CACHE
    if not _BACKUP_JOBS:
        return None
    _now = time.time()
    if _BACKUP_CACHE is not None and _now - _BACKUP_CACHE_AT < 60:
        return _BACKUP_CACHE
    _fresh = _backup_collect_fresh()
    if _fresh is not None:
        _BACKUP_CACHE = _fresh
        _BACKUP_CACHE_AT = _now
    return _fresh


# Phase 7: OS patch scan (read-only, cached 6 h on disk) + install
# and runbook workers. The scan never installs anything; the install
# runs only on an approved, sealed master command, in a background
# thread so the heartbeat loop never stalls for it.
_PATCH_CACHE_PATH = "/etc/server-doctor/patch_cache.json"
_PATCH_CACHE_TTL = 21600
_PATCH_CACHE = None
_PATCH_CACHE_AT = 0


def _patch_reboot_required():
    return os.path.exists("/var/run/reboot-required")


def _patch_parse_dnf(text):
    names = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("Last metadata"):
            continue
        parts = line.split()
        if len(parts) < 2 or "." not in parts[0]:
            continue
        names.append(parts[0].rsplit(".", 1)[0])
    return names


def _patch_scan_fresh():
    """One read-only package-manager query. Returns the scan dict, or
    None when no supported package manager exists. Never installs."""
    import shutil
    mgr = None
    if shutil.which("apt-get"):
        mgr = "apt"
    elif shutil.which("dnf"):
        mgr = "dnf"
    elif shutil.which("yum"):
        mgr = "yum"
    if mgr is None:
        return None
    total, security, names = 0, 0, []
    try:
        if mgr == "apt":
            p = subprocess.run(["apt-get", "-s", "upgrade"],
                               capture_output=True, text=True, timeout=120)
            for line in (p.stdout or "").splitlines():
                line = line.strip()
                if not line.startswith("Inst "):
                    continue
                total += 1
                parts = line.split()
                if "security" in line.lower() and len(parts) > 1:
                    security += 1
                    names.append(parts[1])
        else:
            exe = "dnf" if mgr == "dnf" else "yum"
            p = subprocess.run([exe, "check-update"],
                               capture_output=True, text=True, timeout=120)
            # dnf/yum exit 100 when updates are available, 0 when none.
            all_names = _patch_parse_dnf(p.stdout)
            total = len(all_names)
            sp = subprocess.run([exe, "check-update", "--security"],
                                capture_output=True, text=True, timeout=120)
            sec_names = _patch_parse_dnf(sp.stdout)
            names = [n for n in sec_names if n in all_names]
            security = len(names)
    except Exception:
        return None
    return {"os_type": "Linux", "manager": mgr, "total_pending": total,
            "security_pending": security, "pending_names": names[:50],
            "scanned_at": datetime.now().strftime("%Y-%m-%dT%H:%M:%S"),
            "reboot_required": _patch_reboot_required()}


def _patch_collect():
    """Cached wrapper around _patch_scan_fresh (6 h TTL, disk cache
    so a restart does not force an immediate re-scan)."""
    global _PATCH_CACHE, _PATCH_CACHE_AT
    _now = time.time()
    if _PATCH_CACHE is not None and _now - _PATCH_CACHE_AT < _PATCH_CACHE_TTL:
        return _PATCH_CACHE
    try:
        if os.path.isfile(_PATCH_CACHE_PATH):
            with open(_PATCH_CACHE_PATH) as _f:
                _disk = json.load(_f)
            try:
                _age = (datetime.now() - datetime.strptime(
                    str(_disk.get("scanned_at") or ""), "%Y-%m-%dT%H:%M:%S")
                ).total_seconds()
            except Exception:
                _age = _PATCH_CACHE_TTL + 1
            if _age < _PATCH_CACHE_TTL:
                _PATCH_CACHE = _disk
                _PATCH_CACHE_AT = _now
                return _disk
    except Exception:
        pass
    _fresh = _patch_scan_fresh()
    if _fresh is None:
        return _PATCH_CACHE
    _PATCH_CACHE = _fresh
    _PATCH_CACHE_AT = _now
    try:
        with open(_PATCH_CACHE_PATH, "w") as _f:
            json.dump(_fresh, _f)
        os.chmod(_PATCH_CACHE_PATH, 0o600)
    except Exception:
        pass
    return _fresh


def _patch_install_worker(cmd_id, payload):
    """Background patch install. Posts its own result; the master
    treats a FAILED:/DENIED: result as a failed rollout step."""
    global _PATCH_CACHE, _PATCH_CACHE_AT
    mode = payload.get("mode") or "security"
    packages = [str(p) for p in (payload.get("packages") or [])][:100]
    result_out = ""
    try:
        import shutil
        if shutil.which("apt-get"):
            if mode == "security" and not packages:
                result_out = ("DENIED: No security update list from the "
                              "last scan. Run a patch scan first.")
            else:
                if mode == "security":
                    _cmd = ["apt-get", "install", "-y"] + packages
                else:
                    _cmd = ["apt-get", "upgrade", "-y"]
                _r = subprocess.run(_cmd, capture_output=True, text=True,
                                    timeout=1800)
                if _r.returncode == 0:
                    result_out = ("OK: Patch install finished (mode %s). "
                                  "REBOOT_REQUIRED: %s"
                                  % (mode, "yes" if _patch_reboot_required()
                                     else "no"))
                else:
                    result_out = ("FAILED: Patch install failed: %s"
                                  % ((_r.stderr or _r.stdout or "").strip()
                                     [-500:]))
        elif shutil.which("dnf") or shutil.which("yum"):
            _exe = "dnf" if shutil.which("dnf") else "yum"
            _args = [_exe, "update", "-y"]
            if mode == "security":
                _args.append("--security")
            _r = subprocess.run(_args, capture_output=True, text=True,
                                timeout=1800)
            if _r.returncode == 0:
                result_out = ("OK: Patch install finished (mode %s). "
                              "REBOOT_REQUIRED: %s"
                              % (mode, "yes" if _patch_reboot_required()
                                 else "no"))
            else:
                result_out = ("FAILED: Patch install failed: %s"
                              % ((_r.stderr or _r.stdout or "").strip()
                                 [-500:]))
        else:
            result_out = ("FAILED: No supported package manager found on "
                          "this node.")
    except Exception as _e:
        result_out = "FAILED: Patch install failed: %s" % _e
    # Re-scan now, so the next heartbeat reports the true post-install
    # state instead of the stale pre-install cache.
    try:
        _fresh = _patch_scan_fresh()
        if _fresh is not None:
            _PATCH_CACHE = _fresh
            _PATCH_CACHE_AT = time.time()
            with open(_PATCH_CACHE_PATH, "w") as _f:
                json.dump(_fresh, _f)
            os.chmod(_PATCH_CACHE_PATH, 0o600)
    except Exception:
        pass
    try:
        _http_post(MASTER_RESULT_URL, {"cmd_id": cmd_id, "node_id": NODE_ID,
                                       "result": result_out,
                                       "agent_token": AGENT_TOKEN,
                                       "agent_secret": AGENT_SECRET},
                   timeout=10)
    except Exception:
        pass


def _runbook_run_worker(cmd_id, payload):
    """Background library-script run. The body is written to a 0600
    temp file and executed as `bash <file>` (no shell string, no
    master-supplied command line). The temp file is deleted after."""
    body = payload.get("body") or ""
    result_out = ""
    _tmp = "/tmp/sd-runbook-%s.sh" % cmd_id
    try:
        with open(_tmp, "w") as _f:
            _f.write(body)
        os.chmod(_tmp, 0o600)
        _r = subprocess.run(["bash", _tmp], capture_output=True, text=True,
                            timeout=300)
        _out = ((_r.stdout or "") + (_r.stderr or ""))[:50000]
        if _out.strip():
            result_out = ("OK: " if _r.returncode == 0 else "FAILED: ") + _out
        else:
            result_out = ("OK: Script finished with no output."
                          if _r.returncode == 0 else
                          "FAILED: Script failed with no output.")
    except Exception as _e:
        result_out = "FAILED: Script run failed: %s" % _e
    finally:
        try:
            os.remove(_tmp)
        except Exception:
            pass
    try:
        _http_post(MASTER_RESULT_URL, {"cmd_id": cmd_id, "node_id": NODE_ID,
                                       "result": result_out,
                                       "agent_token": AGENT_TOKEN,
                                       "agent_secret": AGENT_SECRET},
                   timeout=10)
    except Exception:
        pass


def _telephony_active_calls():
    """Active call count from AMI right now, or None if unknowable."""
    _user, _secret = _telephony_load_ami_creds()
    if not _user:
        return None
    _chs = _telephony_ami_command(_user, _secret, "core show channels")
    if _chs is None:
        return None
    return _telephony_parse_channels(_chs).get("active_calls", 0)


def _telephony_restart_worker(cmd_id, service, timeout_sec):
    """Call-aware restart, in a background thread.

    The heartbeat loop must never block for up to the call-aware
    timeout, so the wait runs here and posts the command result
    itself when it finishes. Rules (same as the master ladder):
    - active calls present: poll every 10 s until they finish;
    - timeout expires with calls still active: ABORT, no restart,
      result "FAILED: restart aborted ..." (the FAILED: prefix is
      what marks the command FAILED on the master);
    - AMI unknowable while the service is running: ABORT — a restart
      without proof of zero calls could drop live calls;
    - service not running: restart at once (a crashed service has
      no live calls to protect).
    """
    _result = ""
    try:
        _waited = 0
        while True:
            try:
                _state = subprocess.run(
                    ["systemctl", "is-active", service],
                    capture_output=True, text=True, timeout=5).stdout.strip()
            except Exception:
                _state = "unknown"
            if _state in ("inactive", "failed", "deactivating"):
                break  # service already down: nothing to protect
            _calls = _telephony_active_calls()
            if _calls is None:
                _result = ("FAILED: restart aborted — active call count "
                           "could not be read from AMI while %s is "
                           "running, so a restart cannot be proven safe."
                           % service)
                break
            if _calls <= 0:
                break
            if _waited >= timeout_sec:
                _result = ("FAILED: restart aborted — %d active call(s) "
                           "still present after %d s; no restart was "
                           "performed." % (_calls, timeout_sec))
                break
            time.sleep(min(10, max(1, timeout_sec - _waited)))
            _waited += 10
        if not _result:
            _proc = subprocess.run(["sudo", "systemctl", "restart", service],
                                   capture_output=True, text=True, timeout=25)
            time.sleep(1)
            try:
                _actual = subprocess.run(
                    ["systemctl", "is-active", service],
                    capture_output=True, text=True, timeout=5).stdout.strip()
            except Exception:
                _actual = "unknown"
            if _actual == "active":
                _result = ("OK: %s restarted after the call-aware wait "
                           "(no active calls at restart time)." % service)
            else:
                _err = ((_proc.stderr or _proc.stdout) or "").strip()
                _result = ("FAILED: %s is '%s' after restart. %s"
                           % (service, _actual, _err[-300:]))
    except Exception as _e:
        _result = "FAILED: call-aware restart failed: %s" % _e
    try:
        _http_post(MASTER_RESULT_URL,
                   {"cmd_id": cmd_id, "node_id": NODE_ID,
                    "result": _result, "agent_token": AGENT_TOKEN,
                    "agent_secret": AGENT_SECRET}, timeout=10)
    except Exception:
        pass


def _crash_logs(svc):
    """Last journal lines for a service, without a shell (Roadmap
    Phase 1, 1d). The old code built a shell string
    (``f"sudo journalctl -u {svc} ..."`` with ``shell=True``), so a
    hostile service name such as ``nginx; rm -rf /`` or
    ``$(touch /tmp/pwn)`` would have executed. The argument list
    below passes the name as one argv element, and an invalid name
    never reaches the command at all.
    """
    if not _valid_service_name(svc):
        return "Logs unavailable: invalid service name."
    try:
        return subprocess.run(
            ["sudo", "journalctl", "-u", svc, "-n", "10",
             "--no-pager", "-q"],
            capture_output=True, text=True, timeout=2).stdout
    except Exception:
        return "Logs unavailable."


def _rule_is_halted(rule, now):
    """True while a master-issued halt is still in force. The halt
    carries its own expiry (``halted_until``), so the agent resumes
    on its own when the halt ends — no new rule version and no master
    round-trip are needed for the resume.
    """
    try:
        return bool(rule.get("halted")) and float(
            rule.get("halted_until") or 0) > now
    except Exception:
        return False


def _rule_wants_heal(rule, now):
    """Effective auto-heal for one tick: auto-start on, desired state
    keep_running, not inside a maintenance window, not halted. The
    desired state is the manual-stop intent (Roadmap Phase 1, 1c): a
    service an admin stopped has desired_state
    ``intentionally_stopped`` and is never restarted here, whatever
    ``auto_start`` says.
    """
    if not rule.get("auto_start"):
        return False
    if rule.get("desired_state", "keep_running") != "keep_running":
        return False
    try:
        if float(rule.get("maintenance_until") or 0) > now:
            return False
    except Exception:
        pass
    if _rule_is_halted(rule, now):
        return False
    return True


def watchdog_evaluate(svc, rule, state, now):
    """One watchdog tick, as a pure decision (Roadmap Phase 1).

    Returns ``(action, detail)``; the caller executes the action
    (restart, alert posts) and owns all side effects, so this
    function is unit-testable without systemctl, the network or a
    clock. Actions:

    - ``"none"`` — nothing to do this tick (running and stable,
      stopped on purpose, in maintenance, halted, or out of budget
      with the halt already reported).
    - ``"restart"`` — service is down, healing is wanted, budget
      remains: restart it (the caller decrements ``retries``).
    - ``"halt"`` — service is down, budget exhausted, halt not yet
      reported: halt auto-heal and alert once.
    - ``"recover"`` — service is up again after a crash: report the
      recovery and start the stable clock (the caller records
      ``stable_since``).
    - ``"reset_budget"`` — service has been up for STABLE_PERIOD_SEC
      since its recovery: fresh retry budget (the caller restores
      ``retries`` to ``max_retries`` and clears the halt flag).
    - ``"wait_backoff"`` — service is down, healing is wanted and
      budget remains, but the backoff wait for the next attempt
      has not elapsed yet (detail: seconds remaining). The
      caller logs the scheduled attempt once and does nothing.

    The retry budget therefore resets only after a real stable
    period — not on the first sight of "running" (a flapping service
    that stays up for seconds does not earn a fresh budget), and not
    never: a service that stays up for five minutes after a crash is
    genuinely fixed and heals at full budget on its next failure.

    Backoff-aware auto-heal (2026-11-18): the first restart of a
    failure episode is immediate; after attempt N the next attempt
    waits ``backoff[N-1]`` seconds from the rule's stored schedule
    (30/60/120/300 by default). While the wait has not elapsed the
    tick returns ``"wait_backoff"`` instead of restarting, so a
    slow starter is restarted at ~30/60/120/300 s spacing instead
    of on every 10 s tick and cannot burn its whole retry budget
    while it is still coming up.
    """
    if state == "active":
        if rule.get("is_recovering"):
            stable_since = rule.get("stable_since") or 0
            if stable_since:
                try:
                    if (now - float(stable_since)) >= STABLE_PERIOD_SEC:
                        return ("reset_budget", "")
                except Exception:
                    pass
                return ("none", "")
            return ("recover", "")
        return ("none", "")
    if not _rule_wants_heal(rule, now):
        return ("none", "")
    if int(rule.get("retries", 0)) <= 0:
        if rule.get("halted_sent"):
            return ("none", "")
        return ("halt", "")
    # Backoff wait: one cheap timestamp compare per tick. A
    # missing or corrupt next_retry_at means "no wait" — the
    # evaluator never fails on stored state.
    try:
        _next = float(rule.get("next_retry_at") or 0)
    except Exception:
        _next = 0
    if _next > now:
        return ("wait_backoff", int(_next - now))
    return ("restart", "")


def _apply_rules_sync(sync):
    """Apply a heartbeat ``rules_sync`` payload as a full replacement
    of the cached rules (Roadmap Phase 1, 1a). The master is the only
    authority: a service missing from the snapshot is dropped from
    the cache (that is how a deleted rule stops being enforced), and
    the agent's version becomes the master's version. Per-service
    runtime state (remaining retries, recovery clock, halt flag) is
    preserved across a resync when the rule is unchanged, so a
    re-delivered snapshot — or a version bump caused by ANOTHER
    service's rule changing — cannot silently refund a spent budget
    or clear a halt; only a rule whose own healing-relevant content
    changed (auto-heal, retry limit, desired state, maintenance
    window) starts at full budget.
    """
    global RULES_VERSION
    try:
        ver = int(sync.get("version") or 0)
        rows = sync.get("rules") or []
        if not isinstance(rows, list):
            return
        new_rules = {}
        for r in rows:
            if not isinstance(r, dict):
                continue
            svc = r.get("service_name")
            if not _valid_service_name(svc):
                continue
            try:
                max_r = int(r.get("retry_limit") or 3)
            except Exception:
                max_r = 3
            try:
                row_ver = int(r.get("version") or ver)
            except Exception:
                row_ver = ver
            old = WATCHDOG_RULES.get(svc, {})
            old_ver = 0
            try:
                old_ver = int(old.get("version") or 0)
            except Exception:
                old_ver = 0
            # Refund only when THIS service's rule actually changed.
            # The version is per-node, so an unrelated service's rule
            # change bumps every row's version; refunding on the
            # version alone would silently re-arm every halted service
            # on the node (a halted service would restart three more
            # times just because an admin edited another service).
            _new_auto = bool(r.get("auto_heal_on"))
            _new_desired = r.get("desired_state") or "keep_running"
            try:
                _new_maint = int(r.get("maintenance_until") or 0)
            except Exception:
                _new_maint = 0
            try:
                _old_max = int(old.get("max_retries", max_r))
            except Exception:
                _old_max = max_r
            _changed = (
                not old
                or _new_auto != bool(old.get("auto_start"))
                or max_r != _old_max
                or _new_desired != (old.get("desired_state")
                                    or "keep_running")
                or _new_maint != (old.get("maintenance_until") or 0)
            )
            # Backoff schedule (2026-11-18): parsed from the stored
            # backoff_json on every sync, so a schedule edit
            # reaches the agent on the next heartbeat. A
            # schedule-only change is deliberately NOT part of
            # _changed above: it updates the schedule without
            # refunding the budget or clearing a pending wait.
            _backoff_json = r.get("backoff_json") or "[30,60,120,300]"
            _backoff = _parse_backoff_schedule(_backoff_json)
            if old and (row_ver <= old_ver or not _changed):
                retries = int(old.get("retries", max_r))
                if retries > max_r:
                    retries = max_r
                is_rec = bool(old.get("is_recovering"))
                halted_sent = bool(old.get("halted_sent"))
                stable_since = old.get("stable_since") or 0
                try:
                    backoff_attempt = int(old.get("backoff_attempt") or 0)
                except Exception:
                    backoff_attempt = 0
                try:
                    next_retry_at = float(old.get("next_retry_at") or 0)
                except Exception:
                    next_retry_at = 0
                backoff_logged_at = old.get("backoff_logged_at") or 0
            else:
                retries = max_r
                is_rec = False
                halted_sent = False
                stable_since = 0
                backoff_attempt = 0
                next_retry_at = 0
                backoff_logged_at = 0
            new_rules[svc] = {
                "auto_start": _new_auto,
                "max_retries": max_r,
                "retries": retries,
                "cpu_alert_threshold": 0,
                "maintenance_until": _new_maint,
                "alert_channel": r.get("alert_channel") or "TELEGRAM",
                "custom_message": r.get("custom_message") or "",
                "desired_state": _new_desired,
                "halted": bool(r.get("halted")),
                "halted_until": r.get("halted_until") or 0,
                "is_recovering": is_rec,
                "halted_sent": halted_sent,
                "last_cpu_alert": old.get("last_cpu_alert", 0),
                "stable_since": stable_since,
                "backoff_json": _backoff_json,
                "backoff": _backoff,
                "backoff_attempt": backoff_attempt,
                "next_retry_at": next_retry_at,
                "backoff_logged_at": backoff_logged_at,
                "version": row_ver,
            }
            if svc not in WATCHLIST:
                WATCHLIST.append(svc)
        WATCHDOG_RULES.clear()
        WATCHDOG_RULES.update(new_rules)
        RULES_VERSION = ver
        _save_rules()
    except Exception as _e:
        _log_error(f"rules sync failed: {_e}")
WATCHLIST = ["ssh", "mysql", "nginx", "apache2", "php-fpm", "docker", "redis", "postgresql"]
_PROC_CACHE = {}
def _get_boot_time():
    if _HAS_PSUTIL:
        return psutil.boot_time()
    try:
        with open("/proc/uptime") as _uf:
            return time.time() - float(_uf.read().split()[0])
    except Exception:
        return time.time()
STATIC_BOOT_TIME = _get_boot_time()
_LAST_CRIT_PUSH = 0
_FAST_POLL_UNTIL = 0
_PENDING_PUSH_CMDS = []
_iter_start = 0

def get_os_version():
    try:
        with open("/etc/os-release") as _f:
            for _line in _f:
                if _line.startswith("PRETTY_NAME="): return _line.split("=", 1)[1].strip().strip('"')
    except: pass
    try: return platform.platform()
    except: pass
    return "unknown"

def get_cpu_by_pid(svc_name, pid):
    if pid <= 0: return 0.0
    try:
        if svc_name not in _PROC_CACHE or _PROC_CACHE[svc_name].pid != pid:
            _PROC_CACHE[svc_name] = psutil.Process(pid)
            _PROC_CACHE[svc_name].cpu_percent(interval=None)
            return 0.0
        return round(_PROC_CACHE[svc_name].cpu_percent(interval=None), 1)
    except: pass
    return 0.0

def get_systemctl_info(svcs):
    if not svcs: return {}
    # Roadmap Phase 1 (1d): never hand an unvalidated name to
    # systemctl. The argument list below already avoids any shell, so
    # a hostile name could only ever be one (failing) argv element —
    # but skipping it here keeps a poisoned rule from even producing
    # a bogus unit lookup.
    svcs = [s for s in svcs if _valid_service_name(s)]
    if not svcs: return {}
    cmd = ["systemctl", "show", "-p", "Id,Description,LoadState,ActiveState,UnitFileState,MainPID"] + [f"{s}.service" for s in svcs]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout
        res = {}; curr = {}
        for line in out.splitlines():
            line = line.strip()
            if not line:
                if curr.get("Id"): res[curr["Id"].replace(".service", "")] = curr
                curr = {}
            elif "=" in line:
                k, v = line.split("=", 1)
                curr[k] = v
        if curr.get("Id"): res[curr["Id"].replace(".service", "")] = curr
        return res
    except: return {}

# --- Backup Manager Level 2 (Roadmap Phase 5 L2) -------------------------
# Orchestration: the Master-owned policy (engine, repo, schedule,
# retention, throttle, restore-test cadence, restore size cap) rides
# the L1 job list down the heartbeat. The agent wraps a proven
# engine — restic, borg, or a stdlib-only native fallback when
# neither binary exists on the node — and reports run results,
# restore-test results and restore outcomes in the heartbeat.
#
# Safety rules, all enforced here (never trust the Master payload
# alone, and never trust a caller to have checked):
# - Nothing runs without a policy that names a repository.
# - One backup run at a time per agent, in a background thread:
#   the heartbeat loop never blocks on a backup.
# - Low priority: nice -n 10 + ionice -c3 when available.
# - The repository password is generated here, stored in a 0600
#   file on the node, and NEVER sent to the Master.
# - A restore test restores the canary file into a fresh temp dir
#   only, hashes it, compares with the hash recorded at backup
#   time, and deletes the temp dir in a finally. It never writes
#   over live data.
# - A wizard restore is refused before a byte is written when the
#   destination is the filesystem root, a system directory, or the
#   job's live source, or when the snapshot is larger than the
#   policy's max_restore_bytes.
# - Borg append-only is the only engine-enforced immutability
#   here: restic 0.16.4 has no append-only option for local repos
#   (verified against `restic init --help`), so a restic policy
#   that asks for append-only records enforced=False with the
#   reason — the request is the intent, the recorded flag is the
#   truth.
BACKUP_L2_STATE_PATH = "/etc/server-doctor/backup_l2_state.json"
BACKUP_L2_REPO_PASS_PATH = "/etc/server-doctor/backup_repo.pass"
_BACKUP_L2_LOCK = threading.Lock()
_BACKUP_L2_RUNNING = False
_BACKUP_L2_OUTBOX = []
_BACKUP_L2_SENT = []
_BACKUP_L2_LAST_DUE_CHECK = 0
_BACKUP_L2_STATE = {}


def _backup_l2_load_state():
    """Load the persisted per-job L2 state (last run / test times,
    canary hashes, pending reports) from disk."""
    global _BACKUP_L2_STATE, _BACKUP_L2_OUTBOX
    try:
        with open(BACKUP_L2_STATE_PATH, "r") as _f:
            _data = json.load(_f)
        if isinstance(_data, dict):
            _BACKUP_L2_STATE = _data.get("jobs", {}) or {}
            _pending = _data.get("outbox", []) or []
            if isinstance(_pending, list):
                _BACKUP_L2_OUTBOX = _pending
    except Exception:
        _BACKUP_L2_STATE = {}
        _BACKUP_L2_OUTBOX = []


def _backup_l2_save_state():
    try:
        os.makedirs("/etc/server-doctor", exist_ok=True)
        _tmp = BACKUP_L2_STATE_PATH + ".tmp"
        with open(_tmp, "w") as _f:
            json.dump({"jobs": _BACKUP_L2_STATE,
                       "outbox": _BACKUP_L2_OUTBOX}, _f)
        os.replace(_tmp, BACKUP_L2_STATE_PATH)
    except Exception:
        pass


def _backup_l2_detect_engines():
    """Which backup engines exist on this node, right now."""
    import shutil
    return {"restic": bool(shutil.which("restic")),
            "borg": bool(shutil.which("borg"))}


def _backup_l2_resolve_engine(requested, engines=None):
    """The engine that will actually run for a policy request.
    'auto' prefers restic, then borg, then native. A requested
    engine that is not installed resolves to None — the caller
    records a failed run with the reason, never a silent
    downgrade to another engine."""
    _engines = engines if engines is not None else _backup_l2_detect_engines()
    _req = str(requested or "auto").lower()
    if _req == "auto":
        if _engines.get("restic"):
            return "restic"
        if _engines.get("borg"):
            return "borg"
        return "native"
    if _req == "native":
        return "native"
    if _req in ("restic", "borg"):
        return _req if _engines.get(_req) else None
    return None


def _backup_l2_repo_password():
    """The repository password file (0600, node-local). Created once
    with a random password; never sent anywhere. A repo whose
    password file cannot be read reports a failed run, never a
    silent skip."""
    try:
        if os.path.exists(BACKUP_L2_REPO_PASS_PATH):
            with open(BACKUP_L2_REPO_PASS_PATH, "r") as _f:
                _pw = _f.read().strip()
            if _pw:
                return BACKUP_L2_REPO_PASS_PATH
        os.makedirs("/etc/server-doctor", exist_ok=True)
        _pw = secrets.token_urlsafe(32)
        _tmp = BACKUP_L2_REPO_PASS_PATH + ".tmp"
        with open(_tmp, "w") as _f:
            _f.write(_pw)
        os.chmod(_tmp, 0o600)
        os.replace(_tmp, BACKUP_L2_REPO_PASS_PATH)
        return BACKUP_L2_REPO_PASS_PATH
    except Exception:
        return None


def _backup_l2_run_engine(argv, timeout, env_extra=None, cwd=None):
    """Run an engine command at low priority (nice + ionice when
    available). Returns (returncode, stdout, stderr); a timeout
    kills the process group and returns (-1, '', 'timed out')."""
    _prefix = []
    try:
        import shutil as _sh
        if _sh.which("nice"):
            _prefix += ["nice", "-n", "10"]
        if _sh.which("ionice"):
            _prefix += ["ionice", "-c", "3"]
    except Exception:
        pass
    _env = dict(os.environ)
    if env_extra:
        _env.update(env_extra)
    try:
        _proc = subprocess.run(_prefix + list(argv), capture_output=True,
                               text=True, timeout=timeout, env=_env, cwd=cwd)
        return _proc.returncode, _proc.stdout or "", _proc.stderr or ""
    except subprocess.TimeoutExpired:
        return -1, "", "Engine timed out after %d seconds." % timeout
    except Exception as _e:
        return -1, "", "Engine could not start: %s" % _e


def _backup_l2_in_window(policy, now=None):
    """True when `now` is inside the policy's off-peak window.
    An empty window means no restriction; a window that wraps
    midnight (22:00-04:00) is handled."""
    _start = str((policy or {}).get("window_start") or "")
    _end = str((policy or {}).get("window_end") or "")
    if not _start or not _end:
        return True
    try:
        _sh, _sm = int(_start.split(":")[0]), int(_start.split(":")[1])
        _eh, _em = int(_end.split(":")[0]), int(_end.split(":")[1])
    except Exception:
        return True
    _now = now or datetime.now()
    _mins = _now.hour * 60 + _now.minute
    _s, _e = _sh * 60 + _sm, _eh * 60 + _em
    if _s <= _e:
        return _s <= _mins < _e
    return _mins >= _s or _mins < _e


def _backup_l2_is_due(state, policy, now=None):
    """True when a backup run is due: the last run is older than
    schedule_hours (or there never was one) AND inside the window."""
    _now = now or datetime.now()
    try:
        _hours = float((policy or {}).get("schedule_hours") or 24)
    except Exception:
        _hours = 24.0
    _last = (state or {}).get("last_run_at")
    if _last:
        try:
            _age = (_now - datetime.fromtimestamp(float(_last))).total_seconds() / 3600.0
            if _age < _hours:
                return False
        except Exception:
            pass
    return _backup_l2_in_window(policy, now=_now)


def _backup_l2_pick_canary(job, policy):
    """(rel_path, sha256, size_bytes) of the canary file for a job.
    The policy may name one; otherwise the smallest regular file
    of at most 1 MiB found in a bounded scan of the source. The
    scan is the same bounded walk as the L1 collector (depth 3,
    5000 entries, no followed symlinks). Returns (None, '', 0)
    when no suitable file exists."""
    _target = str(job.get("target_path") or "")
    _named = str((policy or {}).get("canary_rel_path") or "").strip()
    if _named:
        _path = os.path.join(_target, _named)
        try:
            if os.path.isfile(_path) and os.path.getsize(_path) <= 1048576:
                _h = hashlib.sha256()
                with open(_path, "rb") as _f:
                    for _chunk in iter(lambda: _f.read(65536), b""):
                        _h.update(_chunk)
                return _named.replace("\\", "/"), _h.hexdigest(), os.path.getsize(_path)
        except Exception:
            return None, "", 0
        return None, "", 0
    _best = None
    try:
        if os.path.isfile(_target):
            if os.path.getsize(_target) <= 1048576:
                _best = (_target, os.path.getsize(_target))
        elif os.path.isdir(_target):
            _seen = 0
            for _root, _dirs, _files in os.walk(_target, followlinks=False):
                _depth = _root[len(_target):].count(os.sep)
                if _depth > 3:
                    _dirs[:] = []
                    continue
                for _name in _files:
                    _seen += 1
                    if _seen > 5000:
                        break
                    _p = os.path.join(_root, _name)
                    try:
                        _sz = os.path.getsize(_p)
                    except Exception:
                        continue
                    if 0 < _sz <= 1048576 and (_best is None or _sz < _best[1]):
                        _best = (_p, _sz)
                if _seen > 5000:
                    break
    except Exception:
        return None, "", 0
    if not _best:
        return None, "", 0
    try:
        _h = hashlib.sha256()
        with open(_best[0], "rb") as _f:
            for _chunk in iter(lambda: _f.read(65536), b""):
                _h.update(_chunk)
        return os.path.relpath(_best[0], _target).replace("\\", "/"), _h.hexdigest(), _best[1]
    except Exception:
        return None, "", 0


def _backup_l2_restic_env(policy):
    _pw = _backup_l2_repo_password()
    if not _pw:
        return None
    return {"RESTIC_PASSWORD_FILE": _pw}


def _backup_l2_restic_cmd(policy, args, timeout):
    _env = _backup_l2_restic_env(policy)
    if _env is None:
        return -1, "", "Repository password file unreadable."
    _repo = str(policy.get("repo_path") or "")
    return _backup_l2_run_engine(
        ["restic", "-r", _repo] + list(args), timeout, env_extra=_env)


def _backup_l2_borg_env(policy):
    _pw = _backup_l2_repo_password()
    if not _pw:
        return None
    # Borg 1.2 has no BORG_PASSPHRASE_FILE (that arrived in borg
    # 1.4) and no --repo global option: the repository is
    # BORG_REPO, and the passphrase comes from BORG_PASSCOMMAND,
    # which prints the node-local 0600 password file. The secret
    # itself never appears in the environment or on a command line,
    # and the same mechanism serves both init (new passphrase) and
    # unlock (existing passphrase) in borg 1.2.
    return {"BORG_PASSCOMMAND": "cat %s" % _pw,
            "BORG_RELOCATED_REPO_ACCESS_IS_OK": "yes",
            "BORG_REPO": str(policy.get("repo_path") or "")}


def _backup_l2_borg_cmd(policy, args, timeout, cwd=None):
    _env = _backup_l2_borg_env(policy)
    if _env is None:
        return -1, "", "Repository password file unreadable."
    return _backup_l2_run_engine(
        ["borg"] + list(args), timeout, env_extra=_env, cwd=cwd)


def _backup_l2_native_manifest(repo_path):
    _path = os.path.join(str(repo_path), "manifest.json")
    try:
        with open(_path, "r") as _f:
            _data = json.load(_f)
        return _data if isinstance(_data, dict) else {}
    except Exception:
        return {}


def _backup_l2_native_write_manifest(repo_path, manifest):
    try:
        os.makedirs(str(repo_path), exist_ok=True)
        _tmp = os.path.join(str(repo_path), "manifest.json.tmp")
        with open(_tmp, "w") as _f:
            json.dump(manifest, _f)
        os.replace(_tmp, os.path.join(str(repo_path), "manifest.json"))
        return True
    except Exception:
        return False


def _backup_l2_ensure_repo(job, policy, engine):
    """Create the repository when it does not exist yet. Returns
    (ok, append_only_enforced, note, error)."""
    _repo = str(policy.get("repo_path") or "")
    _append = bool(policy.get("append_only"))
    if engine == "restic":
        _rc, _out, _err = _backup_l2_restic_cmd(policy, ["snapshots", "--json"], 60)
        if _rc == 0:
            return True, False, "Repository already initialised.", ""
        _rc, _out, _err = _backup_l2_restic_cmd(policy, ["init"], 120)
        if _rc != 0:
            return False, False, "", "Repository could not be initialised: %s" % (_err.strip() or _out.strip() or "unknown error")
        if _append:
            return True, False, "", ""
        return True, False, "Repository initialised.", ""
    if engine == "borg":
        _rc, _out, _err = _backup_l2_borg_cmd(policy, ["info", "--json"], 60)
        if _rc == 0:
            return True, _append, "Repository already initialised.", ""
        _args = ["init", "--encryption", "repokey"]
        if _append:
            _args.append("--append-only")
        _rc, _out, _err = _backup_l2_borg_cmd(policy, _args, 120)
        if _rc != 0:
            return False, False, "", "Repository could not be initialised: %s" % (_err.strip() or _out.strip() or "unknown error")
        return True, _append, "Repository initialised.", ""
    # Native: a plain directory + manifest. No encryption, no dedup,
    # no immutability — the run report says so.
    try:
        os.makedirs(_repo, exist_ok=True)
        _manifest = _backup_l2_native_manifest(_repo)
        if "snapshots" not in _manifest:
            _manifest = {"snapshots": {}}
            _backup_l2_native_write_manifest(_repo, _manifest)
        return True, False, "Native repository directory ready.", ""
    except Exception as _e:
        return False, False, "", "Native repository could not be created: %s" % _e


def _backup_l2_restic_backup(job, policy):
    """One restic backup run. Returns the run report dict."""
    _started = time.time()
    _target = str(job.get("target_path") or "")
    _report = {"job_id": job.get("job_id"), "engine": "restic",
               "engine_requested": str(policy.get("engine") or "auto"),
               "started_at": _started, "status": "fail",
               "report_id": str(uuid.uuid4())}
    _ok, _enforced, _note, _err = _backup_l2_ensure_repo(job, policy, "restic")
    _report["append_only_enforced"] = _enforced
    _append_note = ""
    if bool(policy.get("append_only")) and not _enforced:
        _append_note = ("Append-only requested but not enforced: local restic "
                        "repositories cannot enforce append-only in restic 0.16.4.")
    _report["append_only_note"] = _append_note
    if not _ok:
        _report.update({"finished_at": time.time(), "error": _err,
                        "duration_seconds": round(time.time() - _started, 1)})
        return _report
    _max_backup = 0
    try:
        _max_backup = int(policy.get("max_backup_bytes") or 0)
    except Exception:
        _max_backup = 0
    if _max_backup:
        _newest, _total = _backup_newest(_target)
        if _total > _max_backup:
            _report.update({"finished_at": time.time(),
                            "error": "Source size %d bytes exceeds the policy limit of %d bytes." % (_total, _max_backup),
                            "duration_seconds": round(time.time() - _started, 1)})
            return _report
    _canary_rel, _canary_hash, _canary_size = _backup_l2_pick_canary(job, policy)
    _args = ["backup", _target, "--tag", "server-doctor",
             "--tag", "job-%s" % job.get("job_id"), "--json"]
    try:
        _up = int(policy.get("upload_kbps") or 0)
    except Exception:
        _up = 0
    try:
        _down = int(policy.get("download_kbps") or 0)
    except Exception:
        _down = 0
    if _up:
        _args += ["--limit-upload", str(_up)]
    if _down:
        _args += ["--limit-download", str(_down)]
    _rc, _out, _err = _backup_l2_restic_cmd(policy, _args, 14400)
    _finished = time.time()
    _report["finished_at"] = _finished
    _report["duration_seconds"] = round(_finished - _started, 1)
    if _rc != 0:
        _report["error"] = (_err.strip() or _out.strip() or "restic backup failed")[:500]
        return _report
    _snapshot_id = ""
    _size = None
    _new = None
    _changed = None
    try:
        _data = json.loads(_out.strip().splitlines()[-1])
        _snapshot_id = str(_data.get("snapshot_id") or "")
        _summary = _data.get("summary") or {}
        _new = _summary.get("files_new")
        _changed = _summary.get("files_changed")
        _total = _summary.get("total_bytes_processed")
        _size = int(_total) if _total is not None else None
    except Exception:
        pass
    if not _snapshot_id:
        _report["error"] = "restic backup reported success but no snapshot id."
        return _report
    # Retention: forget + prune with the policy's keep counts. A
    # prune failure is recorded on the run but does not turn a good
    # backup into a failed one — the snapshot exists; the failure
    # is named in the error text.
    _forget = ["forget", "--prune"]
    try:
        if int(policy.get("keep_last") or 0):
            _forget += ["--keep-last", str(int(policy.get("keep_last")))]
        if int(policy.get("keep_daily") or 0):
            _forget += ["--keep-daily", str(int(policy.get("keep_daily")))]
        if int(policy.get("keep_weekly") or 0):
            _forget += ["--keep-weekly", str(int(policy.get("keep_weekly")))]
        if int(policy.get("keep_monthly") or 0):
            _forget += ["--keep-monthly", str(int(policy.get("keep_monthly")))]
    except Exception:
        pass
    _prune_error = ""
    if len(_forget) > 2:
        _rc2, _out2, _err2 = _backup_l2_restic_cmd(policy, _forget, 1800)
        if _rc2 != 0:
            _prune_error = "Retention cleanup failed: %s" % (_err2.strip() or _out2.strip() or "unknown error")
    _report.update({"status": "pass", "snapshot_id": _snapshot_id,
                    "snapshot_at": _finished, "size_bytes": _size,
                    "files_new": _new, "files_changed": _changed,
                    "error": _prune_error[:500] if _prune_error else ""})
    if _canary_rel:
        _state = _BACKUP_L2_STATE.setdefault(str(job.get("job_id")), {})
        _state["canary"] = {"rel_path": _canary_rel, "sha256": _canary_hash,
                            "size_bytes": _canary_size,
                            "snapshot_id": _snapshot_id}
        _backup_l2_save_state()
    return _report


def _backup_l2_borg_backup(job, policy):
    """One borg backup run. Returns the run report dict."""
    _started = time.time()
    _target = str(job.get("target_path") or "")
    _report = {"job_id": job.get("job_id"), "engine": "borg",
               "engine_requested": str(policy.get("engine") or "auto"),
               "started_at": _started, "status": "fail",
               "report_id": str(uuid.uuid4())}
    _ok, _enforced, _note, _err = _backup_l2_ensure_repo(job, policy, "borg")
    _report["append_only_enforced"] = _enforced
    _report["append_only_note"] = ("Append-only enforced by the borg repository."
                                   if _enforced else "")
    if not _ok:
        _report.update({"finished_at": time.time(), "error": _err,
                        "duration_seconds": round(time.time() - _started, 1)})
        return _report
    _max_backup = 0
    try:
        _max_backup = int(policy.get("max_backup_bytes") or 0)
    except Exception:
        _max_backup = 0
    if _max_backup:
        _newest, _total = _backup_newest(_target)
        if _total > _max_backup:
            _report.update({"finished_at": time.time(),
                            "error": "Source size %d bytes exceeds the policy limit of %d bytes." % (_total, _max_backup),
                            "duration_seconds": round(time.time() - _started, 1)})
            return _report
    _canary_rel, _canary_hash, _canary_size = _backup_l2_pick_canary(job, policy)
    _stamp = datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
    _archive = "job-%s-%s" % (job.get("job_id"), _stamp)
    _args = ["create", "--json", "--comment", "server-doctor job %s" % job.get("job_id"),
             "::%s" % _archive, _target]
    try:
        _up = int(policy.get("upload_kbps") or 0)
    except Exception:
        _up = 0
    if _up:
        _args = ["create", "--json", "--upload-ratelimit", str(_up),
                 "--comment", "server-doctor job %s" % job.get("job_id"),
                 "::%s" % _archive, _target]
    _rc, _out, _err = _backup_l2_borg_cmd(policy, _args, 14400)
    _finished = time.time()
    _report["finished_at"] = _finished
    _report["duration_seconds"] = round(_finished - _started, 1)
    if _rc != 0:
        _report["error"] = (_err.strip() or _out.strip() or "borg create failed")[:500]
        return _report
    _size = None
    try:
        _data = json.loads(_out.strip().splitlines()[-1])
        _stats = (_data.get("archive") or {}).get("stats") or {}
        _size = int(_stats.get("original_size")) if _stats.get("original_size") is not None else None
    except Exception:
        pass
    _prune = ["prune"]
    try:
        if int(policy.get("keep_last") or 0):
            _prune += ["--keep-last", str(int(policy.get("keep_last")))]
        if int(policy.get("keep_daily") or 0):
            _prune += ["--keep-daily", str(int(policy.get("keep_daily")))]
        if int(policy.get("keep_weekly") or 0):
            _prune += ["--keep-weekly", str(int(policy.get("keep_weekly")))]
        if int(policy.get("keep_monthly") or 0):
            _prune += ["--keep-monthly", str(int(policy.get("keep_monthly")))]
    except Exception:
        pass
    _prune_error = ""
    if len(_prune) > 1:
        _rc2, _out2, _err2 = _backup_l2_borg_cmd(policy, _prune, 1800)
        if _rc2 != 0:
            _prune_error = "Retention cleanup failed: %s" % (_err2.strip() or _out2.strip() or "unknown error")
    _report.update({"status": "pass", "snapshot_id": _archive,
                    "snapshot_at": _finished, "size_bytes": _size,
                    "error": _prune_error[:500] if _prune_error else ""})
    if _canary_rel:
        _state = _BACKUP_L2_STATE.setdefault(str(job.get("job_id")), {})
        _state["canary"] = {"rel_path": _canary_rel, "sha256": _canary_hash,
                            "size_bytes": _canary_size,
                            "snapshot_id": _archive}
        _backup_l2_save_state()
    return _report


def _backup_l2_native_backup(job, policy):
    """One native backup run: copy the source into a timestamped
    snapshot directory under the repo, with a manifest of SHA-256
    hashes. No dedup, no compression, no encryption — the report
    says so in the error field only when something fails; the
    engine name itself is the label."""
    import shutil as _shutil
    _started = time.time()
    _target = str(job.get("target_path") or "")
    _repo = str(policy.get("repo_path") or "")
    _report = {"job_id": job.get("job_id"), "engine": "native",
               "engine_requested": str(policy.get("engine") or "auto"),
               "started_at": _started, "status": "fail",
               "report_id": str(uuid.uuid4()),
               "append_only_enforced": False,
               "append_only_note": ("Append-only requested but not enforced: "
                                    "a plain directory is not immutable.")}
    _ok, _enforced, _note, _err = _backup_l2_ensure_repo(job, policy, "native")
    if not _ok:
        _report.update({"finished_at": time.time(), "error": _err,
                        "duration_seconds": round(time.time() - _started, 1)})
        return _report
    _stamp = datetime.now().strftime("%Y%m%dT%H%M%S")
    _snap_id = "job-%s-%s" % (job.get("job_id"), _stamp)
    _dest = os.path.join(_repo, _snap_id)
    _total = 0
    _files = 0
    _manifest_files = {}
    try:
        os.makedirs(_dest, exist_ok=True)
        if os.path.isfile(_target):
            _name = os.path.basename(_target)
            _shutil.copy2(_target, os.path.join(_dest, _name))
            _h = hashlib.sha256()
            with open(_target, "rb") as _f:
                for _chunk in iter(lambda: _f.read(65536), b""):
                    _h.update(_chunk)
            _manifest_files[_name] = {"sha256": _h.hexdigest(),
                                      "size_bytes": os.path.getsize(_target)}
            _total = os.path.getsize(_target)
            _files = 1
        elif os.path.isdir(_target):
            _seen = 0
            for _root, _dirs, _names in os.walk(_target, followlinks=False):
                for _name in _names:
                    _seen += 1
                    if _seen > 5000:
                        break
                    _src = os.path.join(_root, _name)
                    _rel = os.path.relpath(_src, _target).replace("\\", "/")
                    _dst = os.path.join(_dest, _rel)
                    try:
                        os.makedirs(os.path.dirname(_dst), exist_ok=True)
                        _shutil.copy2(_src, _dst)
                        _h = hashlib.sha256()
                        with open(_src, "rb") as _f:
                            for _chunk in iter(lambda: _f.read(65536), b""):
                                _h.update(_chunk)
                        _manifest_files[_rel] = {"sha256": _h.hexdigest(),
                                                 "size_bytes": os.path.getsize(_src)}
                        _total += os.path.getsize(_src)
                        _files += 1
                    except Exception:
                        continue
                if _seen > 5000:
                    break
        else:
            raise ValueError("Target not found: %s" % _target)
    except Exception as _e:
        _report.update({"finished_at": time.time(),
                        "error": "Native backup failed: %s" % _e,
                        "duration_seconds": round(time.time() - _started, 1)})
        return _report
    _manifest = _backup_l2_native_manifest(_repo)
    _snaps = _manifest.setdefault("snapshots", {})
    _snaps[_snap_id] = {"finished_at": time.time(), "size_bytes": _total,
                        "files": _files, "manifest": _manifest_files}
    _backup_l2_native_write_manifest(_repo, _manifest)
    # Native retention: keep the newest keep_last snapshots; a
    # keep_last of 0 disables the rung (keeps everything).
    try:
        _keep = int(policy.get("keep_last") if policy.get("keep_last") is not None else 7)
    except Exception:
        _keep = 7
    if _keep > 0:
        try:
            _ids = sorted(_snaps.keys())
            for _old in _ids[:-_keep]:
                _shutil.rmtree(os.path.join(_repo, _old), ignore_errors=True)
                _snaps.pop(_old, None)
            _backup_l2_native_write_manifest(_repo, _manifest)
        except Exception:
            pass
    _finished = time.time()
    _canary_rel, _canary_hash, _canary_size = _backup_l2_pick_canary(job, policy)
    if _canary_rel:
        _state = _BACKUP_L2_STATE.setdefault(str(job.get("job_id")), {})
        _state["canary"] = {"rel_path": _canary_rel, "sha256": _canary_hash,
                            "size_bytes": _canary_size, "snapshot_id": _snap_id}
        _backup_l2_save_state()
    _report.update({"status": "pass", "snapshot_id": _snap_id,
                    "snapshot_at": _finished, "size_bytes": _total,
                    "files_new": _files, "finished_at": _finished,
                    "duration_seconds": round(_finished - _started, 1),
                    "error": ""})
    return _report


def _backup_l2_backup_job(job):
    """Run one scheduled backup for a job under its policy.
    Returns the run report dict (or None when the job has no
    policy / no repository — orchestration is opt-in)."""
    _policy = (job or {}).get("policy") or {}
    if not str(_policy.get("repo_path") or "").strip():
        return None
    _engine = _backup_l2_resolve_engine(_policy.get("engine"))
    _started = time.time()
    if _engine is None:
        return {"job_id": job.get("job_id"),
                "engine": "", "engine_requested": str(_policy.get("engine") or "auto"),
                "started_at": _started, "finished_at": time.time(),
                "status": "fail", "report_id": str(uuid.uuid4()),
                "duration_seconds": 0.0,
                "error": "Requested backup engine '%s' is not installed on this node."
                         % str(_policy.get("engine") or "auto"),
                "append_only_enforced": False, "append_only_note": ""}
    if _engine == "restic":
        return _backup_l2_restic_backup(job, _policy)
    if _engine == "borg":
        return _backup_l2_borg_backup(job, _policy)
    return _backup_l2_native_backup(job, _policy)


def _backup_l2_restore_test(job):
    """One scheduled restore test: restore the canary file from the
    latest snapshot into a fresh temp dir, hash it, compare with
    the hash recorded at backup time. Returns the test report.
    The temp dir is deleted in a finally, pass or fail."""
    _started = time.time()
    _policy = (job or {}).get("policy") or {}
    _job_id = str(job.get("job_id"))
    _report = {"job_id": job.get("job_id"), "run_at": _started,
               "status": "skipped", "report_id": str(uuid.uuid4())}
    if not str(_policy.get("repo_path") or "").strip():
        _report["error"] = "No backup policy with a repository for this job."
        return _report
    if not _policy.get("restore_test_enabled", 1):
        _report["error"] = "Restore tests are disabled in the policy."
        return _report
    _state = _BACKUP_L2_STATE.get(_job_id) or {}
    _canary = _state.get("canary") or {}
    _rel = str(_canary.get("rel_path") or "")
    _expected = str(_canary.get("sha256") or "")
    _snapshot = str(_canary.get("snapshot_id") or "")
    if not _rel or not _expected or not _snapshot:
        _report["error"] = "No snapshot with a recorded canary file yet."
        return _report
    _engine = _backup_l2_resolve_engine(_policy.get("engine"))
    if _engine is None:
        _report.update({"status": "fail", "snapshot_id": _snapshot,
                        "canary_rel_path": _rel, "expected_hash": _expected,
                        "error": "Requested backup engine is not installed on this node.",
                        "duration_seconds": round(time.time() - _started, 1)})
        return _report
    _max_restore = 0
    try:
        _max_restore = int(_policy.get("max_restore_bytes") or 0)
    except Exception:
        _max_restore = 0
    if _max_restore and int(_canary.get("size_bytes") or 0) > _max_restore:
        _report.update({"snapshot_id": _snapshot, "canary_rel_path": _rel,
                        "expected_hash": _expected,
                        "error": "Canary file exceeds the maximum restore size.",
                        "duration_seconds": round(time.time() - _started, 1)})
        return _report
    _tmpdir = tempfile.mkdtemp(prefix="sd-restore-test-")
    try:
        _actual = ""
        _err = ""
        # The engines store the full source path (restic: the
        # absolute path; borg: the path without its leading slash),
        # so the include / extract argument is the full stored path
        # of the canary file, not the bare relative name.
        _stored = (str(job.get("target_path") or "").rstrip("/") + "/" + _rel)
        if _engine == "restic":
            _rc, _out, _err = _backup_l2_restic_cmd(
                _policy, ["restore", _snapshot, "--target", _tmpdir,
                          "--include", _stored, "--verify"], 1800)
            # Only a non-zero exit is a failure: both engines write
            # warnings to stderr on success (borg warns about its
            # pure-python msgpack here), and a warning is not a
            # failed restore.
            _err = (_err.strip() or _out.strip() or "restic restore failed") if _rc != 0 else ""
        elif _engine == "borg":
            # borg extracts relative to the current directory, so
            # the extraction runs with the temp dir as cwd — never
            # the agent's own working directory.
            _rc, _out, _err = _backup_l2_borg_cmd(
                _policy, ["extract", "::%s" % _snapshot, _stored.lstrip("/")],
                1800, cwd=_tmpdir)
            _err = (_err.strip() or _out.strip() or "borg extract failed") if _rc != 0 else ""
        else:
            _manifest = _backup_l2_native_manifest(_policy.get("repo_path"))
            _snap = (_manifest.get("snapshots") or {}).get(_snapshot) or {}
            _entry = (_snap.get("manifest") or {}).get(_rel)
            if not _entry:
                _err = "Canary file not found in the native snapshot manifest."
            else:
                _src = os.path.join(str(_policy.get("repo_path")), _snapshot, _rel)
                if not os.path.isfile(_src):
                    _err = "Canary file missing from the native snapshot."
                else:
                    import shutil as _shutil
                    _shutil.copy2(_src, os.path.join(_tmpdir, os.path.basename(_rel)))
        if _err:
            _report.update({"status": "fail", "snapshot_id": _snapshot,
                            "canary_rel_path": _rel, "expected_hash": _expected,
                            "error": _err[:500],
                            "duration_seconds": round(time.time() - _started, 1)})
            return _report
        # Locate the restored file: restic restores under
        # <tmpdir>/<source-path>/<rel>; borg under cwd; native
        # under <tmpdir>/<basename>.
        _restored = None
        for _root, _dirs, _names in os.walk(_tmpdir):
            for _name in _names:
                _candidate = os.path.join(_root, _name)
                if _name == os.path.basename(_rel):
                    _restored = _candidate
                    break
            if _restored:
                break
        if not _restored:
            _report.update({"status": "fail", "snapshot_id": _snapshot,
                            "canary_rel_path": _rel, "expected_hash": _expected,
                            "error": "Canary file was not restored into the temp directory.",
                            "duration_seconds": round(time.time() - _started, 1)})
            return _report
        _h = hashlib.sha256()
        with open(_restored, "rb") as _f:
            for _chunk in iter(lambda: _f.read(65536), b""):
                _h.update(_chunk)
        _actual = _h.hexdigest()
        _finished = time.time()
        if _actual == _expected:
            _report.update({"status": "pass", "snapshot_id": _snapshot,
                            "canary_rel_path": _rel, "expected_hash": _expected,
                            "actual_hash": "match",
                            "duration_seconds": round(_finished - _started, 1),
                            "error": ""})
        else:
            _report.update({"status": "fail", "snapshot_id": _snapshot,
                            "canary_rel_path": _rel, "expected_hash": _expected,
                            "actual_hash": _actual,
                            "error": "Restored file hash does not match the hash recorded at backup time.",
                            "duration_seconds": round(_finished - _started, 1)})
        return _report
    finally:
        try:
            import shutil as _shutil2
            _shutil2.rmtree(_tmpdir, ignore_errors=True)
        except Exception:
            pass


def _backup_l2_validate_restore(job, payload):
    """Agent-side validation of a wizard restore command. Returns
    (clean, error). The Master validates too; the agent never
    trusts a command payload alone when the command writes files."""
    if not isinstance(payload, dict):
        return None, "Restore command must be an object."
    _snapshot = str(payload.get("snapshot_id") or "").strip()
    if not _snapshot:
        return None, "A snapshot is required."
    _files = payload.get("files") or []
    if not isinstance(_files, list):
        return None, "Files must be a list."
    for _entry in _files:
        _p = str(_entry or "")
        if not _p or _p.startswith(("/", "\\")) or ".." in _p.replace("\\", "/").split("/"):
            return None, "File '%s' must be a relative path without '..'." % _p
    _dest = str(payload.get("destination") or "").strip()
    if not _dest or not os.path.isabs(_dest):
        return None, "Destination must be an absolute path on the node."
    _norm = _dest.rstrip("/").lower()
    if _norm in ("/", "") or _norm in ("/etc", "/bin", "/sbin", "/usr", "/boot",
                                       "/proc", "/sys", "/dev", "/lib", "/lib64"):
        return None, "Destination must not be the filesystem root or a system directory."
    _source = str(job.get("target_path") or "").rstrip("/").lower()
    if _source and (_norm == _source or _norm.startswith(_source + "/")):
        return None, "Destination must not be the job's live source."
    return {"snapshot_id": _snapshot, "files": [str(f) for f in _files],
            "destination": _dest}, None


def _backup_l2_restore(job, payload):
    """Run one wizard restore on the node. Returns (status, result).
    status is 'completed', 'failed' or 'refused'. The snapshot size
    is checked against max_restore_bytes BEFORE anything is written."""
    _policy = (job or {}).get("policy") or {}
    if not str(_policy.get("repo_path") or "").strip():
        return "refused", "FAILED: This job has no backup policy with a repository."
    _clean, _err = _backup_l2_validate_restore(job, payload)
    if _err:
        return "refused", "FAILED: %s" % _err
    _engine = _backup_l2_resolve_engine(_policy.get("engine"))
    if _engine is None:
        return "failed", "FAILED: Requested backup engine is not installed on this node."
    _max_restore = 0
    try:
        _max_restore = int(payload.get("max_restore_bytes") or _policy.get("max_restore_bytes") or 0)
    except Exception:
        _max_restore = 0
    _size = None
    if _engine == "restic":
        _rc, _out, _err = _backup_l2_restic_cmd(
            _policy, ["stats", _clean["snapshot_id"], "--json"], 300)
        if _rc == 0:
            try:
                _size = int(json.loads(_out).get("total_size"))
            except Exception:
                _size = None
    elif _engine == "borg":
        _rc, _out, _err = _backup_l2_borg_cmd(
            _policy, ["info", "::%s" % _clean["snapshot_id"], "--json"], 300)
        if _rc == 0:
            try:
                _size = int((json.loads(_out).get("archives") or [{}])[0].get("stats", {}).get("original_size"))
            except Exception:
                _size = None
    else:
        _manifest = _backup_l2_native_manifest(_policy.get("repo_path"))
        _snap = (_manifest.get("snapshots") or {}).get(_clean["snapshot_id"]) or {}
        _size = _snap.get("size_bytes")
    if _max_restore and _size is not None and _size > _max_restore:
        return ("refused", "FAILED: Snapshot size %d bytes exceeds the maximum restore size of %d bytes."
                % (_size, _max_restore))
    _started = time.time()
    try:
        os.makedirs(_clean["destination"], exist_ok=True)
    except Exception as _e:
        return "failed", "FAILED: Destination could not be created: %s" % _e
    if _engine == "restic":
        _args = ["restore", _clean["snapshot_id"], "--target", _clean["destination"], "--verify"]
        _target = str(job.get("target_path") or "").rstrip("/")
        for _f in _clean["files"]:
            _args += ["--include", _target + "/" + _f]
        _rc, _out, _err = _backup_l2_restic_cmd(_policy, _args, 7200)
        if _rc != 0:
            return "failed", "FAILED: %s" % (_err.strip() or _out.strip() or "restic restore failed")
    elif _engine == "borg":
        _args = ["extract", "::%s" % _clean["snapshot_id"]]
        _target = str(job.get("target_path") or "").rstrip("/")
        for _f in _clean["files"]:
            _args.append((_target + "/" + _f).lstrip("/"))
        _old_cwd = os.getcwd()
        try:
            os.chdir(_clean["destination"])
            _rc, _out, _err = _backup_l2_borg_cmd(_policy, _args, 7200)
        finally:
            os.chdir(_old_cwd)
        if _rc != 0:
            return "failed", "FAILED: %s" % (_err.strip() or _out.strip() or "borg extract failed")
    else:
        import shutil as _shutil
        _manifest = _backup_l2_native_manifest(_policy.get("repo_path"))
        _snap = (_manifest.get("snapshots") or {}).get(_clean["snapshot_id"]) or {}
        _entries = (_snap.get("manifest") or {})
        _wanted = _clean["files"] or list(_entries.keys())
        try:
            for _rel in _wanted:
                _src = os.path.join(str(_policy.get("repo_path")), _clean["snapshot_id"], _rel)
                _dst = os.path.join(_clean["destination"], _rel)
                if not os.path.isfile(_src):
                    return "failed", "FAILED: File '%s' is not in the snapshot." % _rel
                os.makedirs(os.path.dirname(_dst), exist_ok=True)
                _shutil.copy2(_src, _dst)
        except Exception as _e:
            return "failed", "FAILED: Native restore failed: %s" % _e
    return ("completed", "OK: Restored snapshot %s to %s in %.0f seconds."
            % (_clean["snapshot_id"][:12], _clean["destination"], time.time() - _started))


def _backup_l2_restore_worker(cmd_id, job, payload):
    """Wizard restore in a background thread (the heartbeat loop
    must never block on a restore). Posts the command result
    itself and queues the outcome for the next heartbeat."""
    _status, _result = "failed", "FAILED: Restore did not run."
    try:
        _status, _result = _backup_l2_restore(job, payload)
    except Exception as _e:
        _status, _result = "failed", "FAILED: %s" % _e
    try:
        _http_post(MASTER_RESULT_URL, {"cmd_id": cmd_id, "node_id": NODE_ID,
                                       "result": _result, "agent_token": AGENT_TOKEN,
                                       "agent_secret": AGENT_SECRET}, timeout=10)
    except Exception:
        pass
    try:
        with _BACKUP_L2_LOCK:
            _BACKUP_L2_OUTBOX.append({
                "restores": [{"job_id": job.get("job_id"),
                              "restore_id": payload.get("restore_id"),
                              "status": _status, "result": _result,
                              "report_id": str(uuid.uuid4())}]})
            _backup_l2_save_state()
    except Exception:
        pass


def _backup_l2_run_worker(job):
    """One scheduled backup run in a background thread."""
    global _BACKUP_L2_RUNNING
    try:
        _report = _backup_l2_backup_job(job)
        if _report is None:
            return
        _state = _BACKUP_L2_STATE.setdefault(str(job.get("job_id")), {})
        _state["last_run_at"] = time.time()
        with _BACKUP_L2_LOCK:
            _BACKUP_L2_OUTBOX.append({"runs": [_report]})
            _backup_l2_save_state()
        # A restore test is due on its own cadence, right after a
        # good run (a test needs a fresh snapshot + canary).
        _policy = (job or {}).get("policy") or {}
        if _report.get("status") == "pass" and _policy.get("restore_test_enabled", 1):
            _last_test = float(_state.get("last_test_at") or 0)
            try:
                _interval = float(_policy.get("restore_test_hours") or 168) * 3600.0
            except Exception:
                _interval = 168 * 3600.0
            if time.time() - _last_test >= _interval:
                _test = _backup_l2_restore_test(job)
                _state["last_test_at"] = time.time()
                with _BACKUP_L2_LOCK:
                    _BACKUP_L2_OUTBOX.append({"restore_tests": [_test]})
                    _backup_l2_save_state()
    except Exception:
        pass
    finally:
        with _BACKUP_L2_LOCK:
            _BACKUP_L2_RUNNING = False


def _backup_l2_tick():
    """Once a minute: start a due backup run (one at a time)."""
    global _BACKUP_L2_LAST_DUE_CHECK, _BACKUP_L2_RUNNING
    _now = time.time()
    if _now - _BACKUP_L2_LAST_DUE_CHECK < 60:
        return
    _BACKUP_L2_LAST_DUE_CHECK = _now
    if _BACKUP_L2_RUNNING or not _BACKUP_JOBS:
        return
    for _job in _BACKUP_JOBS:
        try:
            _policy = (_job or {}).get("policy") or {}
            if not str(_policy.get("repo_path") or "").strip():
                continue
            _state = _BACKUP_L2_STATE.get(str(_job.get("job_id"))) or {}
            if not _backup_l2_is_due(_state, _policy):
                continue
            with _BACKUP_L2_LOCK:
                if _BACKUP_L2_RUNNING:
                    return
                _BACKUP_L2_RUNNING = True
            threading.Thread(target=_backup_l2_run_worker, args=(_job,),
                             daemon=True).start()
            return
        except Exception:
            continue


def _backup_l2_collect():
    """The L2 payload for the heartbeat, or None. Returns cached
    engine availability + pending run / test / restore reports.
    Reports stay in the outbox until the heartbeat succeeds (see
    _backup_l2_ack, called after a 200 response) — a failed
    heartbeat re-sends them, and the Master dedups by report_id."""
    global _BACKUP_L2_SENT
    if not _BACKUP_JOBS:
        return None
    _runs = []
    _tests = []
    _restores = []
    with _BACKUP_L2_LOCK:
        for _item in _BACKUP_L2_OUTBOX:
            _runs += _item.get("runs", [])
            _tests += _item.get("restore_tests", [])
            _restores += _item.get("restores", [])
        _BACKUP_L2_SENT = list(_BACKUP_L2_OUTBOX)
    _payload = {"engines": _backup_l2_detect_engines()}
    if _runs:
        _payload["runs"] = _runs
    if _tests:
        _payload["restore_tests"] = _tests
    if _restores:
        _payload["restores"] = _restores
    return _payload


def _backup_l2_ack():
    """Drop the reports the Master just received (200 heartbeat).
    Anything still in the outbox is re-sent next heartbeat."""
    global _BACKUP_L2_SENT
    with _BACKUP_L2_LOCK:
        _sent_ids = set()
        for _item in _BACKUP_L2_SENT:
            for _key in ("runs", "restore_tests", "restores"):
                for _rep in _item.get(_key, []):
                    if isinstance(_rep, dict) and _rep.get("report_id"):
                        _sent_ids.add(_rep["report_id"])
        _BACKUP_L2_OUTBOX[:] = [
            _item for _item in _BACKUP_L2_OUTBOX
            if not any(isinstance(_rep, dict) and _rep.get("report_id") in _sent_ids
                       for _key in ("runs", "restore_tests", "restores")
                       for _rep in _item.get(_key, []))]
        _BACKUP_L2_SENT = []
        _backup_l2_save_state()


# --- SSL Manager (Phase A) helpers ---
# Design SSL-MANAGER-DESIGN.md section 5.3 / 8.5. Handlers run only on demand
# via the command loop below; nothing here runs on the heartbeat.
_SSL_HOST_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_SSL_DIR = "/etc/ssl/server-doctor"

def _ssl_payload(payload):
    if isinstance(payload, dict):
        return payload
    if isinstance(payload, str):
        try:
            _d = json.loads(payload)
            return _d if isinstance(_d, dict) else {}
        except Exception:
            return {}
    return {}

def _ssl_valid_hostname(hostname):
    return isinstance(hostname, str) and bool(hostname) and len(hostname) <= 253 and bool(_SSL_HOST_RE.match(hostname)) and not hostname.startswith((".", "-")) and not hostname.endswith((".", "-")) and ".." not in hostname

def _ssl_parse_openssl_date(text):
    if not text:
        return None
    _t = " ".join(str(text).strip().split())
    for _fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            _dt = datetime.strptime(_t, _fmt)
            return _dt.replace(tzinfo=timezone.utc)
        except Exception:
            continue
    return None

def _ssl_days_left(not_after):
    if not not_after:
        return None
    try:
        return int((not_after - datetime.now(timezone.utc)).total_seconds() // 86400)
    except Exception:
        return None

def _ssl_cert_info(path):
    try:
        _p = subprocess.run(["openssl", "x509", "-in", path, "-noout", "-subject", "-issuer", "-dates", "-serial", "-fingerprint", "-sha256"], capture_output=True, text=True, timeout=10)
        if _p.returncode != 0:
            return None
        _info = {"path": path, "subject": "", "issuer": "", "serial": "", "thumbprint": "", "not_before": "", "not_after": "", "days_left": None, "hostname": []}
        for _line in _p.stdout.splitlines():
            _line = _line.strip()
            if _line.startswith("subject="):
                _info["subject"] = _line[len("subject="):].strip()
            elif _line.startswith("issuer="):
                _info["issuer"] = _line[len("issuer="):].strip()
            elif _line.startswith("notBefore="):
                _info["not_before"] = _line[len("notBefore="):].strip()
            elif _line.startswith("notAfter="):
                _info["not_after"] = _line[len("notAfter="):].strip()
            elif _line.startswith("serial="):
                _info["serial"] = _line[len("serial="):].strip()
            elif "Fingerprint=" in _line:
                _info["thumbprint"] = _line.split("Fingerprint=", 1)[1].strip()
        _san = subprocess.run(["openssl", "x509", "-in", path, "-noout", "-ext", "subjectAltName"], capture_output=True, text=True, timeout=10)
        if _san.returncode == 0:
            _info["hostname"] = re.findall(r"DNS:([A-Za-z0-9._-]+)", _san.stdout)
        if not _info["hostname"]:
            _m = re.search(r"CN\s*=\s*([A-Za-z0-9._-]+)", _info["subject"])
            if _m:
                _info["hostname"] = [_m.group(1)]
        _info["days_left"] = _ssl_days_left(_ssl_parse_openssl_date(_info["not_after"]))
        return _info
    except Exception:
        return None

def _ssl_normalize_fp(fp):
    return re.sub(r"[^0-9A-Fa-f]", "", str(fp or "")).upper()

def _ssl_served_info(hostname, port):
    try:
        _c = subprocess.run(["openssl", "s_client", "-connect", "127.0.0.1:%d" % port, "-servername", hostname], input=b"", capture_output=True, timeout=15)
        if not _c.stdout:
            return None
        _x = subprocess.run(["openssl", "x509", "-noout", "-fingerprint", "-sha256", "-enddate"], input=_c.stdout, capture_output=True, timeout=10)
        if _x.returncode != 0:
            return None
        _fp = ""
        _end = ""
        for _line in _x.stdout.decode(errors="ignore").splitlines():
            _line = _line.strip()
            if "Fingerprint=" in _line:
                _fp = _line.split("Fingerprint=", 1)[1].strip()
            elif _line.startswith("notAfter="):
                _end = _line[len("notAfter="):].strip()
        if not _fp:
            return None
        return {"thumbprint": _fp, "not_after": _end}
    except Exception:
        return None

def _ssl_ok_result(hostname, thumbprint, not_after):
    _dt = _ssl_parse_openssl_date(not_after)
    _days = _ssl_days_left(_dt)
    _date = _dt.strftime("%Y-%m-%d") if _dt else (not_after or "unknown")
    _dstr = str(_days) if _days is not None else "unknown"
    return "OK: %s now serves %s, expires %s (%s days)." % (hostname, thumbprint, _date, _dstr)

def _ssl_web_service(target_type):
    if target_type == "nginx":
        return ("nginx", ["nginx", "-t"], ["systemctl", "reload", "nginx"])
    return ("apache2", ["apachectl", "configtest"], ["systemctl", "reload", "apache2"])

def _ssl_download_bundle(payload, workdir):
    _url = payload.get("download_url")
    _token = payload.get("download_token")
    _want = str(payload.get("sha256") or "").lower()
    _base = MASTER_RESULT_URL.split("/api/v1/")[0]
    if isinstance(_url, str) and _url.startswith("/"):
        # Phase B: the ACME renewal worker has no request context, so it
        # sends a relative download path; resolve it against this
        # agent's own Master base URL (the same base the heartbeat uses).
        if not _base.startswith("http"):
            raise ValueError("download_url missing or invalid")
        _url = _base + _url
    if not isinstance(_url, str) or not _url.startswith(("https://", "http://")):
        raise ValueError("download_url missing or invalid")
    if _base.startswith("http") and not _url.startswith(_base):
        raise ValueError("download_url does not point at this Master")
    if _token and "token=" not in _url:
        import urllib.parse as _up
        _sep = "&" if "?" in _url else "?"
        _url = _url + _sep + "token=" + _up.quote(str(_token), safe="")
    # NB-SSLB-3: the staged-bundle download is agent-authenticated
    # (node id + fleet token and/or per-agent secret, same as
    # /command_result). Without these headers the Master answers 404
    # and curl saves the 404 JSON body, which then fails the SHA-256
    # check as a "checksum mismatch". The values are never logged.
    _tmp = os.path.join(workdir, "bundle.bin")
    _curl = ["curl", "-ksSL", "--max-time", "60"]
    if NODE_ID:
        _curl += ["-H", "x-node-id: %s" % NODE_ID]
    if AGENT_TOKEN:
        _curl += ["-H", "x-agent-token: %s" % AGENT_TOKEN]
    if AGENT_SECRET:
        _curl += ["-H", "x-agent-secret: %s" % AGENT_SECRET]
    _curl += ["-o", _tmp, _url]
    _dl = subprocess.run(_curl, capture_output=True, text=True, timeout=75)
    if _dl.returncode != 0 or not os.path.exists(_tmp) or os.path.getsize(_tmp) == 0:
        raise ValueError("download failed")
    if _want:
        _h = hashlib.sha256()
        with open(_tmp, "rb") as _f:
            for _chunk in iter(lambda: _f.read(65536), b""):
                _h.update(_chunk)
        if _h.hexdigest().lower() != _want:
            raise ValueError("checksum mismatch")
    return _tmp

def _ssl_split_pem_bundle(tmp_path, workdir):
    with open(tmp_path, "rb") as _f:
        _head = _f.read(4)
    if _head[:2] == b"PK":
        _cert = None
        _key = None
        with zipfile.ZipFile(tmp_path, "r") as _z:
            for _name in _z.namelist():
                _base = os.path.basename(_name)
                if not _base or ".." in _name or _name.startswith("/"):
                    continue
                if _base.lower() in ("fullchain.pem", "cert.pem", "certificate.pem", "chain.pem"):
                    _cert = os.path.join(workdir, "cert.pem")
                    with open(_cert, "wb") as _o:
                        _o.write(_z.read(_name))
                elif _base.lower() in ("privkey.pem", "key.pem", "private.key"):
                    _key = os.path.join(workdir, "key.pem")
                    with open(_key, "wb") as _o:
                        _o.write(_z.read(_name))
        if _cert and _key:
            return (_cert, _key)
        raise ValueError("bundle missing certificate or private key")
    with open(tmp_path, "r", errors="ignore") as _f:
        _text = _f.read()
    _certs = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", _text, re.DOTALL)
    _keys = re.findall(r"-----BEGIN (?:RSA PRIVATE KEY|EC PRIVATE KEY|PRIVATE KEY)-----.*?-----END (?:RSA PRIVATE KEY|EC PRIVATE KEY|PRIVATE KEY)-----", _text, re.DOTALL)
    if not _certs or not _keys:
        raise ValueError("bundle missing certificate or private key")
    _cert = os.path.join(workdir, "cert.pem")
    _key = os.path.join(workdir, "key.pem")
    with open(_cert, "w") as _o:
        _o.write("\n".join(_certs) + "\n")
    with open(_key, "w") as _o:
        _o.write(_keys[0] + "\n")
    return (_cert, _key)

def _ssl_extract_cert(tmp_path, workdir):
    """Extract the certificate chain from a downloaded bundle (zip or raw
    PEM) without requiring a private key. Used by the Phase B ACME
    install, where the key already lives on this node. Returns the cert
    file path; raises ValueError when no certificate is present."""
    with open(tmp_path, "rb") as _f:
        _head = _f.read(4)
    _cert = os.path.join(workdir, "cert.pem")
    if _head[:2] == b"PK":
        with zipfile.ZipFile(tmp_path, "r") as _z:
            for _name in _z.namelist():
                _base = os.path.basename(_name)
                if not _base or ".." in _name or _name.startswith("/"):
                    continue
                if _base.lower() in ("fullchain.pem", "cert.pem", "certificate.pem", "chain.pem"):
                    with open(_cert, "wb") as _o:
                        _o.write(_z.read(_name))
                    return _cert
        raise ValueError("bundle missing certificate")
    with open(tmp_path, "r", errors="ignore") as _f:
        _text = _f.read()
    _certs = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", _text, re.DOTALL)
    if not _certs:
        raise ValueError("bundle missing certificate")
    with open(_cert, "w") as _o:
        _o.write("\n".join(_certs) + "\n")
    return _cert

def _ssl_install_files(hostname, target_type, cert_src, key_src, port=443):
    _dest_dir = os.path.join(_SSL_DIR, hostname)
    _cert_dest = os.path.join(_dest_dir, "fullchain.pem")
    _key_dest = os.path.join(_dest_dir, "privkey.pem")
    _service, _test_cmd, _reload_cmd = _ssl_web_service(target_type)
    _new_info = _ssl_cert_info(cert_src)
    if not _new_info:
        return "FAILED: validate: certificate file could not be read"
    if hostname not in (_new_info.get("hostname") or []):
        return "FAILED: validate: certificate does not cover hostname %s" % hostname
    _ts = str(int(time.time()))
    _backed = {}
    _created = []
    try:
        os.makedirs(_dest_dir, exist_ok=True)
        for _dst in (_cert_dest, _key_dest):
            if os.path.exists(_dst):
                _bak = _dst + ".bak." + _ts
                shutil.copyfile(_dst, _bak)
                _backed[_dst] = _bak
            else:
                _created.append(_dst)
        def _restore():
            for _dst, _bak in _backed.items():
                try:
                    shutil.copyfile(_bak, _dst)
                except Exception:
                    pass
            for _dst in _created:
                try:
                    if os.path.exists(_dst):
                        os.remove(_dst)
                except Exception:
                    pass
        _tmp_cert = _cert_dest + ".tmp"
        _tmp_key = _key_dest + ".tmp"
        shutil.copyfile(cert_src, _tmp_cert)
        shutil.copyfile(key_src, _tmp_key)
        os.chmod(_tmp_cert, 0o644)
        os.chmod(_tmp_key, 0o600)
        os.replace(_tmp_cert, _cert_dest)
        os.replace(_tmp_key, _key_dest)
        _t = subprocess.run(_test_cmd, capture_output=True, text=True, timeout=20)
        if _t.returncode != 0:
            _restore()
            subprocess.run(_reload_cmd, capture_output=True, timeout=20)
            _err = ((_t.stderr or _t.stdout or "").strip().splitlines() or ["config test failed"])[-1]
            return "FAILED: configtest: %s" % _err[:200]
        _r = subprocess.run(_reload_cmd, capture_output=True, text=True, timeout=30)
        if _r.returncode != 0:
            _restore()
            subprocess.run(_reload_cmd, capture_output=True, timeout=20)
            _err = ((_r.stderr or _r.stdout or "").strip().splitlines() or ["reload failed"])[-1]
            return "FAILED: reload: %s" % _err[:200]
        _served = _ssl_served_info(hostname, port)
        if not _served:
            _restore()
            subprocess.run(_reload_cmd, capture_output=True, timeout=20)
            return "FAILED: verify: no certificate served on port %d after reload" % port
        if _ssl_normalize_fp(_served["thumbprint"]) != _ssl_normalize_fp(_new_info["thumbprint"]):
            _restore()
            subprocess.run(_reload_cmd, capture_output=True, timeout=20)
            return "FAILED: verify: served thumbprint does not match installed certificate"
        return _ssl_ok_result(hostname, _served["thumbprint"], _served["not_after"])
    except Exception as _e:
        try:
            for _dst, _bak in _backed.items():
                shutil.copyfile(_bak, _dst)
            for _dst in _created:
                if os.path.exists(_dst):
                    os.remove(_dst)
            subprocess.run(_reload_cmd, capture_output=True, timeout=20)
        except Exception:
            pass
        return "FAILED: install: %s" % str(_e)[:200]

def _ssl_scan_linux():
    _paths = set()
    try:
        _n = subprocess.run(["nginx", "-T"], capture_output=True, text=True, timeout=15)
        for _m in re.findall(r"ssl_certificate\s+([^;\s]+)\s*;", _n.stdout + _n.stderr):
            if "$" not in _m:
                _paths.add(_m)
    except Exception:
        pass
    for _tool in (["grep", "-R", "-h", "SSLCertificateFile", "/etc/apache2", "/etc/httpd"],):
        try:
            _g = subprocess.run(_tool, capture_output=True, text=True, timeout=15)
            for _m in re.findall(r"SSLCertificateFile\s+(\S+)", _g.stdout):
                if "$" not in _m:
                    _paths.add(_m)
        except Exception:
            pass
    try:
        for _root, _dirs, _files in os.walk(_SSL_DIR):
            for _fn in _files:
                if _fn.endswith((".pem", ".crt")) and ".bak." not in _fn:
                    _paths.add(os.path.join(_root, _fn))
    except Exception:
        pass
    _found = []
    for _p in sorted(_paths):
        if not os.path.isfile(_p):
            continue
        _info = _ssl_cert_info(_p)
        if _info:
            _found.append(_info)
    return _found

def _ssl_handle_scan(payload):
    try:
        return json.dumps(_ssl_scan_linux())
    except Exception as _e:
        return "FAILED: scan: %s" % str(_e)[:200]

def _ssl_handle_install(payload):
    _p = _ssl_payload(payload)
    _workdir = None
    try:
        _hostname = _p.get("hostname")
        _target_type = str(_p.get("target_type") or "").lower()
        _fmt = str(_p.get("format") or "pem").lower()
        try:
            _port = int(_p.get("port") or 443)
        except Exception:
            return "FAILED: validate: port is invalid"
        if not _ssl_valid_hostname(_hostname):
            return "FAILED: validate: hostname is invalid"
        if _target_type not in ("nginx", "apache"):
            return "FAILED: validate: target_type must be nginx or apache"
        if _fmt not in ("pem", "pfx"):
            return "FAILED: validate: format must be pem or pfx"
        if not (1 <= _port <= 65535):
            return "FAILED: validate: port is out of range"
        _workdir = tempfile.mkdtemp(prefix="sd_ssl_")
        try:
            _bundle = _ssl_download_bundle(_p, _workdir)
        except ValueError as _ve:
            if "checksum mismatch" in str(_ve):
                return "FAILED: checksum mismatch"
            return "FAILED: download: %s" % str(_ve)[:200]
        if _fmt == "pfx":
            _pwd = _p.get("pfx_password")
            if not _pwd:
                return "FAILED: validate: pfx_password is required for PFX input"
            _cert = os.path.join(_workdir, "cert.pem")
            _key = os.path.join(_workdir, "key.pem")
            _c1 = subprocess.run(["openssl", "pkcs12", "-in", _bundle, "-out", _cert, "-clcerts", "-nokeys", "-passin", "pass:" + str(_pwd)], capture_output=True, text=True, timeout=20)
            _c2 = subprocess.run(["openssl", "pkcs12", "-in", _bundle, "-out", _key, "-nocerts", "-nodes", "-passin", "pass:" + str(_pwd)], capture_output=True, text=True, timeout=20)
            if _c1.returncode != 0 or _c2.returncode != 0 or not os.path.exists(_cert) or not os.path.exists(_key):
                return "FAILED: convert: PFX could not be converted to PEM"
            return _ssl_install_files(_hostname, _target_type, _cert, _key, _port)
        if _p.get("use_agent_key"):
            # Phase B ACME: the private key already lives on this node
            # (written by ssl_csr into the managed directory); the
            # bundle carries the issued chain only. Never accept a key
            # path from the payload — the location is fixed. The key
            # from the latest CSR (pending_privkey.pem) wins; privkey.pem
            # is the fallback for keys written before NB-SSLB-1.
            _pending = os.path.join(_SSL_DIR, _hostname, "pending_privkey.pem")
            _key = _pending if os.path.isfile(_pending) else os.path.join(_SSL_DIR, _hostname, "privkey.pem")
            if not os.path.isfile(_key):
                return "FAILED: validate: agent key for %s is missing; request a CSR first" % _hostname
            try:
                _cert = _ssl_extract_cert(_bundle, _workdir)
            except ValueError as _ve:
                return "FAILED: validate: %s" % str(_ve)[:200]
            _res = _ssl_install_files(_hostname, _target_type, _cert, _key, _port)
            if _res.startswith("OK:") and os.path.isfile(_pending):
                # Install succeeded: the pending key is now the live key
                # (_ssl_install_files already copied it to privkey.pem),
                # so the pending file is no longer needed.
                try:
                    os.remove(_pending)
                except Exception:
                    pass
            return _res
        try:
            _cert, _key = _ssl_split_pem_bundle(_bundle, _workdir)
        except ValueError as _ve:
            return "FAILED: validate: %s" % str(_ve)[:200]
        return _ssl_install_files(_hostname, _target_type, _cert, _key, _port)
    except Exception as _e:
        return "FAILED: install: %s" % str(_e)[:200]
    finally:
        try:
            _p.pop("pfx_password", None)
        except Exception:
            pass
        if _workdir:
            shutil.rmtree(_workdir, ignore_errors=True)

def _ssl_handle_selfsigned(payload):
    _p = _ssl_payload(payload)
    _workdir = None
    try:
        _hostname = _p.get("hostname")
        _target_type = str(_p.get("target_type") or "").lower()
        try:
            _port = int(_p.get("port") or 443)
            _days = int(_p.get("validity_days") or 365)
        except Exception:
            return "FAILED: validate: port or validity_days is invalid"
        if not _ssl_valid_hostname(_hostname):
            return "FAILED: validate: hostname is invalid"
        if _target_type not in ("nginx", "apache"):
            return "FAILED: validate: target_type must be nginx or apache"
        if not (1 <= _port <= 65535):
            return "FAILED: validate: port is out of range"
        if not (1 <= _days <= 3650):
            return "FAILED: validate: validity_days must be between 1 and 3650"
        _workdir = tempfile.mkdtemp(prefix="sd_ssl_self_")
        _cert = os.path.join(_workdir, "cert.pem")
        _key = os.path.join(_workdir, "key.pem")
        _gen = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", _key, "-out", _cert, "-days", str(_days), "-nodes", "-subj", "/CN=" + _hostname, "-addext", "subjectAltName=DNS:" + _hostname], capture_output=True, text=True, timeout=30)
        if _gen.returncode != 0:
            _gen = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", _key, "-out", _cert, "-days", str(_days), "-nodes", "-subj", "/CN=" + _hostname], capture_output=True, text=True, timeout=30)
        if _gen.returncode != 0 or not os.path.exists(_cert) or not os.path.exists(_key):
            _err = ((_gen.stderr or "").strip().splitlines() or ["generation failed"])[-1]
            return "FAILED: generate: %s" % _err[:200]
        return _ssl_install_files(_hostname, _target_type, _cert, _key, _port)
    except Exception as _e:
        return "FAILED: selfsigned: %s" % str(_e)[:200]
    finally:
        if _workdir:
            shutil.rmtree(_workdir, ignore_errors=True)

def _ssl_handle_remove(payload):
    _p = _ssl_payload(payload)
    try:
        _hostname = _p.get("hostname")
        _target_type = str(_p.get("target_type") or "nginx").lower()
        try:
            _port = int(_p.get("port") or 443)
        except Exception:
            return "FAILED: validate: port is invalid"
        if not _ssl_valid_hostname(_hostname):
            return "FAILED: validate: hostname is invalid"
        if _target_type not in ("nginx", "apache"):
            return "FAILED: validate: target_type must be nginx or apache"
        _dest_dir = os.path.join(_SSL_DIR, _hostname)
        if not _dest_dir.startswith(_SSL_DIR + "/"):
            return "FAILED: validate: hostname is invalid"
        if not os.path.isdir(_dest_dir):
            return "OK: %s has no managed certificate to remove." % _hostname
        _old_fp = ""
        _old_cert = os.path.join(_dest_dir, "fullchain.pem")
        if os.path.isfile(_old_cert):
            _oi = _ssl_cert_info(_old_cert)
            if _oi:
                _old_fp = _oi.get("thumbprint", "")
        _removed = []
        for _fn in sorted(os.listdir(_dest_dir)):
            _fp = os.path.join(_dest_dir, _fn)
            if os.path.isfile(_fp) and _fp.startswith(_dest_dir + "/"):
                try:
                    os.remove(_fp)
                    _removed.append(_fn)
                except Exception:
                    pass
        try:
            os.rmdir(_dest_dir)
        except Exception:
            pass
        _service, _test_cmd, _reload_cmd = _ssl_web_service(_target_type)
        _r = subprocess.run(_reload_cmd, capture_output=True, text=True, timeout=30)
        if _r.returncode != 0:
            _err = ((_r.stderr or _r.stdout or "").strip().splitlines() or ["reload failed"])[-1]
            return "FAILED: reload: %s" % _err[:200]
        if _old_fp:
            _served = _ssl_served_info(_hostname, _port)
            if _served and _ssl_normalize_fp(_served["thumbprint"]) == _ssl_normalize_fp(_old_fp):
                return "FAILED: verify: endpoint still serves the removed certificate"
        return "OK: %s certificate removed." % _hostname
    except Exception as _e:
        return "FAILED: remove: %s" % str(_e)[:200]

# --- SSL Manager (Phase B) handlers: ACME http-01 challenge, CSR, PEM->PFX ---
# Design SSL-MANAGER-DESIGN.md section 13. The private key is generated
# on this node and never leaves it; only the public CSR is returned.
# The challenge server is transient: one path, one token, auto-stops.

_SSL_CHALLENGE_SERVERS = {}
_SSL_CHALLENGE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]+$")

def _ssl_acme_dir(hostname):
    return os.path.join(_SSL_DIR, hostname)

def _ssl_challenge_handler(token, key_auth):
    from http.server import BaseHTTPRequestHandler
    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            try:
                if self.path == "/.well-known/acme-challenge/" + token:
                    _body = key_auth.encode("ascii")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(_body)))
                    self.end_headers()
                    self.wfile.write(_body)
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
            except Exception:
                pass
        def log_message(self, *args):
            pass
    return _Handler

def _ssl_stop_challenge(token):
    _entry = _SSL_CHALLENGE_SERVERS.pop(token, None)
    if not _entry:
        return False
    _server, _timer = _entry
    try:
        if _timer is not None:
            _timer.cancel()
    except Exception:
        pass
    try:
        _server.shutdown()
        _server.server_close()
    except Exception:
        pass
    return True

def _ssl_handle_acme_challenge(payload):
    _p = _ssl_payload(payload)
    try:
        _hostname = _p.get("hostname")
        _token = str(_p.get("token") or "")
        _key_auth = str(_p.get("key_authorization") or "")
        try:
            _port = int(_p.get("challenge_port") or 80)
            _duration = int(_p.get("duration_seconds") or 300)
        except Exception:
            return "FAILED: validate: challenge_port or duration_seconds is invalid"
        if not _ssl_valid_hostname(_hostname):
            return "FAILED: validate: hostname is invalid"
        if not _token or not _SSL_CHALLENGE_TOKEN_RE.match(_token) or len(_token) > 128:
            return "FAILED: validate: challenge token is invalid"
        if not _key_auth or len(_key_auth) > 512 or "." not in _key_auth:
            return "FAILED: validate: key authorization is invalid"
        if not (1 <= _port <= 65535):
            return "FAILED: validate: challenge_port is out of range"
        if not (30 <= _duration <= 600):
            return "FAILED: validate: duration_seconds must be between 30 and 600"
        if _token in _SSL_CHALLENGE_SERVERS:
            return "OK: challenge server already running on port %d for token %s." % (_port, _token)
        from http.server import ThreadingHTTPServer
        try:
            _server = ThreadingHTTPServer(("0.0.0.0", _port), _ssl_challenge_handler(_token, _key_auth))
        except Exception as _e:
            return "FAILED: listen: could not bind port %d: %s" % (_port, str(_e)[:150])
        _timer = threading.Timer(_duration, _ssl_stop_challenge, args=(_token,))
        _timer.daemon = True
        _SSL_CHALLENGE_SERVERS[_token] = (_server, _timer)
        _t = threading.Thread(target=_server.serve_forever, daemon=True)
        _t.start()
        _timer.start()
        return "OK: challenge server running on port %d for token %s (up to %d seconds)." % (_port, _token, _duration)
    except Exception as _e:
        return "FAILED: challenge: %s" % str(_e)[:200]

def _ssl_handle_acme_challenge_stop(payload):
    _p = _ssl_payload(payload)
    try:
        _token = str(_p.get("token") or "")
        if _token:
            if _ssl_stop_challenge(_token):
                return "OK: challenge server stopped for token %s." % _token
            return "OK: no challenge server was running for token %s." % _token
        _stopped = 0
        for _tok in list(_SSL_CHALLENGE_SERVERS.keys()):
            if _ssl_stop_challenge(_tok):
                _stopped += 1
        return "OK: stopped %d challenge server(s)." % _stopped
    except Exception as _e:
        return "FAILED: challenge-stop: %s" % str(_e)[:200]

def _ssl_handle_csr(payload):
    _p = _ssl_payload(payload)
    try:
        _hostname = _p.get("hostname")
        if not _ssl_valid_hostname(_hostname):
            return "FAILED: validate: hostname is invalid"
        _dest_dir = _ssl_acme_dir(_hostname)
        if not _dest_dir.startswith(_SSL_DIR + "/"):
            return "FAILED: validate: hostname is invalid"
        os.makedirs(_dest_dir, exist_ok=True)
        try:
            os.chmod(_dest_dir, 0o700)
        except Exception:
            pass
        # NB-SSLB-1: the new key goes to pending_privkey.pem, NEVER to
        # privkey.pem. The live privkey.pem belongs to the certificate
        # currently serving traffic; overwriting it here would leave the
        # installed cert without its matching key (the web server would
        # fail its next reload with a key mismatch) and would make
        # PEM->PFX conversion of the installed pair fail. The pending
        # key becomes the live key only when the new certificate is
        # installed (see the use_agent_key branch of _ssl_handle_install).
        _key = os.path.join(_dest_dir, "pending_privkey.pem")
        _csr = os.path.join(_dest_dir, "request.csr.pem")
        _gen = subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", _key, "-out", _csr, "-subj", "/CN=" + _hostname, "-addext", "subjectAltName=DNS:" + _hostname], capture_output=True, text=True, timeout=60)
        if _gen.returncode != 0:
            _gen = subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", _key, "-out", _csr, "-subj", "/CN=" + _hostname], capture_output=True, text=True, timeout=60)
        if _gen.returncode != 0 or not os.path.exists(_csr) or not os.path.exists(_key):
            _err = ((_gen.stderr or "").strip().splitlines() or ["CSR generation failed"])[-1]
            return "FAILED: generate: %s" % _err[:200]
        try:
            os.chmod(_key, 0o600)
            os.chmod(_csr, 0o644)
        except Exception:
            pass
        with open(_csr, "r") as _f:
            _pem = _f.read()
        if "-----BEGIN CERTIFICATE REQUEST-----" not in _pem:
            return "FAILED: generate: CSR file is not a valid CSR"
        # The private key is NEVER included in the result: it stays in
        # the managed directory on this node, mode 0600.
        return "OK: CSR for %s:\n%s" % (_hostname, _pem.strip())
    except Exception as _e:
        return "FAILED: csr: %s" % str(_e)[:200]

def _ssl_handle_pem_to_pfx(payload):
    _p = _ssl_payload(payload)
    _workdir = None
    try:
        _hostname = _p.get("hostname")
        _pwd = _p.get("pfx_password")
        if not _ssl_valid_hostname(_hostname):
            return "FAILED: validate: hostname is invalid"
        if not _pwd or len(str(_pwd)) > 128:
            return "FAILED: validate: pfx_password is required (max 128 characters)"
        _dest_dir = _ssl_acme_dir(_hostname)
        if not _dest_dir.startswith(_SSL_DIR + "/"):
            return "FAILED: validate: hostname is invalid"
        _cert = os.path.join(_dest_dir, "fullchain.pem")
        _key = os.path.join(_dest_dir, "privkey.pem")
        if _p.get("download_url"):
            _workdir = tempfile.mkdtemp(prefix="sd_ssl_pfx_")
            try:
                _bundle = _ssl_download_bundle(_p, _workdir)
            except ValueError as _ve:
                if "checksum mismatch" in str(_ve):
                    return "FAILED: checksum mismatch"
                return "FAILED: download: %s" % str(_ve)[:200]
            try:
                _cert, _key = _ssl_split_pem_bundle(_bundle, _workdir)
            except ValueError as _ve:
                return "FAILED: validate: %s" % str(_ve)[:200]
        if not os.path.isfile(_cert) or not os.path.isfile(_key):
            return "FAILED: validate: no managed PEM certificate and key for %s on this node" % _hostname
        _pfx = os.path.join(_dest_dir, "cert.pfx")
        _c = subprocess.run(["openssl", "pkcs12", "-export", "-out", _pfx, "-inkey", _key, "-in", _cert, "-password", "pass:" + str(_pwd)], capture_output=True, text=True, timeout=30)
        if _c.returncode != 0 or not os.path.exists(_pfx):
            _err = ((_c.stderr or "").strip().splitlines() or ["conversion failed"])[-1]
            return "FAILED: convert: %s" % _err[:200]
        try:
            os.chmod(_pfx, 0o600)
        except Exception:
            pass
        _info = _ssl_cert_info(_cert)
        _fp = (_info or {}).get("thumbprint") or ""
        return "OK: %s PFX ready, thumbprint %s, path %s." % (_hostname, _fp, _pfx)
    except Exception as _e:
        return "FAILED: convert: %s" % str(_e)[:200]
    finally:
        try:
            _p.pop("pfx_password", None)
        except Exception:
            pass
        if _workdir:
            shutil.rmtree(_workdir, ignore_errors=True)

def watchdog_engine():
    while True:
        try:
            active_rules = {s: r for s, r in WATCHDOG_RULES.items() if r.get("maintenance_until", 0) < time.time()}
            if active_rules:
                info = get_systemctl_info(list(active_rules.keys()))
                for svc, rule in active_rules.items():
                    # Roadmap Phase 1 (1d): a rule for an invalid
                    # service name is never acted on.
                    if not _valid_service_name(svc):
                        continue
                    data = info.get(svc, {})
                    if data.get("LoadState") in ("not-found", "masked"): continue

                    state = data.get("ActiveState", "unknown")
                    pid = int(data.get("MainPID", "0"))
                    # Last known state per watched service: the
                    # heartbeat snapshot the master uses to keep
                    # service_catalog fresh without a new poll.
                    _LAST_SVC_STATUS[svc] = state
                    _now = time.time()
                    action, _detail = watchdog_evaluate(svc, rule, state, _now)

                    if action == "halt":
                        rule["halted_sent"] = True
                        try:
                            _df = f"/etc/systemd/system/{svc}.service.d/sd-watchdog.conf"
                            if os.path.exists(_df):
                                os.remove(_df)
                                subprocess.run(["sudo", "systemctl", "daemon-reload"], timeout=5, capture_output=True)
                        except Exception: pass
                        try:
                            _http_post(MASTER_ALERT_URL, {
                                "node_id": NODE_ID, "agent_token": AGENT_TOKEN, "agent_secret": AGENT_SECRET, "service": svc, "type": "WATCHDOG_HALTED",
                                "message": f"Service {svc} failed after max retries. Auto-heal halted to prevent crash loop.",
                                "deep_logs": "Max retries exhausted.", "custom_message": rule.get("custom_message", ""), "channel": rule.get("alert_channel", "TELEGRAM")
                            }, timeout=3)
                        except Exception: pass
                    elif action == "restart":
                        crash_logs = _crash_logs(svc)

                        subprocess.run(["sudo", "systemctl", "restart", svc], timeout=10)
                        rule["retries"] -= 1
                        rule["is_recovering"] = True
                        # A new crash restarts the stable clock: the
                        # five quiet minutes are counted from the next
                        # recovery, not from an earlier one.
                        rule["stable_since"] = 0
                        # Backoff-aware auto-heal (2026-11-18): this
                        # attempt starts the wait for the NEXT one
                        # (30 s after the 1st, 60 s after the 2nd,
                        # 120 s after the 3rd, 300 s after the 4th
                        # and later, from the stored per-service
                        # schedule). The evaluator enforces the
                        # wait, so a slow starter is not restarted
                        # on every 10 s tick and cannot burn its
                        # budget while it is still coming up. The
                        # cache save also persists retries /
                        # is_recovering, which this branch did not
                        # save before — an agent restart mid-episode
                        # no longer silently refunds the budget.
                        rule["backoff_attempt"] = int(rule.get("backoff_attempt") or 0) + 1
                        _delay = _backoff_delay_seconds(
                            rule.get("backoff") or DEFAULT_BACKOFF_SECONDS,
                            rule["backoff_attempt"])
                        rule["next_retry_at"] = _now + _delay
                        rule["backoff_logged_at"] = 0
                        _save_rules()

                        try:
                            _http_post(MASTER_ALERT_URL, {
                                "node_id": NODE_ID, "agent_token": AGENT_TOKEN, "agent_secret": AGENT_SECRET, "service": svc, "type": "CRASH_RESTART",
                                "message": f"Service {svc} crashed. Auto-restarting. Retries left: {rule['retries']}",
                                "deep_logs": crash_logs, "custom_message": rule.get("custom_message", ""), "channel": rule.get("alert_channel", "TELEGRAM")
                            }, timeout=3)
                        except Exception: pass

                    elif action == "wait_backoff":
                        # The service is down but the backoff wait
                        # for the next attempt has not elapsed yet.
                        # One log line per scheduled attempt (not
                        # one per 10 s tick): the next attempt time
                        # is recorded on the rule and visible in the
                        # agent log and in the scan_services output.
                        if rule.get("backoff_logged_at") != rule.get("next_retry_at"):
                            rule["backoff_logged_at"] = rule.get("next_retry_at")
                            _wait = int(float(rule.get("next_retry_at") or 0) - _now)
                            if _wait < 0:
                                _wait = 0
                            _log_info(
                                "Watchdog: %s is down, next restart attempt in %d seconds (backoff attempt %d of %d)."
                                % (svc, _wait, int(rule.get("backoff_attempt") or 0) + 1, int(rule.get("max_retries", 0) or 0)))

                    elif action == "recover":
                        # First sight of "running" after a crash:
                        # report the recovery and start the stable
                        # clock. The retry budget itself resets only
                        # after STABLE_PERIOD_SEC of continuous uptime
                        # ("reset_budget" below), not here.
                        rule["stable_since"] = _now
                        # A recovery starts a fresh episode: the
                        # next failure restarts immediately, so
                        # the backoff counter and pending wait are
                        # cleared here (and again on reset_budget).
                        rule["backoff_attempt"] = 0
                        rule["next_retry_at"] = 0
                        rule["backoff_logged_at"] = 0
                        try:
                            _http_post(MASTER_ALERT_URL, {
                                "node_id": NODE_ID, "agent_token": AGENT_TOKEN, "agent_secret": AGENT_SECRET, "service": svc, "type": "RECOVERY_SUCCESS",
                                "message": f"Service {svc} has successfully recovered and is now running stably.",
                                "custom_message": rule.get("custom_message", ""), "channel": rule.get("alert_channel", "TELEGRAM")
                            }, timeout=3)
                        except Exception: pass

                    elif action == "reset_budget":
                        # Roadmap Phase 1 (1b): five quiet minutes
                        # after a recovery — fresh retry budget. A
                        # halted service fixed by hand earns its
                        # budget back the same way.
                        rule["retries"] = rule.get("max_retries", 3)
                        rule["halted_sent"] = False
                        rule["is_recovering"] = False
                        rule["stable_since"] = 0
                        rule["backoff_attempt"] = 0
                        rule["next_retry_at"] = 0
                        rule["backoff_logged_at"] = 0
                        _save_rules()

                    if state == "active":
                        thresh = rule.get("cpu_alert_threshold", 0)
                        if thresh > 0:
                            cpu = get_cpu_by_pid(svc, pid)
                            if cpu > thresh:
                                last_alert = rule.get("last_cpu_alert", 0)
                                if time.time() - last_alert > 1800:
                                    rule["last_cpu_alert"] = time.time()
                                    try:
                                        _http_post(MASTER_ALERT_URL, {
                                            "node_id": NODE_ID, "agent_token": AGENT_TOKEN, "agent_secret": AGENT_SECRET, "service": svc, "type": "CPU_WARNING",
                                            "message": f"High Load Warning! {svc} is using {cpu}% CPU (Limit: {thresh}%).",
                                            "custom_message": rule.get("custom_message", ""), "channel": rule.get("alert_channel", "TELEGRAM")
                                        }, timeout=3)
                                    except Exception: pass
        except: pass
        time.sleep(10)

# Roadmap Phase 1 (1a): the persisted rule cache is loaded before the
# watchdog thread starts, so a restarted agent heals from its last
# known rules immediately — the master re-asserts the truth on the
# next heartbeat anyway, but the agent must not sit rule-less until
# then.
_load_rules()

# Roadmap Phase 5 L1: the cached backup job list is loaded the same
# way, so a restarted agent keeps checking its backup targets until
# the master re-asserts the list on the next heartbeat.
_backup_load_jobs()

# Roadmap Phase 5 L2: the persisted L2 state (last run / test
# times, canary hashes, pending reports) is loaded the same way,
# so a restarted agent resumes its schedule instead of starting
# over — and a restore it already reported is not reported twice.
_backup_l2_load_state()

threading.Thread(target=watchdog_engine, daemon=True).start()

# Roadmap Phase 0 (2026-11-17): the agent local port is CLOSED. It used
# to listen on all interfaces for set_rule/maintenance pushes from the
# master, authenticated only by knowledge of the shared fleet token —
# any LAN host holding the token could push rules, and the agent could
# not tell the master from anyone else. Both actions already arrive
# over the authenticated heartbeat command channel instead, so nothing
# is lost; the port served nothing else. (The transient ACME challenge
# server below is unrelated: it serves one token path on port 80 for
# seconds, then stops.)

# --- Phase 6: OTA checksum verification -------------------------
# The master stages a SHA-256 of the exact inner agent code (see
# app/core/agent_updates.py: placeholders blanked, LF endings).
# The agent canonicalises the downloaded code the same way before
# hashing: blank the values of the placeholder-derived assignments,
# blank the master base URL wherever it appears (enrol URLs), and
# normalise the enrolment-code comparison literal. A mismatch means
# the download is not the staged package.
_OTA_CANON_NAMES = ("AGENT_VERSION", "MASTER_ALERT_URL",
                    "MASTER_HEARTBEAT_URL", "MASTER_RESULT_URL",
                    "MASTER_POLL_URL",
                    "INSTALL_ID", "ENROLL_CODE", "AGENT_TOKEN")


def _ota_canonical_code(code):
    """Canonical form of downloaded inner agent code for hashing."""
    import re as _re
    code = code.replace("\r\n", "\n").replace("\r", "\n")
    for _name in _OTA_CANON_NAMES:
        code = _re.sub(r"(?m)^(\s*" + _name + r"\s*=\s*).*$",
                       r'\1""', code)
    try:
        _base = MASTER_HEARTBEAT_URL.split("/api/v1/")[0]
        if _base:
            code = code.replace(_base, "")
    except Exception:
        pass
    code = _re.sub(r"ENROLL_CODE\s*!=\s*\"[^\"]*\"",
                   "ENROLL_CODE != \"\"", code)
    return code


def _ota_sha256(code):
    """SHA-256 of the canonical form (must match the master's)."""
    import hashlib as _hl
    return _hl.sha256(_ota_canonical_code(code).encode("utf-8")).hexdigest()


def _self_destruct():
    import subprocess
    try: subprocess.run(["systemctl", "set-property", "server-doctor-agent", "Restart=no"], timeout=10, capture_output=True)
    except: pass
    # Fixed command string only — no service name, log line or any
    # other agent/master-supplied data is ever interpolated into it
    # (Roadmap Phase 1, 1d: the shell-injection audit). The systemd-run
    # path above is preferred; this is the fallback for a host
    # without systemd-run.
    _killer = "systemctl disable server-doctor-agent 2>/dev/null; rm -f /etc/systemd/system/server-doctor-agent.service; systemctl daemon-reload 2>/dev/null; rm -rf /opt/server-doctor"
    try: subprocess.run(["systemd-run", "--unit=server-doctor-uninstall", "--service-type=oneshot", "--quiet", "/bin/bash", "-c", _killer], timeout=15, capture_output=True)
    except:
        try: os.system(_killer)
        except: pass
    os._exit(0)

while True:
    try:
        _iter_start = time.time()
        if _HAS_PSUTIL:
            _cpu_pct = psutil.cpu_percent(interval=None)
            _ram_pct = psutil.virtual_memory().percent
            _dsk_pct = psutil.disk_usage('/').percent
        else:
            _cpu_pct, _ram_pct, _dsk_pct = 0.0, 0.0, 0.0
            try:
                _la = os.getloadavg()[0]
                _nc = os.cpu_count() or 1
                _cpu_pct = round(min(100.0, (_la / _nc) * 100.0), 1)
            except Exception: pass
            try:
                _mi = {}
                with open("/proc/meminfo") as _mf:
                    for _ml in _mf:
                        _p = _ml.split(":")
                        if len(_p) == 2: _mi[_p[0].strip()] = int(_p[1].strip().split()[0])
                _mt = _mi.get("MemTotal", 1)
                _ma = _mi.get("MemAvailable", _mi.get("MemFree", 0))
                _ram_pct = round(((_mt - _ma) / _mt) * 100.0, 1)
            except Exception: pass
            try:
                _sv = os.statvfs("/")
                _dt = _sv.f_blocks * _sv.f_frsize
                _df = _sv.f_bavail * _sv.f_frsize
                if _dt > 0: _dsk_pct = round(((_dt - _df) / _dt) * 100.0, 1)
            except Exception: pass
        up_sec = int(time.time() - STATIC_BOOT_TIME)
        uptime_str = f"{up_sec // 86400}d {(up_sec % 86400) // 3600}h {(up_sec % 3600) // 60}m"

        data = {
            "node_id": NODE_ID, "os_type": "Linux", "hostname": socket.gethostname(), "os_version": get_os_version(),
            "cpu_usage": _cpu_pct, "ram_usage": _ram_pct, "disk_usage": _dsk_pct,
            "uptime": uptime_str, "agent_token": AGENT_TOKEN, "agent_version": AGENT_VERSION, "install_id": INSTALL_ID, "agent_secret": AGENT_SECRET,
            # Roadmap Phase 1 (1a): the agent reports its cached rule
            # version and the last known state of each watched service
            # on the heartbeat it already sends — no new request, no
            # new load. The master answers with a rules_sync payload
            # only when the versions differ.
            "rules_version": RULES_VERSION, "svc_snapshot": dict(_LAST_SVC_STATUS)
        }

        # Roadmap Phase 3: the agent view of the Telephony Pack.
        # _telephony_collect() returns None on a node that is not a
        # PBX (no AMI credentials file), so non-telephony nodes send
        # nothing extra at all. On a PBX node the snapshot is cached
        # for 60 s inside the collector, so this costs one AMI
        # session a minute, not one per heartbeat.
        _telephony_snapshot = _telephony_collect()
        if _telephony_snapshot is not None:
            data["telephony"] = _telephony_snapshot

        # Roadmap Phase 5 L1: the Backup Manager agent view. Returns
        # None on a node with no backup jobs, so such a node sends
        # nothing extra at all. On a configured node the check is
        # cached for 60 s inside the collector, so this costs one
        # bounded scan a minute, not one per heartbeat. The version
        # tells the Master which job list this agent already holds.
        _backup_snapshot = _backup_collect()
        if _backup_snapshot is not None:
            data["backups"] = _backup_snapshot
        data["backup_jobs_version"] = _BACKUP_JOBS_VERSION

        # Roadmap Phase 5 L2: the orchestration report (engines
        # present + pending run / restore-test / restore reports).
        # None on a node with no backup jobs; otherwise a small
        # cached payload — a run report is sent once and dropped
        # from the outbox only after a 200 response (see
        # _backup_l2_ack below), so a failed heartbeat re-sends it
        # and the Master dedups by report_id.
        _backup_l2_snapshot = _backup_l2_collect()
        if _backup_l2_snapshot is not None:
            data["backup_l2"] = _backup_l2_snapshot

        # Phase 7: the cached patch scan rides the heartbeat (at most
        # one real scan per 6 h; the dict is small and the master
        # stores it only when the scan timestamp changed).
        _patch_snapshot = _patch_collect()
        if _patch_snapshot is not None:
            data["patch"] = _patch_snapshot

        _hcode, resp = _http_post(MASTER_HEARTBEAT_URL, data, timeout=5)
        if _hcode == 200:
            if resp.get("status") == "terminate": _self_destruct()
            # Roadmap Phase 1 (1a): the master is the only authority
            # for rules. A rules_sync payload replaces the whole
            # cached rule set (a missing service is a deleted rule).
            _sync = resp.get("rules_sync")
            if isinstance(_sync, dict):
                _apply_rules_sync(_sync)
            # Roadmap Phase 5 L1: a job list from the Master replaces
            # the cached list (an empty list clears it). Only applied
            # when the Master sends one — unchanged job lists cost
            # nothing per heartbeat.
            _bk = resp.get("backup_jobs")
            if isinstance(_bk, dict):
                _backup_apply_jobs(_bk)
            # Roadmap Phase 5 L2: the Master received the pending
            # run / test / restore reports — drop them from the
            # outbox so they are not sent again.
            _backup_l2_ack()
            if resp.get("commands"):
                _FAST_POLL_UNTIL = time.time() + 45
            _all_cmds = list(_PENDING_PUSH_CMDS)
            _PENDING_PUSH_CMDS.clear()
            _all_cmds.extend(resp.get("commands", []))
            for cmd in _all_cmds:
                action, payload, cmd_id = cmd.get("action"), cmd.get("payload", {}), cmd.get("cmd_id")
                # Security Round (2026-11-18): a sealed command must be
                # unsealed before it is executed. ANY unseal failure
                # (tampered payload, wrong key, missing key) is
                # reported as sealed_decrypt_failed and the command is
                # NEVER executed.
                if cmd.get("sealed"):
                    _unsealed = _unseal_command(payload)
                    if _unsealed is None:
                        try: _http_post(MASTER_RESULT_URL, {"cmd_id": cmd_id, "node_id": NODE_ID, "result": "SEALED_COMMAND_REJECTED: sealed payload could not be decrypted or failed authentication. Command was not executed.", "agent_token": AGENT_TOKEN, "agent_secret": AGENT_SECRET}, timeout=10)
                        except: pass
                        continue
                    payload = _unsealed
                result_out = ""
                # Roadmap Phase 3: telephony_restart runs its
                # call-aware wait in a background thread, which posts
                # the command result itself when it finishes. This
                # flag stops the loop below from posting a second,
                # premature result for that command.
                _skip_result = False
                if action == "reboot":
                    # Roadmap Phase 1 (1d): no shell at all — the old
                    # fixed string ("sleep 3 && sudo reboot",
                    # shell=True) was constant and therefore safe, but
                    # a timer plus an argument list removes the shell
                    # from this path entirely, so the class of bug
                    # cannot recur here if the command ever becomes
                    # data-driven.
                    threading.Timer(3.0, lambda: subprocess.run(["sudo", "reboot"], capture_output=True, timeout=10)).start()
                    result_out = "Linux Server Rebooting..."
                elif action == "poweroff":
                    threading.Timer(3.0, lambda: subprocess.run(["sudo", "poweroff"], capture_output=True, timeout=10)).start()
                    result_out = "Linux Server Powering Off..."
                elif action == "uninstall":
                    try: _http_post(MASTER_RESULT_URL, {"cmd_id": cmd_id, "node_id": NODE_ID, "result": "Agent self-uninstall initiated.", "agent_token": AGENT_TOKEN, "agent_secret": AGENT_SECRET}, timeout=10)
                    except: pass
                    _self_destruct()
                elif action == "scan_services":
                    # Zero-load on-demand discovery: get active/failed/running service units in 1 call
                    dyn_svcs = set(WATCHLIST) | set(WATCHDOG_RULES.keys())
                    try:
                        lu = subprocess.run(
                            ["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager"],
                            capture_output=True, text=True, timeout=6
                        ).stdout
                        _skip_prefixes = (
                            "systemd-", "user@", "user-runtime-dir@", "getty@", "serial-getty@",
                            "kmod-static", "plymouth-", "dracut-", "initrd-", "lvm2-", "multipathd",
                            "console-setup", "keyboard-setup", "setvtrgb", "apparmor", "udev"
                        )
                        for _ln in lu.splitlines():
                            _parts = _ln.split()
                            if not _parts:
                                continue
                            _u = _parts[0]
                            if _u.endswith(".service"):
                                _sn = _u[:-8]
                                if _sn and not _sn.startswith(_skip_prefixes) and "@" not in _sn:
                                    dyn_svcs.add(_sn)
                    except Exception:
                        pass
                    svcs = sorted(list(dyn_svcs))
                    info = get_systemctl_info(svcs)
                    found = []
                    for s in svcs:
                        d = info.get(s, {})
                        if d.get("LoadState") not in ("not-found", "masked", None, ""):
                            pid = int(d.get("MainPID", "0") or 0)
                            rule = WATCHDOG_RULES.get(s, {})
                            found.append({
                                "name": s, "display_name": d.get("Description") or s, "start_type": (d.get("UnitFileState") or "auto").lower(), "status": d.get("ActiveState", "unknown"), "cpu": get_cpu_by_pid(s, pid),
                                "auto_start": rule.get("auto_start", False), "max_retries": rule.get("max_retries", -1),
                                "retries": rule.get("retries", 0), "next_retry_at": rule.get("next_retry_at", 0), "cpu_alert_threshold": rule.get("cpu_alert_threshold", 0),
                                "in_maintenance": rule.get("maintenance_until", 0) > time.time(),
                                "alert_channel": rule.get("alert_channel", "TELEGRAM"), "custom_message": rule.get("custom_message", "")
                            })
                    result_out = json.dumps(found)
                elif action == "upgrade_agent":
                    try:
                        _base_u = MASTER_RESULT_URL.split("/api/v1/")[0]
                        _rec_id = payload.get("record_id")
                        if _rec_id:
                            _u_url = f"{_base_u}/api/v1/installers/agent/{_rec_id}/install.sh?token={AGENT_TOKEN}&upgrade=1"
                        else:
                            _u_url = f"{_base_u}/api/v1/installers/install.sh?token={AGENT_TOKEN}&upgrade=1"
                        _chk = subprocess.run(["curl", "-ksSL", "--max-time", "10", "-o", "/tmp/sd_ota_install.sh", _u_url], capture_output=True, text=True)
                        if _chk.returncode == 0 and os.path.exists("/tmp/sd_ota_install.sh") and os.path.getsize("/tmp/sd_ota_install.sh") > 500:
                            with open("/tmp/sd_ota_install.sh", "r") as _f:
                                _raw_sh = _f.read()
                            _m1 = "cat << 'PY_EOF' > /opt/server-doctor/agent.py\n"
                            _m2 = "\nPY_EOF"
                            if _m1 in _raw_sh and _m2 in _raw_sh:
                                _py_code = _raw_sh.split(_m1, 1)[1].split(_m2, 1)[0] + "\n"
                                # Phase 6: checksum-verified download. The
                                # master stages a SHA-256 of the exact inner
                                # code (canonicalised — see _ota_sha256); a
                                # mismatch means this is not the staged
                                # package (corrupt download, or a template
                                # swapped mid-flight) and the running agent
                                # is kept. A command with no hash (queued
                                # before this build) proceeds as before.
                                _exp_sha = (payload.get("linux_sha256") or "")
                                if not _exp_sha:
                                    result_out = "FAILED: No checksum in upgrade command; refused (fail-safe). Agent kept running."
                                elif _ota_sha256(_py_code) != _exp_sha:
                                    result_out = ("FAILED: Downloaded agent code "
                                                  "checksum mismatch (expected %s, got %s). "
                                                  "Agent kept running on the current version."
                                                  % (_exp_sha[:16], _ota_sha256(_py_code)[:16]))
                                else:
                                    _new_py = "/opt/server-doctor/agent.py.new"
                                    with open(_new_py, "w") as _nf:
                                        _nf.write(_py_code)
                                    _v_py = "/opt/server-doctor/venv/bin/python3"
                                    _pyc = subprocess.run([_v_py, "-m", "py_compile", _new_py], capture_output=True, text=True)
                                    if _pyc.returncode == 0:
                                        os.replace(_new_py, "/opt/server-doctor/agent.py")
                                        threading.Thread(target=lambda: (time.sleep(2), os._exit(0)), daemon=True).start()
                                        result_out = "OK: Atomic in-place Linux Agent upgrade completed (restarting via systemd)."
                                    else:
                                        try: os.remove(_new_py)
                                        except Exception: pass
                                        result_out = f"FAILED: New agent syntax check failed (aborted safely): {_pyc.stderr[:120]}"
                            else:
                                result_out = "FAILED: Downloaded OTA payload missing PY_EOF markers (agent kept running)."
                        else:
                            result_out = "FAILED: Could not download installer from Master (agent kept running)."
                    except Exception as _ue:
                        result_out = f"FAILED: OTA upgrade error: {_ue}"
                elif action == "set_rule":
                    # Roadmap Phase 1 (1a/1d): the master is the only
                    # authority. A set_rule carries rule_version; a
                    # version older than the one already held for the
                    # service is stale (a queued command overtaken by
                    # a newer rule) and is ignored, never applied. A
                    # delete action removes the rule from the cache.
                    # An invalid service name is refused before
                    # anything is stored. Every accepted change is
                    # persisted to disk at once.
                    svc = payload.get("service")
                    if svc and _valid_service_name(svc):
                        try:
                            _rv = int(payload.get("rule_version") or 0)
                        except Exception:
                            _rv = 0
                        if payload.get("rule_action") == "delete":
                            _old_ver = 0
                            try:
                                _old_ver = int(WATCHDOG_RULES.get(svc, {}).get("version") or 0)
                            except Exception:
                                _old_ver = 0
                            if svc in WATCHDOG_RULES and (_rv == 0 or _rv >= _old_ver):
                                del WATCHDOG_RULES[svc]
                                if svc in WATCHLIST:
                                    WATCHLIST.remove(svc)
                                globals()["RULES_VERSION"] = max(RULES_VERSION, _rv)
                                _save_rules()
                                result_out = f"Rule removed for {svc}"
                            elif svc in WATCHDOG_RULES:
                                result_out = f"Ignored stale rule delete for {svc} (version {_rv} < {_old_ver})"
                            else:
                                result_out = f"No rule for {svc}"
                        else:
                            _old = WATCHDOG_RULES.get(svc, {})
                            _old_ver = 0
                            try:
                                _old_ver = int(_old.get("version") or 0)
                            except Exception:
                                _old_ver = 0
                            if _rv == 0 or _rv >= _old_ver:
                                if svc not in WATCHLIST:
                                    WATCHLIST.append(svc)
                                _max_r = int(payload.get("max_retries", 3))
                                # Backoff schedule (2026-11-18): the
                                # payload carries backoff_json when
                                # the master sends it; otherwise the
                                # stored schedule is kept, never
                                # reset to default by a set_rule
                                # that says nothing about backoff.
                                _bj = payload.get("backoff_json") or _old.get("backoff_json") or "[30,60,120,300]"
                                _bo = _parse_backoff_schedule(_bj)
                                if _rv > _old_ver or not _old:
                                    _retries = _max_r
                                    _is_rec = False
                                    _halted_sent = False
                                    _stable_since = 0
                                    _backoff_attempt = 0
                                    _next_retry_at = 0
                                    _backoff_logged_at = 0
                                else:
                                    _retries = int(_old.get("retries", _max_r))
                                    if _retries > _max_r:
                                        _retries = _max_r
                                    _is_rec = bool(_old.get("is_recovering"))
                                    _halted_sent = bool(_old.get("halted_sent"))
                                    _stable_since = _old.get("stable_since") or 0
                                    try:
                                        _backoff_attempt = int(_old.get("backoff_attempt") or 0)
                                    except Exception:
                                        _backoff_attempt = 0
                                    try:
                                        _next_retry_at = float(_old.get("next_retry_at") or 0)
                                    except Exception:
                                        _next_retry_at = 0
                                    _backoff_logged_at = _old.get("backoff_logged_at") or 0
                                WATCHDOG_RULES[svc] = {
                                    "auto_start": bool(payload.get("auto_start", True)),
                                    "max_retries": _max_r,
                                    "retries": _retries,
                                    "cpu_alert_threshold": payload.get("cpu_alert_threshold", 0),
                                    "maintenance_until": payload.get("maintenance_until", 0),
                                    "alert_channel": payload.get("alert_channel", "TELEGRAM"),
                                    "custom_message": payload.get("custom_message", ""),
                                    "desired_state": payload.get("desired_state") or _old.get("desired_state", "keep_running"),
                                    "halted": bool(payload.get("halted")),
                                    "halted_until": payload.get("halted_until") or _old.get("halted_until", 0),
                                    "is_recovering": _is_rec,
                                    "halted_sent": _halted_sent,
                                    "stable_since": _stable_since,
                                    "last_cpu_alert": _old.get("last_cpu_alert", 0),
                                    "backoff_json": _bj,
                                    "backoff": _bo,
                                    "backoff_attempt": _backoff_attempt,
                                    "next_retry_at": _next_retry_at,
                                    "backoff_logged_at": _backoff_logged_at,
                                    "version": _rv,
                                }
                                globals()["RULES_VERSION"] = max(RULES_VERSION, _rv)
                                _save_rules()
                                result_out = f"Policy synced for {svc}"
                            else:
                                result_out = f"Ignored stale rule for {svc} (version {_rv} < {_old_ver})"
                    elif svc:
                        result_out = "DENIED: Invalid service name."
                elif action == "maintenance":
                    svc = payload.get("service")
                    hrs = payload.get("hours", 0)
                    if svc and _valid_service_name(svc):
                        if svc not in WATCHDOG_RULES:
                            WATCHDOG_RULES[svc] = {
                                "auto_start": False, "max_retries": 3, "retries": 3, "cpu_alert_threshold": 0,
                                "maintenance_until": 0, "alert_channel": "NONE", "custom_message": "",
                                "desired_state": "keep_running", "halted": False, "halted_until": 0,
                                "is_recovering": False, "halted_sent": False, "last_cpu_alert": 0,
                                "stable_since": 0, "version": 0,
                                "backoff_json": "[30,60,120,300]", "backoff": list(DEFAULT_BACKOFF_SECONDS),
                                "backoff_attempt": 0, "next_retry_at": 0, "backoff_logged_at": 0
                            }
                        WATCHDOG_RULES[svc]["maintenance_until"] = (time.time() + (hrs * 3600)) if hrs > 0 else 0
                        try:
                            _mrv = int(payload.get("rule_version") or 0)
                            if _mrv:
                                globals()["RULES_VERSION"] = max(RULES_VERSION, _mrv)
                                WATCHDOG_RULES[svc]["version"] = max(
                                    int(WATCHDOG_RULES[svc].get("version") or 0), _mrv)
                        except Exception:
                            pass
                        _save_rules()
                        result_out = f"Maintenance updated for {svc}"
                    elif svc:
                        result_out = "DENIED: Invalid service name."
                elif action == "service_action":
                    c = payload.get("command", "")
                    s = payload.get("service", "")
                    if not _valid_service_name(s):
                        result_out = "DENIED: Invalid service name."
                    elif s in ("server-doctor-agent", "server-doctor-agent.service", "systemd-journald", "systemd-udevd"):
                        result_out = f"DENIED: Protected service {s}."
                    elif c in ["start", "stop", "restart"]:
                        try:
                            # Gentle native systemctl call — exact same as admin running systemctl.
                            # Argument list, never a shell: the service
                            # name is one argv element (and was
                            # allowlist-validated above), so hostile
                            # input is data, never code.
                            proc = subprocess.run(["sudo", "systemctl", c, s], capture_output=True, text=True, timeout=25)
                            time.sleep(1)
                            actual = subprocess.run(["systemctl", "is-active", s], capture_output=True, text=True, timeout=5).stdout.strip()
                            want_active = c in ("start", "restart")
                            if want_active and actual == "active":
                                if s in WATCHDOG_RULES:
                                    WATCHDOG_RULES[s]["retries"] = WATCHDOG_RULES[s]["max_retries"]
                                    WATCHDOG_RULES[s]["halted_sent"] = False
                                    # Roadmap Phase 1 (1c): an explicit
                                    # admin start clears the manual-stop
                                    # intent — the service should run
                                    # again, and the watchdog may heal
                                    # it from now on.
                                    WATCHDOG_RULES[s]["desired_state"] = "keep_running"
                                    WATCHDOG_RULES[s]["is_recovering"] = False
                                    WATCHDOG_RULES[s]["stable_since"] = 0
                                    # An explicit admin start also
                                    # clears any pending backoff wait.
                                    WATCHDOG_RULES[s]["backoff_attempt"] = 0
                                    WATCHDOG_RULES[s]["next_retry_at"] = 0
                                    WATCHDOG_RULES[s]["backoff_logged_at"] = 0
                                    _save_rules()
                                result_out = f"OK: {s} is running."
                            elif (not want_active) and actual in ("inactive", "failed", "deactivating"):
                                if s in WATCHDOG_RULES:
                                    # Roadmap Phase 1 (1c): a manual
                                    # stop is durable intent, not a
                                    # crash. The watchdog must not
                                    # restart this service until an
                                    # admin starts it again (or the
                                    # master sends a newer rule).
                                    WATCHDOG_RULES[s]["desired_state"] = "intentionally_stopped"
                                    WATCHDOG_RULES[s]["is_recovering"] = False
                                    WATCHDOG_RULES[s]["stable_since"] = 0
                                    # A service stopped on purpose has
                                    # nothing to retry: clear any
                                    # pending backoff wait.
                                    WATCHDOG_RULES[s]["backoff_attempt"] = 0
                                    WATCHDOG_RULES[s]["next_retry_at"] = 0
                                    WATCHDOG_RULES[s]["backoff_logged_at"] = 0
                                    _save_rules()
                                result_out = f"OK: {s} is stopped."
                            else:
                                err_tail = (proc.stderr or proc.stdout or "").strip()
                                result_out = f"FAILED: {s} is '{actual}' after {c}. {err_tail[-300:]}"
                        except Exception as _se:
                            result_out = f"FAILED: {_se}"
                    else:
                        result_out = f"FAILED: Unknown command '{c}'"
                elif action == "rotate_secret":
                    # Roadmap Phase 0: fleet-token migration. The master
                    # issues a per-agent secret over the authenticated
                    # command channel; the agent stores it in config.json
                    # (0600, same as enrollment) and uses it from the
                    # next heartbeat on. The result below is posted with
                    # the NEW secret, which is how the master knows the
                    # migration completed. (This loop runs at module
                    # level, so the assignment updates the global.)
                    _new_secret = str(payload.get("secret", ""))
                    if _new_secret:
                        try:
                            os.makedirs("/etc/server-doctor", exist_ok=True)
                            with os.fdopen(os.open(CONFIG_PATH, os.O_CREAT | os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW, 0o600), "w") as _f:
                                json.dump({"node_id": NODE_ID, "secret": _new_secret}, _f)
                            os.chmod(CONFIG_PATH, 0o600)
                            AGENT_SECRET = _new_secret
                            result_out = "OK: SECRET_STORED"
                        except Exception as _rse:
                            result_out = f"FAILED: Could not store the new agent secret: {_rse}"
                    else:
                        result_out = "FAILED: No secret in the rotate_secret command."
                elif action == "telephony_reload":
                    # Roadmap Phase 3: reload before restart. The
                    # reload command comes from a fixed allowlist —
                    # a master-supplied string is never executed.
                    # "asterisk -rx" runs the command as one argv
                    # element (no shell). After the reload the agent
                    # re-checks AMI: when the trunks are registered
                    # again the reload fixed it, and the master can
                    # close the heal job without any restart.
                    _svc = payload.get("service", "")
                    _reload_cmd = payload.get("reload_command", "")
                    if not _valid_service_name(_svc):
                        result_out = "DENIED: Invalid service name."
                    elif _reload_cmd not in TELEPHONY_RELOAD_ALLOWLIST:
                        result_out = ("DENIED: Unknown reload command.")
                    else:
                        try:
                            _rp = subprocess.run(
                                ["asterisk", "-rx", _reload_cmd],
                                capture_output=True, text=True, timeout=15)
                            _after = _telephony_collect_fresh()
                            _trunks_ok = False
                            if _after is not None:
                                _trunks = _after.get("trunks") or []
                                _trunks_ok = bool(_trunks) and all(
                                    _t.get("registered") for _t in _trunks)
                            if _rp.returncode == 0 and _trunks_ok:
                                result_out = ("OK: Reload '%s' completed "
                                              "and all trunks are "
                                              "registered again."
                                              % _reload_cmd)
                            elif _rp.returncode == 0:
                                result_out = ("FAILED: Reload '%s' ran but "
                                              "the trunks are still not "
                                              "all registered."
                                              % _reload_cmd)
                            else:
                                _err = ((_rp.stderr or _rp.stdout)
                                        or "").strip()
                                result_out = ("FAILED: Reload '%s' failed. "
                                              "%s" % (_reload_cmd,
                                                      _err[-300:]))
                        except Exception as _re:
                            result_out = ("FAILED: Reload failed: %s" % _re)
                elif action == "telephony_restart":
                    # Roadmap Phase 3: call-aware restart. The wait
                    # runs in _telephony_restart_worker (background
                    # thread) so the heartbeat loop never stalls for
                    # up to the timeout; the worker posts the command
                    # result itself when it finishes, so this branch
                    # must NOT post a result below (_skip_result).
                    _svc = payload.get("service", "")
                    try:
                        _timeout = int(payload.get("timeout_sec") or 600)
                    except Exception:
                        _timeout = 600
                    _timeout = max(60, min(3600, _timeout))
                    if not _valid_service_name(_svc):
                        result_out = "DENIED: Invalid service name."
                    elif _svc in ("server-doctor-agent",
                                  "server-doctor-agent.service"):
                        result_out = "DENIED: Protected service %s." % _svc
                    else:
                        threading.Thread(
                            target=_telephony_restart_worker,
                            args=(cmd_id, _svc, _timeout),
                            daemon=True).start()
                        _skip_result = True
                        result_out = ""
                elif action == "fetch_logs":
                    s = payload.get("service", "")
                    # Roadmap Phase 1 (1d): argument list already, but
                    # an invalid name never reaches journalctl at all.
                    if not _valid_service_name(s):
                        result_out = "DENIED: Invalid service name."
                    else:
                        c = subprocess.run(["sudo", "journalctl", "-u", s, "-n", "40", "--no-pager", "-q"], capture_output=True, text=True, timeout=6)
                        result_out = c.stdout if (c.stdout and c.stdout.strip()) else f"No recent service logs in systemd journal for {s}."
                elif action == "ssl_scan":
                    result_out = _ssl_handle_scan(payload)
                elif action == "ssl_install":
                    result_out = _ssl_handle_install(payload)
                elif action == "ssl_selfsigned":
                    result_out = _ssl_handle_selfsigned(payload)
                elif action == "ssl_remove":
                    result_out = _ssl_handle_remove(payload)
                elif action == "ssl_csr":
                    result_out = _ssl_handle_csr(payload)
                elif action == "ssl_acme_challenge":
                    result_out = _ssl_handle_acme_challenge(payload)
                elif action == "ssl_acme_challenge_stop":
                    result_out = _ssl_handle_acme_challenge_stop(payload)
                elif action == "ssl_pem_to_pfx":
                    result_out = _ssl_handle_pem_to_pfx(payload)
                elif action == "patch_install":
                    # Phase 7: approved patch install. Runs in a
                    # background thread (an install takes minutes);
                    # the worker posts the result itself.
                    threading.Thread(target=_patch_install_worker,
                                     args=(cmd_id, payload),
                                     daemon=True).start()
                    _skip_result = True
                    result_out = ""
                elif action == "runbook_run":
                    # Phase 7: library script run. Background thread;
                    # the worker posts the captured output itself.
                    threading.Thread(target=_runbook_run_worker,
                                     args=(cmd_id, payload),
                                     daemon=True).start()
                    _skip_result = True
                    result_out = ""
                elif action == "backup_restore":
                    # Roadmap Phase 5 L2: a wizard restore runs in a
                    # background thread (it can take minutes) and
                    # posts its own command result when it finishes,
                    # exactly like the Telephony Pack's call-aware
                    # restart worker. An unknown job is refused
                    # outright — a restore never runs for a job this
                    # node does not hold.
                    _bk_job = None
                    for _j in _BACKUP_JOBS:
                        if str(_j.get("job_id")) == str(payload.get("job_id")):
                            _bk_job = _j
                            break
                    if _bk_job is None:
                        result_out = "FAILED: Unknown backup job for this node."
                    else:
                        _skip_result = True
                        threading.Thread(target=_backup_l2_restore_worker,
                                         args=(cmd_id, _bk_job, payload),
                                         daemon=True).start()
                        result_out = ""
                if cmd_id and not _skip_result:
                    _http_post(MASTER_RESULT_URL, {"cmd_id": cmd_id, "node_id": NODE_ID, "result": result_out, "agent_token": AGENT_TOKEN, "agent_secret": AGENT_SECRET}, timeout=10)
            # Phase 6: push command channel (long-poll). After the
            # heartbeat, hold one request open to the master (up to
            # 12 s); the master answers at once when a command is
            # queued. Polled commands go to _PENDING_PUSH_CMDS and
            # run on the NEXT loop pass through the same handler as
            # heartbeat commands — no second execution path, no new
            # thread. A poll error/timeout means "no commands": the
            # heartbeat stays the fallback. Telemetry never rides
            # the poll.
            try:
                _pcode, _presp = _http_post(MASTER_POLL_URL, {"node_id": NODE_ID, "agent_token": AGENT_TOKEN, "agent_secret": AGENT_SECRET, "install_id": INSTALL_ID, "wait_sec": 12}, timeout=15)
                if _pcode == 200 and isinstance(_presp, dict):
                    if _presp.get("status") == "terminate":
                        _self_destruct()
                    _polled = _presp.get("commands") or []
                    if _polled:
                        _PENDING_PUSH_CMDS.extend(_polled)
                        _FAST_POLL_UNTIL = time.time() + 45
            except Exception:
                pass
    except Exception as e:
        try:
            _lp = "/opt/server-doctor/agent.log"
            if os.path.exists(_lp) and os.path.getsize(_lp) > 5242880: os.remove(_lp)
            with open(_lp, "a") as logf: logf.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] ERROR: {str(e)}\n")
        except: pass
    # Roadmap Phase 5 L2: once a minute (time-gated inside), start
    # a due backup run. The check is a timestamp compare; a run
    # itself starts in a background thread.
    _backup_l2_tick()
    time.sleep(3 if time.time() < _FAST_POLL_UNTIL else max(3, 15 - (time.time() - _iter_start)))
PY_EOF

echo "🚀 [6/6] Registering Systemd Service..."
sudo cat << 'SVC_EOF' > /etc/systemd/system/server-doctor-agent.service
[Unit]
Description=Server Doctor Agent
After=network.target
[Service]
ExecStart=/opt/server-doctor/venv/bin/python3 /opt/server-doctor/agent.py
Restart=always
User=root
CPUQuota=15%
MemoryMax=250M
MemorySwapMax=0
[Install]
WantedBy=multi-user.target
SVC_EOF

sudo systemctl daemon-reload; sudo systemctl enable server-doctor-agent; sudo systemctl restart server-doctor-agent
echo "⏳ Verifying installation with Master..."
VERIFY_OK=0
for i in $(seq 1 10); do
    sleep 3
    if curl -sSf --max-time 5 "${MASTER_URL}/api/v1/installers/verify/{{INSTALL_ID}}" 2>/dev/null | grep -q '"verified":true\|"verified": true'; then
        VERIFY_OK=1
        break
    fi
done
if [ "$VERIFY_OK" -eq 1 ]; then
    echo "✅ VERIFIED: Linux Enterprise Agent installed and heartbeating (backend-confirmed)."
else
    echo "⚠️ WARNING: Service started, but backend verification timed out (30s). Check /opt/server-doctor/agent.log."
    exit 1
fi
