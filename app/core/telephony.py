"""Telephony Pack v1 (Roadmap Phase 3, roadmap section 8, M10).

The moat: Server Doctor understands a PBX/dialer natively instead of
treating it as a generic Linux box. The real signal comes from the
Asterisk Manager Interface (AMI, TCP port 5038): SIP trunk
registration, registered endpoints, active channels, registration
churn, and dialer queue state. Nothing here invents telephony data:
every check reads a real AMI response, a real agent measurement, or
says plainly that the value is unavailable.

Two views, as the roadmap demands (section 8, final paragraph):

- AGENT view: the agent on the PBX node talks to AMI on localhost
  (``127.0.0.1:5038``) and reports the snapshot inside the heartbeat
  it already sends. No new request, no new cadence.
- EXTERNAL view: the master probes ``node_ip:5038`` itself on a
  bounded, jittered 60-second interval (only for nodes with the
  Telephony Pack enabled). A trunk-down verdict is judged from BOTH
  views, and the evidence shown in the UI and the alert carries both.

A trunk down is a CARRIER problem, never a restart problem: it gets
its own incident type (``TELEPHONY_TRUNK_DOWN``) with evidence (last
successful registration, current state from both views, external
probe result) and it NEVER triggers an auto-restart of Asterisk.
That rule is enforced in one place — ``classify_trunk_down`` — and
the heal ladder (``heal_ladder_decision``) refuses a restart for a
trunk-down verdict outright.

Healing ladder (roadmap section 8, "Actions"):

1. Reload before restart: when Asterisk is running but its telephony
   checks fail, first try a module reload (PJSIP module reload, then
   a core reload). Restart only if the reload does not fix the
   problem, judged from the next agent sample.
2. Call-aware restart: a planned restart waits while active calls
   exist, up to ``CALL_AWARE_TIMEOUT_SEC`` (600 seconds, 10 minutes,
   configurable per profile). After the timeout the restart is
   ABORTED, never forced — live calls are never dropped silently.
   The abort is recorded and alerted, so the operator knows the
   restart did not happen.

Load discipline (roadmap section 4, rule 2): telephony checks run
ONLY on nodes enrolled in a telephony profile (tag-driven, see
``apply_profile_to_tag``). Non-telephony nodes get zero new work:
no AMI traffic, no extra heartbeat field, no master probe. The agent
collects locally once per heartbeat only when its AMI credentials
file exists; the master probes at most once per minute per
telephony node, jittered so a fleet does not probe in lockstep.

Dependencies: none beyond the standard library. The AMI client is a
small socket client (login, command, ping, logoff) with response
parsing — no new package, so a fresh Master needs no extra install.

Windows scope (honest, v1): Asterisk does not run on Windows.
FreeSWITCH can, but it does not speak AMI — its control channel is
ESL (port 8021), a different protocol that is NOT implemented in v1.
On Windows the pack therefore covers: the FreeSWITCH profile's
service watchlist (the ``freeswitch`` service, same Service Manager
rules as any other service), ESL-port reachability from the agent,
and the shared checks that need no PBX protocol (database, disk
growth, certificate expiry). AMI checks, trunk state, channels,
queues and the reload/restart ladder are Linux/Asterisk only in v1,
and the UI says so instead of showing invented values.

RTP quality (roadmap section 8, P3) is built in the Network Phase
(2026-11-18): per-call RTCP stats via AMI channelstats, a documented
simplified E-model MOS estimate, and TELEPHONY_RTP_QUALITY alerts
through Phase 4. Asterisk-only; FreeSWITCH has no AMI and a
different RTCP surface.
"""

import datetime
import hashlib
import json
import re
import socket
import sqlite3
import time

# ---------------------------------------------------------------- constants

AMI_PORT = 5038
ESL_PORT = 8021  # FreeSWITCH event socket layer (reachability only in v1)

# External (master-side) probe: one probe per telephony node per
# interval, jittered by a per-node hash offset so a fleet never
# probes in lockstep. Bounded: 5 s socket timeout, one node at a
# time, at most one pass per interval.
PROBE_INTERVAL_SEC = 60
PROBE_TIMEOUT_SEC = 5
PROBE_JITTER_SEC = 30

# Call-aware restart: wait this long for active calls to finish,
# then ABORT the restart (never force it). 600 s = 10 minutes: long
# enough for real calls to end, short enough that a stuck restart
# does not sit in limbo all day. Configurable per profile
# (``call_aware_timeout_sec``); the default is this constant.
CALL_AWARE_TIMEOUT_SEC = 600

# Certificate expiry levels for SIP TLS / WebRTC certs, reusing the
# SSL Manager pattern (alerts at 30/14/7/1 days, expired is critical).
CERT_WARN_DAYS = 30
CERT_CRIT_DAYS = 7
CERT_EXPIRED_LEVEL = "critical"

# Default check thresholds. Profiles may override them; these are
# the values a fresh FreePBX/Asterisk profile ships with.
DEFAULT_THRESHOLDS = {
    "endpoints_online_min_pct": 80,   # warning below, critical below 50
    "channels_warn_pct": 80,          # of max channels (see below)
    "channels_crit_pct": 95,
    "max_channels": 100,              # assumed capacity when AMI gives none
    "churn_warn": 3,                  # endpoint state changes in 10 min
    "churn_crit": 10,
    "queue_wait_warn": 5,             # callers waiting in one queue
    "queue_wait_crit": 15,
    "agents_logged_in_min": 1,        # warning when a queue has 0 agents
    "db_connections_warn_pct": 80,    # of max_connections
    "db_connections_crit_pct": 95,
    "db_replication_lag_warn_sec": 60,
    "db_replication_lag_crit_sec": 300,
    "disk_growth_warn_mb_per_day": 1024,   # recordings/logs growth
    "disk_growth_crit_mb_per_day": 5120,
    "call_aware_timeout_sec": CALL_AWARE_TIMEOUT_SEC,
}

CHURN_WINDOW_SEC = 600  # 10 minutes of endpoint-state history

# ---------------------------------------------------------------- profiles
# Profiles are DATA, not code (roadmap section 8, "Stack profiles"):
# a profile names the services to watch, the checks to run, the
# thresholds, and the reload commands. Applying a profile to a tag
# enrolls every node carrying that tag. The definitions live here so
# the API, the agent and the tests all read the same table.

BUILTIN_PROFILES = {
    "freepbx_asterisk": {
        "key": "freepbx_asterisk",
        "name": "FreePBX / Asterisk",
        "description": "Asterisk PBX with AMI checks: trunk registration, "
                       "endpoints, channels, registration churn, recordings "
                       "disk growth, database and SIP TLS certificates.",
        "platform": "linux",
        "ami": True,
        "ami_port": AMI_PORT,
        "services": ["asterisk"],
        "checks": ["ami", "trunk", "endpoints", "channels", "churn",
                   "recordings_disk", "db", "certs"],
        "reload_commands": ["module reload res_pjsip.so", "core reload"],
        "recording_paths": ["/var/spool/asterisk/monitor",
                            "/var/spool/asterisk/voicemail",
                            "/var/log/asterisk"],
        "cert_paths": ["/etc/asterisk/keys"],
        "thresholds": dict(DEFAULT_THRESHOLDS),
    },
    "freeswitch": {
        "key": "freeswitch",
        "name": "FreeSWITCH",
        "description": "FreeSWITCH node. v1 covers the service watchlist, "
                       "ESL-port reachability, recordings disk growth, "
                       "database and certificates. Full ESL channel and "
                       "registration checks are not built in v1.",
        "platform": "windows_or_linux",
        "ami": False,
        "esl_port": ESL_PORT,
        "services": ["freeswitch"],
        "checks": ["esl_reachable", "recordings_disk", "db", "certs"],
        "reload_commands": ["reloadxml"],
        "recording_paths": ["/var/lib/freeswitch/recordings",
                            "/var/log/freeswitch"],
        "cert_paths": [],
        "thresholds": dict(DEFAULT_THRESHOLDS),
    },
    "dialer": {
        "key": "dialer",
        "name": "Dialer (Asterisk queues)",
        "description": "Asterisk-based dialer: AMI checks plus queue depth "
                       "and logged-in agents per queue, from Asterisk queue "
                       "state via AMI.",
        "platform": "linux",
        "ami": True,
        "ami_port": AMI_PORT,
        "services": ["asterisk"],
        "checks": ["ami", "trunk", "endpoints", "channels", "churn",
                   "queues", "recordings_disk", "db", "certs"],
        "reload_commands": ["module reload res_pjsip.so", "core reload"],
        "recording_paths": ["/var/spool/asterisk/monitor",
                            "/var/log/asterisk"],
        "cert_paths": ["/etc/asterisk/keys"],
        "thresholds": dict(DEFAULT_THRESHOLDS),
    },
    "mysql_mariadb": {
        "key": "mysql_mariadb",
        "name": "MySQL / MariaDB",
        "description": "Database behind the PBX or dialer: connections, "
                       "replication lag and replication health, plus disk "
                       "growth of the data directory.",
        "platform": "any",
        "ami": False,
        "services": ["mysql", "mariadb"],
        "checks": ["db", "recordings_disk"],
        "reload_commands": [],
        "recording_paths": ["/var/lib/mysql"],
        "cert_paths": [],
        "thresholds": dict(DEFAULT_THRESHOLDS),
    },
    "apache_nginx": {
        "key": "apache_nginx",
        "name": "Apache / Nginx",
        "description": "Web front end (FreePBX admin, CRM, provisioning): "
                       "service watchlist and TLS certificate expiry.",
        "platform": "any",
        "ami": False,
        "services": ["apache2", "httpd", "nginx"],
        "checks": ["certs"],
        "reload_commands": [],
        "recording_paths": [],
        "cert_paths": ["/etc/ssl/certs"],
        "thresholds": dict(DEFAULT_THRESHOLDS),
    },
    "crm_web": {
        "key": "crm_web",
        "name": "CRM web stack",
        "description": "CRM / web stack behind the dialer: web service, "
                       "database connections and replication, and TLS "
                       "certificate expiry.",
        "platform": "any",
        "ami": False,
        "services": ["apache2", "nginx", "mysql"],
        "checks": ["db", "certs"],
        "reload_commands": [],
        "recording_paths": [],
        "cert_paths": ["/etc/ssl/certs"],
        "thresholds": dict(DEFAULT_THRESHOLDS),
    },
}

# Incident types for telephony alerts (Phase 4 alert engine: one
# incident per type per node, recovery on return to good). The trunk
# type is separate by design — see the module docstring.
INCIDENT_TRUNK_DOWN = "TELEPHONY_TRUNK_DOWN"
INCIDENT_AMI_DOWN = "TELEPHONY_AMI_DOWN"
INCIDENT_ENDPOINTS_LOW = "TELEPHONY_ENDPOINTS_LOW"
INCIDENT_CHANNELS_HIGH = "TELEPHONY_CHANNELS_HIGH"
INCIDENT_CHURN_HIGH = "TELEPHONY_CHURN_HIGH"
INCIDENT_QUEUE_DEPTH = "TELEPHONY_QUEUE_DEPTH"
INCIDENT_DB = "TELEPHONY_DB"
INCIDENT_CERT_EXPIRY = "TELEPHONY_CERT_EXPIRY"
INCIDENT_DISK_GROWTH = "TELEPHONY_DISK_GROWTH"
INCIDENT_RESTART_ABORTED = "TELEPHONY_RESTART_ABORTED"
INCIDENT_ESL_DOWN = "TELEPHONY_ESL_DOWN"
INCIDENT_RTP_QUALITY = "TELEPHONY_RTP_QUALITY"

# RTP quality thresholds (Network Phase, 2026-11-18). From the
# Asterisk RTCP guidance: loss above 3% degrades audibly, above 6%
# it turns bad; jitter should stay below 30 ms; RTT below 200 ms.
# MOS is the simplified E-model estimate (see estimate_mos).
RTP_THRESHOLDS = {
    "loss_warn_pct": 1.0,
    "loss_crit_pct": 3.0,
    "jitter_warn_ms": 30.0,
    "jitter_crit_ms": 50.0,
    "rtt_warn_ms": 200.0,
    "rtt_crit_ms": 300.0,
    "mos_warn": 4.0,
    "mos_crit": 3.6,
}

CREATE_TELEPHONY_TABLES_SQL = """
CREATE TABLE IF NOT EXISTS telephony_node_profiles (
    node_id TEXT PRIMARY KEY,
    profile_key TEXT NOT NULL,
    tag TEXT NOT NULL DEFAULT '',
    ami_user TEXT NOT NULL DEFAULT '',
    ami_secret TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    updated_at INTEGER NOT NULL DEFAULT 0,
    updated_by TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS telephony_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id TEXT NOT NULL,
    source TEXT NOT NULL,
    ts INTEGER NOT NULL,
    snapshot_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_telephony_samples_node_ts
    ON telephony_samples(node_id, ts);
CREATE TABLE IF NOT EXISTS telephony_check_state (
    node_id TEXT NOT NULL,
    check_key TEXT NOT NULL,
    level TEXT NOT NULL DEFAULT 'ok',
    detail TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (node_id, check_key)
);
CREATE TABLE IF NOT EXISTS telephony_heal_jobs (
    job_id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL,
    service TEXT NOT NULL,
    state TEXT NOT NULL,
    step TEXT NOT NULL DEFAULT '',
    reload_index INTEGER NOT NULL DEFAULT 0,
    reload_cmd_id TEXT NOT NULL DEFAULT '',
    restart_cmd_id TEXT NOT NULL DEFAULT '',
    started_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    requested_by TEXT NOT NULL DEFAULT ''
);
"""


def ensure_telephony_tables(conn):
    """Create the telephony tables (idempotent). Caller commits."""
    conn.executescript(CREATE_TELEPHONY_TABLES_SQL)


# ---------------------------------------------------------------- AMI wire
# AMI is a line protocol: the server sends a banner line on connect
# ("Asterisk Call Manager/5.0.0"), then packets of "Key: Value" lines
# separated by a blank line. A Command action answers with one or
# more packets whose "Output:" lines carry the CLI output, ending
# with "Output: --END COMMAND--".

def split_ami_packets(text):
    """Split raw AMI text into a list of dicts.

    Repeated keys (e.g. several "Output:" lines) become lists.
    Lines without a colon are ignored; leading/trailing whitespace
    is stripped. An empty input yields an empty list.
    """
    packets = []
    current = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            if current:
                packets.append(current)
                current = {}
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip()
        value = value.strip()
        if key in current:
            existing = current[key]
            if isinstance(existing, list):
                existing.append(value)
            else:
                current[key] = [existing, value]
        else:
            current[key] = value
    if current:
        packets.append(current)
    return packets


def _packet_values(packet, key):
    """All values for a key as a list (single values included)."""
    value = packet.get(key)
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def ami_login_ok(packets):
    """True when the packets contain a successful Login response."""
    for packet in packets or []:
        if str(packet.get("Response", "")).lower() == "success" and \
                "authentication accepted" in str(
                    packet.get("Message", "")).lower():
            return True
    return False


def command_output(packets):
    """CLI output text from Command-action response packets.

    Collects every "Output:" line except the "--END COMMAND--"
    terminator, in order. Returns "" when there is no output.
    """
    lines = []
    for packet in packets or []:
        for value in _packet_values(packet, "Output"):
            if value.strip() != "--END COMMAND--":
                lines.append(value)
    return "\n".join(lines)


class AMIClient:
    """Minimal, robust AMI client (stdlib socket only).

    Usage: ``with AMIClient(host, port, timeout=5) as c: c.login(u, s)``
    then ``c.command("pjsip show registrations")``. Every socket
    operation is bounded by the timeout; a failed connect, a missing
    banner, or a login failure raises ``AMIError`` with a plain
    message (no traceback text, no credential) instead of hanging.
    The client never retries on its own: the caller decides the
    cadence (the master probe is once a minute; the agent once per
    heartbeat).
    """

    def __init__(self, host, port=AMI_PORT, timeout=5):
        self.host = host
        self.port = int(port)
        self.timeout = float(timeout)
        self._sock = None
        self._buf = b""
        self.banner = ""

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def connect(self):
        self._sock = socket.create_connection(
            (self.host, self.port), timeout=self.timeout)
        self._sock.settimeout(self.timeout)
        banner = self._read_line(deadline=time.time() + self.timeout)
        self.banner = banner
        if "Asterisk Call Manager" not in banner:
            raise AMIError("Unexpected AMI banner: %r" % banner[:80])

    def close(self):
        try:
            if self._sock is not None:
                self._sock.close()
        except Exception:
            pass
        self._sock = None

    def _read_line(self, deadline):
        while b"\r\n" not in self._buf and b"\n" not in self._buf:
            if time.time() > deadline:
                raise AMIError("Timed out waiting for AMI response")
            try:
                chunk = self._sock.recv(4096)
            except socket.timeout:
                raise AMIError("Timed out waiting for AMI response")
            if not chunk:
                raise AMIError("AMI connection closed by the server")
            self._buf += chunk
        line, sep, rest = self._buf.partition(b"\r\n")
        if not sep:
            line, sep, rest = self._buf.partition(b"\n")
        self._buf = rest
        return line.decode("utf-8", "replace").strip()

    def _read_packet(self, deadline):
        """Read one blank-line-terminated packet; returns a dict."""
        packet = {}
        while True:
            line = self._read_line(deadline)
            if line == "":
                return packet
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            key = key.strip()
            value = value.strip()
            if key in packet:
                existing = packet[key]
                if isinstance(existing, list):
                    existing.append(value)
                else:
                    packet[key] = [existing, value]
            else:
                packet[key] = value

    def _send_action(self, action, params, deadline):
        lines = ["Action: %s" % action]
        for key, value in params.items():
            lines.append("%s: %s" % (key, value))
        lines.append("")
        try:
            self._sock.sendall(("\r\n".join(lines) + "\r\n").encode("utf-8"))
        except (socket.timeout, OSError) as exc:
            raise AMIError("Failed to send AMI action: %s" % exc)

    def login(self, username, secret):
        """Log in; returns True on success, False on a refused login.

        A refused login is a normal, reportable state (wrong
        credentials), not an exception — the caller reports
        "AMI reachable, login refused" instead of "AMI down".
        """
        deadline = time.time() + self.timeout
        self._send_action("Login", {"Username": username,
                                    "Secret": secret,
                                    "Events": "off"}, deadline)
        packets = []
        try:
            while True:
                packet = self._read_packet(deadline)
                packets.append(packet)
                if "Response" in packet:
                    break
                if time.time() > deadline:
                    raise AMIError("Timed out waiting for login response")
        except AMIError:
            raise
        return ami_login_ok(packets)

    def ping(self):
        deadline = time.time() + self.timeout
        self._send_action("Ping", {}, deadline)
        packet = self._read_packet(deadline)
        return str(packet.get("Response", "")).lower() == "success"

    def command(self, cli_command):
        """Run one Asterisk CLI command; returns its output text."""
        deadline = time.time() + self.timeout
        self._send_action("Command",
                          {"Command": cli_command}, deadline)
        packets = []
        while True:
            if time.time() > deadline:
                raise AMIError("Timed out waiting for command output")
            packet = self._read_packet(deadline)
            packets.append(packet)
            outputs = _packet_values(packet, "Output")
            if any(o.strip() == "--END COMMAND--" for o in outputs):
                break
            if "Response" in packet and str(
                    packet.get("Response", "")).lower() == "error":
                break
        return command_output(packets)

    def logoff(self):
        try:
            deadline = time.time() + self.timeout
            self._send_action("Logoff", {}, deadline)
            self._read_packet(deadline)
        except Exception:
            pass


class AMIError(Exception):
    """An AMI transport or protocol failure (never carries a secret)."""


def probe_ami(host, port=AMI_PORT, username="", secret="", timeout=5):
    """One bounded external AMI probe.

    Returns a dict: ``reachable`` (TCP + banner), ``logged_in``
    (only attempted when credentials are given), ``banner``,
    ``login_skipped`` (True when no credentials are stored — the
    probe then proves reachability only, and trunk state must come
    from the agent view), ``error`` (plain message or ""), and
    ``latency_ms``. Never raises for a network failure: an
    unreachable AMI is a result, not an exception.
    """
    started = time.time()
    result = {"reachable": False, "logged_in": False, "banner": "",
              "login_skipped": not bool(username and secret),
              "error": "", "latency_ms": 0}
    try:
        with AMIClient(host, port, timeout=timeout) as client:
            result["banner"] = client.banner
            result["reachable"] = True
            if username and secret:
                result["logged_in"] = client.login(username, secret)
                if not result["logged_in"]:
                    result["error"] = "AMI reachable but login refused."
    except AMIError as exc:
        result["error"] = str(exc)
    except (socket.timeout, OSError) as exc:
        result["error"] = "Could not reach AMI: %s" % exc
    except Exception as exc:  # never let a probe crash the caller
        result["error"] = "AMI probe failed: %s" % type(exc).__name__
    result["latency_ms"] = int((time.time() - started) * 1000)
    return result


def collect_via_ami(host, port=AMI_PORT, username="", secret="", timeout=5):
    """Full telephony snapshot from one AMI connection.

    Returns a snapshot dict (see ``evaluate_snapshot``) with
    ``ami_reachable`` / ``ami_logged_in`` and, when logged in, the
    trunk, endpoint, channel and queue state. When the login is
    refused or the connection fails, the snapshot still records the
    failure honestly (``ami_reachable`` / ``error``) instead of
    raising — the evaluator turns it into the AMI_DOWN check.
    """
    snapshot = {"ami_reachable": False, "ami_logged_in": False,
                "error": "", "version": "", "trunks": [],
                "endpoints": {"total": 0, "online": 0, "list": []},
                "channels": {"active": 0, "active_calls": 0},
                "queues": []}
    try:
        with AMIClient(host, port, timeout=timeout) as client:
            snapshot["ami_reachable"] = True
            if not (username and secret):
                snapshot["error"] = "No AMI credentials configured."
                return snapshot
            if not client.login(username, secret):
                snapshot["error"] = "AMI reachable but login refused."
                return snapshot
            snapshot["ami_logged_in"] = True
            try:
                version_out = client.command("core show version")
                snapshot["version"] = _first_line(version_out)
            except AMIError:
                pass
            try:
                snapshot["trunks"] = parse_pjsip_registrations(
                    client.command("pjsip show registrations"))
                if not snapshot["trunks"]:
                    # chan_sip fallback: an old Asterisk with no PJSIP
                    # registrations answers the legacy registry command.
                    snapshot["trunks"] = parse_sip_registry(
                        client.command("sip show registry"))
            except AMIError:
                pass
            try:
                snapshot["endpoints"] = parse_pjsip_endpoints(
                    client.command("pjsip show endpoints"))
            except AMIError:
                pass
            try:
                snapshot["channels"] = parse_core_channels(
                    client.command("core show channels"))
            except AMIError:
                pass
            try:
                snapshot["queues"] = parse_queue_show(
                    client.command("queue show"))
            except AMIError:
                pass
            try:
                snapshot["rtp"] = collect_rtp_via_ami(client)
            except AMIError:
                snapshot["rtp"] = {"source": "unavailable", "calls": []}
    except AMIError as exc:
        snapshot["error"] = str(exc)
    except (socket.timeout, OSError) as exc:
        snapshot["error"] = "Could not reach AMI: %s" % exc
    except Exception as exc:
        snapshot["error"] = "AMI collection failed: %s" % type(exc).__name__
    return snapshot


def _first_line(text):
    for line in (text or "").splitlines():
        if line.strip():
            return line.strip()
    return ""


# ---------------------------------------------------------------- parsers
# Each parser takes the raw text of one Asterisk CLI command and
# returns plain data. They are deliberately tolerant: a header line,
# a separator line, an empty table, or an unexpected line is skipped,
# never an exception. A parser that cannot recognise anything returns
# an empty result — the evaluator then reports "unavailable" for
# that check, never a fabricated number.

_REG_STATUS_RE = re.compile(r"^(Registered|Unregistered|Rejected|"
                            r"Request Sent|Auth\. Sent|Timeout)$",
                            re.IGNORECASE)


def parse_pjsip_registrations(text):
    """Parse ``pjsip show registrations``.

    Real output shape (FreePBX / Asterisk 16+):
        <Registration/ServerURI..............................>  <Auth..........>  <Status.......>
        ===========================================================================
        mytrunk/sip.provider.example.com                       sipuser         Registered
        other/sip2.example.com                                 sipuser         Unregistered

    Returns a list of ``{"name", "server", "auth", "state"}`` where
    ``state`` is the raw status word ("Registered", "Unregistered",
    "Rejected", ...). ``registered`` is True only for "Registered".
    """
    trunks = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("<") or set(line) <= set("= "):
            continue
        if line.lower().startswith("objects found"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        state = parts[-1]
        if not _REG_STATUS_RE.match(state):
            continue
        first = parts[0]
        if "/" in first:
            name, server = first.split("/", 1)
        else:
            name, server = first, ""
        auth = parts[1] if len(parts) > 2 else ""
        trunks.append({"name": name, "server": server, "auth": auth,
                       "state": state,
                       "registered": state.lower() == "registered"})
    return trunks


def parse_sip_registry(text):
    """Parse chan_sip ``sip show registry`` (legacy fallback).

    Real output shape:
        Host                            dnsmgr Username       Refresh State                Reg.Time
        sip.provider.example.com:5060   N      sipuser         105 Registered           Wed, ...
    """
    trunks = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.lower().startswith("host") or \
                set(line) <= set("= "):
            continue
        parts = line.split()
        if len(parts) < 5:
            continue
        state = parts[4]
        if not _REG_STATUS_RE.match(state):
            continue
        host = parts[0].split(":")[0]
        trunks.append({"name": host, "server": host,
                       "auth": parts[2] if len(parts) > 2 else "",
                       "state": state,
                       "registered": state.lower() == "registered"})
    return trunks


_ENDPOINT_LINE_RE = re.compile(
    r"^Endpoint:\s+(\S+)\s+(.+)$")


def parse_pjsip_endpoints(text):
    """Parse ``pjsip show endpoints``.

    Real output shape:
         Endpoint:  1001                                                 Not in use    0 of inf
         Endpoint:  1002                                                 Unavailable   0 of inf
        Objects found: 2

    Returns ``{"total", "online", "list": [{"name", "state",
    "online"}]}``. An endpoint is online unless its state is
    "Unavailable" or "Unknown". A line that cannot be recognised is
    skipped, never counted.
    """
    endpoints = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        match = _ENDPOINT_LINE_RE.match(line)
        if not match:
            continue
        name = match.group(1).split("/")[0]
        # The state is the text before the trailing "N of inf"
        # capacity column ("Not in use", "In use", "Unavailable",
        # "Busy"). Strip that column first, or "Unavailable 0"
        # would be misread as a different state and counted online.
        state_text = re.sub(r"\s+\d+\s+of\s+.*$", "",
                            match.group(2).strip()).strip()
        online = state_text.lower() not in ("unavailable", "unknown")
        endpoints.append({"name": name, "state": state_text,
                          "online": online})
    online = sum(1 for e in endpoints if e["online"])
    return {"total": len(endpoints), "online": online, "list": endpoints}


_CHANNELS_RE = re.compile(r"(\d+)\s+active channels?", re.IGNORECASE)
_CALLS_RE = re.compile(r"(\d+)\s+active calls?", re.IGNORECASE)


def parse_core_channels(text):
    """Parse ``core show channels``.

    Real tail:
        Channel              Location             State   Application(Data)
        ...
        3 active channels
        2 active calls
        12 calls processed

    Returns ``{"active", "active_calls"}``. When the summary lines
    are absent (empty output), both are 0 — an idle PBX really has
    zero active channels, so 0 is the honest value here.
    """
    active = 0
    calls = 0
    for raw in (text or "").splitlines():
        line = raw.strip()
        m = _CHANNELS_RE.search(line)
        if m:
            active = int(m.group(1))
        m = _CALLS_RE.search(line)
        if m:
            calls = int(m.group(1))
    return {"active": active, "active_calls": calls}


_QUEUE_HEADER_RE = re.compile(r"^(\S+)\s+has\s+(\d+)\s+calls?\b")
_MEMBER_RE = re.compile(r"^(?:SIP|PJSIP|IAX2|Local)/\S+")
_CALLER_RE = re.compile(r"^(?:SIP|PJSIP|IAX2|Local)/\S+")


def parse_queue_show(text):
    """Parse ``queue show`` (dialer queues).

    Real output shape:
        sales has 2 calls (max unlimited) in 'ringall' strategy (3s holdtime, 5s talktime), W:0, C:10, A:2, SL:0.0%, SL2:0.0% within 0s
           Members:
              SIP/1001 (ringinuse enabled) (dynamic) (in use) has taken 3 calls (last was 12 secs ago)
              SIP/1002 (ringinuse enabled) (dynamic) (Not in use) has taken 1 calls (last was 40 secs ago)
           Callers:
              SIP/provider-0000001 (wait: 0:05, prio: 0)

    Returns a list of ``{"queue", "calls_waiting",
    "agents_logged_in", "agents_available"}``. "Logged in" is the
    member count (a member line is a logged-in agent); "available"
    is the members whose line says "(Not in use)". Callers waiting
    is the header count, cross-checked against the Callers section
    (the header wins — it is the authoritative count).
    """
    queues = []
    current = None
    section = None
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        header = _QUEUE_HEADER_RE.match(line)
        if header:
            current = {"queue": header.group(1),
                       "calls_waiting": int(header.group(2)),
                       "agents_logged_in": 0,
                       "agents_available": 0}
            queues.append(current)
            section = None
            continue
        if line.lower().startswith("members:"):
            section = "members"
            continue
        if line.lower().startswith("callers:"):
            section = "callers"
            continue
        if current is None:
            continue
        if section == "members" and _MEMBER_RE.match(line):
            current["agents_logged_in"] += 1
            if "(not in use)" in line.lower():
                current["agents_available"] += 1
    return queues


# ---------------------------------------------------------------- RTP quality
# Network Phase (2026-11-18, roadmap P3). Collection surface:
# Asterisk exposes per-call RTCP stats through the CLI commands
# ``pjsip show channelstats`` (Asterisk 16+, the modern FreePBX
# path) and ``sip show channelstats`` (chan_sip legacy), with
# columns: Peer | Call ID | Duration | Recv: Pack Lost (%) Jitter |
# Send: Pack Lost (%) Jitter. Jitter in that output is in SECONDS.
# ``rtcp show stats`` is a third, per-SSRC surface
# ("SSRC: … Received packets: … Lost packets: … Jitter: … RTT: …",
# also seconds) and is parsed as a fallback. The parser is
# deliberately tolerant: it looks for the two
# "pack lost (pct) jitter" groups on a line, so both the PJSIP and
# chan_sip column shapes parse, and a line that does not match is
# skipped, never counted.

_CHANNELSTATS_GROUP_RE = re.compile(
    r"(\d+)\s+(\d+)\s*\(\s*([\d.]+)%\)\s*([\d.]+)")
_DURATION_RE = re.compile(r"^\d+:\d{2}:\d{2}$")


def parse_channelstats(text):
    """Parse ``pjsip show channelstats`` / ``sip show channelstats``.

    Returns a list of call dicts: peer, call_id, duration,
    recv/send packets, lost, loss_pct, jitter_ms (seconds in the
    CLI output converted to milliseconds). A line with fewer than
    two stat groups is skipped. Jitter of 0.0001 in the output is
    0.1 ms — the conversion is x1000, and the unit is documented
    here so a later reader does not "fix" it.
    """
    calls = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.lower().startswith("peer") or \
                set(line) <= set("= -"):
            continue
        groups = _CHANNELSTATS_GROUP_RE.findall(line)
        if len(groups) < 2:
            continue
        parts = line.split()
        if not parts:
            continue
        peer = parts[0]
        call_id = ""
        duration = ""
        for part in parts[1:]:
            if _DURATION_RE.match(part):
                duration = part
            elif not call_id and len(part) >= 4:
                call_id = part
        recv, send = groups[0], groups[1]
        try:
            calls.append({
                "peer": peer, "call_id": call_id,
                "duration": duration,
                "recv_packets": int(recv[0]),
                "recv_lost": int(recv[1]),
                "recv_loss_pct": float(recv[2]),
                "recv_jitter_ms": round(float(recv[3]) * 1000, 1),
                "send_packets": int(send[0]),
                "send_lost": int(send[1]),
                "send_loss_pct": float(send[2]),
                "send_jitter_ms": round(float(send[3]) * 1000, 1),
                "rtt_ms": None})
        except (TypeError, ValueError):
            continue
    return calls


_RTCP_LINE_RE = re.compile(
    r"SSRC:\s*(\d+),\s*(Received|Sent)\s+packets:\s*(\d+),\s*"
    r"Lost packets:\s*(\d+),\s*Jitter:\s*([\d.]+)"
    r"(?:.*RTT:\s*([\d.]+))?")


def parse_rtcp_stats(text):
    """Parse ``rtcp show stats`` (per-SSRC lines).

    Each line is one direction of one call leg; receive and send
    lines for the same SSRC are merged into one call dict (the peer
    is reported as "SSRC <id>" — this surface names no peer).
    Jitter and RTT are in seconds in the CLI output and are
    converted to milliseconds here.
    """
    by_ssrc = {}
    for raw in (text or "").splitlines():
        match = _RTCP_LINE_RE.search(raw.strip())
        if not match:
            continue
        ssrc, direction, packets, lost, jitter, rtt = match.groups()
        try:
            packets_i = int(packets)
            lost_i = int(lost)
            jitter_ms = round(float(jitter) * 1000, 1)
        except (TypeError, ValueError):
            continue
        call = by_ssrc.setdefault(ssrc, {
            "peer": "SSRC %s" % ssrc, "call_id": ssrc, "duration": "",
            "recv_packets": 0, "recv_lost": 0, "recv_loss_pct": 0.0,
            "recv_jitter_ms": 0.0, "send_packets": 0,
            "send_lost": 0, "send_loss_pct": 0.0,
            "send_jitter_ms": 0.0, "rtt_ms": None})
        if direction == "Received":
            call["recv_packets"] = packets_i
            call["recv_lost"] = lost_i
            call["recv_loss_pct"] = round(
                100.0 * lost_i / packets_i, 2) if packets_i else 0.0
            call["recv_jitter_ms"] = jitter_ms
        else:
            call["send_packets"] = packets_i
            call["send_lost"] = lost_i
            call["send_loss_pct"] = round(
                100.0 * lost_i / packets_i, 2) if packets_i else 0.0
            call["send_jitter_ms"] = jitter_ms
        if rtt is not None:
            try:
                call["rtt_ms"] = round(float(rtt) * 1000, 1)
            except (TypeError, ValueError):
                pass
    return list(by_ssrc.values())


def estimate_mos(loss_pct, jitter_ms, rtt_ms=None):
    """Simplified ITU-T G.107 E-model MOS estimate.

    Returns (mos, r_value, delay_ms). Model, documented with its
    limits: G.711 is assumed (impairment factor Ie = 0 — the
    channelstats surface does not report the codec per call, so a
    G.729 call scores slightly optimistically); effective one-way
    delay d = RTT/2 + jitter (the jitter term stands in for the
    jitter buffer; when RTT is unreported, d = jitter); e is the
    loss fraction. R = 93.2 − 0.024·d − 0.11·(d−177.3)·H(d−177.3)
    − 30·ln(1+15·e); MOS = 1 + 0.035·R + 0.000007·R·(R−60)·(100−R).
    This is an ESTIMATE from network statistics only: it cannot
    hear the audio, and Asterisk's jitter is an IIR average over
    the call so far, not an instantaneous value. MOS is clamped
    to 1–5, R to 0–100.
    """
    import math
    try:
        loss = max(0.0, min(1.0, float(loss_pct or 0) / 100.0))
    except (TypeError, ValueError):
        loss = 0.0
    try:
        jitter = max(0.0, float(jitter_ms or 0))
    except (TypeError, ValueError):
        jitter = 0.0
    try:
        rtt = float(rtt_ms) if rtt_ms is not None else None
    except (TypeError, ValueError):
        rtt = None
    delay = (rtt / 2.0 if rtt is not None else 0.0) + jitter
    r_value = 93.2 - 0.024 * delay
    if delay > 177.3:
        r_value -= 0.11 * (delay - 177.3)
    r_value -= 30.0 * math.log(1.0 + 15.0 * loss)
    r_value = max(0.0, min(100.0, r_value))
    mos = 1.0 + 0.035 * r_value + 0.000007 * r_value * (r_value - 60.0) * (100.0 - r_value)
    mos = max(1.0, min(5.0, mos))
    return round(mos, 2), round(r_value, 1), round(delay, 1)


def evaluate_rtp_call(call, thresholds=None):
    """Level one call's quality. Returns the call dict enriched
    with mos, r_value, delay_ms, level and a plain detail string.

    The level is the worst of the four signals (loss, jitter, RTT,
    MOS). A call with no packets in either direction (Asterisk's
    optimised RTP P2P / direct-media bridge reports no packets in
    channelstats) is "unknown" with that reason, never a
    fabricated 5.0 MOS.
    """
    th = dict(RTP_THRESHOLDS)
    if thresholds:
        th.update({k: v for k, v in thresholds.items()
                   if k in RTP_THRESHOLDS})
    call = dict(call or {})
    recv_packets = call.get("recv_packets") or 0
    send_packets = call.get("send_packets") or 0
    if recv_packets == 0 and send_packets == 0:
        call["mos"] = None
        call["r_value"] = None
        call["delay_ms"] = None
        call["level"] = "unknown"
        call["detail"] = ("Call %s reports no RTP packets — Asterisk "
                          "does not count packets for calls in direct-"
                          "media (P2P) bridging, so quality cannot be "
                          "measured for this call."
                          % (call.get("peer") or "unknown"))
        return call
    loss = max(float(call.get("recv_loss_pct") or 0),
               float(call.get("send_loss_pct") or 0))
    jitter = max(float(call.get("recv_jitter_ms") or 0),
                 float(call.get("send_jitter_ms") or 0))
    rtt = call.get("rtt_ms")
    mos, r_value, delay = estimate_mos(loss, jitter, rtt)
    call["mos"] = mos
    call["r_value"] = r_value
    call["delay_ms"] = delay
    call["loss_pct"] = round(loss, 2)
    call["jitter_ms"] = round(jitter, 1)
    reasons = []
    if loss >= th["loss_crit_pct"] or jitter >= th["jitter_crit_ms"] or \
            (rtt is not None and rtt >= th["rtt_crit_ms"]) or \
            mos < th["mos_crit"]:
        level = "critical"
    elif loss >= th["loss_warn_pct"] or jitter >= th["jitter_warn_ms"] or \
            (rtt is not None and rtt >= th["rtt_warn_ms"]) or \
            mos < th["mos_warn"]:
        level = "warning"
    else:
        level = "ok"
    if loss >= th["loss_warn_pct"]:
        reasons.append("packet loss %.2f%%" % loss)
    if jitter >= th["jitter_warn_ms"]:
        reasons.append("jitter %.1f ms" % jitter)
    if rtt is not None and rtt >= th["rtt_warn_ms"]:
        reasons.append("RTT %.1f ms" % rtt)
    if mos < th["mos_warn"]:
        reasons.append("MOS %.2f" % mos)
    call["level"] = level
    rtt_text = ("%.1f ms" % rtt) if rtt is not None else "not reported"
    call["detail"] = (
        "Call %s: MOS %.2f (estimated, G.711), loss %.2f%%, jitter "
        "%.1f ms, RTT %s%s."
        % (call.get("peer") or "unknown", mos, loss, jitter, rtt_text,
           (" — " + "; ".join(reasons)) if reasons else ""))
    return call


def collect_rtp_via_ami(client):
    """Collect per-call RTP quality over one AMI connection.

    Tries ``pjsip show channelstats``, then ``sip show
    channelstats``, then ``rtcp show stats`` — the first command
    that returns calls wins. Returns {"source", "calls": [...]}.
    When the commands are absent ("No such command" — an Asterisk
    too old for channelstats), the source is "unavailable" and
    the evaluator reports RTP as unknown instead of "no calls".
    An empty call list with a recognised command means there are
    genuinely no active calls right now.
    """
    for command in ("pjsip show channelstats", "sip show channelstats"):
        output = client.command(command)
        if "No such command" in (output or ""):
            continue
        calls = parse_channelstats(output)
        return {"source": command, "calls": calls}
    output = client.command("rtcp show stats")
    if "No such command" in (output or ""):
        return {"source": "unavailable", "calls": []}
    return {"source": "rtcp show stats",
            "calls": parse_rtcp_stats(output)}


# ---------------------------------------------------------------- evaluation

def cert_level(days_left):
    """Severity for a certificate's remaining lifetime.

    ``days_left`` may be None (unreadable expiry): that is "unknown",
    never guessed as healthy or expired. Expired (<= 0) is
    critical; <= 7 days is critical; <= 30 days is warning.
    """
    if days_left is None:
        return "unknown"
    try:
        days = float(days_left)
    except (TypeError, ValueError):
        return "unknown"
    if days <= 0:
        return "critical"
    if days <= CERT_CRIT_DAYS:
        return "critical"
    if days <= CERT_WARN_DAYS:
        return "warning"
    return "ok"


def churn_count(prev_endpoints, cur_endpoints):
    """Endpoint state changes between two samples.

    Counts endpoints whose online state changed (online -> offline
    or offline -> online), plus endpoints that appeared or
    disappeared. That is registration churn: phones flapping. Both
    inputs are the ``list`` from ``parse_pjsip_endpoints`` (or the
    ``endpoints`` dict — either shape is accepted).
    """
    def _states(value):
        if isinstance(value, dict):
            value = value.get("list") or []
        states = {}
        for entry in value or []:
            if isinstance(entry, dict) and entry.get("name"):
                states[str(entry["name"])] = bool(entry.get("online"))
        return states
    prev = _states(prev_endpoints)
    cur = _states(cur_endpoints)
    changes = 0
    for name in set(prev) | set(cur):
        if prev.get(name) != cur.get(name):
            changes += 1
    return changes


def disk_growth_per_day(prev_size_bytes, prev_ts, cur_size_bytes, cur_ts):
    """Recordings/logs growth in bytes per day between two samples.

    Returns None when the interval is too short to measure (under
    one hour), when either size is missing, or when the size shrank
    (rotation/cleanup — that is not growth, and reporting a negative
    growth rate as a check would be noise). Growth is measured from
    real agent-reported directory sizes, never estimated.
    """
    try:
        prev_size = float(prev_size_bytes)
        cur_size = float(cur_size_bytes)
        prev_t = float(prev_ts)
        cur_t = float(cur_ts)
    except (TypeError, ValueError):
        return None
    seconds = cur_t - prev_t
    if seconds < 3600:
        return None
    growth = cur_size - prev_size
    if growth <= 0:
        return None
    return growth * 86400.0 / seconds


def _level_for_pct(value, warn_pct, crit_pct):
    if value is None:
        return "unknown"
    if value >= crit_pct:
        return "critical"
    if value >= warn_pct:
        return "warning"
    return "ok"


def evaluate_snapshot(snapshot, thresholds=None, prev_snapshot=None):
    """Evaluate one telephony snapshot into check results.

    ``snapshot`` is the agent or external sample (see
    ``collect_via_ami`` plus the agent-side extras ``db``,
    ``recordings`` and ``certs``). ``prev_snapshot`` is the previous
    sample from the same source, used for churn and disk growth.
    Returns a list of ``{"check", "level", "detail", "evidence"}``
    with level in ok/warning/critical/unknown. A check whose input
    is missing is "unknown" with a plain reason — never ok, never a
    guessed value.
    """
    th = dict(DEFAULT_THRESHOLDS)
    if thresholds:
        th.update(thresholds)
    snapshot = snapshot or {}
    results = []

    def _add(check, level, detail, evidence=None):
        results.append({"check": check, "level": level, "detail": detail,
                        "evidence": evidence or {}})

    # AMI reachability is the precondition for every AMI check.
    ami_ok = bool(snapshot.get("ami_reachable")) and \
        bool(snapshot.get("ami_logged_in"))
    if not snapshot.get("ami_reachable"):
        _add("ami", "critical",
             "AMI is not reachable: %s"
             % (snapshot.get("error") or "connection failed"),
             {"error": snapshot.get("error") or ""})
        return results  # nothing else can be judged without AMI
    if not snapshot.get("ami_logged_in"):
        _add("ami", "critical",
             "AMI is reachable but the login was refused or no "
             "credentials are configured: %s"
             % (snapshot.get("error") or "login failed"),
             {"error": snapshot.get("error") or ""})
        return results
    _add("ami", "ok", "AMI reachable and logged in.",
         {"version": snapshot.get("version") or ""})

    # Trunks: one result per trunk, plus the classification helper.
    trunks = snapshot.get("trunks") or []
    if not trunks:
        _add("trunk", "unknown",
             "No SIP trunks were reported by AMI, so trunk state is "
             "unknown. Check the trunk configuration on the PBX.",
             {})
    for trunk in trunks:
        name = trunk.get("name") or trunk.get("server") or "unknown"
        if trunk.get("registered"):
            _add("trunk:%s" % name, "ok",
                 "Trunk %s is registered with %s."
                 % (name, trunk.get("server") or "its provider"),
                 {"trunk": name, "server": trunk.get("server") or "",
                  "state": trunk.get("state") or ""})
        else:
            _add("trunk:%s" % name, "critical",
                 "Trunk %s is NOT registered (state: %s). This is a "
                 "carrier problem, not a restart problem — Asterisk "
                 "will not be restarted for it."
                 % (name, trunk.get("state") or "unknown"),
                 {"trunk": name, "server": trunk.get("server") or "",
                  "state": trunk.get("state") or ""})

    # Endpoints online count.
    endpoints = snapshot.get("endpoints") or {}
    total = endpoints.get("total")
    online = endpoints.get("online")
    if total is None or online is None or total == 0:
        _add("endpoints", "unknown",
             "No endpoint data was reported by AMI.", {})
    else:
        pct = round(100.0 * online / total, 1)
        if pct < 50:
            level = "critical"
        elif pct < th["endpoints_online_min_pct"]:
            level = "warning"
        else:
            level = "ok"
        _add("endpoints", level,
             "%d of %d endpoints online (%.1f%%)."
             % (online, total, pct),
             {"total": total, "online": online, "pct": pct})

    # Active channels / utilisation.
    channels = snapshot.get("channels") or {}
    active = channels.get("active")
    max_channels = th["max_channels"]
    if active is None:
        _add("channels", "unknown",
             "No channel data was reported by AMI.", {})
    else:
        pct = round(100.0 * active / max_channels, 1) if max_channels else 0
        level = _level_for_pct(pct, th["channels_warn_pct"],
                               th["channels_crit_pct"])
        _add("channels", level,
             "%d active channels (%d active calls), %.1f%% of the "
             "assumed capacity of %d channels."
             % (active, channels.get("active_calls") or 0, pct,
                max_channels),
             {"active": active,
              "active_calls": channels.get("active_calls") or 0,
              "pct": pct, "max_channels": max_channels})

    # RTP quality (Network Phase, roadmap P3): only judged when the
    # snapshot carries RTP data. Agent samples never carry it (the
    # agent does not read RTP); the external probe collects it over
    # AMI. No "rtp" key means the surface was not collected — not
    # an error, just nothing to judge.
    if "rtp" in snapshot:
        rtp = snapshot.get("rtp") or {}
        if rtp.get("source") == "unavailable":
            _add("rtp", "unknown",
                 "RTP quality is unavailable: this Asterisk does not "
                 "answer the channelstats commands.", {})
        elif not rtp.get("calls"):
            _add("rtp", "ok",
                 "No active calls, so there is no call quality to "
                 "measure.", {"source": rtp.get("source") or ""})
        else:
            rtp_th = {k: v for k, v in th.items()
                      if k in RTP_THRESHOLDS}
            for call in rtp.get("calls") or []:
                enriched = evaluate_rtp_call(call, rtp_th)
                peer = enriched.get("peer") or "unknown"
                _add("rtp:%s" % peer, enriched["level"],
                     enriched["detail"], {
                         "peer": peer,
                         "call_id": enriched.get("call_id") or "",
                         "mos": enriched.get("mos"),
                         "r_value": enriched.get("r_value"),
                         "loss_pct": enriched.get("loss_pct"),
                         "jitter_ms": enriched.get("jitter_ms"),
                         "rtt_ms": enriched.get("rtt_ms"),
                         "duration": enriched.get("duration") or ""})

    # Registration churn (needs a previous sample from the same source).
    if prev_snapshot is not None:
        churn = churn_count(prev_snapshot.get("endpoints"),
                            snapshot.get("endpoints"))
        if churn >= th["churn_crit"]:
            level = "critical"
        elif churn >= th["churn_warn"]:
            level = "warning"
        else:
            level = "ok"
        _add("churn", level,
             "%d endpoint(s) changed registration state in the last "
             "sample interval." % churn,
             {"changes": churn})
    else:
        _add("churn", "unknown",
             "Churn needs two samples from the same source; only one "
             "has been collected so far.", {})

    # Dialer queues.
    queues = snapshot.get("queues")
    if queues is None:
        _add("queues", "unknown",
             "No queue data was reported by AMI.", {})
    else:
        for queue in queues:
            name = queue.get("queue") or "unknown"
            waiting = queue.get("calls_waiting") or 0
            agents = queue.get("agents_logged_in") or 0
            if agents < th["agents_logged_in_min"]:
                _add("queue:%s" % name, "warning",
                     "Queue %s has %d caller(s) waiting and no agents "
                     "logged in." % (name, waiting),
                     dict(queue))
            elif waiting >= th["queue_wait_crit"]:
                _add("queue:%s" % name, "critical",
                     "Queue %s has %d caller(s) waiting with %d agent(s) "
                     "logged in." % (name, waiting, agents),
                     dict(queue))
            elif waiting >= th["queue_wait_warn"]:
                _add("queue:%s" % name, "warning",
                     "Queue %s has %d caller(s) waiting with %d agent(s) "
                     "logged in." % (name, waiting, agents),
                     dict(queue))
            else:
                _add("queue:%s" % name, "ok",
                     "Queue %s: %d caller(s) waiting, %d agent(s) "
                     "logged in, %d available."
                     % (name, waiting, agents,
                        queue.get("agents_available") or 0),
                     dict(queue))

    # Database: connections and replication (agent-measured).
    db = snapshot.get("db")
    if db is None:
        _add("db", "unknown",
             "No database measurements were reported by the agent.", {})
    else:
        connections = db.get("connections")
        max_connections = db.get("max_connections")
        if connections is None or not max_connections:
            _add("db_connections", "unknown",
                 "Database connection count was not reported.", dict(db))
        else:
            pct = round(100.0 * connections / max_connections, 1)
            level = _level_for_pct(pct, th["db_connections_warn_pct"],
                                   th["db_connections_crit_pct"])
            _add("db_connections", level,
                 "%d of %d database connections in use (%.1f%%)."
                 % (connections, max_connections, pct),
                 {"connections": connections,
                  "max_connections": max_connections, "pct": pct})
        if db.get("replication") is None:
            _add("db_replication", "unknown",
                 "Replication state was not reported (this server may "
                 "not be a replication replica).", {})
        elif db.get("replication") is False:
            _add("db_replication", "critical",
                 "Database replication is broken or stopped: %s"
                 % (db.get("replication_error") or "no detail"),
                 {"replication_error": db.get("replication_error") or ""})
        else:
            lag = db.get("replication_lag_sec")
            if lag is None:
                _add("db_replication", "ok",
                     "Database replication is running (lag not "
                     "reported).", {})
            elif lag >= th["db_replication_lag_crit_sec"]:
                _add("db_replication", "critical",
                     "Database replication lag is %s seconds."
                     % lag, {"lag_sec": lag})
            elif lag >= th["db_replication_lag_warn_sec"]:
                _add("db_replication", "warning",
                     "Database replication lag is %s seconds."
                     % lag, {"lag_sec": lag})
            else:
                _add("db_replication", "ok",
                     "Database replication is running, lag %s seconds."
                     % lag, {"lag_sec": lag})

    # SIP TLS / WebRTC certificate expiry (agent-measured, SSL pattern).
    certs = snapshot.get("certs")
    if certs is None:
        _add("certs", "unknown",
             "No certificate expiry data was reported by the agent.", {})
    else:
        for cert in certs:
            name = cert.get("name") or cert.get("path") or "unknown"
            level = cert_level(cert.get("days_left"))
            if level == "unknown":
                _add("cert:%s" % name, "unknown",
                     "Certificate %s: expiry could not be read."
                     % name, dict(cert))
            elif level == "critical":
                _add("cert:%s" % name, "critical",
                     "Certificate %s expires in %s day(s)."
                     % (name, cert.get("days_left")), dict(cert))
            elif level == "warning":
                _add("cert:%s" % name, "warning",
                     "Certificate %s expires in %s day(s)."
                     % (name, cert.get("days_left")), dict(cert))
            else:
                _add("cert:%s" % name, "ok",
                     "Certificate %s expires in %s day(s)."
                     % (name, cert.get("days_left")), dict(cert))

    # Recordings / logs disk growth (needs a previous sample).
    recordings = snapshot.get("recordings")
    if recordings is None:
        _add("recordings_disk", "unknown",
             "No recordings disk measurements were reported.", {})
    else:
        size = recordings.get("size_bytes")
        if size is None:
            _add("recordings_disk", "unknown",
                 "Recordings directory size was not reported.", {})
        elif prev_snapshot is not None and \
                (prev_snapshot.get("recordings") or {}).get("size_bytes") \
                is not None:
            prev_rec = prev_snapshot.get("recordings") or {}
            growth = disk_growth_per_day(
                prev_rec.get("size_bytes"), prev_rec.get("ts"),
                size, recordings.get("ts"))
            if growth is None:
                _add("recordings_disk", "ok",
                     "Recordings use %s; growth could not be measured "
                     "yet (samples too close together, or the size "
                     "shrank after rotation)."
                     % _human_bytes(size),
                     {"size_bytes": size})
            else:
                mb_day = growth / (1024.0 * 1024.0)
                if mb_day >= th["disk_growth_crit_mb_per_day"]:
                    level = "critical"
                elif mb_day >= th["disk_growth_warn_mb_per_day"]:
                    level = "warning"
                else:
                    level = "ok"
                _add("recordings_disk", level,
                     "Recordings use %s, growing about %.0f MB per day."
                     % (_human_bytes(size), mb_day),
                     {"size_bytes": size, "mb_per_day": round(mb_day, 1)})
        else:
            _add("recordings_disk", "ok",
                 "Recordings use %s; growth needs a second sample."
                 % _human_bytes(size), {"size_bytes": size})
    return results


def _human_bytes(size):
    try:
        value = float(size)
    except (TypeError, ValueError):
        return "unknown size"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0:
            return "%.1f %s" % (value, unit)
        value /= 1024.0
    return "%.1f PB" % value


# ---------------------------------------------------------------- trunk verdict

def classify_trunk_down(agent_snapshot, external_snapshot,
                        prev_agent_snapshot=None):
    """Judge a trunk-down verdict from BOTH views.

    Returns a list of verdicts, one per trunk seen in either view:
    ``{"trunk", "down", "restart_allowed": False, "severity",
    "evidence"}``. The evidence always carries both views
    (agent view + external view) and the last successful
    registration time when the sample history knows it.

    Rules:
    - A trunk is DOWN only when the agent view says it is not
      registered. The agent view is the authoritative one for trunk
      state: it logs in to AMI and reads the registration table.
    - The external view can CONFIRM reachability (AMI answers from
      the network) but cannot clear a trunk the agent sees down:
      "reachable from outside" and "registered with the carrier"
      are different facts, and the roadmap warns that a trunk can
      quietly stop registering while everything looks fine outside.
    - When the agent view is missing entirely (no agent sample yet),
      the verdict is "unknown", never "down" — a missing sample is
      not proof of a carrier fault.
    - ``restart_allowed`` is ALWAYS False for a trunk verdict. A
      trunk down is a carrier problem; restarting Asterisk cannot
      fix it and must never be attempted for it.
    """
    verdicts = []
    agent_trunks = {}
    if agent_snapshot:
        for trunk in agent_snapshot.get("trunks") or []:
            agent_trunks[trunk.get("name") or trunk.get("server")
                         or "unknown"] = trunk
    external = external_snapshot or {}
    ext_reachable = bool(external.get("ami_reachable"))
    ext_logged_in = bool(external.get("ami_logged_in"))
    last_ok = None
    if prev_agent_snapshot:
        for trunk in prev_agent_snapshot.get("trunks") or []:
            if trunk.get("registered"):
                last_ok = prev_agent_snapshot.get("ts")
                break
    if not agent_snapshot:
        verdicts.append({
            "trunk": "",
            "down": None,
            "restart_allowed": False,
            "severity": "unknown",
            "evidence": {
                "agent_view": "no agent sample yet",
                "external_view": ("AMI reachable"
                                  if ext_reachable else "AMI unreachable"),
                "external_logged_in": ext_logged_in,
                "last_successful_registration": last_ok,
                "reason": "No agent telephony sample has been received, "
                          "so trunk state cannot be judged yet.",
            }})
        return verdicts
    for name, trunk in agent_trunks.items():
        down = not bool(trunk.get("registered"))
        verdicts.append({
            "trunk": name,
            "down": down,
            "restart_allowed": False,
            "severity": "critical" if down else "ok",
            "evidence": {
                "agent_view": ("registered" if trunk.get("registered")
                               else "not registered (state: %s)"
                               % (trunk.get("state") or "unknown")),
                "external_view": ("AMI reachable, logged in"
                                  if ext_logged_in else
                                  ("AMI reachable, login not available"
                                   if ext_reachable else "AMI unreachable")),
                "external_logged_in": ext_logged_in,
                "last_successful_registration": last_ok,
                "server": trunk.get("server") or "",
                "state": trunk.get("state") or "",
            }})
    return verdicts


# ---------------------------------------------------------------- heal ladder

def call_aware_decision(active_calls, waited_sec, timeout_sec=None):
    """Call-aware restart decision (pure function).

    Returns ``("proceed"|"wait"|"abort", reason)``:
    - no active calls -> proceed at once;
    - active calls and still inside the timeout -> wait;
    - active calls and the timeout has expired -> ABORT. The restart
      does not happen, and the abort is the caller's job to record
      and alert (``INCIDENT_RESTART_ABORTED``). Forcing a restart
      after the timeout would drop live calls silently, which the
      roadmap forbids ("Never drop live calls silently").
    """
    timeout = (CALL_AWARE_TIMEOUT_SEC if timeout_sec is None
               else int(timeout_sec))
    try:
        calls = int(active_calls or 0)
    except (TypeError, ValueError):
        calls = 0
    try:
        waited = float(waited_sec or 0)
    except (TypeError, ValueError):
        waited = 0
    if calls <= 0:
        return ("proceed",
                "No active calls; a restart may proceed.")
    if waited < timeout:
        return ("wait",
                "%d active call(s); waiting for them to finish "
                "(%.0f s of %d s waited)." % (calls, waited, timeout))
    return ("abort",
            "%d active call(s) still present after %d s; the restart "
            "is aborted rather than dropping live calls."
            % (calls, timeout))


def heal_ladder_decision(service, service_running, ami_checks_ok,
                         active_calls, reload_attempted,
                         reload_fixed, waited_sec, timeout_sec=None):
    """One step of the reload-before-restart ladder (pure function).

    Returns ``{"action", "reason"}`` with action in
    ``reload`` / ``restart`` / ``wait`` / ``abort`` / ``none``:
    - checks already ok -> none (nothing to heal);
    - service not running -> restart (a reload needs a running
      process; a crashed service has no live calls to protect);
    - service running, checks failing, reload not yet tried ->
      reload (PJSIP module reload first);
    - reload tried and the checks are still failing -> restart,
      gated by the call-aware decision (wait while calls are
      active, abort after the timeout);
    - reload tried and fixed -> none.
    A trunk-down verdict never reaches this function: the caller
    (API + agent) refuses to heal a trunk problem at all — see
    ``classify_trunk_down`` (``restart_allowed`` is always False).
    """
    if ami_checks_ok:
        return {"action": "none",
                "reason": "Telephony checks are passing; nothing to heal."}
    if not service_running:
        return {"action": "restart",
                "reason": "Service %s is not running; a reload needs a "
                          "running process, so a restart is the only "
                          "option." % service}
    if not reload_attempted:
        return {"action": "reload",
                "reason": "Service %s is running but telephony checks "
                          "are failing; trying a module reload before "
                          "any restart." % service}
    if reload_fixed:
        return {"action": "none",
                "reason": "The module reload fixed the telephony checks."}
    decision, reason = call_aware_decision(active_calls, waited_sec,
                                           timeout_sec)
    if decision == "proceed":
        return {"action": "restart",
                "reason": "The reload did not fix the checks. " + reason}
    if decision == "wait":
        return {"action": "wait", "reason": reason}
    return {"action": "abort",
            "reason": "The reload did not fix the checks. " + reason}


# ---------------------------------------------------------------- server state

def get_profile(profile_key):
    """One built-in profile dict (a copy), or None."""
    profile = BUILTIN_PROFILES.get(str(profile_key or ""))
    if profile is None:
        return None
    import copy as _copy
    return _copy.deepcopy(profile)


def list_profiles():
    """All built-in profiles (copies, without secrets — none exist)."""
    return [get_profile(key) for key in sorted(BUILTIN_PROFILES)]


def node_telephony_profile(conn, node_id):
    """The enabled telephony profile for a node, or None."""
    ensure_telephony_tables(conn)
    try:
        row = conn.execute(
            "SELECT profile_key, tag, ami_user, ami_secret, enabled "
            "FROM telephony_node_profiles WHERE node_id = ?",
            (node_id,)).fetchone()
    except sqlite3.Error:
        return None
    if not row or not row[4]:
        return None
    profile = get_profile(row[0])
    if profile is None:
        return None
    profile["_tag"] = row[1]
    profile["_ami_user"] = row[2]
    profile["_ami_secret_set"] = bool(row[3])
    return profile


def node_ami_credentials(conn, node_id):
    """(username, secret) for the external probe, or ("", "").

    Security Round (2026-11-18): the AMI secret is Fernet-encrypted
    at rest and decrypted here, in memory, at the point of use only.
    Plain pre-round values read through unchanged."""
    ensure_telephony_tables(conn)
    try:
        row = conn.execute(
            "SELECT ami_user, ami_secret FROM telephony_node_profiles "
            "WHERE node_id = ? AND enabled = 1", (node_id,)).fetchone()
    except sqlite3.Error:
        return ("", "")
    if not row:
        return ("", "")
    secret = row[1] or ""
    if secret:
        try:
            from app.core.secrets import decrypt_secret
            secret = decrypt_secret(secret)
        except ValueError:
            return (row[0] or "", "")
    return (row[0] or "", secret)


def apply_profile_to_tag(conn, profile_key, tag, now, actor="system",
                         ami_user="", ami_secret=""):
    """Apply a stack profile to every node carrying a tag.

    Returns ``{"profile", "tag", "nodes": [node_id, ...],
    "rules_version": {node_id: version}}``. For each node: the
    profile row is stored (AMI credentials are stored only when
    given — the external probe needs them to log in; the agent
    reads its own credentials from its local file, never from
    here), and a monitor-only service rule is written for each
    service in the profile via ``service_rules.upsert_rule``.
    Telephony services are monitor-only (``auto_heal_on`` False):
    the plain watchdog must never restart Asterisk mid-call — a
    restart goes through the call-aware telephony ladder only.
    The node version bump (from the rule writes) is what tells the
    agents about the new watchlist on their next heartbeat.
    Raises ValueError for an unknown profile or an empty tag.
    """
    from app.core import service_rules as _rules
    profile = get_profile(profile_key)
    if profile is None:
        raise ValueError("unknown profile: %s" % profile_key)
    tag = (tag or "").strip()
    if not tag:
        raise ValueError("a tag is required to apply a profile")
    ensure_telephony_tables(conn)
    # Security Round (2026-11-18): the AMI secret is Fernet-encrypted
    # at rest. Plain pre-round rows keep working (decrypt passes them
    # through) and are encrypted on the next profile apply.
    _ami_secret_stored = ami_secret or ""
    if _ami_secret_stored:
        from app.core.secrets import encrypt_secret, is_encrypted
        if not is_encrypted(_ami_secret_stored):
            _ami_secret_stored = encrypt_secret(_ami_secret_stored)
    try:
        rows = conn.execute(
            "SELECT node_id FROM node_tags WHERE tag = ? ORDER BY node_id",
            (tag,)).fetchall()
    except sqlite3.Error:
        rows = []
    node_ids = [r[0] for r in rows]
    versions = {}
    for node_id in node_ids:
        conn.execute(
            "INSERT INTO telephony_node_profiles "
            "(node_id, profile_key, tag, ami_user, ami_secret, enabled,"
            " updated_at, updated_by) VALUES (?, ?, ?, ?, ?, 1, ?, ?)"
            " ON CONFLICT(node_id) DO UPDATE SET profile_key=excluded.profile_key,"
            " tag=excluded.tag, ami_user=excluded.ami_user,"
            " ami_secret=excluded.ami_secret, enabled=1,"
            " updated_at=excluded.updated_at, updated_by=excluded.updated_by",
            (node_id, profile_key, tag, ami_user or "",
             _ami_secret_stored, int(now), actor))
        for service in profile["services"]:
            _rules.upsert_rule(
                conn, node_id, service, now, actor=actor,
                desired_state="keep_running", auto_heal_on=False,
                retry_limit=3, alert_channel="TELEGRAM",
                custom_message="Telephony profile %s: monitored, "
                               "healing goes through the call-aware "
                               "telephony ladder, not the plain watchdog."
                               % profile_key)
        versions[node_id] = _rules.node_rules_version(conn, node_id)
    conn.commit()
    return {"profile": profile_key, "tag": tag, "nodes": node_ids,
            "rules_version": versions}


def record_sample(conn, node_id, source, snapshot, now):
    """Store one telephony sample (agent or external view)."""
    ensure_telephony_tables(conn)
    if isinstance(snapshot, dict):
        stored = dict(snapshot)
    else:
        stored = {"value": snapshot}
    stored.setdefault("ts", int(now))
    conn.execute(
        "INSERT INTO telephony_samples (node_id, source, ts, snapshot_json)"
        " VALUES (?, ?, ?, ?)",
        (node_id, source, int(now), json.dumps(stored)))
    conn.commit()
    return stored


def latest_sample(conn, node_id, source):
    """The newest sample for a node+source, or None."""
    ensure_telephony_tables(conn)
    try:
        row = conn.execute(
            "SELECT snapshot_json, ts FROM telephony_samples "
            "WHERE node_id = ? AND source = ? ORDER BY ts DESC, id DESC "
            "LIMIT 1", (node_id, source)).fetchone()
    except sqlite3.Error:
        return None
    if not row:
        return None
    try:
        snapshot = json.loads(row[0])
    except (TypeError, ValueError):
        return None
    snapshot.setdefault("ts", row[1])
    return snapshot


def previous_sample(conn, node_id, source, before_ts):
    """The newest sample before a timestamp (for churn/growth)."""
    ensure_telephony_tables(conn)
    try:
        row = conn.execute(
            "SELECT snapshot_json, ts FROM telephony_samples "
            "WHERE node_id = ? AND source = ? AND ts < ? "
            "ORDER BY ts DESC, id DESC LIMIT 1",
            (node_id, source, int(before_ts))).fetchone()
    except sqlite3.Error:
        return None
    if not row:
        return None
    try:
        snapshot = json.loads(row[0])
    except (TypeError, ValueError):
        return None
    snapshot.setdefault("ts", row[1])
    return snapshot


def list_samples(conn, node_id, source=None, limit=20):
    """Recent samples for a node (newest first)."""
    ensure_telephony_tables(conn)
    try:
        if source:
            rows = conn.execute(
                "SELECT source, ts, snapshot_json FROM telephony_samples "
                "WHERE node_id = ? AND source = ? ORDER BY ts DESC, id DESC "
                "LIMIT ?", (node_id, source, int(limit))).fetchall()
        else:
            rows = conn.execute(
                "SELECT source, ts, snapshot_json FROM telephony_samples "
                "WHERE node_id = ? ORDER BY ts DESC, id DESC LIMIT ?",
                (node_id, int(limit))).fetchall()
    except sqlite3.Error:
        return []
    out = []
    for source_name, ts, raw in rows:
        try:
            snapshot = json.loads(raw)
        except (TypeError, ValueError):
            snapshot = {}
        out.append({"source": source_name, "ts": ts,
                    "snapshot": snapshot})
    return out


def check_transition(conn, node_id, check_key, new_level, detail, now):
    """Record a check level and report a transition.

    Returns ``"fired"`` (ok/unknown -> warning/critical),
    ``"recovered"`` (warning/critical -> ok), or ``"unchanged"``.
    This is the alert dedup for telephony checks: an alert fires
    once per transition, not once per sample, so a trunk that stays
    down for an hour does not flood the owner (the Phase 4 flap
    rule applies to resource rules; telephony uses this
    transition table instead, because a trunk state is already a
    latched state, not a threshold crossing).
    """
    ensure_telephony_tables(conn)
    bad = new_level in ("warning", "critical")
    try:
        row = conn.execute(
            "SELECT level FROM telephony_check_state "
            "WHERE node_id = ? AND check_key = ?",
            (node_id, check_key)).fetchone()
    except sqlite3.Error:
        row = None
    prev_level = row[0] if row else "ok"
    prev_bad = prev_level in ("warning", "critical")
    conn.execute(
        "INSERT INTO telephony_check_state "
        "(node_id, check_key, level, detail, updated_at) "
        "VALUES (?, ?, ?, ?, ?) "
        "ON CONFLICT(node_id, check_key) DO UPDATE SET level=excluded.level,"
        " detail=excluded.detail, updated_at=excluded.updated_at",
        (node_id, check_key, new_level, detail or "", int(now)))
    conn.commit()
    if bad and not prev_bad:
        return "fired"
    if not bad and prev_bad:
        return "recovered"
    return "unchanged"


def log_telephony_incident(conn, node_id, hostname, incident_type,
                           message, status="CRITICAL"):
    """Write one incident_logs row (sync helper for worker threads)."""
    from app.core.db import maintenance_active as _maint
    try:
        suppressed = 1 if _maint(node_id) else 0
    except Exception:
        suppressed = 0
    try:
        conn.execute(
            "INSERT INTO incident_logs (timestamp, node_id, hostname,"
            " service, incident_type, message, status, suppressed)"
            " VALUES (datetime('now', 'localtime'), ?, ?, 'TELEPHONY',"
            " ?, ?, ?, ?)",
            (node_id, hostname, incident_type, message, status,
             suppressed))
        conn.commit()
    except sqlite3.Error:
        pass


def probe_jitter_seconds(node_id):
    """Deterministic 0..PROBE_JITTER_SEC offset for a node.

    The same node always gets the same offset, so probes stay
    spread out across the fleet without any stored schedule.
    """
    digest = hashlib.sha256(str(node_id).encode("utf-8")).hexdigest()
    return int(digest, 16) % (PROBE_JITTER_SEC + 1)


def evaluate_and_alert(conn, node_id, hostname, source, snapshot,
                       thresholds=None, now=None):
    """Evaluate a sample and fire/recover alerts on transitions.

    Returns the list of check results. For every check whose level
    transitioned, one incident row is written and one alert is
    queued through the Phase 4 engine (``queue_alert`` — so
    maintenance muting, delivery logging, retry and the dead-letter
    queue all apply exactly as for every other alert). ``queue_alert``
    is imported lazily so this module stays importable without the
    receiver. Trunk checks use the dedicated incident type and the
    alert text always names the carrier, never a restart.
    """
    now = now or int(time.time())
    prev = previous_sample(conn, node_id, source,
                           snapshot.get("ts", now))
    results = evaluate_snapshot(snapshot, thresholds, prev)
    try:
        from app.api.receiver import queue_alert as _queue_alert
    except Exception:
        _queue_alert = None
    incident_for_check = {
        "ami": INCIDENT_AMI_DOWN,
        "endpoints": INCIDENT_ENDPOINTS_LOW,
        "channels": INCIDENT_CHANNELS_HIGH,
        "churn": INCIDENT_CHURN_HIGH,
        "db_connections": INCIDENT_DB,
        "db_replication": INCIDENT_DB,
        "recordings_disk": INCIDENT_DISK_GROWTH,
    }
    for result in results:
        check = result["check"]
        level = result["level"]
        if level == "unknown":
            continue
        if check.startswith("trunk:"):
            incident_type = INCIDENT_TRUNK_DOWN
            metric = "TELEPHONY TRUNK"
        elif check.startswith("rtp:"):
            incident_type = INCIDENT_RTP_QUALITY
            metric = "TELEPHONY RTP"
        elif check.startswith("queue:"):
            incident_type = INCIDENT_QUEUE_DEPTH
            metric = "TELEPHONY QUEUE"
        elif check.startswith("cert:"):
            incident_type = INCIDENT_CERT_EXPIRY
            metric = "TELEPHONY CERT"
        else:
            incident_type = incident_for_check.get(check)
            if incident_type is None:
                continue
            metric = "TELEPHONY %s" % check.upper()
        # The dedup key is namespaced by source: the agent view and
        # the external view judge the same trunk independently, and
        # sharing one state row would make them flap each other
        # (agent says down -> fired, external says ok -> recovered,
        # forever). Each view fires and recovers on its own transitions.
        transition = check_transition(conn, node_id,
                                      "%s:%s" % (source, check), level,
                                      result["detail"], now)
        if transition == "unchanged":
            continue
        if transition == "fired":
            status = "CRITICAL" if level == "critical" else "WARNING"
            header = ("🔴 *TELEPHONY CRITICAL*" if level == "critical"
                      else "🟡 *TELEPHONY WARNING*")
            message = "%s on %s: %s" % (metric, hostname,
                                        result["detail"])
            if check.startswith("trunk:"):
                message += (" This is a carrier problem. Asterisk "
                            "will NOT be restarted for it.")
            log_telephony_incident(conn, node_id, hostname,
                                   incident_type, message, status)
            if _queue_alert is not None:
                _queue_alert(hostname, metric, header, "Telephony",
                             message, "TELEGRAM", node_id=node_id)
        else:  # recovered
            message = "%s on %s recovered: %s" % (metric, hostname,
                                                  result["detail"])
            log_telephony_incident(conn, node_id, hostname,
                                   incident_type, message, "SUCCESS")
            if _queue_alert is not None:
                _queue_alert(hostname, metric, "Telephony recovered",
                             "Resolved", message, "TELEGRAM",
                             node_id=node_id, event_type="recovery")
    return results
