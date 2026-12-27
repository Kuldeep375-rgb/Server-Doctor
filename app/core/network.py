"""SNMP / network devices + remote access (Network Phase, 2026-11-18).

WHY: Server Doctor is host-only today. A client with 20 switches, a
router, printers and a UPS has no coverage for any of them, while
Zabbix/PRTG's core strength is exactly that gear. This module adds
master-side SNMP polling (v2c + v3), a bounded admin-triggered
discovery, per-device status from poll success + thresholds, and
alerts through the Phase 4 engine only. It also holds the
remote-access records (RDP/VNC/SSH) and the .rdp file builder.

Transport decision (measured, see NETWORK-DESIGN-2026-11-18.md):
pysnmp 7.1.33 installs and imports in the test venv, but its hlapi
is asyncio-only and its UDP transport cannot send on this VM
(``sendto`` fails EPERM; a get_cmd against a fake agent received
zero packets). A connected UDP socket works on the same VM, so the
client here is a small stdlib BER encoder/decoder over a connected
UDP socket — no new runtime dependency, deterministic, and proven
end-to-end against the fake agent in tests/test_network_phase.py.
The ``snmp`` CLI is not present on this VM either.

Model break, documented: agents poll the master; the master never
opens inbound ports to nodes. SNMP breaks that shape the other way
— the MASTER polls devices — the same deliberate exception as the
SSL probe and the AMI external probe. The poller runs master-side,
bounded, on a schedule. Devices need no agent (a switch cannot
run one).

Bounds (hard): one poller thread; one device at a time, sequential;
60 s interval per device; 3 s socket timeout per request; at most
200 devices per pass; per poll at most one GET for the system OIDs,
one GETNEXT walk of ifTable (at most 64 interfaces), one walk of
hrProcessorLoad/hrStorageUsed (same bound). A device that times out
costs one 3 s slot, never a stuck thread.

Credentials: SNMP communities and v3 keys are Fernet-encrypted at
rest (``enc:v1:``) via app/core/secrets.py — the PRTG CVE-2026-4638
lesson: a credential must never be substituted into any string that
can reach logs, errors or API output. They are shown only as
"set / not set". A wrong community is reported as "authentication
failed", never with the community value.

Remote desktop, honest scope: in-browser desktop streaming
(Guacamole-style) is NOT built — it needs a separate gateway
service, a protocol proxy and a big new dependency. What is built:
per-node remote-access records, a one-click .rdp file download, a
TCP reachability test from the master, and launch guidance.
"""

import hashlib
import hmac as _hmac
import json
import os
import socket
import sqlite3
import subprocess
import threading
import time

# ---------------------------------------------------------------- constants

SNMP_PORT = 161
POLL_INTERVAL_SEC = 60
POLL_TIMEOUT_SEC = 3
MAX_DEVICES_PER_PASS = 200
MAX_INTERFACES_PER_DEVICE = 64
MAX_WALK_ROWS = 64
DISCOVERY_MAX_ADDRESSES = 256
DISCOVERY_TIMEOUT_SEC = 2

# Standard MIBs polled (fixed small set — deliberately NOT the
# Zabbix template sprawl that creates thousands of items per host).
OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0"
OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
OID_IF_NUMBER = "1.3.6.1.2.1.2.1.0"
OID_IF_TABLE = "1.3.6.1.2.1.2.2.1"
OID_IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
OID_IF_SPEED = "1.3.6.1.2.1.2.2.1.5"
OID_IF_OPER_STATUS = "1.3.6.1.2.1.2.2.1.8"
OID_IF_IN_OCTETS = "1.3.6.1.2.1.2.2.1.10"
OID_IF_OUT_OCTETS = "1.3.6.1.2.1.2.2.1.16"
OID_IF_HIGH_SPEED = "1.3.6.1.2.1.2.2.1.15"
OID_HR_PROCESSOR_LOAD = "1.3.6.1.2.1.25.3.3.1.2"
OID_HR_STORAGE_USED = "1.3.6.1.2.1.25.2.3.1.6"
OID_HR_STORAGE_SIZE = "1.3.6.1.2.1.25.2.3.1.5"
OID_HR_STORAGE_TYPE = "1.3.6.1.2.1.25.2.3.1.2"

SYSTEM_OIDS = [OID_SYS_DESCR, OID_SYS_OBJECT_ID, OID_SYS_UPTIME,
               OID_SYS_NAME]

INCIDENT_DEVICE_DOWN = "NETWORK_DEVICE_DOWN"
INCIDENT_DEVICE_DEGRADED = "NETWORK_DEVICE_DEGRADED"
INCIDENT_INTERFACE_SATURATED = "NETWORK_INTERFACE_SATURATED"

# v3 auth protocols we implement (RFC 3414). DES and AES-192/256
# priv are NOT in v1 — AES-128 is what current devices negotiate
# by default; anything else is refused honestly, never silently
# downgraded to noPriv.
V3_AUTH_PROTOCOLS = {"MD5": "md5", "SHA": "sha1", "SHA1": "sha1",
                     "SHA256": "sha256"}
V3_PRIV_PROTOCOLS = {"AES": "aes128", "AES128": "aes128"}

# BER tags.
_TAG_INTEGER = 0x02
_TAG_OCTET_STRING = 0x04
_TAG_NULL = 0x05
_TAG_OID = 0x06
_TAG_SEQUENCE = 0x30
_TAG_IP_ADDRESS = 0x40
_TAG_COUNTER32 = 0x41
_TAG_GAUGE32 = 0x42
_TAG_TIMETICKS = 0x43
_TAG_OPAQUE = 0x44
_TAG_COUNTER64 = 0x46
_TAG_NO_SUCH_OBJECT = 0x80
_TAG_NO_SUCH_INSTANCE = 0x81
_TAG_END_OF_MIB = 0x82
_PDU_GET = 0xA0
_PDU_GETNEXT = 0xA1
_PDU_RESPONSE = 0xA2
_PDU_REPORT = 0xA8

CREATE_NETWORK_TABLES_SQL = """
CREATE TABLE IF NOT EXISTS network_devices (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL DEFAULT '',
    host TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 161,
    version TEXT NOT NULL DEFAULT 'v2c',
    community_enc TEXT NOT NULL DEFAULT '',
    v3_user TEXT NOT NULL DEFAULT '',
    v3_auth_proto TEXT NOT NULL DEFAULT '',
    v3_auth_enc TEXT NOT NULL DEFAULT '',
    v3_priv_proto TEXT NOT NULL DEFAULT '',
    v3_priv_enc TEXT NOT NULL DEFAULT '',
    poll_interval_sec INTEGER NOT NULL DEFAULT 60,
    if_saturation_warn_pct REAL NOT NULL DEFAULT 80,
    if_saturation_crit_pct REAL NOT NULL DEFAULT 95,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS network_device_state (
    device_id TEXT PRIMARY KEY,
    status TEXT NOT NULL DEFAULT 'unknown',
    detail TEXT NOT NULL DEFAULT '',
    last_poll_at INTEGER NOT NULL DEFAULT 0,
    last_ok_at INTEGER NOT NULL DEFAULT 0,
    sys_descr TEXT NOT NULL DEFAULT '',
    sys_uptime TEXT NOT NULL DEFAULT '',
    sys_name TEXT NOT NULL DEFAULT '',
    cpu_pct REAL,
    mem_used_pct REAL,
    interfaces_json TEXT NOT NULL DEFAULT '[]',
    last_counters_json TEXT NOT NULL DEFAULT '{}',
    updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS network_check_state (
    device_id TEXT NOT NULL,
    check_key TEXT NOT NULL,
    level TEXT NOT NULL DEFAULT 'ok',
    detail TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (device_id, check_key)
);
CREATE TABLE IF NOT EXISTS remote_access (
    node_id TEXT NOT NULL,
    protocol TEXT NOT NULL,
    host TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 3389,
    username TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (node_id, protocol)
);
"""


def ensure_network_tables(conn):
    """Create the network tables (idempotent). Caller commits."""
    conn.executescript(CREATE_NETWORK_TABLES_SQL)


class SNMPError(Exception):
    """An SNMP transport/protocol failure (never carries a secret)."""


# ---------------------------------------------------------------- BER codec

def _enc_len(length):
    if length < 128:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag, value):
    return bytes([tag]) + _enc_len(len(value)) + value


def _enc_int(value):
    value = int(value)
    if value == 0:
        return b"\x00"
    raw = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big",
                         signed=False)
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return raw


def _enc_oid(oid):
    parts = [int(p) for p in str(oid).split(".") if p != ""]
    if len(parts) < 2:
        raise SNMPError("Invalid OID: %s" % oid)
    out = bytearray([parts[0] * 40 + parts[1]])
    for sub in parts[2:]:
        if sub == 0:
            out.append(0)
            continue
        stack = []
        value = sub
        while value:
            stack.append(value & 0x7F)
            value >>= 7
        for i, byte in enumerate(reversed(stack)):
            out.append(byte | (0x80 if i < len(stack) - 1 else 0))
    return bytes(out)


def _dec_oid(raw):
    if not raw:
        return ""
    parts = [raw[0] // 40, raw[0] % 40]
    value = 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


class _Reader:
    """Minimal BER TLV reader over bytes."""

    def __init__(self, data):
        self.data = bytes(data or b"")
        self.pos = 0

    def read_tlv(self):
        if self.pos >= len(self.data):
            raise SNMPError("Truncated SNMP message.")
        tag = self.data[self.pos]
        self.pos += 1
        if self.pos >= len(self.data):
            raise SNMPError("Truncated SNMP length.")
        first = self.data[self.pos]
        self.pos += 1
        if first & 0x80:
            count = first & 0x7F
            if count == 0 or self.pos + count > len(self.data):
                raise SNMPError("Invalid SNMP length.")
            length = int.from_bytes(
                self.data[self.pos:self.pos + count], "big")
            self.pos += count
        else:
            length = first
        if self.pos + length > len(self.data):
            raise SNMPError("Truncated SNMP value.")
        value = self.data[self.pos:self.pos + length]
        self.pos += length
        return tag, value

    def read_int(self, raw):
        if not raw:
            return 0
        return int.from_bytes(raw, "big", signed=(raw[0] & 0x80) != 0)


def _decode_value(tag, raw):
    """Decode one varbind value to a plain Python value."""
    if tag == _TAG_INTEGER or tag in (_TAG_COUNTER32, _TAG_GAUGE32,
                                      _TAG_TIMETICKS, _TAG_COUNTER64):
        if not raw:
            return 0
        return int.from_bytes(raw, "big")
    if tag == _TAG_OCTET_STRING or tag == _TAG_OPAQUE:
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("utf-8", "replace")
        return "".join(ch if (32 <= ord(ch) < 127 or ch in "\t\r\n")
                       else "?" for ch in text)
    if tag == _TAG_OID:
        return _dec_oid(raw)
    if tag == _TAG_IP_ADDRESS:
        return ".".join(str(b) for b in raw)
    if tag == _TAG_NULL:
        return None
    if tag in (_TAG_NO_SUCH_OBJECT, _TAG_NO_SUCH_INSTANCE,
               _TAG_END_OF_MIB):
        return None
    return raw


def _parse_varbind_list(raw):
    """Parse a varbind-list SEQUENCE into [(oid, tag, value)]."""
    reader = _Reader(raw)
    out = []
    while reader.pos < len(reader.data):
        tag, vb_raw = reader.read_tlv()
        if tag != _TAG_SEQUENCE:
            continue
        inner = _Reader(vb_raw)
        _otag, oid_raw = inner.read_tlv()
        vtag, vraw = inner.read_tlv()
        out.append((_dec_oid(oid_raw), vtag,
                    _decode_value(vtag, vraw)))
    return out


def _build_pdu(pdu_tag, request_id, varbinds):
    """varbinds: list of (oid, tag, raw-value-bytes)."""
    vb_bytes = b"".join(
        _tlv(_TAG_SEQUENCE,
             _tlv(_TAG_OID, _enc_oid(oid)) + _tlv(tag, raw))
        for oid, tag, raw in varbinds)
    body = (_tlv(_TAG_INTEGER, _enc_int(request_id))
            + _tlv(_TAG_INTEGER, b"\x00")
            + _tlv(_TAG_INTEGER, b"\x00")
            + _tlv(_TAG_SEQUENCE, vb_bytes))
    return _tlv(pdu_tag, body)


def _parse_pdu(pdu_tag, pdu_raw):
    """Parse a response/report PDU. Returns (request_id, error_status,
    error_index, [(oid, tag, value)])."""
    if pdu_tag not in (_PDU_RESPONSE, _PDU_REPORT):
        raise SNMPError("Unexpected SNMP PDU type: 0x%02x" % pdu_tag)
    reader = _Reader(pdu_raw)
    _tag, rid_raw = reader.read_tlv()
    _tag, err_raw = reader.read_tlv()
    _tag, idx_raw = reader.read_tlv()
    _tag, vbl_raw = reader.read_tlv()
    return (reader.read_int(rid_raw), reader.read_int(err_raw),
            reader.read_int(idx_raw), _parse_varbind_list(vbl_raw))


def _build_v2c_message(community, pdu_tag, request_id, varbinds):
    pdu = _build_pdu(pdu_tag, request_id, varbinds)
    body = (_tlv(_TAG_INTEGER, b"\x01")
            + _tlv(_TAG_OCTET_STRING, community.encode("utf-8"))
            + pdu)
    return _tlv(_TAG_SEQUENCE, body)


def _parse_v2c_message(data):
    """Parse a v2c response message. Returns (request_id,
    error_status, error_index, varbinds)."""
    reader = _Reader(data)
    tag, msg_raw = reader.read_tlv()
    if tag != _TAG_SEQUENCE:
        raise SNMPError("SNMP message is not a SEQUENCE.")
    inner = _Reader(msg_raw)
    _tag, version_raw = inner.read_tlv()
    if inner.read_int(version_raw) != 1:
        raise SNMPError("Unexpected SNMP version in response.")
    _tag, _community = inner.read_tlv()
    pdu_tag, pdu_raw = inner.read_tlv()
    return _parse_pdu(pdu_tag, pdu_raw)


# ---------------------------------------------------------------- v3 crypto
# RFC 3414 USM: localized keys, HMAC auth, AES-128-CFB priv (RFC 3826).

def _hash_for(proto):
    name = V3_AUTH_PROTOCOLS.get(str(proto or "").upper())
    if name is None:
        raise SNMPError("Unsupported SNMPv3 auth protocol: %s" % proto)
    return name


def localize_key(password, engine_id, hash_name):
    """password -> Ku -> Kul (localized to the engineID)."""
    digest = hashlib.new(hash_name)
    digest.update(str(password).encode("utf-8"))
    ku = digest.digest()
    digest = hashlib.new(hash_name)
    digest.update(ku + bytes(engine_id) + ku)
    return digest.digest()


def _v3_security_params(engine_id, engine_boots, engine_time,
                        username, auth_params=b"", priv_params=b""):
    body = (_tlv(_TAG_OCTET_STRING, bytes(engine_id))
            + _tlv(_TAG_INTEGER, _enc_int(engine_boots))
            + _tlv(_TAG_INTEGER, _enc_int(engine_time))
            + _tlv(_TAG_OCTET_STRING, username.encode("utf-8"))
            + _tlv(_TAG_OCTET_STRING, bytes(auth_params))
            + _tlv(_TAG_OCTET_STRING, bytes(priv_params)))
    return _tlv(_TAG_SEQUENCE, body)


def _parse_v3_security_params(raw):
    reader = _Reader(raw)
    tag, seq_raw = reader.read_tlv()
    inner = _Reader(seq_raw)
    _t, engine_raw = inner.read_tlv()
    _t, boots_raw = inner.read_tlv()
    _t, time_raw = inner.read_tlv()
    _t, user_raw = inner.read_tlv()
    _t, auth_raw = inner.read_tlv()
    _t, priv_raw = inner.read_tlv()
    return {"engine_id": bytes(engine_raw),
            "engine_boots": inner.read_int(boots_raw),
            "engine_time": inner.read_int(time_raw),
            "username": user_raw.decode("utf-8", "replace"),
            "auth_params": bytes(auth_raw),
            "priv_params": bytes(priv_raw)}


def _v3_build_message(msg_id, flags, security_model, sec_params_raw,
                      scoped_pdu_raw):
    body = (_tlv(_TAG_INTEGER, _enc_int(msg_id))
            + _tlv(_TAG_INTEGER, _enc_int(4000))
            + _tlv(_TAG_OCTET_STRING, bytes([flags]))
            + _tlv(_TAG_INTEGER, _enc_int(security_model)))
    global_data = _tlv(_TAG_SEQUENCE, body)
    msg = (_tlv(_TAG_INTEGER, _enc_int(3))
           + global_data
           + _tlv(_TAG_OCTET_STRING, sec_params_raw)
           + scoped_pdu_raw)
    return _tlv(_TAG_SEQUENCE, msg)


def _v3_scoped_pdu(context_engine_id, context_name, pdu_raw):
    body = (_tlv(_TAG_OCTET_STRING, bytes(context_engine_id))
            + _tlv(_TAG_OCTET_STRING, context_name.encode("utf-8"))
            + pdu_raw)
    return _tlv(_TAG_SEQUENCE, body)


def _aes_cfb_encrypt(key, iv, data):
    """AES-128-CFB128 encryption (RFC 3826 priv)."""
    from cryptography.hazmat.primitives.ciphers import (
        Cipher, algorithms)
    try:
        from cryptography.hazmat.decrepit.ciphers.modes import CFB as _CFB
    except ImportError:  # older cryptography: CFB still in primitives
        from cryptography.hazmat.primitives.ciphers.modes import CFB as _CFB
    cipher = Cipher(algorithms.AES(key), _CFB(iv))
    worker = cipher.encryptor()
    return worker.update(data) + worker.finalize()


def _aes_cfb_decrypt(key, iv, data):
    """AES-128-CFB128 decryption. NOTE: this must use decryptor(),
    not encryptor() — with this library's CFB mode the two are not
    interchangeable (verified: encryptor-decrypt garbles every
    block after the first)."""
    from cryptography.hazmat.primitives.ciphers import (
        Cipher, algorithms)
    try:
        from cryptography.hazmat.decrepit.ciphers.modes import CFB as _CFB
    except ImportError:  # older cryptography: CFB still in primitives
        from cryptography.hazmat.primitives.ciphers.modes import CFB as _CFB
    cipher = Cipher(algorithms.AES(key), _CFB(iv))
    worker = cipher.decryptor()
    return worker.update(data) + worker.finalize()


def _v3_encrypt_pdu(priv_key, engine_boots, pdu_raw):
    """Encrypt a PDU per RFC 3826. Returns (priv_params, ciphertext)."""
    salt = (int(engine_boots).to_bytes(4, "big")
            + os.urandom(4))
    iv = salt + b"\x00" * 8
    return salt, _aes_cfb_encrypt(priv_key[:16], iv, pdu_raw)


def _v3_decrypt_pdu(priv_key, priv_params, data):
    iv = bytes(priv_params) + b"\x00" * 8
    return _aes_cfb_decrypt(priv_key[:16], iv, data)


def _v3_parse_message(data):
    """Parse an SNMPv3 message. Returns dict with global data,
    security params, and the scopedPDU raw bytes."""
    reader = _Reader(data)
    tag, msg_raw = reader.read_tlv()
    if tag != _TAG_SEQUENCE:
        raise SNMPError("SNMPv3 message is not a SEQUENCE.")
    inner = _Reader(msg_raw)
    _t, version_raw = inner.read_tlv()
    if inner.read_int(version_raw) != 3:
        raise SNMPError("Unexpected SNMP version in response.")
    _t, global_raw = inner.read_tlv()
    _greader = _Reader(global_raw)
    _t, msg_id_raw = _greader.read_tlv()
    _t, _max_raw = _greader.read_tlv()
    _t, flags_raw = _greader.read_tlv()
    _t, _model_raw = _greader.read_tlv()
    _t, sec_raw = inner.read_tlv()
    scoped_pos = inner.pos
    scoped_raw = msg_raw[scoped_pos:]
    # The scopedPDU is the last TLV of the message.
    scoped_reader = _Reader(scoped_raw)
    _stag, scoped_body = scoped_reader.read_tlv()
    return {"msg_id": _greader.read_int(msg_id_raw),
            "flags": flags_raw[0] if flags_raw else 0,
            "security_params": _parse_v3_security_params(sec_raw),
            "scoped_pdu": scoped_body,
            "raw": data}


def _v3_parse_scoped_pdu(scoped_body, priv_key=None, priv_params=b""):
    """Parse a scopedPDU. When the PDU is encrypted (OCTET STRING
    in place of the PDU), decrypt it first. Returns
    (context_engine_id, context_name, pdu_tag, pdu_raw)."""
    reader = _Reader(scoped_body)
    _t, engine_raw = reader.read_tlv()
    _t, name_raw = reader.read_tlv()
    pdu_tag, pdu_raw = reader.read_tlv()
    if pdu_tag == _TAG_OCTET_STRING:
        if priv_key is None:
            raise SNMPError("Encrypted SNMPv3 response but no privacy key.")
        pdu_raw = _v3_decrypt_pdu(priv_key, priv_params, pdu_raw)
        inner = _Reader(pdu_raw)
        pdu_tag, pdu_raw = inner.read_tlv()
    return bytes(engine_raw), name_raw.decode("utf-8", "replace"), \
        pdu_tag, pdu_raw


# ---------------------------------------------------------------- transport
# A CONNECTED UDP socket is used deliberately: on this VM (and on
# locked-down hosts generally) ``sendto`` with an address can be
# refused by the sandbox while ``connect()`` + ``send()`` works.
# Verified on this VM before this code was written.

def _udp_exchange(host, port, request, timeout):
    """Send one SNMP request, return the raw response bytes.

    Raises SNMPError on timeout / network failure. Never raises for
    a well-formed SNMP error response — that is the caller's data.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(float(timeout))
        sock.connect((host, int(port)))
        sock.send(request)
        data, _addr = sock.recvfrom(65535)
        return data
    except socket.timeout:
        raise SNMPError("Timed out waiting for an SNMP response from "
                        "%s:%s after %s s." % (host, port, timeout))
    except OSError as exc:
        raise SNMPError("Could not reach %s:%s over UDP: %s"
                        % (host, port, exc))
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _check_snmp_error(request_id, error_status, error_index, varbinds,
                      oids):
    if error_status == 0:
        return
    names = {1: "tooBig", 2: "noSuchName", 3: "badValue", 4: "readOnly",
             5: "genErr", 6: "noAccess", 7: "wrongType",
             8: "wrongLength", 9: "wrongEncoding", 10: "wrongValue",
             11: "noCreation", 12: "inconsistentValue",
             13: "resourceUnavailable", 14: "commitFailed",
             15: "undoFailed", 16: "authorizationError",
             17: "notWritable", 18: "inconsistentName"}
    bad_oid = ""
    if 1 <= error_index <= len(varbinds):
        bad_oid = " (OID %s)" % varbinds[error_index - 1][0]
    elif 1 <= error_index <= len(oids):
        bad_oid = " (OID %s)" % oids[error_index - 1]
    raise SNMPError("SNMP error %s%s."
                    % (names.get(error_status, str(error_status)), bad_oid))


# ---------------------------------------------------------------- v2c client

def snmp_get_v2c(host, port, community, oids, timeout=POLL_TIMEOUT_SEC,
                 request_id=None):
    """One v2c GET. Returns {"values": {oid: value}, "error": ""}.

    Never raises for a network failure: an unreachable device is a
    result (``error`` set), not an exception. A malformed response
    is also reported as an error, never a crash.
    """
    oids = list(oids or [])
    result = {"values": {}, "error": ""}
    if not oids:
        result["error"] = "No OIDs requested."
        return result
    rid = request_id if request_id is not None else int(time.time() * 1000) % 2147483647
    varbinds = [(oid, _TAG_NULL, b"") for oid in oids]
    try:
        request = _build_v2c_message(community, _PDU_GET, rid, varbinds)
        raw = _udp_exchange(host, port, request, timeout)
        _rid, err_status, err_index, values = _parse_v2c_message(raw)
        _check_snmp_error(_rid, err_status, err_index, values, oids)
        for oid, _tag, value in values:
            result["values"][oid] = value
    except SNMPError as exc:
        result["error"] = str(exc)
    except Exception as exc:  # never let a poll crash the caller
        result["error"] = "SNMP request failed: %s" % type(exc).__name__
    return result


def snmp_walk_v2c(host, port, community, base_oid,
                  timeout=POLL_TIMEOUT_SEC, max_rows=MAX_WALK_ROWS):
    """GETNEXT walk under one base OID. Returns {"rows": [(oid,
    value)], "error": ""}. Stops at the first OID outside the base
    subtree, at endOfMibView, or at max_rows (bound)."""
    result = {"rows": [], "error": ""}
    base = str(base_oid).rstrip(".")
    current = base
    rid = int(time.time() * 1000) % 2147483647
    try:
        while len(result["rows"]) < max_rows:
            rid += 1
            request = _build_v2c_message(
                community, _PDU_GETNEXT, rid, [(current, _TAG_NULL, b"")])
            raw = _udp_exchange(host, port, request, timeout)
            _rid, err_status, err_index, values = _parse_v2c_message(raw)
            _check_snmp_error(_rid, err_status, err_index, values,
                              [current])
            if not values:
                break
            oid, tag, value = values[0]
            if tag == _TAG_END_OF_MIB or value is None and \
                    tag in (_TAG_NO_SUCH_OBJECT, _TAG_NO_SUCH_INSTANCE):
                break
            if oid != base and not oid.startswith(base + "."):
                break
            if oid == current:
                break  # agent is not advancing; stop, do not loop
            result["rows"].append((oid, value))
            current = oid
    except SNMPError as exc:
        result["error"] = str(exc)
    except Exception as exc:
        result["error"] = "SNMP walk failed: %s" % type(exc).__name__
    return result


# ---------------------------------------------------------------- v3 client

def _v3_discover(host, port, timeout):
    """Learn a device's engineID/engineBoots/engineTime.

    Sends a reportable noAuth/noPriv request; the device answers
    with a Report PDU whose security parameters carry the engine
    identity. Returns the security-params dict. Raises SNMPError
    when the device does not answer or the reply is unusable.
    """
    msg_id = int(time.time() * 1000) % 2147483647
    sec_params = _v3_security_params(b"", 0, 0, "")
    scoped = _v3_scoped_pdu(b"", "", _build_pdu(
        _PDU_GET, msg_id, [(OID_SYS_OBJECT_ID, _TAG_NULL, b"")]))
    request = _v3_build_message(msg_id, 0x04, 3, sec_params, scoped)
    raw = _udp_exchange(host, port, request, timeout)
    parsed = _v3_parse_message(raw)
    params = parsed["security_params"]
    if not params["engine_id"]:
        raise SNMPError("SNMPv3 discovery returned no engine ID.")
    return params


def _v3_request(host, port, v3, pdu_tag, varbinds, timeout,
                engine=None):
    """One authenticated/encrypted v3 request. Returns
    (request_id, error_status, error_index, varbinds)."""
    user = v3.get("user") or ""
    auth_proto = v3.get("auth_proto") or ""
    priv_proto = v3.get("priv_proto") or ""
    auth_key = v3.get("auth_key") or ""
    priv_key = v3.get("priv_key") or ""
    if not user:
        raise SNMPError("SNMPv3 needs a username.")
    if auth_proto:
        hash_name = _hash_for(auth_proto)
    else:
        hash_name = None
    if priv_proto and priv_proto.upper() not in V3_PRIV_PROTOCOLS:
        raise SNMPError("Unsupported SNMPv3 priv protocol: %s"
                        % priv_proto)
    if priv_proto and not auth_proto:
        raise SNMPError("SNMPv3 privacy needs authentication as well.")
    if engine is None:
        engine = _v3_discover(host, port, timeout)
    engine_id = engine["engine_id"]
    engine_boots = engine["engine_boots"]
    engine_time = engine["engine_time"]
    msg_id = int(time.time() * 1000) % 2147483647
    pdu = _build_pdu(pdu_tag, msg_id, varbinds)
    flags = 0x04  # reportable
    auth_key_local = None
    priv_key_local = None
    if hash_name:
        auth_key_local = localize_key(auth_key, engine_id, hash_name)
        flags |= 0x01
    if priv_proto:
        priv_key_local = localize_key(priv_key, engine_id, hash_name)
        flags |= 0x02
    if priv_proto:
        priv_params, encrypted = _v3_encrypt_pdu(
            priv_key_local, engine_boots, pdu)
        scoped = _v3_scoped_pdu(engine_id, "",
                                _tlv(_TAG_OCTET_STRING, encrypted))
    else:
        priv_params = b""
        scoped = _v3_scoped_pdu(engine_id, "", pdu)
    sec_params = _v3_security_params(engine_id, engine_boots,
                                     engine_time, user, b"\x00" * 12,
                                     priv_params)
    request = _v3_build_message(msg_id, flags, 3, sec_params, scoped)
    if auth_key_local is not None:
        # HMAC over the whole message with authParams zeroed.
        digest = _hmac.new(auth_key_local, request,
                           getattr(hashlib, hash_name)).digest()[:12]
        sec_params = _v3_security_params(
            engine_id, engine_boots, engine_time, user, digest,
            priv_params)
        request = _v3_build_message(msg_id, flags, 3, sec_params,
                                    scoped)
    raw = _udp_exchange(host, port, request, timeout)
    parsed = _v3_parse_message(raw)
    resp_params = parsed["security_params"]
    if auth_key_local is not None:
        # Verify the response HMAC: rebuild the received message
        # with authParams zeroed, using the RESPONSE's own msgID and
        # flags (not the request's — the two may differ).
        zeroed = _v3_security_params(
            resp_params["engine_id"], resp_params["engine_boots"],
            resp_params["engine_time"], resp_params["username"],
            b"\x00" * 12, resp_params["priv_params"])
        rebuilt = _v3_build_message(
            parsed["msg_id"], parsed["flags"], 3, zeroed,
            _tlv(_TAG_SEQUENCE, parsed["scoped_pdu"]))
        _expected = _hmac.new(
            auth_key_local, rebuilt,
            getattr(hashlib, hash_name)).digest()[:12]
        if _expected != resp_params["auth_params"]:
            raise SNMPError("SNMPv3 response authentication failed.")
    _engine, _name, pdu_tag_resp, pdu_raw = _v3_parse_scoped_pdu(
        parsed["scoped_pdu"], priv_key_local,
        resp_params["priv_params"])
    if pdu_tag_resp == _PDU_REPORT:
        raise SNMPError("SNMPv3 report from device (engine not in time "
                        "window, unknown user, or wrong credentials).")
    return _parse_pdu(pdu_tag_resp, pdu_raw)


def snmp_get_v3(host, port, v3, oids, timeout=POLL_TIMEOUT_SEC):
    """One v3 GET. Same result shape as snmp_get_v2c."""
    oids = list(oids or [])
    result = {"values": {}, "error": ""}
    if not oids:
        result["error"] = "No OIDs requested."
        return result
    try:
        _rid, err_status, err_index, values = _v3_request(
            host, port, v3, _PDU_GET,
            [(oid, _TAG_NULL, b"") for oid in oids], timeout)
        _check_snmp_error(_rid, err_status, err_index, values, oids)
        for oid, _tag, value in values:
            result["values"][oid] = value
    except SNMPError as exc:
        result["error"] = str(exc)
    except Exception as exc:
        result["error"] = "SNMPv3 request failed: %s" % type(exc).__name__
    return result


def snmp_walk_v3(host, port, v3, base_oid, timeout=POLL_TIMEOUT_SEC,
                 max_rows=MAX_WALK_ROWS):
    """GETNEXT walk under one base OID over v3."""
    result = {"rows": [], "error": ""}
    base = str(base_oid).rstrip(".")
    current = base
    try:
        engine = _v3_discover(host, port, timeout)
        while len(result["rows"]) < max_rows:
            _rid, err_status, err_index, values = _v3_request(
                host, port, v3, _PDU_GETNEXT,
                [(current, _TAG_NULL, b"")], timeout, engine=engine)
            _check_snmp_error(_rid, err_status, err_index, values,
                              [current])
            if not values:
                break
            oid, tag, value = values[0]
            if tag == _TAG_END_OF_MIB or value is None and \
                    tag in (_TAG_NO_SUCH_OBJECT, _TAG_NO_SUCH_INSTANCE):
                break
            if oid != base and not oid.startswith(base + "."):
                break
            if oid == current:
                break
            result["rows"].append((oid, value))
            current = oid
    except SNMPError as exc:
        result["error"] = str(exc)
    except Exception as exc:
        result["error"] = "SNMPv3 walk failed: %s" % type(exc).__name__
    return result


def snmp_get(host, port, version, community="", v3=None, oids=None,
             timeout=POLL_TIMEOUT_SEC):
    """Version-dispatching GET (v2c or v3)."""
    if str(version or "v2c").lower() == "v3":
        return snmp_get_v3(host, port, v3 or {}, oids, timeout)
    return snmp_get_v2c(host, port, community or "", oids, timeout)


def snmp_walk(host, port, version, community="", v3=None, base_oid="",
              timeout=POLL_TIMEOUT_SEC, max_rows=MAX_WALK_ROWS):
    """Version-dispatching walk."""
    if str(version or "v2c").lower() == "v3":
        return snmp_walk_v3(host, port, v3 or {}, base_oid, timeout,
                            max_rows)
    return snmp_walk_v2c(host, port, community or "", base_oid,
                         timeout, max_rows)


# ---------------------------------------------------------------- device model

def _encrypt(value):
    if not value:
        return ""
    from app.core.secrets import encrypt_secret
    return encrypt_secret(value)


def _decrypt(value):
    if not value:
        return ""
    from app.core.secrets import decrypt_secret
    try:
        return decrypt_secret(value)
    except ValueError:
        return ""


def _device_credentials(row):
    """(community, v3 dict) for a network_devices row, decrypted in
    memory at the point of use only. A row whose stored secret cannot
    be decrypted yields empty credentials — the poll then fails
    honestly as "authentication failed", never with the ciphertext."""
    community = _decrypt(row["community_enc"] or "")
    v3 = {"user": row["v3_user"] or "",
          "auth_proto": row["v3_auth_proto"] or "",
          "auth_key": _decrypt(row["v3_auth_enc"] or ""),
          "priv_proto": row["v3_priv_proto"] or "",
          "priv_key": _decrypt(row["v3_priv_enc"] or "")}
    return community, v3


def _row_to_device(row):
    device = dict(row)
    community, v3 = _device_credentials(row)
    device["community_set"] = bool(community)
    device["v3_auth_set"] = bool(v3["auth_key"])
    device["v3_priv_set"] = bool(v3["priv_key"])
    # Secrets never leave this module in a return value.
    device.pop("community_enc", None)
    device.pop("v3_auth_enc", None)
    device.pop("v3_priv_enc", None)
    return device


def create_device(conn, device_id, name, host, port=SNMP_PORT,
                  version="v2c", community="", v3_user="",
                  v3_auth_proto="", v3_auth_key="", v3_priv_proto="",
                  v3_priv_key="", poll_interval_sec=POLL_INTERVAL_SEC,
                  warn_pct=80.0, crit_pct=95.0, now=None):
    """Insert a device. Credentials are encrypted before storage.
    Raises ValueError on a bad version / bad v3 protocol / bad host."""
    ensure_network_tables(conn)
    version = str(version or "v2c").lower()
    if version not in ("v2c", "v3"):
        raise ValueError("SNMP version must be v2c or v3.")
    host = (host or "").strip()
    if not host:
        raise ValueError("A host (IP or hostname) is required.")
    if version == "v3":
        if v3_auth_proto and v3_auth_proto.upper() not in V3_AUTH_PROTOCOLS:
            raise ValueError("Unsupported SNMPv3 auth protocol: %s"
                             % v3_auth_proto)
        if v3_priv_proto and v3_priv_proto.upper() not in V3_PRIV_PROTOCOLS:
            raise ValueError("Unsupported SNMPv3 priv protocol: %s "
                             "(v1 supports AES-128 only)" % v3_priv_proto)
        if v3_priv_proto and not v3_auth_proto:
            raise ValueError("SNMPv3 privacy needs authentication as well.")
        if not (v3_user or "").strip():
            raise ValueError("SNMPv3 needs a username.")
    now = int(now or time.time())
    try:
        conn.execute(
            "INSERT INTO network_devices (id, name, host, port, version,"
            " community_enc, v3_user, v3_auth_proto, v3_auth_enc,"
            " v3_priv_proto, v3_priv_enc, poll_interval_sec,"
            " if_saturation_warn_pct, if_saturation_crit_pct, enabled,"
            " created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?,"
            " ?, ?, ?, ?, ?, 1, ?, ?)",
            (device_id, name or "", host, int(port), version,
             _encrypt(community), v3_user or "",
             (v3_auth_proto or "").upper(),
             _encrypt(v3_auth_key), (v3_priv_proto or "").upper(),
             _encrypt(v3_priv_key), int(poll_interval_sec),
             float(warn_pct), float(crit_pct), now, now))
        conn.commit()
    except sqlite3.IntegrityError:
        raise ValueError("A device with id %s already exists." % device_id)
    return get_device(conn, device_id)


def get_device(conn, device_id):
    ensure_network_tables(conn)
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT * FROM network_devices WHERE id = ?",
                       (device_id,)).fetchone()
    if not row:
        return None
    return _row_to_device(row)


def list_devices(conn):
    ensure_network_tables(conn)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT * FROM network_devices ORDER BY name, host"
                        ).fetchall()
    devices = [_row_to_device(r) for r in rows]
    states = {}
    try:
        srows = conn.execute(
            "SELECT * FROM network_device_state").fetchall()
        for srow in srows:
            states[srow["device_id"]] = dict(srow)
    except sqlite3.Error:
        pass
    for device in devices:
        state = states.get(device["id"]) or {}
        device["status"] = state.get("status") or "unknown"
        device["detail"] = state.get("detail") or ""
        device["last_poll_at"] = state.get("last_poll_at") or 0
        device["last_ok_at"] = state.get("last_ok_at") or 0
        device["sys_descr"] = state.get("sys_descr") or ""
        device["sys_name"] = state.get("sys_name") or ""
        device["sys_uptime"] = state.get("sys_uptime") or ""
        device["cpu_pct"] = state.get("cpu_pct")
        device["mem_used_pct"] = state.get("mem_used_pct")
        try:
            device["interfaces"] = json.loads(
                state.get("interfaces_json") or "[]")
        except (TypeError, ValueError):
            device["interfaces"] = []
    return devices


def update_device(conn, device_id, fields, now=None):
    """Update mutable fields. Credential fields (community,
    v3_auth_key, v3_priv_key) are re-encrypted when given; an empty
    string clears the stored credential."""
    ensure_network_tables(conn)
    now = int(now or time.time())
    allowed = {"name", "host", "port", "version", "v3_user",
               "v3_auth_proto", "v3_priv_proto", "poll_interval_sec",
               "if_saturation_warn_pct", "if_saturation_crit_pct",
               "enabled"}
    sets = []
    values = []
    for key in sorted(fields):
        if key in allowed:
            value = fields[key]
            if key in ("v3_auth_proto", "v3_priv_proto"):
                value = str(value or "").upper()
                if key == "v3_auth_proto" and value and \
                        value not in V3_AUTH_PROTOCOLS:
                    raise ValueError("Unsupported SNMPv3 auth protocol: %s"
                                     % value)
                if key == "v3_priv_proto" and value and \
                        value not in V3_PRIV_PROTOCOLS:
                    raise ValueError("Unsupported SNMPv3 priv protocol: %s"
                                     % value)
            sets.append("%s = ?" % key)
            values.append(value)
        elif key == "community":
            sets.append("community_enc = ?")
            values.append(_encrypt(fields[key] or ""))
        elif key == "v3_auth_key":
            sets.append("v3_auth_enc = ?")
            values.append(_encrypt(fields[key] or ""))
        elif key == "v3_priv_key":
            sets.append("v3_priv_enc = ?")
            values.append(_encrypt(fields[key] or ""))
    if not sets:
        return get_device(conn, device_id)
    sets.append("updated_at = ?")
    values.append(now)
    values.append(device_id)
    conn.execute("UPDATE network_devices SET %s WHERE id = ?"
                 % ", ".join(sets), values)
    conn.commit()
    return get_device(conn, device_id)


def delete_device(conn, device_id):
    ensure_network_tables(conn)
    conn.execute("DELETE FROM network_devices WHERE id = ?",
                 (device_id,))
    conn.execute("DELETE FROM network_device_state WHERE device_id = ?",
                 (device_id,))
    conn.execute("DELETE FROM network_check_state WHERE device_id = ?",
                 (device_id,))
    conn.commit()


# ---------------------------------------------------------------- evaluation

def _human_uptime(timeticks):
    """TimeTicks (hundredths of a second) to a plain duration."""
    try:
        seconds = int(timeticks or 0) // 100
    except (TypeError, ValueError):
        return ""
    days, seconds = divmod(seconds, 86400)
    hours, seconds = divmod(seconds, 3600)
    minutes, seconds = divmod(seconds, 60)
    if days:
        return "%dd %dh %dm" % (days, hours, minutes)
    if hours:
        return "%dh %dm" % (hours, minutes)
    return "%dm %ds" % (minutes, seconds)


def _interface_rows(walk_rows, base_oid):
    """Group ifTable walk rows by interface index.

    walk_rows: [(oid, value)] under OID_IF_TABLE. Returns
    {index: {column_oid_suffix: value}} keyed by the trailing
    interface index.
    """
    grouped = {}
    for oid, value in walk_rows:
        suffix = oid[len(base_oid):].lstrip(".")
        parts = suffix.split(".")
        if len(parts) < 2:
            continue
        column, index = parts[0], parts[1]
        grouped.setdefault(index, {})[column] = value
    return grouped


def evaluate_interfaces(interfaces, prev_counters, now,
                        warn_pct, crit_pct):
    """Compute per-interface rates + saturation levels.

    interfaces: [{index, descr, oper_status, speed_bps,
    in_octets, out_octets, high_speed_bps}] from one poll.
    prev_counters: {index: {in, out, ts}} from the previous poll
    (or {} on the first poll). Returns the enriched list: each entry
    gains in_rate_bps, out_rate_bps, in_pct, out_pct (None when the
    rate cannot be computed yet) and level (ok/warning/critical/
    unknown). A counter that wrapped or went backwards yields
    "unknown" for that interface, never a negative rate.
    """
    out = []
    for iface in interfaces:
        entry = dict(iface)
        index = str(iface.get("index"))
        speed = iface.get("speed_bps") or 0
        if iface.get("high_speed_bps"):
            try:
                speed = int(iface["high_speed_bps"]) * 1000000
            except (TypeError, ValueError):
                pass
        entry["speed_bps"] = speed
        prev = (prev_counters or {}).get(index)
        in_rate = out_rate = None
        if prev is not None:
            try:
                elapsed = float(now) - float(prev.get("ts") or 0)
                in_delta = int(iface.get("in_octets") or 0) - int(prev.get("in") or 0)
                out_delta = int(iface.get("out_octets") or 0) - int(prev.get("out") or 0)
                if elapsed > 0 and in_delta >= 0 and out_delta >= 0:
                    in_rate = in_delta * 8 / elapsed
                    out_rate = out_delta * 8 / elapsed
            except (TypeError, ValueError):
                pass
        entry["in_rate_bps"] = in_rate
        entry["out_rate_bps"] = out_rate
        if speed and in_rate is not None:
            entry["in_pct"] = round(100.0 * in_rate / speed, 1)
            entry["out_pct"] = round(100.0 * out_rate / speed, 1)
        else:
            entry["in_pct"] = None
            entry["out_pct"] = None
        worst = None
        if entry["in_pct"] is not None:
            worst = max(entry["in_pct"], entry["out_pct"])
        if str(iface.get("oper_status")) not in ("1", "up"):
            entry["level"] = "critical" if str(
                iface.get("oper_status")) in ("2", "down") else "warning"
            entry["level_reason"] = "Interface is not up (oper status %s)." % iface.get("oper_status")
        elif worst is None:
            entry["level"] = "unknown"
            entry["level_reason"] = ("Rate not measurable yet — the next "
                                     "poll will have a previous counter.")
        elif worst >= crit_pct:
            entry["level"] = "critical"
            entry["level_reason"] = "Interface at %.1f%% of speed." % worst
        elif worst >= warn_pct:
            entry["level"] = "warning"
            entry["level_reason"] = "Interface at %.1f%% of speed." % worst
        else:
            entry["level"] = "ok"
            entry["level_reason"] = ""
        out.append(entry)
    return out


def poll_device(conn, device, now=None):
    """Poll one device and store its state. Returns the poll result
    dict: {"device_id", "status", "detail", "sys_descr", ...,
    "interfaces": [...], "cpu_pct", "mem_used_pct", "error"}.

    Status: "up" (poll OK), "down" (no response / timeout),
    "degraded" (poll OK but a threshold breached, or the credential
    was rejected — the device is up, our credential is wrong).
    Transitions fire Phase 4 incidents via queue_alert (one per
    transition, recovery on return to good). Never raises: a failed
    poll is a stored "down", not an exception.
    """
    ensure_network_tables(conn)
    now = int(now or time.time())
    device_id = device["id"]
    host = device["host"]
    port = int(device.get("port") or SNMP_PORT)
    version = str(device.get("version") or "v2c").lower()
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT * FROM network_devices WHERE id = ?",
                       (device_id,)).fetchone()
    if row is None:
        return {"device_id": device_id, "status": "unknown",
                "detail": "Device not found.", "error": "not found"}
    # Package 05: reserve the observation revision BEFORE external I/O
    # so a slow older poll can never overwrite a newer one. sd05 is
    # the only alert writer for device/interface conditions now
    # (legacy _alert_transition calls removed -- exactly one writer).
    from app.core import sd05 as _sd05
    try:
        _rev = _sd05.reserve(conn)
    except Exception:
        import logging as _logging
        _logging.getLogger(__name__).exception(
            "Network observation reserve failed device=%s", device_id)
        _rev = None
    def _emit():
        if _rev is None:
            return
        try:
            _sd05.emit(conn, "network", str(device_id), "snmp",
                       device.get("name") or host, _rev, now,
                       _sd05.network(result),
                       now=max(now, int(time.time())))
        except Exception:
            import logging as _logging
            _logging.getLogger(__name__).exception(
                "Network observation publish failed device=%s", device_id)
    community, v3 = _device_credentials(row)
    warn_pct = float(device.get("if_saturation_warn_pct") or 80)
    crit_pct = float(device.get("if_saturation_crit_pct") or 95)
    prev_state = conn.execute(
        "SELECT * FROM network_device_state WHERE device_id = ?",
        (device_id,)).fetchone()
    prev_counters = {}
    if prev_state:
        try:
            prev_counters = json.loads(
                prev_state["last_counters_json"] or "{}")
        except (TypeError, ValueError):
            prev_counters = {}
    result = {"device_id": device_id, "status": "down", "detail": "",
              "sys_descr": "", "sys_name": "", "sys_uptime": "",
              "interfaces": [], "cpu_pct": None, "mem_used_pct": None,
              "error": ""}
    get = snmp_get(host, port, version, community, v3, SYSTEM_OIDS,
                   POLL_TIMEOUT_SEC)
    if get["error"]:
        result["detail"] = get["error"]
        result["error"] = get["error"]
        if "authentication failed" in get["error"].lower() or \
                "authorization" in get["error"].lower() or \
                "report from device" in get["error"].lower() or \
                "unknown user" in get["error"].lower():
            result["status"] = "degraded"
            result["detail"] = ("SNMP authentication failed for %s. "
                                "The device is reachable but the "
                                "stored credential was rejected. "
                                "Check the community string or v3 "
                                "credentials." % host)
        _store_poll(conn, device_id, result, now, prev_counters)
        _emit()
        return result
    values = get["values"]
    result["sys_descr"] = str(values.get(OID_SYS_DESCR) or "")
    result["sys_name"] = str(values.get(OID_SYS_NAME) or "")
    result["sys_uptime"] = _human_uptime(values.get(OID_SYS_UPTIME))
    result["status"] = "up"
    # Interfaces: one bounded walk of ifTable, then group by index.
    walk = snmp_walk(host, port, version, community, v3, OID_IF_TABLE,
                     POLL_TIMEOUT_SEC, MAX_WALK_ROWS)
    interfaces = []
    new_counters = {}
    if not walk["error"]:
        grouped = _interface_rows(walk["rows"], OID_IF_TABLE)
        for index in sorted(grouped, key=lambda i: int(i) if i.isdigit() else 0)[:MAX_INTERFACES_PER_DEVICE]:
            cols = grouped[index]
            # Column suffixes: 2 descr, 5 speed, 8 oper, 10 in, 15 high, 16 out.
            try:
                in_oct = int(cols.get("10") or 0)
            except (TypeError, ValueError):
                in_oct = 0
            try:
                out_oct = int(cols.get("16") or 0)
            except (TypeError, ValueError):
                out_oct = 0
            try:
                speed = int(cols.get("5") or 0)
            except (TypeError, ValueError):
                speed = 0
            try:
                high = int(cols.get("15") or 0)
            except (TypeError, ValueError):
                high = 0
            interfaces.append({
                "index": index,
                "descr": str(cols.get("2") or ""),
                "oper_status": str(cols.get("8") or ""),
                "speed_bps": speed,
                "high_speed_bps": high,
                "in_octets": in_oct,
                "out_octets": out_oct})
            new_counters[index] = {"in": in_oct, "out": out_oct,
                                   "ts": now}
    result["interfaces"] = evaluate_interfaces(
        interfaces, prev_counters, now, warn_pct, crit_pct)
    # Host resources: CPU load (first processor) + memory use.
    cpu_walk = snmp_walk(host, port, version, community, v3,
                         OID_HR_PROCESSOR_LOAD, POLL_TIMEOUT_SEC, 8)
    if not cpu_walk["error"] and cpu_walk["rows"]:
        try:
            result["cpu_pct"] = float(cpu_walk["rows"][0][1])
        except (TypeError, ValueError):
            pass
    used_walk = snmp_walk(host, port, version, community, v3,
                          OID_HR_STORAGE_USED, POLL_TIMEOUT_SEC, 16)
    size_walk = snmp_walk(host, port, version, community, v3,
                          OID_HR_STORAGE_SIZE, POLL_TIMEOUT_SEC, 16)
    if not used_walk["error"] and not size_walk["error"]:
        used = {oid.rsplit(".", 1)[-1]: v
                for oid, v in used_walk["rows"]}
        size = {oid.rsplit(".", 1)[-1]: v
                for oid, v in size_walk["rows"]}
        for key in used:
            try:
                total = float(size.get(key) or 0)
                if total > 0:
                    result["mem_used_pct"] = round(
                        100.0 * float(used[key]) / total, 1)
                    break
            except (TypeError, ValueError):
                continue
    worst_iface = "ok"
    for iface in result["interfaces"]:
        if iface["level"] == "critical":
            worst_iface = "critical"
            break
        if iface["level"] == "warning":
            worst_iface = "warning"
    if worst_iface != "ok":
        result["status"] = "degraded"
        bad = [i for i in result["interfaces"]
               if i["level"] in ("warning", "critical")]
        result["detail"] = ("Interface %s (%s) %s"
                            % (bad[0].get("descr") or bad[0]["index"],
                               bad[0]["level"], bad[0]["level_reason"]))
    _store_poll(conn, device_id, result, now, new_counters)
    _emit()
    return result


def _store_poll(conn, device_id, result, now, counters):
    ensure_network_tables(conn)
    prev_ok = 0
    try:
        prev = conn.execute(
            "SELECT last_ok_at FROM network_device_state WHERE device_id = ?",
            (device_id,)).fetchone()
        if prev:
            prev_ok = prev[0] or 0
    except sqlite3.Error:
        pass
    last_ok = now if result["status"] == "up" else prev_ok
    conn.execute(
        "INSERT INTO network_device_state (device_id, status, detail,"
        " last_poll_at, last_ok_at, sys_descr, sys_uptime, sys_name,"
        " cpu_pct, mem_used_pct, interfaces_json, last_counters_json,"
        " updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        " ON CONFLICT(device_id) DO UPDATE SET status=excluded.status,"
        " detail=excluded.detail, last_poll_at=excluded.last_poll_at,"
        " last_ok_at=excluded.last_ok_at, sys_descr=excluded.sys_descr,"
        " sys_uptime=excluded.sys_uptime, sys_name=excluded.sys_name,"
        " cpu_pct=excluded.cpu_pct, mem_used_pct=excluded.mem_used_pct,"
        " interfaces_json=excluded.interfaces_json,"
        " last_counters_json=excluded.last_counters_json,"
        " updated_at=excluded.updated_at",
        (device_id, result["status"], result["detail"] or "", now,
         last_ok,
         result.get("sys_descr") or "", result.get("sys_uptime") or "",
         result.get("sys_name") or "", result.get("cpu_pct"),
         result.get("mem_used_pct"),
         json.dumps(result.get("interfaces") or []),
         json.dumps(counters or {}), now))
    conn.commit()


def _alert_transition(conn, device, check_key, new_level, detail, now):
    """Fire/recover a Phase 4 alert on a level transition.

    Same dedup shape as the Telephony Pack: one incident per
    transition, not one per poll. "down"/"critical" fire,
    "up"/"ok" recover, "degraded"/"warning" fire as warnings.
    """
    ensure_network_tables(conn)
    bad = new_level in ("down", "degraded", "warning", "critical")
    try:
        row = conn.execute(
            "SELECT level FROM network_check_state WHERE device_id = ?"
            " AND check_key = ?", (device["id"], check_key)).fetchone()
    except sqlite3.Error:
        row = None
    prev_level = row[0] if row else "ok"
    prev_bad = prev_level in ("down", "degraded", "warning", "critical")
    conn.execute(
        "INSERT INTO network_check_state (device_id, check_key, level,"
        " detail, updated_at) VALUES (?, ?, ?, ?, ?)"
        " ON CONFLICT(device_id, check_key) DO UPDATE SET"
        " level=excluded.level, detail=excluded.detail,"
        " updated_at=excluded.updated_at",
        (device["id"], check_key, new_level, detail or "", int(now)))
    conn.commit()
    if bad and not prev_bad:
        # A device that is up but degraded (saturated interface,
        # rejected credential) is NOT "down" — it gets its own
        # incident type, so the operator is not sent to the wrong
        # place. A down device is CRITICAL; a degraded one WARNING.
        if check_key == "device":
            if new_level == "down":
                incident_type = INCIDENT_DEVICE_DOWN
            else:
                incident_type = INCIDENT_DEVICE_DEGRADED
        else:
            incident_type = INCIDENT_INTERFACE_SATURATED
        status = "CRITICAL" if new_level in ("down", "critical") \
            else "WARNING"
        hostname = device.get("name") or device.get("host") or device["id"]
        message = "Network device %s: %s" % (hostname, detail or new_level)
        try:
            from app.core.db import maintenance_active as _maint
            suppressed = 1 if _maint(device["id"]) else 0
        except Exception:
            suppressed = 0
        try:
            conn.execute(
                "INSERT INTO incident_logs (timestamp, node_id, hostname,"
                " service, incident_type, message, status, suppressed)"
                " VALUES (datetime('now', 'localtime'), ?, ?, 'NETWORK',"
                " ?, ?, ?, ?)",
                (device["id"], hostname, incident_type, message,
                 status, suppressed))
            conn.commit()
        except sqlite3.Error:
            pass
        try:
            from app.api.receiver import queue_alert as _queue_alert
            metric = ("NETWORK DEVICE" if check_key == "device"
                      else "NETWORK INTERFACE")
            header = ("🔴 *NETWORK CRITICAL*" if status == "CRITICAL"
                      else "🟡 *NETWORK WARNING*")
            _queue_alert(hostname, metric, header, "Network", message,
                         "TELEGRAM", node_id=device["id"])
        except Exception:
            pass
    elif not bad and prev_bad:
        hostname = device.get("name") or device.get("host") or device["id"]
        # The recovery incident carries the type of the condition
        # that fired (down vs degraded), not just "device".
        if check_key == "device":
            if prev_level == "down":
                incident_type = INCIDENT_DEVICE_DOWN
            else:
                incident_type = INCIDENT_DEVICE_DEGRADED
        else:
            incident_type = INCIDENT_INTERFACE_SATURATED
        message = "Network device %s recovered: %s" % (hostname, detail or "")
        try:
            conn.execute(
                "INSERT INTO incident_logs (timestamp, node_id, hostname,"
                " service, incident_type, message, status, suppressed)"
                " VALUES (datetime('now', 'localtime'), ?, ?, 'NETWORK',"
                " ?, ?, 'SUCCESS', 0)",
                (device["id"], hostname, incident_type, message))
            conn.commit()
        except sqlite3.Error:
            pass
        try:
            from app.api.receiver import queue_alert as _queue_alert
            metric = ("NETWORK DEVICE" if check_key == "device"
                      else "NETWORK INTERFACE")
            _queue_alert(hostname, metric, "Network recovered",
                         "Resolved", message, "TELEGRAM",
                         node_id=device["id"], event_type="recovery")
        except Exception:
            pass


# ---------------------------------------------------------------- discovery

def _ping_host(address, timeout=1):
    """ICMP ping via the system `ping` binary. Returns True (alive),
    False (no answer), or None (ping itself unavailable — raw
    sockets are blocked on some hosts, including this VM — so the
    SNMP probe is the deciding check and a None here is recorded
    honestly as "unavailable", never as "down")."""
    try:
        proc = subprocess.run(
            ["ping", "-c1", "-W%d" % int(timeout), str(address)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=int(timeout) + 2)
        if proc.returncode == 0:
            return True
        if proc.returncode == 2:
            return None
        return False
    except FileNotFoundError:
        return None
    except Exception:
        return None


def parse_discovery_range(spec):
    """Parse "192.168.1.0/24" or "192.168.1.1-192.168.1.50" into a
    list of addresses (max DISCOVERY_MAX_ADDRESSES). Raises
    ValueError on a bad spec or a range that is too large — a
    discovery run is bounded by design, never a whole /16."""
    import ipaddress
    spec = (spec or "").strip()
    if not spec:
        raise ValueError("An IP range is required (e.g. 192.168.1.0/24).")
    addresses = []
    if "/" in spec:
        try:
            network = ipaddress.ip_network(spec, strict=False)
        except ValueError:
            raise ValueError("Invalid network: %s" % spec)
        if network.num_addresses > DISCOVERY_MAX_ADDRESSES + 2:
            raise ValueError("Discovery is limited to %d addresses; %s "
                             "has %d." % (DISCOVERY_MAX_ADDRESSES, spec,
                                         network.num_addresses))
        addresses = [str(ip) for ip in network.hosts()]
    elif "-" in spec:
        start_s, end_s = spec.split("-", 1)
        try:
            start = ipaddress.ip_address(start_s.strip())
            end = ipaddress.ip_address(end_s.strip())
        except ValueError:
            raise ValueError("Invalid address range: %s" % spec)
        if int(end) < int(start):
            raise ValueError("Invalid address range: %s" % spec)
        count = int(end) - int(start) + 1
        if count > DISCOVERY_MAX_ADDRESSES:
            raise ValueError("Discovery is limited to %d addresses; %s "
                             "has %d." % (DISCOVERY_MAX_ADDRESSES, spec,
                                         count))
        addresses = [str(ipaddress.ip_address(int(start) + i))
                     for i in range(count)]
    else:
        try:
            ipaddress.ip_address(spec)
        except ValueError:
            raise ValueError("Invalid address or range: %s" % spec)
        addresses = [spec]
    return addresses[:DISCOVERY_MAX_ADDRESSES]


def discover_range(addresses, community="public",
                   timeout=DISCOVERY_TIMEOUT_SEC, port=SNMP_PORT):
    """Probe a list of addresses (already bounded by the caller).

    Each host: ping first (informational), then one SNMP GET of
    sysObjectID with the given community. A host is "found" only
    when SNMP answers. A host that answers ping but not SNMP is
    reported as "reachable, no SNMP" — listed, never added. The
    community is never echoed in any result or error.
    """
    found = []
    for address in addresses:
        ping = _ping_host(address, timeout=1)
        probe = snmp_get_v2c(address, port, community,
                             [OID_SYS_OBJECT_ID, OID_SYS_DESCR,
                              OID_SYS_NAME], timeout)
        if probe["error"]:
            if ping is True:
                found.append({"address": address, "ping": True,
                              "snmp": False, "sys_descr": "",
                              "sys_name": "",
                              "note": "Reachable, but no SNMP answer "
                                      "(wrong community, SNMP disabled, "
                                      "or not an SNMP device)."})
            continue
        values = probe["values"]
        found.append({"address": address, "ping": ping,
                      "snmp": True,
                      "sys_descr": str(values.get(OID_SYS_DESCR) or ""),
                      "sys_name": str(values.get(OID_SYS_NAME) or ""),
                      "note": "SNMP answered."})
    return found


# ---------------------------------------------------------------- remote access

RDP_DEFAULT_PORT = 3389
VNC_DEFAULT_PORT = 5900
SSH_DEFAULT_PORT = 22

REMOTE_PROTOCOLS = {
    "RDP": {"default_port": RDP_DEFAULT_PORT,
            "guidance": "Open the downloaded .rdp file with Remote "
                        "Desktop Connection (Windows) or a compatible "
                        "RDP client."},
    "VNC": {"default_port": VNC_DEFAULT_PORT,
            "guidance": "Open the address in a VNC viewer such as "
                        "RealVNC or TigerVNC."},
    "SSH": {"default_port": SSH_DEFAULT_PORT,
            "guidance": "Connect with an SSH client, e.g. "
                        "`ssh username@host -p port`."},
}


def build_rdp_file(host, port, username):
    """Build a valid .rdp file body (plain text). No password is
    ever written into the file — the client prompts for it."""
    host = (host or "").strip()
    port = int(port or RDP_DEFAULT_PORT)
    username = (username or "").strip()
    lines = [
        "full address:s:%s:%d" % (host, port),
        "prompt for credentials:i:1",
        "administrative session:i:0",
        "screen mode id:i:2",
        "desktopwidth:i:1280",
        "desktopheight:i:800",
        "session bpp:i:32",
        "compression:i:1",
        "keyboardhook:i:2",
        "audiocapturemode:i:0",
        "videoplaybackmode:i:1",
        "connection type:i:7",
        "networkautodetect:i:1",
        "bandwidthautodetect:i:1",
        "displayconnectionbar:i:1",
        "enableworkspacereconnect:i:0",
        "disable wallpaper:i:0",
        "allow font smoothing:i:1",
        "allow desktop composition:i:1",
        "disable full window drag:i:1",
        "disable menu anims:i:1",
        "disable themes:i:0",
        "disable cursor setting:i:0",
        "bitmapcachepersistenable:i:1",
        "redirectprinters:i:0",
        "redirectcomports:i:0",
        "redirectsmartcards:i:0",
        "redirectclipboard:i:1",
        "redirectposdevices:i:0",
        "redirectdirectx:i:1",
        "autoreconnection enabled:i:1",
        "authentication level:i:2",
        "prompt for credentials on client:i:1",
        "negotiate security layer:i:1",
        "remoteapplicationmode:i:0",
        "alternate shell:s:",
        "shell working directory:s:",
        "gatewayhostname:s:",
        "gatewayusagemethod:i:4",
        "gatewaycredentialssource:i:4",
        "gatewayprofileusagemethod:i:0",
        "promptcredentialonce:i:1",
        "gatewaybrokeringtype:i:0",
        "use redirection server name:i:0",
        "rdgiskdcproxy:i:0",
        "kdcproxyname:s:",
    ]
    if username:
        lines.insert(1, "username:s:%s" % username)
    return "\r\n".join(lines) + "\r\n"


def test_tcp_port(host, port, timeout=3):
    """TCP reachability test from the master. Returns
    {"reachable", "latency_ms", "error"}. A refused connection is
    an honest "closed" result, not an exception."""
    started = time.time()
    result = {"reachable": False, "latency_ms": 0, "error": ""}
    try:
        sock = socket.create_connection((host, int(port)),
                                        timeout=float(timeout))
        sock.close()
        result["reachable"] = True
    except socket.timeout:
        result["error"] = ("Timed out after %s s — the port may be "
                           "filtered by a firewall." % timeout)
    except ConnectionRefusedError:
        result["error"] = "Connection refused — nothing is listening on that port."
    except OSError as exc:
        result["error"] = "Could not reach %s:%s: %s" % (host, port, exc)
    result["latency_ms"] = int((time.time() - started) * 1000)
    return result


def upsert_remote_access(conn, node_id, protocol, host, port,
                         username="", note="", now=None):
    """Create/update one remote-access record. Raises ValueError
    for an unknown protocol."""
    ensure_network_tables(conn)
    protocol = str(protocol or "").upper()
    if protocol not in REMOTE_PROTOCOLS:
        raise ValueError("Protocol must be RDP, VNC or SSH.")
    host = (host or "").strip()
    if not host:
        raise ValueError("A host is required.")
    now = int(now or time.time())
    conn.execute(
        "INSERT INTO remote_access (node_id, protocol, host, port,"
        " username, note, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
        " ON CONFLICT(node_id, protocol) DO UPDATE SET host=excluded.host,"
        " port=excluded.port, username=excluded.username,"
        " note=excluded.note, updated_at=excluded.updated_at",
        (node_id, protocol, host, int(port or REMOTE_PROTOCOLS[protocol]["default_port"]),
         username or "", note or "", now))
    conn.commit()
    return get_remote_access(conn, node_id)


def get_remote_access(conn, node_id):
    ensure_network_tables(conn)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT * FROM remote_access WHERE node_id = ? ORDER BY protocol",
        (node_id,)).fetchall()
    out = []
    for row in rows:
        record = dict(row)
        record["guidance"] = REMOTE_PROTOCOLS.get(
            record["protocol"], {}).get("guidance", "")
        out.append(record)
    return out


def delete_remote_access(conn, node_id, protocol):
    ensure_network_tables(conn)
    conn.execute("DELETE FROM remote_access WHERE node_id = ? AND protocol = ?",
                 (node_id, str(protocol or "").upper()))
    conn.commit()


# ---------------------------------------------------------------- poller worker

_POLLER_THREAD = None
_POLLER_LOCK = threading.Lock()


def _poller_once(conn_factory, now=None):
    """One poller pass: poll every due, enabled device, one at a
    time, at most MAX_DEVICES_PER_PASS. Returns the number polled."""
    now = int(now or time.time())
    try:
        conn = conn_factory()
    except Exception:
        return 0
    try:
        ensure_network_tables(conn)
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT d.* FROM network_devices d LEFT JOIN "
            "network_device_state s ON s.device_id = d.id "
            "WHERE d.enabled = 1 AND (s.last_poll_at IS NULL OR "
            "s.last_poll_at + d.poll_interval_sec <= ?) "
            "ORDER BY s.last_poll_at ASC LIMIT ?",
            (now, MAX_DEVICES_PER_PASS)).fetchall()
        count = 0
        for row in rows:
            device = _row_to_device(row)
            try:
                poll_device(conn, device, now=now)
            except Exception:
                pass
            count += 1
        return count
    except Exception:
        return 0
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _poller_loop(conn_factory, interval=15):
    while True:
        try:
            _poller_once(conn_factory)
        except Exception:
            pass
        time.sleep(interval)


def ensure_network_workers(conn_factory=None):
    """Start the SNMP poller thread once (daemon). The factory is
    injected by the API layer so tests can pass their own."""
    global _POLLER_THREAD
    if _POLLER_THREAD is not None and _POLLER_THREAD.is_alive():
        return
    with _POLLER_LOCK:
        if _POLLER_THREAD is not None and _POLLER_THREAD.is_alive():
            return
        if conn_factory is None:
            from app.api.settings import get_db as _get_db
            conn_factory = _get_db
        thread = threading.Thread(target=_poller_loop,
                                  args=(conn_factory,), daemon=True)
        thread.start()
        _POLLER_THREAD = thread
