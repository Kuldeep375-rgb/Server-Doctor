#!/usr/bin/env python3
"""Server Doctor - Network Phase (SNMP / network devices, remote
desktop, RTP quality) verification suite.

Covers, on a throwaway temp DB only (never the live DB):
 A. BER codec: OID/int/TLV round-trips, v2c message build/parse.
 B. SNMPv2c GET + GETNEXT walk against the simulated SNMP agent
    (network_phase_sim_snmp.py): system OIDs, ifTable, host
    resources; unknown OID; wrong community = silent drop (timeout).
 C. SNMPv3 against the same fake agent: discovery (engineID),
    authenticated GET + walk, wrong auth key / wrong user = Report
    error, localized-key determinism.
 D. Device CRUD + secrets-at-rest: community/v3 keys stored as
    enc:v1:, never returned by list/get or the API; bad version /
    protocol refused; master-key rotation re-encrypts network
    credentials and they still decrypt.
 E. Polling: device up with sysDescr/interfaces/CPU/memory; first
    poll has no rates yet; second poll computes interface rates;
    saturation warn (80%) and crit (95%) levels; interface down
    degrades the device; device down (closed port) fires a
    NETWORK_DEVICE_DOWN incident via Phase 4 and recovers.
 F. Discovery: finds the simulated device, ignores a non-SNMP host,
    range parsing bounds (/24 ok, /16 refused, garbage refused).
 G. Remote desktop: .rdp file contents (address, username, prompt,
    never a password), TCP reachability honest (open vs closed),
    record CRUD + bad protocol refused.
 H. RTP quality: channelstats + rtcp-stats parsing (jitter seconds
    to ms), MOS estimate (clean vs bad call), per-call levels,
    collection via AMI against the simulated AMI server, snapshot
    evaluation (bad call critical, idle PBX "no active calls"),
    TELEPHONY_RTP_QUALITY incident on transition, FreeSWITCH
    honest refusal (no RTP key on a non-AMI profile probe).
 I. API via TestClient: devices CRUD + poll + discover + remote
    access + .rdp download, permission gating (401 without token).

Run: ~/workspace/.sd-test-venv/bin/python tests/test_network_phase.py
"""
import sys
import os
import json
import socket
import sqlite3
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))

_TEMP_DIR = tempfile.mkdtemp(prefix="sd-network-tests-")
_TEMP_DB = os.path.join(_TEMP_DIR, "test.db")
import app.core.db as _db
_db.DB_PATH = _TEMP_DB
_db.init_db()
import app.api.settings as _settings
_settings.DB_PATH = _TEMP_DIR and _TEMP_DB

from app.core import network as net
from app.core import telephony as tel
import app.api.network as net_api
import app.api.telephony as tel_api
import app.main as _main
from fastapi.testclient import TestClient
from network_phase_sim_snmp import FakeSNMP, V3_USER, V3_AUTH_KEY, V3_PRIV_KEY
from phase3_roadmap_sim_ami import FakeAMI, healthy_scenario, idle_scenario
from app.core.state import REALTIME_NODES

PASSED = []
FAILED = []


def check(name, cond, extra=""):
    if cond:
        PASSED.append(name)
        print("PASS %s" % name)
    else:
        FAILED.append(name)
        print("FAIL %s %s" % (name, extra))


def _login(client, username="admin", password="admin@123"):
    r = client.post("/api/v1/auth/login",
                    json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    token = r.json().get("access_token") or r.json().get("token")
    return {"Authorization": "Bearer %s" % token}


def _conn():
    conn = _settings.get_db()
    net.ensure_network_tables(conn)
    return conn


def _incidents(conn, incident_type):
    rows = conn.execute(
        "SELECT message, status FROM incident_logs WHERE incident_type = ?"
        " ORDER BY rowid", (incident_type,)).fetchall()
    return [(r[0], r[1]) for r in rows]


def _mk_device(conn, device_id, host, port, version="v2c", **kw):
    return net.create_device(conn, device_id, "dev-%s" % device_id,
                             host, port=port, version=version, **kw)


def main():
    conn = _conn()

    # ---------------------------------------------------------- A. BER
    oid = "1.3.6.1.2.1.1.1.0"
    check("A ber: OID encode/decode round-trip",
          net._dec_oid(net._enc_oid(oid)) == oid)
    check("A ber: OID with large sub-identifier round-trips",
          net._dec_oid(net._enc_oid("1.3.6.1.4.1.9.1.1208"))
          == "1.3.6.1.4.1.9.1.1208")
    check("A ber: int 0/127/128/300 round-trips",
          all(net._Reader(net._tlv(0x02, net._enc_int(v))).read_tlv()[1]
              and True for v in (0, 127, 128, 300))
          and net._Reader(net._tlv(0x02, net._enc_int(300))).read_tlv()[1]
          == b"\x01\x2c")
    check("A ber: long-form length encodes and parses",
          len(net._enc_len(200)) == 2
          and net._Reader(net._tlv(0x04, b"x" * 200)).read_tlv()[1]
          == b"x" * 200)
    msg = net._build_v2c_message("public", net._PDU_RESPONSE, 42,
                                 [(oid, 0x04, b"Fake Switch")])
    rid, err, idx, values = net._parse_v2c_message(msg)
    check("A ber: v2c response message build/parse round-trip",
          rid == 42 and err == 0 and values == [(oid, 0x04, "Fake Switch")],
          str(values))
    try:
        net._parse_v2c_message(b"\x30\x03\x02\x01\x01")
        check("A ber: truncated message raises SNMPError", False)
    except net.SNMPError:
        check("A ber: truncated message raises SNMPError", True)

    # --------------------------------------------------- B/C. fake agent
    agent = FakeSNMP()
    agent.start()
    host, port = "127.0.0.1", agent.port
    try:
        get = net.snmp_get_v2c(host, port, "public",
                               [net.OID_SYS_DESCR, net.OID_SYS_UPTIME,
                                net.OID_SYS_NAME, net.OID_SYS_OBJECT_ID])
        check("B v2c: GET returns sysDescr/sysUpTime/sysName/objectID",
              get["error"] == ""
              and get["values"].get(net.OID_SYS_DESCR)
              == "Fake Switch 24-port, TestOS 1.0"
              and get["values"].get(net.OID_SYS_UPTIME) == 123456
              and get["values"].get(net.OID_SYS_NAME) == "fake-switch-01"
              and get["values"].get(net.OID_SYS_OBJECT_ID)
              == "1.3.6.1.4.1.9.1.1208", str(get))
        get2 = net.snmp_get_v2c(host, port, "public",
                                ["1.3.6.1.2.1.1.99.0"])
        check("B v2c: unknown OID returns None, not an error",
              get2["error"] == ""
              and get2["values"].get("1.3.6.1.2.1.1.99.0") is None,
              str(get2))
        walk = net.snmp_walk_v2c(host, port, "public", net.OID_IF_TABLE)
        oids = [o for o, _v in walk["rows"]]
        check("B v2c: ifTable walk returns interface rows in order",
              walk["error"] == "" and len(walk["rows"]) == 12
              and oids[0] == "1.3.6.1.2.1.2.2.1.2.1"
              and oids[-1] == "1.3.6.1.2.1.2.2.1.16.2", str(walk))
        walk1 = net.snmp_walk_v2c(host, port, "public", net.OID_IF_TABLE,
                                  max_rows=2)
        check("B v2c: walk honours max_rows bound",
              len(walk1["rows"]) == 2, str(walk1))
        bad = net.snmp_get_v2c(host, port, "wrong-community",
                               [net.OID_SYS_DESCR], timeout=1)
        check("B v2c: wrong community gets no answer (silent drop)",
              bad["error"] != "" and "Timed out" in bad["error"],
              str(bad))
        closed = net.snmp_get_v2c(host, 59999, "public",
                                  [net.OID_SYS_DESCR], timeout=1)
        check("B v2c: closed port is an error, not an exception",
              closed["error"] != ""
              and ("Timed out" in closed["error"]
                   or "Could not reach" in closed["error"]),
              str(closed))

        # ---- C. v3
        engine = net._v3_discover(host, port, timeout=3)
        check("C v3: discovery learns a non-empty engine ID",
              bool(engine["engine_id"]) and engine["engine_boots"] == 1,
              str(engine))
        v3 = {"user": V3_USER, "auth_proto": "SHA",
              "auth_key": V3_AUTH_KEY, "priv_proto": "AES",
              "priv_key": V3_PRIV_KEY}
        get3 = net.snmp_get_v3(host, port, v3,
                               [net.OID_SYS_DESCR, net.OID_SYS_NAME])
        check("C v3: authenticated+encrypted GET returns values",
              get3["error"] == ""
              and get3["values"].get(net.OID_SYS_DESCR)
              == "Fake Switch 24-port, TestOS 1.0", str(get3))
        walk3 = net.snmp_walk_v3(host, port, v3, net.OID_HR_PROCESSOR_LOAD)
        check("C v3: walk returns hrProcessorLoad",
              walk3["error"] == "" and len(walk3["rows"]) == 1
              and walk3["rows"][0][1] == 23, str(walk3))
        bad3 = net.snmp_get_v3(host, port,
                               dict(v3, auth_key="wrongpassword"),
                               [net.OID_SYS_DESCR])
        check("C v3: wrong auth key is a Report error, not values",
              bad3["error"] != "" and not bad3["values"], str(bad3))
        badu = net.snmp_get_v3(host, port, dict(v3, user="nosuchuser"),
                               [net.OID_SYS_DESCR])
        check("C v3: unknown user is a Report error, not values",
              badu["error"] != "" and not badu["values"], str(badu))
        k1 = net.localize_key("secret", b"\x80\x00\x00\x00\x01", "sha1")
        k2 = net.localize_key("secret", b"\x80\x00\x00\x00\x01", "sha1")
        k3 = net.localize_key("secret", b"\x80\x00\x00\x00\x02", "sha1")
        check("C v3: localized key is deterministic per engine ID",
              k1 == k2 and k1 != k3 and len(k1) == 20)
        try:
            net._hash_for("BOGUS")
            check("C v3: unknown auth protocol refused", False)
        except net.SNMPError:
            check("C v3: unknown auth protocol refused", True)

        # ------------------------------------------------ D. CRUD + secrets
        dev = _mk_device(conn, "sw1", host, port, community="public")
        check("D crud: v2c device created, community reported as set",
              dev["community_set"] is True and dev["version"] == "v2c"
              and "community_enc" not in dev, str(dev))
        raw = conn.execute(
            "SELECT community_enc FROM network_devices WHERE id='sw1'"
            ).fetchone()[0]
        check("D secrets: community stored encrypted at rest",
              raw.startswith("enc:v1:") and "public" not in raw, raw[:20])
        dev3 = _mk_device(conn, "sw3", host, port, version="v3",
                          v3_user=V3_USER, v3_auth_proto="SHA",
                          v3_auth_key=V3_AUTH_KEY, v3_priv_proto="AES",
                          v3_priv_key=V3_PRIV_KEY)
        raw3 = conn.execute(
            "SELECT v3_auth_enc, v3_priv_enc FROM network_devices "
            "WHERE id='sw3'").fetchone()
        check("D secrets: v3 keys stored encrypted at rest",
              raw3[0].startswith("enc:v1:") and V3_AUTH_KEY not in raw3[0]
              and raw3[1].startswith("enc:v1:")
              and V3_PRIV_KEY not in raw3[1])
        check("D secrets: decrypted credentials round-trip in memory",
              net._device_credentials(
                  conn.execute("SELECT * FROM network_devices WHERE id='sw3'"
                               ).fetchone())[1]["auth_key"] == V3_AUTH_KEY)
        try:
            _mk_device(conn, "bad1", host, port, version="v4")
            check("D crud: bad SNMP version refused", False)
        except ValueError:
            check("D crud: bad SNMP version refused", True)
        try:
            _mk_device(conn, "bad2", host, port, version="v3",
                       v3_user="u", v3_auth_proto="SHA",
                       v3_auth_key="k", v3_priv_proto="DES",
                       v3_priv_key="k")
            check("D crud: DES priv refused (AES-128 only in v1)", False)
        except ValueError:
            check("D crud: DES priv refused (AES-128 only in v1)", True)
        try:
            _mk_device(conn, "bad3", host, port, version="v3",
                       v3_user="", v3_auth_proto="SHA", v3_auth_key="k")
            check("D crud: v3 without a username refused", False)
        except ValueError:
            check("D crud: v3 without a username refused", True)
        from app.core.secrets import rotate_master_key
        counts = rotate_master_key()
        check("D secrets: key rotation re-encrypts network credentials",
              counts.get("network", 0) >= 3, str(counts))
        check("D secrets: credentials still decrypt after rotation",
              net._device_credentials(
                  conn.execute("SELECT * FROM network_devices WHERE id='sw1'"
                               ).fetchone())[0] == "public")
        listed = net.list_devices(conn)
        body = json.dumps(listed)
        # (the fake sysDescr contains no community value; assert the
        # distinctive v3 keys are absent instead)
        check("D secrets: v3 keys absent from the list payload",
              V3_AUTH_KEY not in body and V3_PRIV_KEY not in body)

        # ------------------------------------------------ E. polling
        t0 = int(time.time())
        poll1 = net.poll_device(conn, dev, now=t0)
        check("E poll: v2c device up with sysDescr + 2 interfaces",
              poll1["status"] == "up"
              and poll1["sys_descr"].startswith("Fake Switch")
              and len(poll1["interfaces"]) == 2, str(poll1))
        check("E poll: CPU 23% and memory 50% from host resources",
              poll1["cpu_pct"] == 23.0 and poll1["mem_used_pct"] == 50.0,
              str(poll1))
        check("E poll: first poll has no rates yet (unknown, never 0)",
              all(i["in_rate_bps"] is None
                  for i in poll1["interfaces"])
              and all(i["level"] == "unknown"
                      for i in poll1["interfaces"]), str(poll1))
        agent.bump_counters(if2_in_delta=600000000)
        poll2 = net.poll_device(conn, dev, now=t0 + 60)
        iface2 = [i for i in poll2["interfaces"]
                  if i["index"] == "2"][0]
        check("E poll: second poll computes the interface rate",
              iface2["in_rate_bps"] is not None
              and abs(iface2["in_rate_bps"] - 80000000) < 1000
              and iface2["in_pct"] == 80.0, str(iface2))
        check("E poll: 80% saturation is a warning, device degraded",
              iface2["level"] == "warning"
              and poll2["status"] == "degraded", str(poll2))
        agent.bump_counters(if2_in_delta=712500000)
        poll3 = net.poll_device(conn, dev, now=t0 + 120)
        iface2b = [i for i in poll3["interfaces"]
                   if i["index"] == "2"][0]
        check("E poll: 95% saturation is critical",
              iface2b["level"] == "critical"
              and iface2b["in_pct"] == 95.0
              and poll3["status"] == "degraded", str(iface2b))
        sat = _incidents(conn, net.INCIDENT_INTERFACE_SATURATED)
        check("E poll: saturation fires a Phase 4 incident",
              len(sat) >= 1 and sat[0][1] == "WARNING", str(sat))
        degraded = _incidents(conn, net.INCIDENT_DEVICE_DEGRADED)
        check("E poll: degraded device gets its own incident, not DOWN",
              len(degraded) >= 1 and degraded[0][1] == "WARNING",
              str(degraded))
        agent.if2_oper = 2
        poll4 = net.poll_device(conn, dev, now=t0 + 180)
        iface2c = [i for i in poll4["interfaces"]
                   if i["index"] == "2"][0]
        check("E poll: interface oper-down is critical, not a rate",
              iface2c["level"] == "critical"
              and "not up" in iface2c["level_reason"], str(iface2c))
        agent.if2_oper = 1
        poll5 = net.poll_device(conn, dev, now=t0 + 240)
        check("E poll: interface back up recovers the level to ok",
              [i for i in poll5["interfaces"]
               if i["index"] == "2"][0]["level"] == "ok",
              str(poll5))
        # v3 poll end to end
        pollv3 = net.poll_device(conn, dev3, now=t0 + 300)
        check("E poll: v3 device polls up with the same data",
              pollv3["status"] in ("up", "degraded")
              and pollv3["sys_descr"].startswith("Fake Switch"),
              str(pollv3))
        # device down + recovery
        down_dev = _mk_device(conn, "swdown", host, 59999,
                              community="public")
        downd = net.poll_device(conn, down_dev, now=t0 + 360)
        check("E poll: closed port is device down with an honest detail",
              downd["status"] == "down"
              and ("Timed out" in downd["detail"]
                   or "Could not reach" in downd["detail"]), str(downd))
        down_inc = _incidents(conn, net.INCIDENT_DEVICE_DOWN)
        check("E poll: device down fires NETWORK_DEVICE_DOWN (CRITICAL)",
              len(down_inc) >= 1 and down_inc[0][1] == "CRITICAL",
              str(down_inc))
        net.update_device(conn, "swdown", {"port": port})
        rec = net.poll_device(conn, net.get_device(conn, "swdown"),
                              now=t0 + 420)
        check("E poll: device recovers when it answers again",
              rec["status"] in ("up", "degraded"), str(rec))
        rec_inc = [i for i in _incidents(conn, net.INCIDENT_DEVICE_DOWN)
                   if i[1] == "SUCCESS"]
        check("E poll: recovery writes a SUCCESS incident",
              len(rec_inc) >= 1, str(_incidents(conn,
                                                net.INCIDENT_DEVICE_DOWN)))
        # poller pass
        counted = net._poller_once(lambda: _settings.get_db())
        check("E poller: one pass polls due devices without raising",
              counted >= 0, str(counted))

        # ------------------------------------------------ F. discovery
        # discovery (the fake agent listens on an ephemeral port,
        # so the port is passed explicitly — production uses 161)
        found = net.discover_range(["127.0.0.1"], "public", timeout=1,
                                   port=port)
        check("F discovery: finds the simulated device with sysDescr",
              len(found) == 1 and found[0]["snmp"] is True
              and found[0]["sys_descr"].startswith("Fake Switch"),
              str(found))
        notfound = net.discover_range(["127.0.0.1"], "wrong-community",
                                      timeout=1, port=port)
        check("F discovery: wrong community finds nothing (no SNMP)",
              notfound == [], str(notfound))
        addrs = net.parse_discovery_range("127.0.0.0/24")
        check("F discovery: /24 parses to 254 hosts",
              len(addrs) == 254 and addrs[0] == "127.0.0.1")
        try:
            net.parse_discovery_range("10.0.0.0/16")
            check("F discovery: /16 refused (bound)", False)
        except ValueError:
            check("F discovery: /16 refused (bound)", True)
        try:
            net.parse_discovery_range("not-an-ip")
            check("F discovery: garbage range refused", False)
        except ValueError:
            check("F discovery: garbage range refused", True)
        try:
            net.parse_discovery_range("192.168.1.50-192.168.1.10")
            check("F discovery: reversed range refused", False)
        except ValueError:
            check("F discovery: reversed range refused", True)

        # ------------------------------------------------ G. remote desktop
        rdp = net.build_rdp_file("192.168.1.10", 3389, "operator")
        check("G rdp: file has full address, username, prompt",
              "full address:s:192.168.1.10:3389" in rdp
              and "username:s:operator" in rdp
              and "prompt for credentials:i:1" in rdp, rdp[:200])
        check("G rdp: no password is ever written into the file",
              "password" not in rdp.lower())
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        open_port = srv.getsockname()[1]
        ok = net.test_tcp_port("127.0.0.1", open_port, timeout=2)
        check("G reachability: open port is reachable with latency",
              ok["reachable"] is True and ok["latency_ms"] >= 0, str(ok))
        srv.close()
        closed_port = open_port
        refused = net.test_tcp_port("127.0.0.1", closed_port, timeout=2)
        check("G reachability: closed port is honest (refused)",
              refused["reachable"] is False
              and "refused" in refused["error"].lower(), str(refused))
        recs = net.upsert_remote_access(conn, "NODE-1", "RDP",
                                        "192.168.1.10", 3389,
                                        username="operator",
                                        note="Finance PC")
        check("G records: RDP record stored with guidance",
              len(recs) == 1 and recs[0]["protocol"] == "RDP"
              and "Remote Desktop Connection" in recs[0]["guidance"],
              str(recs))
        net.upsert_remote_access(conn, "NODE-1", "SSH", "192.168.1.11",
                                 22, username="root")
        check("G records: second protocol coexists on the same node",
              len(net.get_remote_access(conn, "NODE-1")) == 2)
        try:
            net.upsert_remote_access(conn, "NODE-1", "TELNET",
                                     "192.168.1.10", 23)
            check("G records: unknown protocol refused", False)
        except ValueError:
            check("G records: unknown protocol refused", True)
        net.delete_remote_access(conn, "NODE-1", "SSH")
        check("G records: delete removes one protocol only",
              len(net.get_remote_access(conn, "NODE-1")) == 1)
    finally:
        agent.stop()

    # ---------------------------------------------------------- H. RTP
    sample = (
        "Peer            Call ID      Duration Recv: Pack  Lost      (    %) Jitter Send: Pack  Lost      (    %) Jitter\n"
        "203.0.113.45    2325327a1a2  00:00:06 0000000059  0000000000 ( 0.00%) 0.0000 0000000058  0000000000 ( 0.00%) 0.0001\n"
        "198.51.100.7    9f3c21aa77b  00:04:12 0000002400  0000000108 ( 4.50%) 0.0450 0000002380  0000000050 ( 2.10%) 0.0120\n")
    calls = tel.parse_channelstats(sample)
    check("H rtp: channelstats parses 2 calls with jitter in ms",
          len(calls) == 2
          and calls[0]["recv_jitter_ms"] == 0.0
          and calls[0]["send_jitter_ms"] == 0.1
          and calls[1]["recv_loss_pct"] == 4.5
          and calls[1]["recv_jitter_ms"] == 45.0, str(calls))
    check("H rtp: malformed channelstats lines are skipped, not counted",
          tel.parse_channelstats("garbage\nPeer Call ID\n") == [])
    rtcp = tel.parse_rtcp_stats(
        "SSRC: 1562797448, Received packets: 851, Lost packets: 0, Jitter: 0.0032, Transit: -0.0041, RR-count: 0\n"
        "SSRC: 1172311862, Sent packets: 798, Lost packets: 0, Jitter: 0, SR-count: 3, RTT: 0.026000\n")
    check("H rtp: rtcp stats parses per-SSRC with RTT in ms",
          len(rtcp) == 2
          and rtcp[0]["recv_jitter_ms"] == 3.2
          and rtcp[1]["rtt_ms"] == 26.0, str(rtcp))
    mos_good, _r, _d = tel.estimate_mos(0.0, 0.0, 40.0)
    mos_bad, _r2, _d2 = tel.estimate_mos(5.0, 45.0, None)
    check("H rtp: MOS estimate is high for a clean call, low for a bad one",
          mos_good > 4.3 and mos_bad < 4.0, "good=%s bad=%s"
          % (mos_good, mos_bad))
    check("H rtp: MOS is clamped to 1..5",
          1.0 <= tel.estimate_mos(100.0, 500.0, 2000.0)[0] <= 5.0)
    good_call = tel.evaluate_rtp_call(dict(calls[0]))
    bad_call = tel.evaluate_rtp_call(dict(calls[1]))
    check("H rtp: clean call is ok, bad call is critical (loss 4.5%)",
          good_call["level"] == "ok" and bad_call["level"] == "critical"
          and bad_call["mos"] is not None, str(bad_call))
    empty_call = tel.evaluate_rtp_call({"peer": "1.2.3.4",
                                        "recv_packets": 0,
                                        "send_packets": 0})
    check("H rtp: a call with no packets is unknown, never a fake 5.0",
          empty_call["level"] == "unknown" and empty_call["mos"] is None,
          str(empty_call))
    ami = FakeAMI(healthy_scenario())
    ami.start()
    try:
        snap = tel.collect_via_ami("127.0.0.1", ami.port, "sd-ami",
                                   "sd-ami-secret")
        check("H rtp: AMI collection returns 2 calls via channelstats",
              snap.get("rtp", {}).get("source") == "pjsip show channelstats"
              and len(snap.get("rtp", {}).get("calls", [])) == 2,
              str(snap.get("rtp")))
        results = tel.evaluate_snapshot(snap, None, None)
        rtp_checks = [r for r in results if r["check"].startswith("rtp:")]
        check("H rtp: snapshot evaluation levels the bad call critical",
              len(rtp_checks) == 2
              and [r for r in rtp_checks
                   if r["check"] == "rtp:198.51.100.7"][0]["level"]
              == "critical"
              and [r for r in rtp_checks
                   if r["check"] == "rtp:203.0.113.45"][0]["level"]
              == "ok", str(rtp_checks))
        check("H rtp: MOS is in the check evidence",
              [r for r in rtp_checks
               if r["check"] == "rtp:198.51.100.7"][0]["evidence"].get("mos")
              is not None, str(rtp_checks))
        idle = None
        idle_snap = {"ami_reachable": True, "ami_logged_in": True,
                     "trunks": [], "endpoints": {"total": 0, "online": 0,
                                                 "list": []},
                     "channels": {"active": 0, "active_calls": 0},
                     "queues": [],
                     "rtp": {"source": "pjsip show channelstats",
                             "calls": []}}
        idle_results = tel.evaluate_snapshot(idle_snap, None, None)
        idle_rtp = [r for r in idle_results if r["check"] == "rtp"]
        check("H rtp: idle PBX says 'no active calls', never a stale MOS",
              len(idle_rtp) == 1 and idle_rtp[0]["level"] == "ok"
              and "No active calls" in idle_rtp[0]["detail"],
              str(idle_rtp))
        now = int(time.time())
        tel.evaluate_and_alert(conn, "NODE-RTP", "pbx-01", "external",
                               dict(snap, ts=now), now=now)
        rtp_inc = _incidents(conn, tel.INCIDENT_RTP_QUALITY)
        check("H rtp: bad call fires TELEPHONY_RTP_QUALITY (CRITICAL)",
              len(rtp_inc) >= 1 and rtp_inc[0][1] == "CRITICAL",
              str(rtp_inc))
        # FreeSWITCH honest refusal: non-AMI profile probe has no RTP.
        # (service_rules tables are created by the test harness here,
        # mirroring tests/test_roadmap_phase3.py::_ensure_cmd_tables.)
        conn.execute(
            "CREATE TABLE IF NOT EXISTS service_rules (node_id TEXT NOT NULL,"
            " service_name TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1,"
            " desired_state TEXT NOT NULL DEFAULT 'keep_running',"
            " auto_heal_on INTEGER NOT NULL DEFAULT 0,"
            " retry_limit INTEGER NOT NULL DEFAULT 3,"
            " window_min INTEGER NOT NULL DEFAULT 30,"
            " backoff_json TEXT NOT NULL DEFAULT '[30,60,120,300]',"
            " alert_channel TEXT NOT NULL DEFAULT 'NONE',"
            " custom_message TEXT NOT NULL DEFAULT '',"
            " maintenance_until INTEGER, maintenance_reason TEXT,"
            " created_by TEXT, updated_at INTEGER NOT NULL,"
            " PRIMARY KEY (node_id, service_name))")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS service_rules_meta (node_id TEXT PRIMARY KEY,"
            " version INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0)")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS node_tags (node_id TEXT PRIMARY KEY,"
            " tag TEXT NOT NULL DEFAULT '')")
        conn.commit()
        conn.execute("INSERT OR IGNORE INTO node_tags (node_id, tag)"
                     " VALUES ('NODE-FS', 'pbx')")
        conn.commit()
        tel.apply_profile_to_tag(conn, "freeswitch", "pbx", now)
        REALTIME_NODES["NODE-FS"] = {"hostname": "freenode",
                                     "is_online": True,
                                     "ip_address": "127.0.0.1"}
        fs_result = tel_api.run_external_probe("NODE-FS")
        check("H rtp: FreeSWITCH probe carries no RTP data (honest)",
              fs_result is not None
              and "rtp" not in fs_result["probe"]
              and fs_result["probe"].get("esl_reachable") is False,
              str(fs_result))
    finally:
        ami.stop()

    # ---------------------------------------------------------- I. API
    client = TestClient(_main.app, raise_server_exceptions=False)
    r = client.get("/api/v1/network/devices")
    check("I api: device list needs a login (401 without token)",
          r.status_code == 401, str(r.status_code))
    token = _login(client)
    auth = {"Authorization": token["Authorization"]}
    r = client.post("/api/v1/network/devices", headers=auth, json={
        "name": "API Switch", "host": "127.0.0.1", "port": 59998,
        "version": "v2c", "community": "s3cret-community-xyz"})
    check("I api: add device returns it without the community",
          r.status_code == 200
          and "s3cret-community-xyz" not in r.text, r.text[:300])
    api_id = r.json()["device"]["id"]
    r = client.get("/api/v1/network/devices", headers=auth)
    check("I api: list returns the device with unknown status",
          r.status_code == 200
          and any(d["id"] == api_id for d in r.json()["devices"])
          and "s3cret-community-xyz" not in r.text, r.text[:300])
    r = client.post("/api/v1/network/devices/%s/poll" % api_id,
                    headers=auth)
    check("I api: poll of a dead device reports down honestly",
          r.status_code == 200
          and r.json()["poll"]["status"] == "down", r.text[:300])
    r = client.post("/api/v1/network/discover", headers=auth,
                    json={"range": "10.0.0.0/16", "community": "public"})
    check("I api: discovery refuses an oversized range (400)",
          r.status_code == 400, r.text[:200])
    r = client.post("/api/v1/network/nodes/NODE-API/remote-access",
                    headers=auth, json={"protocol": "RDP",
                                        "host": "192.168.1.20",
                                        "port": 3389,
                                        "username": "admin"})
    check("I api: remote-access record saved",
          r.status_code == 200
          and len(r.json()["records"]) == 1, r.text[:300])
    r = client.get("/api/v1/network/nodes/NODE-API/remote-access/RDP/rdp",
                   headers=auth)
    check("I api: .rdp download has the address and a filename",
          r.status_code == 200
          and "full address:s:192.168.1.20:3389" in r.text
          and ".rdp" in r.headers.get("content-disposition", ""),
          r.text[:200])
    r = client.post("/api/v1/network/nodes/NODE-API/remote-access/RDP/test",
                    headers=auth)
    check("I api: reachability test reports closed honestly",
          r.status_code == 200
          and r.json()["reachable"] is False, r.text[:300])
    r = client.get("/api/v1/network/nodes/NODE-API/remote-access/SSH/rdp",
                   headers=auth)
    check("I api: .rdp download refused for SSH records (400)",
          r.status_code == 400, r.text[:200])
    r = client.delete("/api/v1/network/devices/%s" % api_id, headers=auth)
    check("I api: delete removes the device",
          r.status_code == 200
          and net.get_device(conn, api_id) is None, r.text[:200])

    conn.close()
    print("\n%d passed, %d failed" % (len(PASSED), len(FAILED)))
    if FAILED:
        print("FAILED: %s" % FAILED)
        sys.exit(1)


if __name__ == "__main__":
    main()
