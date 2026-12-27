#!/usr/bin/env python3
"""Offline expiry lock (2026-12-20): signed licence record enforcement,
tamper lock, clock-rollback guard, 5-group keys, midnight check hour.
Pure activation_state tests with a TEST-ONLY signing seed handed to SD
through its public-key env override. No DB, no network.
"""
import base64
import datetime
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app.core.license as lic_core

SEED = bytes(range(32))
PUB = lic_core._public_key_from_seed(SEED)
os.environ["SERVER_DOCTOR_MANAGER_PUBLIC_KEY_HEX"] = PUB.hex()

import app.core.activation as act

PASS = FAIL = 0


def check(name, cond):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("PASS", name)
    else:
        FAIL += 1
        print("FAIL", name)


def signed_record(**over):
    rec = {"company": "Acme", "hardware_key": "HW1",
           "software_key": "DS-AAAA-BBBB-CCCC-DDDD-EEEE",
           "valid_upto": "2027-01-01", "software_mode": "Rental",
           "max_nodes": "5", "status": "ACTIVE"}
    rec.update(over)
    sig = lic_core._sign_with_seed(
        act.canonical_licence_record_message(rec), SEED)
    return json.dumps({"record": rec, "signature":
                       base64.urlsafe_b64encode(sig).decode().rstrip("=")})


def lic(**over):
    base = {"lic_key": "DS-AAAA-BBBB-CCCC-DDDD-EEEE", "hw_key": "HW1",
            "status": "ACTIVE", "key_source": "mothership",
            "expiry": "2027-01-01", "software_mode": "Rental",
            "last_validated_at": datetime.datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"),
            "manager_reachable": True, "licence_record": signed_record(),
            "last_seen_date": ""}
    base.update(over)
    return base


TODAY = datetime.date(2026, 12, 20)

check("5-group key format", act.is_short_key_format("DS-AAAA-BBBB-CCCC-DDDD-EEEE"))
check("legacy 3-group key format", act.is_short_key_format("DS-AAAA-BBBB-CCCC"))
check("4-group rejected", not act.is_short_key_format("DS-AAAA-BBBB-CCCC-DDDD"))
check("valid record activates",
      act.activation_state(lic(), today=TODAY)["activated"])
# Plaintext expiry edited far future, signed record already expired:
check("edited plaintext cannot extend",
      not act.activation_state(
          lic(expiry="2099-01-01",
              licence_record=signed_record(valid_upto="2026-01-01")),
          today=TODAY)["activated"])
# Tampered record locks:
bad = json.loads(signed_record())
bad["record"]["valid_upto"] = "2099-01-01"
state = act.activation_state(lic(licence_record=json.dumps(bad)), today=TODAY)
check("tampered record locks", not state["activated"]
      and state["reason"] == "tampered")
# Signed REVOKED record locks even if status column says ACTIVE:
state = act.activation_state(
    lic(licence_record=signed_record(status="REVOKED")), today=TODAY)
check("signed revoked locks", not state["activated"]
      and state["reason"] == "revoked")
# Full never expires:
check("full past date still active",
      act.activation_state(
          lic(expiry="2020-01-01",
              licence_record=signed_record(valid_upto="2020-01-01",
                                           software_mode="Full")),
          today=TODAY)["activated"])
# Clock rollback: last_seen after expiry, today rolled back before it:
row = lic(licence_record=signed_record(valid_upto="2026-12-25"))
row["last_seen_date"] = act.make_last_seen_value(
    datetime.date(2026, 12, 30), row)
state = act.activation_state(row, today=datetime.date(2026, 12, 20))
check("clock rollback cannot extend", not state["activated"]
      and state["reason"] == "expired")
# Tampered last_seen locks:
row2 = lic()
row2["last_seen_date"] = "2026-12-30|deadbeef"
state = act.activation_state(row2, today=TODAY)
check("tampered last_seen locks", not state["activated"]
      and state["reason"] == "tampered")
# Legacy row without record still works:
check("legacy no-record row active",
      act.activation_state(lic(licence_record=""), today=TODAY)["activated"])
check("midnight check hour", act._EXPIRY_CHECK_HOUR == 0)

print("\n%d passed, %d failed" % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
