#!/usr/bin/env python3
"""Licence lease/check-in (2026-12-20): Rental 7d, Full 90d."""
import datetime
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_TEMP_DB = os.path.join(tempfile.mkdtemp(prefix="sd-lease-"), "test.db")
os.environ["SERVER_DOCTOR_DB_PATH"] = _TEMP_DB
import app.core.db as _db
_db.DB_PATH = _TEMP_DB
_db.init_db()
from app.core import activation as act

TODAY = datetime.date(2026, 12, 20)
FUTURE = (TODAY + datetime.timedelta(days=365)).isoformat()


def lic(mode="Rental", days_ago=0, status="ACTIVE"):
    d = {"lic_key": "DS-AAAA-BBBB-CCCC-DDDD-EEEE", "hw_key": "SD-HW-1",
         "company": "Acme", "expiry": FUTURE, "status": status,
         "key_source": "mothership", "software_mode": mode,
         "licence_record": "", "last_seen_date": "",
         "last_validated_at": ""}
    d["last_checkin"] = act.make_checkin_value(
        TODAY - datetime.timedelta(days=days_ago), d)
    return d


def state(d):
    return act.activation_state(lic_data=d, today=TODAY)


tests = []
def check(name, cond):
    tests.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name)

s = state(lic(days_ago=6))
check("rental day6 allowed + warning", s["activated"] and s["lease_warning"] and s["lease_days_left"] == 1)
s = state(lic(days_ago=4))
check("rental day4 allowed, warning (3 left)", s["activated"] and s["lease_warning"] and s["lease_days_left"] == 3)
s = state(lic(days_ago=3))
check("rental day3 allowed no warning", s["activated"] and not s["lease_warning"])
s = state(lic(days_ago=8))
check("rental day8 blocked grace_exhausted", not s["activated"] and s["reason"] == "grace_exhausted")
s = state(lic(days_ago=7))
check("rental day7 blocked (lease over)", not s["activated"] and s["reason"] == "grace_exhausted")
# Reconnect + Active: fresh check-in stamp unlocks
d = lic(days_ago=8)
d["last_checkin"] = act.make_checkin_value(TODAY, d)
s = state(d)
check("reconnect active unlocks", s["activated"] and s["lease_days_left"] == 7)
# Reconnect + Inactive: saved lock blocks regardless of fresh lease
s = state(lic(days_ago=0, status="REVOKED"))
check("inactive stays locked despite fresh checkin", not s["activated"] and s["reason"] == "revoked")
s = state(lic(mode="Full", days_ago=30))
check("full day30 allowed no warning", s["activated"] and not s["lease_warning"] and s["lease_days_left"] == 60)
s = state(lic(mode="Full", days_ago=80))
check("full day80 allowed + warning", s["activated"] and s["lease_warning"])
s = state(lic(mode="Full", days_ago=91))
check("full day91 blocked", not s["activated"] and s["reason"] == "grace_exhausted")
# Tampered last-checkin (DB edit to extend lease) locks
d = lic(days_ago=8)
d["last_checkin"] = TODAY.isoformat() + "|" + d["last_checkin"].split("|")[1]
s = state(d)
check("tampered last-checkin locked", not s["activated"] and s["reason"] == "tampered")
# Legacy row: no stamp, falls back to last_validated_at
d = lic(days_ago=0); d["last_checkin"] = ""
d["last_validated_at"] = (TODAY - datetime.timedelta(days=8)).isoformat()
s = state(d)
check("legacy rental 8d since verify blocked", not s["activated"] and s["reason"] == "grace_exhausted")

failed = [n for n, ok in tests if not ok]
print("\nLicence Lease: %d/%d passed" % (len(tests) - len(failed), len(tests)))
sys.exit(1 if failed else 0)
