"""Idle timeout hard cap 5-120 min (owner order 2026-12-20).

A client must not stretch idle timeout to keep a session alive past
a licence Inactive/expired lock. Getter clamps stored values (even
hand-edited DB rows), setter rejects out-of-range.
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_DB = os.path.join(tempfile.mkdtemp(), "t.db")
os.environ["SERVER_DOCTOR_DB_PATH"] = _DB
import app.core.db as _db
_db.DB_PATH = _DB
_db.init_db()


def test_getter_clamps():
    from app.core.db import (get_idle_timeout_minutes,
                             save_security_settings, get_security_settings)
    for stored, expected in [(100000, 120), (1440, 120), (121, 120),
                             (120, 120), (30, 30), (5, 5), (4, 5), (1, 5)]:
        cfg = get_security_settings()
        cfg["idle_timeout_minutes"] = stored
        assert save_security_settings(cfg)
        got = get_idle_timeout_minutes()
        assert got == expected, (stored, got, expected)


def test_setter_rejects_out_of_range():
    import asyncio
    from fastapi import HTTPException
    from app.api.security import set_idle_timeout, IdleTimeoutPayload
    for bad in (0, 4, 121, 1440, 100000):
        try:
            asyncio.run(set_idle_timeout(
                IdleTimeoutPayload(idle_timeout_minutes=bad), admin={}))
            raise AssertionError("accepted %s" % bad)
        except HTTPException as exc:
            assert exc.status_code == 400
            assert "5 and 120" in exc.detail
    ok = asyncio.run(set_idle_timeout(
        IdleTimeoutPayload(idle_timeout_minutes=120), admin={}))
    assert ok["idle_timeout_minutes"] == 120


if __name__ == "__main__":
    test_getter_clamps()
    test_setter_rejects_out_of_range()
    print("idle cap tests PASS")
