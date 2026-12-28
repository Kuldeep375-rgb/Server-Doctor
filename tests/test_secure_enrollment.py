"""Package 07. Exercise real SQLite writes and rendered fresh installers."""
import asyncio
import datetime
import re
import sqlite3
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest


@pytest.fixture
def pairing(tmp_path, monkeypatch):
    from app.api import enrollment, installers, receiver, settings
    from app.core import activation, db, license, state

    path = str(tmp_path / "pairing.db")
    monkeypatch.setattr(db, "DB_PATH", path)
    monkeypatch.setattr(settings, "DB_PATH", path)
    monkeypatch.setattr(enrollment, "_ENROLL_ATTEMPTS", {})
    monkeypatch.setattr(state, "REALTIME_NODES", {})
    monkeypatch.setattr(receiver, "REALTIME_NODES", state.REALTIME_NODES)
    db.init_db()
    monkeypatch.setattr(activation, "activation_state", lambda **kw: {"activated": True})
    monkeypatch.setattr(license, "can_enroll_new_node", lambda used, **kw: (used < 2, "capacity"))
    return SimpleNamespace(api=enrollment, installers=installers, receiver=receiver,
                           activation=activation, path=path)


def request(**payload):
    return SimpleNamespace(headers={}, client=SimpleNamespace(host="127.0.0.1"),
                           json=AsyncMock(return_value=payload), query_params={},
                           base_url="https://master/", url=SimpleNamespace(scheme="https", netloc="master"))


@pytest.mark.asyncio
async def test_independent_codes_and_capacity(pairing):
    api = pairing.api
    codes = [(await api.create_enrollment_code())["code"] for _ in range(3)]
    def claim(code):
        return api.enroll_agent(request(code=code, hostname="same", os_type="Linux"))

    results = await asyncio.gather(claim(codes[0]), claim(codes[0]))
    assert sorted(r.get("reason", r["status"]) for r in results) == ["code_used", "success"]
    results = await asyncio.gather(claim(codes[1]), claim(codes[2]))
    assert sorted(r.get("reason", r["status"]) for r in results) == ["license_limit", "success"]
    with sqlite3.connect(pairing.path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM agent_credentials").fetchone()[0] == 2
        assert not conn.execute("SELECT 1 FROM enrollment_audit WHERE code_prefix != ''").fetchone()
        assert conn.execute("SELECT COUNT(*) FROM enrollment_codes WHERE used_at IS NULL").fetchone()[0] == 1


@pytest.mark.asyncio
async def test_expiry_and_licence_recheck(pairing, monkeypatch):
    api = pairing.api
    issued = await api.create_enrollment_code()
    code = issued["code"]
    assert 598 <= issued["expires_at_epoch"] - datetime.datetime.now().timestamp() <= 600
    monkeypatch.setattr(pairing.activation, "activation_state", lambda **kw: {"activated": False})
    assert (await api.enroll_agent(request(code=code)))["reason"] == "license_inactive"
    with sqlite3.connect(pairing.path) as conn:
        conn.execute("UPDATE enrollment_codes SET expires_at='2000-01-01'")
    assert (await api.enroll_agent(request(code=code)))["reason"] == "code_expired"


@pytest.mark.asyncio
async def test_fresh_install_and_first_heartbeat(pairing):
    api = pairing.api
    code = (await api.create_enrollment_code())["code"]
    for installer in [pairing.installers.linux_installer, pairing.installers.windows_installer]:
        req = request()
        req.query_params = {"code": code}
        assert (await installer(req)).status_code == 403
        req.query_params = {}
        req.headers = {"X-Enrollment-Code": code, "host": "master"}
        response = await installer(req)
        assert response.status_code == 200
        assert response.body.decode().count(code) == 1
        if installer == pairing.installers.linux_installer:
            install_id = re.search(r'INSTALL_ID = "([a-f0-9]+)"', response.body.decode())[1]
        assert response.headers["cache-control"] == "no-store"
    result = await api.enroll_agent(request(code=code, hostname="test", os_type="Linux"))
    assert result["status"] == "success"
    assert not (await api.verify_enrollment(request(code=code)))["connected"]
    payload = dict(node_id=result["node_id"], hostname="test", install_id=install_id)
    await pairing.receiver.receive_heartbeat(request(**payload, agent_secret="invalid"))
    assert not (await api.verify_enrollment(request(code=code)))["connected"]
    await pairing.receiver.receive_heartbeat(request(**payload, agent_secret=result["secret"]))
    status = await api.verify_enrollment(request(code=code))
    assert status["connected"] and status["online"]
    assert status["install_id"] == payload["install_id"]
    assert (await pairing.installers.verify_install(payload["install_id"]))["verified"]
    pairing.receiver.REALTIME_NODES[result["node_id"]]["last_heartbeat"] = "2000-01-01"
    stale = await api.verify_enrollment(request(code=code))
    assert stale["claimed"] and not stale["connected"] and not stale["online"]
