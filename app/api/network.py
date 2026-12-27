"""Network devices + remote access API (Network Phase, 2026-11-18).

Endpoints (all under ``/api/v1/network``):

- ``GET /devices`` — devices with their latest poll state.
- ``POST /devices`` — add a device (SNMP v2c community or v3
  credentials; stored Fernet-encrypted, never returned).
- ``GET /devices/{id}`` — one device with state.
- ``PATCH /devices/{id}`` — update mutable fields / credentials.
- ``DELETE /devices/{id}`` — remove the device and its state.
- ``POST /devices/{id}/poll`` — poll now (bounded, 3 s timeout)
  and return the result.
- ``POST /discover`` — admin-triggered bounded discovery of one
  range (max 256 addresses). Results are a list, never an
  enrolment: adding a found host is a separate POST /devices.
- ``GET /nodes/{node_id}/remote-access`` — remote-access records.
- ``POST /nodes/{node_id}/remote-access`` — upsert one record
  (RDP / VNC / SSH).
- ``DELETE /nodes/{node_id}/remote-access/{protocol}`` — remove one.
- ``GET /nodes/{node_id}/remote-access/{protocol}/rdp`` — download
  the .rdp file (RDP records only; no password is ever written
  into the file).
- ``POST /nodes/{node_id}/remote-access/{protocol}/test`` — TCP
  reachability test from the master (honest result).

One background worker (daemon thread, started from the app
lifespan via ``ensure_network_workers``): the SNMP poller, once a
pass, polls every due enabled device one at a time (60 s interval
per device, 3 s timeout, at most 200 devices per pass).

Alerting goes through the Phase 4 engine only (``queue_alert``
in app/core/network.py): maintenance muting, delivery logging,
retry and the dead-letter queue apply exactly as for every other
alert. There is no second alert system here.

In-browser desktop streaming is NOT built (see the design note);
the API says so nowhere by omission — the frontend states it
plainly on the Network Devices page.
"""

import sqlite3
import time
import uuid

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse

from app.api.settings import get_db
from app.core.auth import require_permission
from app.core import network as _net

router = APIRouter(prefix="/api/v1/network", tags=["Network Devices"])


def _conn():
    conn = get_db()
    _net.ensure_network_tables(conn)
    return conn


# ---------------------------------------------------------------- devices

@router.get("/devices")
async def list_network_devices(
        _auth=Depends(require_permission("servers"))):
    conn = _conn()
    try:
        return {"devices": _net.list_devices(conn)}
    finally:
        conn.close()


@router.post("/devices")
async def add_network_device(
        payload: dict, _auth=Depends(require_permission("servers_control"))):
    conn = _conn()
    try:
        try:
            device = _net.create_device(
                conn,
                device_id=payload.get("id") or uuid.uuid4().hex[:12],
                name=payload.get("name") or "",
                host=payload.get("host") or "",
                port=int(payload.get("port") or _net.SNMP_PORT),
                version=payload.get("version") or "v2c",
                community=payload.get("community") or "",
                v3_user=payload.get("v3_user") or "",
                v3_auth_proto=payload.get("v3_auth_proto") or "",
                v3_auth_key=payload.get("v3_auth_key") or "",
                v3_priv_proto=payload.get("v3_priv_proto") or "",
                v3_priv_key=payload.get("v3_priv_key") or "",
                poll_interval_sec=int(payload.get("poll_interval_sec")
                                      or _net.POLL_INTERVAL_SEC),
                warn_pct=float(payload.get("if_saturation_warn_pct") or 80),
                crit_pct=float(payload.get("if_saturation_crit_pct") or 95),
                now=int(time.time()))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return {"status": "ok", "device": device}
    finally:
        conn.close()


@router.get("/devices/{device_id}")
async def get_network_device(
        device_id: str, _auth=Depends(require_permission("servers"))):
    conn = _conn()
    try:
        device = _net.get_device(conn, device_id)
        if device is None:
            raise HTTPException(status_code=404,
                                detail="No network device with id %s."
                                       % device_id)
        return {"device": device}
    finally:
        conn.close()


@router.patch("/devices/{device_id}")
async def update_network_device(
        device_id: str, payload: dict,
        _auth=Depends(require_permission("servers_control"))):
    conn = _conn()
    try:
        if _net.get_device(conn, device_id) is None:
            raise HTTPException(status_code=404,
                                detail="No network device with id %s."
                                       % device_id)
        try:
            device = _net.update_device(conn, device_id, payload or {})
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return {"status": "ok", "device": device}
    finally:
        conn.close()


@router.delete("/devices/{device_id}")
async def delete_network_device(
        device_id: str, _auth=Depends(require_permission("servers_control"))):
    conn = _conn()
    try:
        if _net.get_device(conn, device_id) is None:
            raise HTTPException(status_code=404,
                                detail="No network device with id %s."
                                       % device_id)
        _net.delete_device(conn, device_id)
        return {"status": "ok"}
    finally:
        conn.close()


@router.post("/devices/{device_id}/poll")
async def poll_network_device(
        device_id: str, _auth=Depends(require_permission("servers_control"))):
    conn = _conn()
    try:
        device = _net.get_device(conn, device_id)
        if device is None:
            raise HTTPException(status_code=404,
                                detail="No network device with id %s."
                                       % device_id)
        if not device.get("enabled", 1):
            raise HTTPException(status_code=400,
                                detail="Device %s is disabled."
                                       % device_id)
        result = _net.poll_device(conn, device, now=int(time.time()))
        return {"status": "ok", "poll": result}
    finally:
        conn.close()


# ---------------------------------------------------------------- discovery

@router.post("/discover")
async def discover_network(
        payload: dict, _auth=Depends(require_permission("servers_control"))):
    try:
        addresses = _net.parse_discovery_range(payload.get("range") or "")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    # Discovery is a slow sequential sweep by design (one host at a
    # time, 2 s timeout each). Run it in a worker thread so the
    # request does not block the event loop.
    import asyncio
    found = await asyncio.to_thread(
        _net.discover_range, addresses,
        payload.get("community") or "public",
        _net.DISCOVERY_TIMEOUT_SEC,
        int(payload.get("port") or _net.SNMP_PORT))
    existing = set()
    conn = _conn()
    try:
        for device in _net.list_devices(conn):
            existing.add(device["host"])
    finally:
        conn.close()
    for entry in found:
        entry["already_added"] = entry["address"] in existing
    return {"status": "ok", "range": payload.get("range") or "",
            "scanned": len(addresses), "found": found}


# ---------------------------------------------------------------- remote access

@router.get("/nodes/{node_id}/remote-access")
async def list_remote_access(
        node_id: str, _auth=Depends(require_permission("servers"))):
    conn = _conn()
    try:
        return {"node_id": node_id,
                "records": _net.get_remote_access(conn, node_id)}
    finally:
        conn.close()


@router.post("/nodes/{node_id}/remote-access")
async def save_remote_access(
        node_id: str, payload: dict,
        _auth=Depends(require_permission("servers_control"))):
    conn = _conn()
    try:
        try:
            records = _net.upsert_remote_access(
                conn, node_id, payload.get("protocol") or "",
                payload.get("host") or "",
                int(payload.get("port") or 0),
                username=payload.get("username") or "",
                note=payload.get("note") or "")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return {"status": "ok", "records": records}
    finally:
        conn.close()


@router.delete("/nodes/{node_id}/remote-access/{protocol}")
async def remove_remote_access(
        node_id: str, protocol: str,
        _auth=Depends(require_permission("servers_control"))):
    conn = _conn()
    try:
        _net.delete_remote_access(conn, node_id, protocol)
        return {"status": "ok",
                "records": _net.get_remote_access(conn, node_id)}
    finally:
        conn.close()


@router.get("/nodes/{node_id}/remote-access/{protocol}/rdp")
async def download_rdp_file(
        node_id: str, protocol: str,
        _auth=Depends(require_permission("servers"))):
    if str(protocol or "").upper() != "RDP":
        raise HTTPException(
            status_code=400,
            detail="A .rdp file is only available for RDP records. "
                   "VNC and SSH records carry launch guidance instead.")
    conn = _conn()
    try:
        records = _net.get_remote_access(conn, node_id)
    finally:
        conn.close()
    record = next((r for r in records if r["protocol"] == "RDP"), None)
    if record is None:
        raise HTTPException(
            status_code=404,
            detail="No RDP record is configured for node %s." % node_id)
    body = _net.build_rdp_file(record["host"], record["port"],
                               record["username"])
    filename = "server-doctor-%s.rdp" % node_id
    return PlainTextResponse(
        content=body, media_type="application/x-rdp",
        headers={"Content-Disposition":
                 'attachment; filename="%s"' % filename})


@router.post("/nodes/{node_id}/remote-access/{protocol}/test")
async def test_remote_access(
        node_id: str, protocol: str,
        _auth=Depends(require_permission("servers"))):
    conn = _conn()
    try:
        records = _net.get_remote_access(conn, node_id)
    finally:
        conn.close()
    record = next((r for r in records
                   if r["protocol"] == str(protocol or "").upper()), None)
    if record is None:
        raise HTTPException(
            status_code=404,
            detail="No %s record is configured for node %s."
                   % (str(protocol or "").upper(), node_id))
    result = _net.test_tcp_port(record["host"], record["port"], timeout=3)
    return {"status": "ok", "node_id": node_id,
            "protocol": record["protocol"], "host": record["host"],
            "port": record["port"], **result}


def ensure_network_workers():
    """Start the SNMP poller thread (called from the app lifespan)."""
    _net.ensure_network_workers()
