"""Alert delivery + dead-letter queue API (Phase 4, blueprint 10.5/10.6).

Read endpoints for the delivery log (every alert attempt with its
outcome) and the dead-letter queue (deliveries that failed every
attempt), plus manual retry / discard for dead-letter rows. All
endpoints require the ``alerts`` permission. No endpoint sends an
alert or deletes a row: discarding keeps the row with status
``discarded`` so a discarded alert stays visible as discarded.
"""

from fastapi import APIRouter, Depends, HTTPException
from app.core import alerts as alerts_core
from app.core.auth import get_current_user, require_permission

router = APIRouter(prefix="/api/v1/alerts", tags=["Alert Delivery"])


@router.get("/deliveries")
async def list_deliveries(limit: int = 100, status: str = "",
                          channel: str = "",
                          _auth=Depends(require_permission("alerts"))):
    """Newest delivery attempts first. Optional filters: status
    (sent, failed, pending_retry, dead_letter, suppressed, muted,
    discarded) and channel (TELEGRAM, EMAIL, WHATSAPP, WEBHOOK)."""
    if status and status not in alerts_core.DELIVERY_STATUSES:
        return {"status": "error",
                "message": "Unknown delivery status '%s'." % status}
    if limit < 1 or limit > 500:
        limit = 100
    conn = alerts_core.delivery_conn()
    try:
        rows = alerts_core.list_deliveries(
            conn, limit=limit, status=status or None,
            channel=channel or None)
    finally:
        conn.close()
    return {"status": "success", "deliveries": rows}


@router.get("/dead-letter")
async def list_dead_letter(limit: int = 100,
                           _auth=Depends(require_permission("alerts"))):
    """Deliveries that failed all attempts and wait for a manual
    retry or discard. Also returns the count for the Alerts page
    badge."""
    if limit < 1 or limit > 500:
        limit = 100
    conn = alerts_core.delivery_conn()
    try:
        rows = alerts_core.list_dead_letter(conn, limit=limit)
        count = alerts_core.dead_letter_count(conn)
    finally:
        conn.close()
    return {"status": "success", "dead_letter": rows, "count": count}


@router.post("/dead-letter/{delivery_id}/retry")
async def retry_dead_letter(delivery_id: int,
                            _auth=Depends(require_permission("alerts"))):
    """Return a dead-letter delivery to the retry queue for one
    immediate attempt. The retry worker picks it up within a minute;
    if that attempt also fails, backoff resumes and the row returns
    to the dead-letter queue after the last attempt."""
    conn = alerts_core.delivery_conn()
    try:
        ok = alerts_core.retry_dead_letter(conn, delivery_id)
    finally:
        conn.close()
    if not ok:
        return {"status": "error",
                "message": "Delivery %d is not in the dead-letter queue."
                % delivery_id}
    return {"status": "success",
            "message": "Delivery %d queued for retry." % delivery_id}


@router.post("/dead-letter/{delivery_id}/discard")
async def discard_dead_letter(delivery_id: int,
                              _auth=Depends(require_permission("alerts"))):
    """Discard a dead-letter delivery. The row is kept with status
    ``discarded`` — it stays visible in the delivery log, it never
    vanishes."""
    conn = alerts_core.delivery_conn()
    try:
        ok = alerts_core.discard_dead_letter(conn, delivery_id)
    finally:
        conn.close()
    if not ok:
        return {"status": "error",
                "message": "Delivery %d is not in the dead-letter queue."
                % delivery_id}
    return {"status": "success",
            "message": "Delivery %d discarded." % delivery_id}


@router.get("/badge")
async def failed_notification_badge(
        _auth=Depends(require_permission("alerts"))):
    """Failed-notification badge counts, straight from the delivery
    log: failed-or-dead-letter rows plus open escalations. The
    Dashboard badge and the Alerts page both read this one endpoint,
    so the two can never disagree. The count clears when the DLQ is
    emptied by retry or discard."""
    conn = alerts_core.delivery_conn()
    try:
        failed = alerts_core.failed_notification_count(conn)
        dead = alerts_core.dead_letter_count(conn)
        open_esc = alerts_core.open_escalation_count(conn)
    finally:
        conn.close()
    return {"status": "success", "failed_count": failed,
            "dead_letter_count": dead, "open_escalations": open_esc}


@router.get("/escalations")
async def list_escalations(status: str = "",
                           _auth=Depends(require_permission("alerts"))):
    """Open (by default) escalation rows: incidents still
    unacknowledged, with their repeat count and next re-notify time.
    Pass status=acknowledged or status=resolved for closed rows."""
    if status and status not in ("open", "acknowledged", "resolved"):
        return {"status": "error",
                "message": "Unknown escalation status '%s'." % status}
    conn = alerts_core.delivery_conn()
    try:
        rows = alerts_core.list_escalations(
            conn, status=status or None)
    finally:
        conn.close()
    return {"status": "success", "escalations": rows}


@router.post("/escalations/{escalation_id}/acknowledge")
async def acknowledge_escalation(escalation_id: int,
                                 current_user: dict = Depends(get_current_user),
                                 _auth=Depends(require_permission("alerts"))):
    """Acknowledge an open escalation. All further re-notifies stop
    immediately; the row stays visible as acknowledged."""
    conn = alerts_core.delivery_conn()
    try:
        by = str((current_user or {}).get("username") or "")
        # SD-003: if this escalation belongs to an authoritative case,
        # acknowledge the case itself (generation bump stops reminders
        # and pending notifications), then mirror onto the escalation.
        esc = alerts_core.get_escalation(conn, escalation_id)
        if esc and esc.get("sd_case_id"):
            # SD-022: compare the escalation's STORED sd_generation
            # against the case's current generation. Never re-derive
            # the case by node+condition, and never ack under a
            # generation the operator did not see.
            from app.core import sd_next
            case = conn.execute(
                "SELECT c.severity, g.generation FROM sd_cases c "
                "JOIN sd_generation g ON g.case_id=c.id "
                "WHERE c.id=? AND c.ended IS NULL AND c.muted=0",
                (esc["sd_case_id"],)).fetchone()
            if not case or esc.get("sd_generation") != case[1]:
                raise HTTPException(
                    status_code=409,
                    detail="Incident changed. Refresh before acknowledging.")
            result = sd_next.ack_case(conn, esc["sd_case_id"], by or "admin",
                                      case[0], esc["sd_generation"])
            if result is None:
                raise HTTPException(
                    status_code=409,
                    detail="Incident changed. Refresh before acknowledging.")
        ok = alerts_core.acknowledge_incident(conn, escalation_id, by=by)
    finally:
        conn.close()
    if not ok:
        return {"status": "error",
                "message": "Escalation %d is not open." % escalation_id}
    return {"status": "success",
            "message": "Escalation %d acknowledged. No further reminders will be sent."
            % escalation_id}


def _read_config_row(channel):
    from app.api.settings import get_db
    conn = get_db()
    try:
        row = conn.execute(
            "SELECT config FROM system_settings WHERE channel=?",
            (channel,)).fetchone()
    finally:
        conn.close()
    if not row:
        return None
    try:
        import json as _json
        cfg = _json.loads(row[0])
        return cfg if isinstance(cfg, dict) else None
    except Exception:
        return None


def _write_config_row(channel, cfg):
    from app.api.settings import get_db
    import json as _json
    conn = get_db()
    try:
        conn.execute(
            "INSERT OR REPLACE INTO system_settings (channel, config) "
            "VALUES (?, ?)", (channel, _json.dumps(cfg)))
        conn.commit()
    finally:
        conn.close()


@router.get("/fallback-config")
async def get_fallback_config(
        _auth=Depends(require_permission("alerts"))):
    """The admin fallback chains (one ordered list per starting
    channel) plus the enabled flag. Missing config returns the
    defaults."""
    stored = _read_config_row("alert_fallback")
    if stored is None:
        return {"status": "success", "enabled": True,
                "chains": dict(alerts_core.DEFAULT_FALLBACK_CHAINS)}
    chains = stored.get("chains", alerts_core.DEFAULT_FALLBACK_CHAINS)
    ok, error = alerts_core.validate_fallback_chains(chains)
    if not ok:
        return {"status": "error",
                "message": "Stored fallback config is invalid: %s" % error}
    return {"status": "success",
            "enabled": bool(stored.get("enabled", True)),
            "chains": alerts_core.normalise_fallback_chains(chains)}


@router.put("/fallback-config")
async def put_fallback_config(payload: dict,
                              _auth=Depends(require_permission("alerts"))):
    """Save the fallback chains. A bad chain (unknown channel,
    self-reference, duplicate) is refused with a plain-language
    reason — never stored and then silently ignored."""
    chains = payload.get("chains", alerts_core.DEFAULT_FALLBACK_CHAINS)
    ok, error = alerts_core.validate_fallback_chains(chains)
    if not ok:
        return {"status": "error", "message": error}
    cfg = {"enabled": bool(payload.get("enabled", True)),
           "chains": alerts_core.normalise_fallback_chains(chains)}
    _write_config_row("alert_fallback", cfg)
    return {"status": "success",
            "message": "Fallback chains saved.", **cfg}


@router.get("/escalation-config")
async def get_escalation_config(
        _auth=Depends(require_permission("alerts"))):
    """The escalation timing config: first delay and repeat interval
    per severity (minutes) plus the max repeats cap, with the
    plain-English cap note. Missing config returns the defaults."""
    stored = _read_config_row("alert_escalation")
    cfg = alerts_core.normalise_escalation_config(stored)
    return {"status": "success", **cfg,
            "cap_note": alerts_core.escalation_cap_note(cfg)}


@router.put("/escalation-config")
async def put_escalation_config(payload: dict,
                                _auth=Depends(require_permission("alerts"))):
    """Save the escalation timing config. Intervals must be at least
    1 minute; max repeats 0-24 (0 disables re-notify entirely)."""
    ok, error = alerts_core.validate_escalation_config(payload)
    if not ok:
        return {"status": "error", "message": error}
    cfg = alerts_core.normalise_escalation_config(payload)
    _write_config_row("alert_escalation", cfg)
    return {"status": "success",
            "message": "Escalation settings saved.",
            **cfg, "cap_note": alerts_core.escalation_cap_note(cfg)}


@router.get("/node-states")
async def node_states(_auth=Depends(require_permission("alerts"))):
    """Derived liveness state for every known node, from the same
    last-seen rule the Dashboard and Servers page use. A node that
    stops reporting is STALE, then UNKNOWN — never green."""
    from app.core.state import REALTIME_NODES
    states = []
    for node_id, node in REALTIME_NODES.items():
        derived = alerts_core.derive_node_state(node.get("last_heartbeat"))
        states.append({
            "node_id": node_id,
            "hostname": node.get("hostname", node_id),
            "state": derived["state"],
            "seconds_since_last_seen": derived["seconds_since_last_seen"],
            "last_seen": derived["last_seen"],
            "reason": derived["reason"],
        })
    return {"status": "success", "nodes": states}
