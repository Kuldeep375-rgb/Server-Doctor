from fastapi import APIRouter, Request
from app.core.state import REALTIME_NODES, BANNED_NODES, LIVE_GRAPHS_CACHE, FLEET_LIVE_CACHE
from app.core.db import save_metric, maintenance_active
from app.core import db as _dbmod
from app.api.settings import get_db, get_async_db, decrypt_config_dict
import datetime
import requests
import json
import threading
import time
import asyncio

# Durable node state: heartbeat -> RAM -> dirty set -> async flush to SQLite every 5s.
# Single uvicorn worker assumed (no --workers flag); per-process globals are safe.
_DIRTY_NODES = set()
_flush_task = None
_FLUSH_INTERVAL_SEC = 5

async def load_node_state():
    """Load persisted node state at startup. Nodes marked offline until a fresh heartbeat arrives."""
    _conn = None
    try:
        _conn = await get_async_db()
        if _conn is None:
            return
        await _conn.execute("CREATE TABLE IF NOT EXISTS node_state (node_id TEXT PRIMARY KEY, data TEXT, updated_at TEXT)")
        await _conn.commit()
        async with _conn.execute("SELECT node_id, data FROM node_state") as _cur:
            async for _row in _cur:
                try:
                    from app.core.dashboard_guard import scrub as _scrub_state
                    _nd = _scrub_state(json.loads(_row[1]))
                    _nd["is_online"] = False
                    if _row[0] not in REALTIME_NODES:
                        REALTIME_NODES[_row[0]] = _nd
                except Exception:
                    pass
    except Exception as e:
        print(f"[node_state] startup load failed: {e}")
    finally:
        # NB-INT-FINAL-1 (2026-11-17): close always, so a failed load
        # can never leave a connection (and its transaction) behind.
        if _conn is not None:
            try: await _conn.close()
            except Exception: pass

async def flush_node_state_once():
    """Persist dirty nodes in a single transaction. Dirty IDs cleared only after successful commit."""
    if not _DIRTY_NODES:
        return
    _batch = list(_DIRTY_NODES)
    _conn = None
    try:
        _conn = await get_async_db()
        if _conn is None:
            return
        for _nid in _batch:
            _nd = REALTIME_NODES.get(_nid)
            if _nd:
                await _conn.execute(
                    "INSERT OR REPLACE INTO node_state (node_id, data, updated_at) VALUES (?, ?, ?)",
                    (_nid, json.dumps(_nd), _nd.get("last_heartbeat", "")))
        await _conn.commit()
        for _nid in _batch:
            _DIRTY_NODES.discard(_nid)
    except Exception as e:
        # NB-INT-FINAL-1 (2026-11-17): the old code returned from this
        # except without closing the connection. A connection dropped
        # mid-transaction keeps its uncommitted write lock until the
        # garbage collector gets to it, so a failed flush could wedge
        # every other writer for minutes. Roll back and close here, always.
        if _conn is not None:
            try: await _conn.rollback()
            except Exception: pass
        print(f"[node_state] flush failed, {len(_batch)} node(s) will retry: {e}")
    finally:
        if _conn is not None:
            try: await _conn.close()
            except Exception: pass

async def _node_state_flusher():
    _cycles = 0
    while True:
        await asyncio.sleep(_FLUSH_INTERVAL_SEC)
        await flush_node_state_once()
        _cycles += 1
        if _cycles >= 60:
            _cycles = 0
            _ck_conn = None
            try:
                _ck_conn = await get_async_db()
                if _ck_conn is not None:
                    await _ck_conn.execute("PRAGMA wal_checkpoint(PASSIVE);")
            except Exception:
                pass
            finally:
                if _ck_conn is not None:
                    try: await _ck_conn.close()
                    except Exception: pass

def ensure_flush_worker():
    """Start the background flush worker (idempotent). Called at app startup via lifespan."""
    global _flush_task
    try:
        if _flush_task is None or _flush_task.done():
            _flush_task = asyncio.create_task(_node_state_flusher())
    except Exception as e:
        print(f"[node_state] worker start failed: {e}")
import os
import collections
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.application import MIMEApplication

router = APIRouter(prefix="/api/v1/agent", tags=["Agent Receiver"])

ALERT_TRACKER = {}
ALERT_QUEUE = []
QUEUE_LOCK = threading.Lock()

def fleet_metrics_worker():
    from app.core.dashboard_fleet import sample
    while True:
        time.sleep(5)
        FLEET_LIVE_CACHE.append(sample(list(REALTIME_NODES.values())))

threading.Thread(target=fleet_metrics_worker, daemon=True).start()

async def async_log_lifecycle_event(node_id, hostname, event_type, message, status="INFO"):
    conn = None
    try:
        conn = await get_async_db()
        _supp = 1 if maintenance_active(node_id) else 0
        await conn.execute(
            "INSERT INTO incident_logs (timestamp, node_id, hostname, service, incident_type, message, status, suppressed) VALUES (datetime('now', 'localtime'), ?, ?, 'SYSTEM', ?, ?, ?, ?)",
            (node_id, hostname, event_type, message, status, _supp)
        )
        await conn.commit()
    except: pass
    finally:
        # NB-INT-FINAL-1 (2026-11-17): close always, so a failed insert
        # can never leave a connection (and its transaction) behind.
        if conn is not None:
            try: await conn.close()
            except Exception: pass
    try:
        # Integration (2026-11-16): telemetry log lives next to the database
        # file (see app/api/watchdog.py), never hardcoded to /root/server-doctor.
        log_file = os.path.join(os.path.dirname(os.path.abspath(_dbmod.DB_PATH)), "telemetry.log")
        now = datetime.datetime.now().strftime("%b %d %H:%M:%S")
        clean_msg = f"{now} | [{status}] | @{hostname} | SYSTEM | {message.replace(chr(10), ' ➜ ')}\n"

        lines = []
        if os.path.exists(log_file):
            with open(log_file, "r") as f: lines = list(collections.deque(f, maxlen=199))
        lines.append(clean_msg)
        with open(log_file, "w") as f: f.writelines(lines)
    except: pass

def _integration_config(channel):
    """Read one stored integration config as a flat dict.

    Audit fix NB-AUDIT-1 (HIGH, 2026-11-16): Settings saves the
    email, WhatsApp and webhook rows NESTED — the fields live inside
    a JSON-encoded ``webhook_url`` string (see saveIntegration in
    Settings.tsx) — while Telegram is saved flat. The three senders
    below used to read the fields flat (``conf.get('smtp_host')``),
    so a saved email/WhatsApp config looked present but every field
    came back None: email called SMTP(None) and WhatsApp posted to
    .../Accounts/None/Messages.json, so NO real email or WhatsApp
    alert could ever deliver even though the test button (which sends
    flat values straight from the form) passed. This helper unwraps
    the nesting, so the senders see exactly what the operator saved.
    Returns {} when nothing is stored. Never returns a secret to a
    caller that logs or displays it — the senders below use the
    values only to call the provider."""
    try:
        conn = get_db()
        row = conn.execute(
            "SELECT config FROM system_settings WHERE channel=?",
            (channel,)).fetchone()
        conn.close()
        if not row:
            return {}
        conf = json.loads(row[0])
        if not isinstance(conf, dict):
            return {}
        # Security Round (2026-11-18): secrets are encrypted at rest;
        # decrypt in memory here, at the point of use only.
        conf = decrypt_config_dict(conf)
        if isinstance(conf.get("webhook_url"), str):
            try:
                inner = json.loads(conf["webhook_url"])
                if isinstance(inner, dict):
                    merged = dict(inner)
                    # The outer row carries the authoritative active flag.
                    merged.setdefault("is_active", conf.get("is_active"))
                    return merged
            except Exception:
                pass
        return conf
    except Exception:
        return {}


def send_direct_telegram(hostname, metric, status_header, action_text, message):
    """Send one Telegram alert. Returns (ok, detail): the provider
    response on success, a plain-language error on failure. Phase 4:
    failures used to be swallowed (except: pass) so a dead Telegram
    channel looked identical to a working one; the caller now logs
    the outcome in the delivery log."""
    try:
        conn = get_db()
        cur = conn.execute("SELECT config FROM system_settings WHERE channel='telegram' AND config LIKE '%\"is_active\": true%'")
        row = cur.fetchone()
        conn.close()
        if not row:
            return False, "Telegram channel is not configured or not active."
        tg_conf = _integration_config("telegram")
        if not tg_conf.get("bot_token") or not tg_conf.get("chat_id"):
            return False, "Telegram channel is incomplete. Enter the bot token and chat ID in Settings."
        text = f"{status_header}\n\n*Node:* `{hostname}`\n*Metric:* `{metric}`\n*Action:* {action_text}\n\n📝 *Details:* {message}"
        res = requests.post(f"https://api.telegram.org/bot{tg_conf.get('bot_token')}/sendMessage", json={"chat_id": tg_conf.get("chat_id"), "text": text, "parse_mode": "Markdown"}, timeout=5)
        if res.status_code == 200:
            return True, "Telegram accepted the message (HTTP 200)."
        return False, "Telegram returned HTTP %d." % res.status_code
    except Exception:
        return False, "Could not reach Telegram. Check the network connection."

def send_direct_email(hostname, metric, status_header, action_text, message):
    """Send one email alert. Returns (ok, detail). See
    send_direct_telegram for why the outcome is returned now."""
    try:
        conn = get_db()
        cur = conn.execute("SELECT config FROM system_settings WHERE channel='email' AND config LIKE '%\"is_active\": true%'")
        row = cur.fetchone()
        conn.close()
        if not row:
            return False, "Email channel is not configured or not active."
        conf = _integration_config("email")
        if not conf.get("smtp_host") or not conf.get("username") or not conf.get("password") or not conf.get("to_email"):
            return False, "Email channel is incomplete. Enter the SMTP host, username, password and recipient address in Settings."
        clean_header = status_header.replace("*", "")
        subject = f"Server Doctor Alert: {clean_header} on {hostname}"
        parts = message.split('| 🕵️')
        clean_body = parts[0].strip()
        deep_logs = parts[1].strip() if len(parts) > 1 else ""
        body = f"STATUS: {clean_header}\nNODE: {hostname}\nMETRIC: {metric}\nACTION: {action_text}\n\nSUMMARY:\n{clean_body}"

        msg = MIMEMultipart()
        msg['Subject'] = subject
        msg['From'] = f"Server Doctor <{conf.get('from_email', conf.get('username'))}>"
        msg['To'] = conf.get('to_email')
        msg.attach(MIMEText(body))

        if deep_logs:
            clean_deep_logs = deep_logs.replace('```', '').replace('*', '')
            attachment = MIMEApplication(clean_deep_logs.encode('utf-8'))
            filename = f"crash_logs_{hostname}_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
            attachment.add_header('Content-Disposition', 'attachment', filename=filename)
            msg.attach(attachment)

        smtp_host = conf.get('smtp_host')
        smtp_port = int(conf.get('smtp_port') or 587)
        # Gmail (and most providers) use port 465 for implicit TLS and
        # port 587 for STARTTLS. Calling STARTTLS on 465 always fails,
        # so 465 takes the SSL path. Audit fix NB-AUDIT-3.
        if smtp_port == 465:
            server = smtplib.SMTP_SSL(smtp_host, smtp_port)
        else:
            server = smtplib.SMTP(smtp_host, smtp_port)
            server.starttls()
        server.login(conf.get('username'), conf.get('password'))
        server.send_message(msg)
        server.quit()
        return True, "Email sent to %s." % (conf.get('to_email') or "")
    except Exception:
        return False, "Could not send the email. Check the SMTP host, port and credentials."

def send_direct_whatsapp(hostname, metric, status_header, action_text, message):
    """Send one WhatsApp alert via Twilio. Returns (ok, detail). See
    send_direct_telegram for why the outcome is returned now."""
    try:
        conn = get_db()
        cur = conn.execute("SELECT config FROM system_settings WHERE channel='whatsapp' AND config LIKE '%\"is_active\": true%'")
        row = cur.fetchone()
        conn.close()
        if not row:
            return False, "WhatsApp channel is not configured or not active."
        conf = _integration_config("whatsapp")
        sid, auth, from_no, to_no = conf.get('twilio_sid'), conf.get('twilio_auth'), conf.get('from_number'), conf.get('to_number')
        if not sid or not auth or not from_no or not to_no:
            return False, "WhatsApp channel is incomplete. Enter the Twilio SID, auth token and both numbers in Settings."
        url = f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json"
        text = f"{status_header}\n\n*Node:* {hostname}\n*Metric:* {metric}\n*Action:* {action_text}\n\n*Details:* {message}"
        res = requests.post(url, data={"From": f"whatsapp:{from_no}", "To": f"whatsapp:{to_no}", "Body": text}, auth=(sid, auth), timeout=5)
        if res.status_code in (200, 201):
            return True, "WhatsApp accepted the message (HTTP %d)." % res.status_code
        return False, "WhatsApp returned HTTP %d." % res.status_code
    except Exception:
        return False, "Could not reach Twilio. Check the network connection."

def _webhook_config():
    """Read the stored webhook channel config.

    Storage shape follows the existing email/WhatsApp pattern: the
    fields live inside the JSON-encoded ``webhook_url`` string of the
    ``webhook`` row in system_settings. Returns (url, secret,
    is_active). The secret is returned only to this sender and the
    webhook test path — never to a client or a log line."""
    try:
        conn = get_db()
        row = conn.execute(
            "SELECT config FROM system_settings WHERE channel='webhook'"
        ).fetchone()
        conn.close()
        if not row:
            return "", "", False
        conf = json.loads(row[0])
        # Security Round (2026-11-18): the webhook secret is encrypted
        # at rest; decrypt in memory here, at the point of use only.
        conf = decrypt_config_dict(conf)
        if isinstance(conf.get("webhook_url"), str):
            try:
                inner = json.loads(conf["webhook_url"])
                if isinstance(inner, dict):
                    conf = inner
            except Exception:
                pass
        return (str(conf.get("url") or ""), str(conf.get("secret") or ""),
                bool(conf.get("is_active")))
    except Exception:
        return "", "", False


def send_direct_webhook(hostname, metric, status_header, action_text,
                        message, node_id=""):
    """Send one webhook alert. Returns (ok, detail). The payload is
    the single shape from app/core/alerts.py (fire and resolve are
    distinct events), HMAC-signed when a secret is configured. A bad
    URL is a clear error, never a silent drop."""
    from app.core import alerts as _alerts
    url, secret, is_active = _webhook_config()
    if not is_active:
        return False, "Webhook channel is not configured or not active."
    ok, error = _alerts.validate_webhook_url(url)
    if not ok:
        return False, error
    payload = _alerts.build_webhook_payload(
        _alerts.event_from_header(status_header), hostname, metric,
        _alerts.severity_from_header(status_header), message,
        node_id=node_id, status_header=status_header,
        action_text=action_text)
    return _alerts.send_webhook(url, secret, payload)


def _channel_target(channel):
    """Human-readable delivery target for the delivery log (chat id,
    email address, phone number, webhook host). Never a secret: the
    webhook target is the host name only, never the full URL (a URL
    could carry a token in its query string)."""
    try:
        if channel == "WEBHOOK":
            url, _secret, _active = _webhook_config()
            from urllib.parse import urlparse
            return urlparse(url).netloc if url else ""
        # Audit fix NB-AUDIT-1: read through _integration_config so the
        # nested email/WhatsApp storage shape is unwrapped here too.
        conf = _integration_config(channel.lower())
        if not conf:
            return ""
        if channel == "TELEGRAM":
            return str(conf.get("chat_id") or "")
        if channel == "EMAIL":
            return str(conf.get("to_email") or "")
        if channel == "WHATSAPP":
            return str(conf.get("to_number") or "")
        return ""
    except Exception:
        return ""


def _send_by_channel(channel, hostname, metric, status_header, action_text,
                     message, node_id=""):
    """Dispatch one alert to a channel. Returns (ok, detail).

    Audit fix NB-AUDIT-2: an unknown channel used to fall through to
    Telegram silently, so a misconfigured rule could send alerts to a
    channel the operator never chose — and the delivery log recorded
    TELEGRAM as if that were the intent. An unknown channel now fails
    honestly instead of sending anywhere."""
    if channel == "EMAIL":
        return send_direct_email(hostname, metric, status_header,
                                 action_text, message)
    if channel == "WHATSAPP":
        return send_direct_whatsapp(hostname, metric, status_header,
                                    action_text, message)
    if channel == "WEBHOOK":
        return send_direct_webhook(hostname, metric, status_header,
                                   action_text, message, node_id=node_id)
    if channel == "TELEGRAM":
        return send_direct_telegram(hostname, metric, status_header,
                                    action_text, message)
    return False, "Unknown notification channel '%s'. No alert was sent." % (channel,)


def get_fallback_config():
    """Read the admin fallback-chain config from system_settings
    (row 'alert_fallback'). An invalid stored config falls back to
    the defaults with a printed warning — a bad saved value must
    never break alerting. Returns {"enabled": bool, "chains": {...}}."""
    from app.core import alerts as _alerts
    try:
        conn = get_db()
        row = conn.execute(
            "SELECT config FROM system_settings WHERE channel='alert_fallback'"
        ).fetchone()
        conn.close()
        if not row:
            return {"enabled": True,
                    "chains": dict(_alerts.DEFAULT_FALLBACK_CHAINS)}
        cfg = json.loads(row[0])
        if not isinstance(cfg, dict):
            raise ValueError("fallback config is not a mapping")
        chains = cfg.get("chains", _alerts.DEFAULT_FALLBACK_CHAINS)
        ok, error = _alerts.validate_fallback_chains(chains)
        if not ok:
            print(f"[alert-fallback] stored config invalid ({error}); using defaults")
            return {"enabled": True,
                    "chains": dict(_alerts.DEFAULT_FALLBACK_CHAINS)}
        return {"enabled": bool(cfg.get("enabled", True)),
                "chains": _alerts.normalise_fallback_chains(chains)}
    except Exception as e:
        print(f"[alert-fallback] config read failed: {e}; using defaults")
        return {"enabled": True,
                "chains": dict(_alerts.DEFAULT_FALLBACK_CHAINS)}


def get_escalation_config():
    """Read the admin escalation config from system_settings (row
    'alert_escalation'). An invalid stored config falls back to the
    defaults with a printed warning. Returns the normalised config
    dict (enabled, first_delay_minutes, repeat_minutes,
    max_repeats)."""
    from app.core import alerts as _alerts
    try:
        conn = get_db()
        row = conn.execute(
            "SELECT config FROM system_settings WHERE channel='alert_escalation'"
        ).fetchone()
        conn.close()
        if not row:
            return dict(_alerts.DEFAULT_ESCALATION_CONFIG)
        cfg = json.loads(row[0])
        if not isinstance(cfg, dict):
            raise ValueError("escalation config is not a mapping")
        ok, error = _alerts.validate_escalation_config(cfg)
        if not ok:
            print(f"[escalation] stored config invalid ({error}); using defaults")
            return dict(_alerts.DEFAULT_ESCALATION_CONFIG)
        return _alerts.normalise_escalation_config(cfg)
    except Exception as e:
        print(f"[escalation] config read failed: {e}; using defaults")
        return dict(_alerts.DEFAULT_ESCALATION_CONFIG)


def _log_delivery_record(channel, target, hostname, metric, status_header,
                         action_text, message, status, provider_response="",
                         error="", attempt=1, next_retry_at=None,
                         suppressed_reason="", alert_key=None):
    """Queue one delivery-log row for the background writer thread.

    Phase 4 fix (NB-P4-1): the first version wrote the row here with a
    synchronous sqlite3 call on the async event-loop thread. The first
    heartbeat after a long silence stalled ~20 seconds on a database
    lock and the row was lost (the rule block's ``except: pass``
    swallowed the timeout). Delivery logging must never block alerting
    or the heartbeat: this function only enqueues (never blocks, never
    raises) and a dedicated single-writer thread below performs the
    actual write with its own connection.
    """
    try:
        from app.core import alerts as _alerts
        _DELIVERY_LOG_QUEUE.put({
            "channel": channel, "target": target, "hostname": hostname,
            "metric": metric,
            "severity": _alerts.severity_from_header(status_header),
            "status": status, "provider_response": provider_response,
            "error": error, "attempt": attempt,
            "next_retry_at": next_retry_at, "alert_key": alert_key,
            "status_header": status_header, "action_text": action_text,
            "message": message, "suppressed_reason": suppressed_reason,
        }, block=False)
    except Exception as e:
        print(f"[delivery-log] enqueue failed: {e}")
    return None


# Single-writer thread for the delivery log: one thread, one
# connection, short transactions. Serialising all delivery-log writes
# through this queue removes lock contention between the heartbeat
# path, the aggregator thread and the retry worker, and keeps every
# sqlite call off the async event-loop thread.
import queue as _queue_mod
_DELIVERY_LOG_QUEUE = _queue_mod.Queue()


def _delivery_log_writer():
    while True:
        item = _DELIVERY_LOG_QUEUE.get()
        try:
            from app.core import alerts as _alerts
            conn = _alerts.delivery_conn()
            try:
                _alerts.log_delivery(conn, **item)
            finally:
                conn.close()
        except Exception as e:
            print(f"[delivery-log] write failed: {e}")


threading.Thread(target=_delivery_log_writer, daemon=True).start()


def log_suppressed_delivery(hostname, metric, status_header, action_text,
                            message, channel, reason, node_id=""):
    """Record a flap-suppressed alert in the delivery log (Phase 4).
    The alert was deliberately not sent; the log row is the proof
    that it existed and why it was held back."""
    _log_delivery_record(
        channel, _channel_target(channel), hostname, metric, status_header,
        action_text, message, status="suppressed", attempt=0,
        suppressed_reason=reason,
        alert_key="%s|%s|%s" % (node_id or hostname, metric, status_header))


def queue_alert(hostname, metric, status_header, action_text, message,
                channel, node_id="", case_id=None, notification_id=None,
                generation=None, severity=None, event_type="alert"):
    """Durable enqueue (SD-002): SQLite row committed before returning
    'queued'. Returns queued|muted|error -- outbox dispatchers must
    only complete their event on queued/muted (SD-024).
    SD-025: a caller-supplied generation/severity/event_type is the
    ORIGINAL event identity and is preserved exactly; it is never
    relabelled with the case's latest generation. Only legacy callers
    that supply a case_id without a generation get the current token.
    SD-028: no migration here; schema is created at startup."""
    safe_channel = str(channel).upper().strip() if channel else "TELEGRAM"
    event_type = str(event_type or "alert").lower()
    try:
        muted = bool(node_id and maintenance_active(node_id))
    except Exception as e:
        print(f"[notification-queue] maintenance check unavailable: {e!r}")
        return "error"
    if muted:
        _log_delivery_record(
            safe_channel, _channel_target(safe_channel), hostname, metric,
            status_header, action_text, message, status="muted", attempt=0,
            suppressed_reason="Active maintenance window for node %s." % node_id,
            alert_key="%s|%s|%s" % (node_id, metric, status_header))
        return "muted"
    try:
        from contextlib import closing
        from app.core.db import get_safe_conn
        from app.core import notification_queue as _nq, sd_next as _sdn
        with closing(get_safe_conn()) as conn:
            if case_id and generation is None and severity is None:
                generation = _sdn.dispatch_token(conn, case_id)
                row = conn.execute(
                    "SELECT severity FROM sd_cases WHERE id=?", (case_id,)).fetchone()
                severity = row[0] if row else None
            with conn:
                conn.execute("BEGIN IMMEDIATE")
                _nq.enqueue(conn, channel=safe_channel, hostname=hostname,
                            metric=metric, header=status_header,
                            action=action_text, message=message,
                            node_id=node_id or "", case_id=case_id,
                            generation=generation, severity=severity,
                            notification_id=notification_id,
                            event_type=event_type)
        return "queued"
    except Exception as e:
        print(f"[notification-queue] enqueue failed: {e!r}")
        return "error"


def _notification_still_valid(row):
    """SD-025 tri-state recheck immediately before send, based on the
    explicit event_type (never header word search):
      ('valid', '')       -> send
      ('obsolete', why)   -> cancel (acked/resolved/muted/changed)
      ('unavailable', why)-> retain and retry; never fail open.
    Recovery events always send."""
    if str(row.get("event_type") or "alert").lower() == "recovery":
        return "valid", ""
    try:
        if row.get("node_id") and maintenance_active(row["node_id"]):
            return "obsolete", "maintenance"
    except Exception as e:
        return "unavailable", "maintenance check unavailable: %r" % (e,)
    if row.get("case_id"):
        try:
            from contextlib import closing
            from app.core.db import get_safe_conn
            from app.core import sd_next as _sdn
            with closing(get_safe_conn()) as conn:
                if not _sdn.may_escalate(conn, row["case_id"], row.get("generation")):
                    return "obsolete", "acknowledged/resolved/muted/changed"
        except Exception as e:
            return "unavailable", "case validation unavailable: %r" % (e,)
    return "valid", ""


def _deliver_grouped_alert(metric, status_header, action_text, target_channel, alerts):
    """Send one (possibly fleet-grouped) claimed batch. Returns (ok, detail).
    Durable queue owns retry/dead-letter; escalation registration keeps
    EVERY case_id/generation (SD-003), not only the last alert."""
    from app.core import alerts as _alerts
    unique_nodes = list(set([a["hostname"] for a in alerts]))
    count = len(unique_nodes)
    target = _channel_target(target_channel)
    if count == 1:
        a = alerts[-1]
        hostname, message, node_id = a["hostname"], a["message"], a.get("node_id", "")
        header = status_header
    else:
        display_hosts = ", ".join(unique_nodes[:5]) + (f" (+{count - 5} more)" if count > 5 else "")
        hostname = f"FLEET ({count} Nodes)"
        node_id = ""
        clean_header = str(status_header).replace("*", "")
        header = f"🚨 *FLEET INCIDENT: {clean_header}*" if "CRITICAL" in status_header else f"🌐 *FLEET UPDATE: {clean_header}*"
        sample_snap = alerts[-1]['message'].split(' | 🕵️')[0]
        message = f"Aggregated alert for {count} nodes: `{display_hosts}`\n\n_Sample Detail:_\n{sample_snap}"
    ids = ",".join(str(a["id"]) for a in alerts if a.get("id")) or \
        "%s|%s|%s" % (node_id or hostname, metric, header)
    ok, detail = _send_by_channel(target_channel, hostname, metric, header,
                                  action_text, message, node_id=node_id)
    # Durable-queue rows retry via sd_notifications; logging them as
    # pending_retry would make the legacy retry worker double-send.
    # Legacy direct calls (no notification id) keep the old retry path.
    _durable = any(a.get("id") for a in alerts)
    _log_delivery_record(target_channel, target, hostname, metric, header,
                         action_text, message,
                         status="sent" if ok else ("failed" if _durable else "pending_retry"),
                         provider_response=detail if ok else "",
                         error="" if ok else detail, attempt=alerts[-1].get("attempts", 1),
                         next_retry_at=None if (ok or _durable) else (
                             datetime.datetime.now() + datetime.timedelta(
                                 seconds=_alerts.next_retry_delay_seconds(1))).isoformat(),
                         alert_key="notif:%s" % ids)
    try:
        cfg = get_escalation_config()
        if cfg.get("enabled", True):
            now = datetime.datetime.now()
            conn = _alerts.delivery_conn()
            try:
                for a in alerts:
                    esc_key = _alerts.escalation_key(a.get("node_id",""), a["hostname"], metric)
                    # SD-025: explicit event type, never header words.
                    if str(a.get("event_type") or "alert").lower() == "recovery":
                        _alerts.resolve_incident(conn, esc_key, now=now)
                    else:
                        _alerts.register_incident(
                            conn, esc_key, a["hostname"], a.get("node_id",""), metric,
                            a.get("severity") or "warning",
                            target_channel, header, action_text, a["message"],
                            cfg, now=now, sd_case_id=a.get("case_id"),
                            sd_generation=a.get("generation"))
            finally:
                conn.close()
    except Exception as e:
        print(f"[escalation] register failed: {e}")
    return ok, detail


def _aggregator_once():
    """Claim due durable notifications, recheck, group, send, mark."""
    from contextlib import closing
    from app.core.db import get_safe_conn
    from app.core import notification_queue as _nq
    owner = _OUTBOX_OWNER + "-agg"
    with closing(get_safe_conn()) as conn:
        claimed = _nq.claim_due(conn, owner=owner, lease=300, limit=50)
    valid = []
    for row in claimed:
        status, reason = _notification_still_valid(row)
        if status == "valid":
            valid.append(row)
        elif status == "unavailable":
            # SD-025: retain + retry, never send unverified.
            with closing(get_safe_conn()) as conn:
                _nq.mark_retry_unavailable(conn, row["id"], owner=owner,
                                           error=reason)
        else:
            with closing(get_safe_conn()) as conn:
                _nq.mark_cancelled(conn, row["id"], owner=owner, reason=reason)
            _log_delivery_record(row["channel"], _channel_target(row["channel"]),
                                 row["hostname"], row["metric"], row["header"],
                                 row["action"], row["message"], status="suppressed",
                                 attempt=row.get("attempts", 1),
                                 suppressed_reason="Cancelled before send: " + reason,
                                 alert_key="notif:%s" % row["id"])
    grouped = {}
    for row in valid:
        key = (row["metric"], row["header"], row["action"], row["channel"], row.get("event_type") or "alert")
        grouped.setdefault(key, []).append(row)
    for (metric, header, action, channel, _etype), rows in grouped.items():
        try:
            ok, detail = _deliver_grouped_alert(metric, header, action, channel, rows)
        except Exception as e:
            ok, detail = False, repr(e)
            print(f"[alert-aggregator] delivery failed: {e}")
        with closing(get_safe_conn()) as conn:
            for row in rows:
                if ok:
                    _nq.mark_delivered(conn, row["id"], owner=owner,
                                       provider_response=detail)
                else:
                    _nq.mark_failed(conn, row["id"], owner=owner, error=detail)


def alert_aggregator_worker():
    while True:
        time.sleep(10)
        try:
            _aggregator_once()
        except Exception as e:
            print(f"[alert-aggregator] pass failed: {e}")


threading.Thread(target=alert_aggregator_worker, daemon=True).start()


def _retry_due_deliveries_once():
    """One retry-worker pass: re-attempt every due pending-retry
    delivery (at most 50 per pass), record the outcome, and let
    record_attempt move exhausted rows to the dead-letter queue."""
    try:
        from app.core import alerts as _alerts
        conn = _alerts.delivery_conn()
        try:
            due = _alerts.due_retries(conn)
        finally:
            conn.close()
        chains = get_fallback_config()
        for row in due:
            ok, detail = _send_by_channel(
                row["channel"], row["hostname"], row["metric"],
                row["status_header"], row["action_text"], row["message"],
                node_id="")
            new_status = None
            try:
                conn = _alerts.delivery_conn()
                try:
                    new_status = _alerts.record_attempt(
                        conn, row["id"], ok,
                        provider_response=detail if ok else "",
                        error="" if ok else detail)
                finally:
                    conn.close()
            except Exception as e:
                print(f"[delivery-retry] record failed: {e}")
            # Channel fallback (2026-11-18, blueprint 10.6): this
            # delivery just exhausted its retries on this channel.
            # Try the next untried channel in the chain; if the chain
            # is exhausted the row stays dead-letter with the full
            # chain history. A row that already reached "sent" for
            # the same notification is never retried (checked inside
            # handle_exhausted_delivery).
            if new_status == "dead_letter" and chains.get("enabled", True):
                try:
                    conn = _alerts.delivery_conn()
                    try:
                        outcome, _new_id, _next = _alerts.handle_exhausted_delivery(
                            conn, row["id"], chains.get("chains", {}),
                            target_fn=_channel_target)
                    finally:
                        conn.close()
                    if outcome == "fallback":
                        print(f"[delivery-retry] delivery {row['id']} fell back to {_next}")
                except Exception as e:
                    print(f"[delivery-retry] fallback failed: {e}")
    except Exception as e:
        print(f"[delivery-retry] pass failed: {e}")


def delivery_retry_worker():
    """Background retry worker: one pass per minute. Bounded work
    (see _retry_due_deliveries_once) and master-side only — zero
    load on monitored nodes."""
    while True:
        time.sleep(60)
        _retry_due_deliveries_once()

threading.Thread(target=delivery_retry_worker, daemon=True).start()


def _escalation_worker_once():
    """One escalation pass: re-notify every due open incident (at
    most 50 per pass) through the normal send path, labelled
    ESCALATED. The re-notify gets the same retry + fallback + DLQ
    treatment as a first send. Ack stops repeats immediately (the
    row is re-read right before sending); a resolved incident never
    re-notifies; an incident inside an active maintenance window is
    left due and checked again next pass. The repeat clock advances
    even when the channel send fails — the retry worker owns
    redelivery from there, so a failing channel cannot make the
    worker re-page every minute."""
    try:
        from app.core import alerts as _alerts
        cfg = get_escalation_config()
        if not cfg.get("enabled", True):
            return
        if int(cfg.get("max_repeats", 5)) <= 0:
            return
        conn = _alerts.delivery_conn()
        try:
            due = _alerts.due_escalations(conn, cfg)
        finally:
            conn.close()
        for esc in due:
            conn = _alerts.delivery_conn()
            try:
                fresh = _alerts.get_escalation(conn, esc["id"])
            finally:
                conn.close()
            if not fresh or fresh["status"] != "open":
                continue
            if fresh.get("sd_case_id"):
                # ACK / resolve / mute / severity change invalidates the
                # generation this reminder was scheduled under.
                from app.core import sd_next as _sdn
                conn = _alerts.delivery_conn()
                try:
                    _allowed = _sdn.may_escalate(
                        conn, fresh["sd_case_id"], fresh.get("sd_generation"))
                finally:
                    conn.close()
                if not _allowed:
                    conn = _alerts.delivery_conn()
                    try:
                        _alerts.resolve_incident(conn, fresh["esc_key"])
                    finally:
                        conn.close()
                    continue
            if fresh.get("node_id") and maintenance_active(fresh["node_id"]):
                continue
            repeat_no = int(fresh["escalation_count"] or 0) + 1
            max_repeats = int(cfg.get("max_repeats", 5))
            header = "ESCALATED — still unacknowledged: %s" % (
                fresh["status_header"] or fresh["metric"] or "")
            message = (
                "Escalation %d of %d — this incident is still "
                "unacknowledged. Acknowledge it from the Alerts page "
                "to stop further reminders.\n\n%s"
                % (repeat_no, max_repeats, fresh["message"] or ""))
            ok, detail = _send_by_channel(
                fresh["channel"], fresh["hostname"], fresh["metric"],
                header, fresh["action_text"], message,
                node_id=fresh.get("node_id") or "")
            now = datetime.datetime.now()
            alert_key = "%s|%s|%s" % (
                fresh.get("node_id") or fresh["hostname"],
                fresh["metric"], header)
            if ok:
                _log_delivery_record(
                    fresh["channel"], _channel_target(fresh["channel"]),
                    fresh["hostname"], fresh["metric"], header,
                    fresh["action_text"], message, status="sent",
                    provider_response=detail, attempt=1,
                    alert_key=alert_key)
            else:
                _log_delivery_record(
                    fresh["channel"], _channel_target(fresh["channel"]),
                    fresh["hostname"], fresh["metric"], header,
                    fresh["action_text"], message, status="pending_retry",
                    error=detail, attempt=1,
                    next_retry_at=(now + datetime.timedelta(
                        seconds=_alerts.next_retry_delay_seconds(1))).isoformat(),
                    alert_key=alert_key)
            conn = _alerts.delivery_conn()
            try:
                _alerts.record_escalation_sent(conn, fresh["id"], cfg, now=now)
            finally:
                conn.close()
    except Exception as e:
        print(f"[escalation] pass failed: {e}")


def escalation_worker():
    """Background escalation worker: one pass per minute. Bounded
    work (see _escalation_worker_once) and master-side only — zero
    load on monitored nodes."""
    while True:
        time.sleep(60)
        _escalation_worker_once()

threading.Thread(target=escalation_worker, daemon=True).start()

@router.post("/command_result")
async def receive_command_result(request: Request):
    try:
        data = await request.json()
        conn = await get_async_db()
        try:
            await conn.execute("CREATE TABLE IF NOT EXISTS pending_uninstalls (node_id TEXT PRIMARY KEY, hostname TEXT, requested_at TEXT)")
            _c_action, _c_node, _c_iid = None, None, None
            async with conn.execute("SELECT action, node_id, install_id FROM command_queue WHERE cmd_id=?", (data.get("cmd_id"),)) as _cur:
                _crow = await _cur.fetchone()
                if _crow:
                    _c_action, _c_node, _c_iid = _crow[0], _crow[1], _crow[2]
        except Exception:
            _c_action, _c_node, _c_iid = None, None, None

        # Roadmap Phase 0: one shared agent-auth decision (per-agent
        # secret first, migrated nodes refuse the fleet token).
        # See app/core/agent_auth.py.
        from app.core.agent_auth import authenticate_agent_async as _auth_cr
        _req_node = data.get("node_id") or _c_node or ""
        _auth_ok, _auth_method, _auth_reason = await _auth_cr(
            conn, _req_node, data.get("agent_secret", ""),
            data.get("agent_token", ""))
        if not _auth_ok:
            await conn.close()
            return {"status": "error", "reason": _auth_reason or "invalid_agent_token"}

        _res_str = str(data.get("result", "") or "")
        _cmd_st = "FAILED" if _res_str.startswith(("FAILED:", "DENIED:", "ERROR:")) else "COMPLETED"
        await conn.execute("UPDATE command_queue SET status=?, result=? WHERE cmd_id=?", (_cmd_st, _res_str, data.get("cmd_id")))
        if _c_action == "rotate_secret":
            # Roadmap Phase 0: the rotate_secret payload carries the
            # new per-agent secret in clear. Wipe it at terminal state
            # (same bound as the SSL PFX-password wipe) and activate
            # the migration once the agent confirms it stored the
            # secret — from then on the fleet token is refused for
            # this node.
            try:
                await conn.execute(
                    "UPDATE command_queue SET payload='{}' WHERE cmd_id=?",
                    (data.get("cmd_id"),))
                if _c_node and _res_str.startswith("OK"):
                    await conn.execute(
                        "UPDATE agent_credentials SET migration_state='active' "
                        "WHERE node_id=? AND migration_state='pending'",
                        (_c_node,))
            except Exception:
                pass
        
        if _c_action == "uninstall" and _c_node:
            # Ensure deleted node cannot remain as a ghost in RAM or node_state
            REALTIME_NODES.pop(_c_node, None)
            _DIRTY_NODES.discard(_c_node)
            try:
                await conn.execute("DELETE FROM node_state WHERE node_id=?", (_c_node,))
            except Exception:
                pass
            if _c_iid:
                # Unified lifecycle: revoke THIS install only (idempotent UPDATE).
                await conn.execute("CREATE TABLE IF NOT EXISTS installs (install_id TEXT PRIMARY KEY, node_id TEXT, status TEXT, created_at TEXT)")
                await conn.execute("UPDATE installs SET status='revoked' WHERE install_id=?", (_c_iid,))
            else:
                # Legacy path (command without install_id): keep old pending/ban behavior.
                await conn.execute("DELETE FROM pending_uninstalls WHERE node_id=?", (_c_node,))
                await conn.execute("CREATE TABLE IF NOT EXISTS banned_agents (node_id TEXT, token TEXT, PRIMARY KEY(node_id, token))")
                await conn.execute("INSERT OR REPLACE INTO banned_agents (node_id, token) VALUES (?, ?)", (_c_node, data.get("agent_token")))

        await conn.commit()
        await conn.close()
        # SSL Manager hook: map ssl_* agent results onto ssl_installs, wipe
        # the PFX password payload at terminal state, run the verification
        # loop for installs. Never breaks command_result delivery.
        if _c_action and str(_c_action).startswith("ssl_"):
            try:
                from app.api.ssl import handle_ssl_command_result as _ssl_hook
                await _ssl_hook(data.get("cmd_id"), _c_action, _c_node, _res_str, _cmd_st)
            except Exception:
                pass
        # Phase 7 hook: patch installs advance the staged rollout
        # (success) or stop it with a Phase 4 incident (failure);
        # runbook runs store their per-node output. Never breaks
        # command_result delivery.
        if _c_action in ("patch_install", "runbook_run"):
            try:
                from app.core import phase7 as _p7
                _ok = (_cmd_st == "COMPLETED")
                _hb_host = _c_node
                try:
                    _rt = REALTIME_NODES.get(_c_node) or {}
                    _hb_host = _rt.get("hostname") or _c_node
                except Exception:
                    pass
                if _c_action == "patch_install":
                    _p7res = await asyncio.to_thread(
                        _p7.handle_patch_install_result_sync,
                        data.get("cmd_id"), _c_node, _res_str, _ok)
                    if _p7res.get("handled") and not _ok:
                        queue_alert(_hb_host, "Patch install",
                                    "🔴 *PATCH INSTALL FAILED*",
                                    "Install failed",
                                    "Patch install failed on %s: %s"
                                    % (_hb_host, _res_str[:500]),
                                    "TELEGRAM", node_id=_c_node)
                        asyncio.create_task(async_log_lifecycle_event(
                            _c_node, _hb_host, "PATCH_FAILED",
                            "Patch install failed: %s" % _res_str[:500],
                            status="CRITICAL"))
                else:
                    _run = await asyncio.to_thread(
                        _p7.handle_runbook_result_sync,
                        data.get("cmd_id"), _res_str, _ok)
                    if _run and not _ok:
                        queue_alert(_hb_host, "Runbook script",
                                    "🔴 *SCRIPT RUN FAILED*",
                                    "Run failed",
                                    "Script run failed on %s (script #%s "
                                    "v%s): %s" % (_hb_host,
                                                 _run.get("script_id"),
                                                 _run.get("version"),
                                                 _res_str[:500]),
                                    "TELEGRAM", node_id=_c_node)
            except Exception:
                pass
        return {"status": "success"}
    except: return {"status": "error"}



# --- Services producer (GPT next package) ---
import uuid as _uuid
_OUTBOX_OWNER = "outbox-" + _uuid.uuid4().hex[:12]
_OUTBOX_LEASE = 300
_SVC_STATE = {
    "running": "healthy", "up": "healthy", "active": "healthy",
    "failed": "critical", "error": "critical",
    "stopped": "warning", "inactive": "warning", "dead": "warning",
    "down": "warning",
}

def _dispatch_service_events():
    """Bridge sd_service_events to the alert queue. Atomic claim first;
    accepted only after durable queue handoff."""
    try:
        from app.core.db import get_safe_conn
        conn = get_safe_conn()
        try:
            rows = conn.execute(
                "SELECT event_id,case_id,node,target,action,generation FROM sd_service_events "
                "WHERE accepted IS NULL ORDER BY event_id LIMIT 50").fetchall()
            claimed = []
            now = int(time.time())
            for row in rows:
                # Atomic claim + lease; accepted is stamped only after
                # queue handoff, so a crash mid-dispatch is recovered
                # after the lease instead of losing the event.
                cur = conn.execute(
                    "UPDATE sd_service_events SET claimed_at=?, claim_owner=? "
                    "WHERE event_id=? AND accepted IS NULL AND "
                    "(claimed_at IS NULL OR claimed_at < ?)",
                    (now, _OUTBOX_OWNER, row[0], now - _OUTBOX_LEASE))
                if cur.rowcount == 1:
                    claimed.append(row)
            conn.commit()
            meta = {}
            for _eid, _cid, _node, _target, _action, _gen in claimed:
                r = conn.execute(
                    "SELECT host FROM sd_cases WHERE id=?", (_cid,)).fetchone()
                meta[_eid] = r[0] if r else _node
        finally:
            conn.close()
        for event_id, case_id, node_id, target, action, generation in claimed:
            host = meta.get(event_id, node_id)
            if action == "RESOLVED":
                header, act = "✅ *SERVICE RECOVERED*", "Resolved"
            elif action == "CRITICAL":
                header, act = "🔴 *SERVICE FAILED*", "Service down"
            else:
                header, act = "🟡 *SERVICE STOPPED*", "Service down"
            _qa = queue_alert(host, target, header, act,
                        f"{target} · {action.lower()}", "TELEGRAM",
                        node_id=node_id, case_id=case_id,
                        notification_id="svc-%s" % event_id,
                        generation=generation,
                        severity=(action.lower() if action in
                                  ("WARNING", "CRITICAL") else None),
                        event_type="recovery" if action == "RESOLVED" else "alert")
            if _qa == "error":
                continue  # durable enqueue failed; lease recovery retries
            try:
                from app.core.db import get_safe_conn as _gsc2
                _c2 = _gsc2()
                try:
                    _c2.execute(
                        "UPDATE sd_service_events SET accepted=? "
                        "WHERE event_id=? AND accepted IS NULL AND claim_owner=?",
                        (int(time.time()), event_id, _OUTBOX_OWNER))
                    _c2.commit()
                finally:
                    _c2.close()
            except Exception:
                pass
    except Exception as e:
        print(f"[services] event dispatch failed: {e!r}")

def _service_events_worker():
    while True:
        time.sleep(15)
        _dispatch_service_events()

threading.Thread(target=_service_events_worker, daemon=True).start()

def _record_service_observations(node_id, hostname, snapshot):
    """Policy-confirmed service observations -> sd_cases via sd_next.
    Only services with a keep_running policy rule are supervised;
    omitted snapshot entries emit nothing; unknown holds open cases."""
    from contextlib import closing
    from app.core.db import get_safe_conn
    from app.core import sd_next
    muted_node = bool(maintenance_active(node_id))
    with closing(get_safe_conn()) as conn:
        rules = conn.execute(
            "SELECT service_name, sd_rule_id, desired_state, "
            "maintenance_until FROM service_rules WHERE node_id=?",
            (node_id,)).fetchall()
        policies = {r[0]: r for r in rules if r[2] == "keep_running" and r[1]}
        if not policies:
            return
        now = int(time.time())
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "UPDATE sd_service_clock SET revision=revision+1 WHERE id=1")
            revision = conn.execute(
                "SELECT revision FROM sd_service_clock WHERE id=1").fetchone()[0]
            for name, raw_status in list(snapshot.items()):  # SD-028: process all
                rule = policies.get(name)
                if not rule:
                    continue
                state = _SVC_STATE.get(str(raw_status or "").lower(), "unknown")
                # SD-001: rule maintenance = producer mute; node/fleet/tag
                # maintenance = scope mute. Never merge into one flag.
                muted = bool(rule[3] and int(rule[3]) > now)
                sd_next.record_service(conn, sd_next.ServiceObservation(
                    node=str(node_id), host=str(hostname), rule=str(rule[1]),
                    target=str(name), revision=revision, state=state,
                    muted=muted, scope_muted=muted_node))
    _dispatch_service_events()

# --- Resource producer adapters (GPT shell+resources package) ---
_ordered_resources = None

def _resource_coordinator():
    global _ordered_resources
    if _ordered_resources is None:
        from app.core.resource_projection import OrderedResources
        _ordered_resources = OrderedResources()
    return _ordered_resources

def _initial_tracker(item):
    from app.core import alerts as _a
    return _a.new_rule_tracker()

def _clear_pending_timers(tracker):
    # >=30s gap: drop elapsed breach time, keep severity + flap history.
    tracker = dict(tracker)
    tracker["start_time"] = None
    return tracker

def _dispatch_resource_outbox(event_id):
    """SD-024: the ONE shared resource dispatcher, used by both the
    heartbeat path and the recovery worker. Atomically claims the
    outbox row, preserves event/case/generation/node/rule/target/
    action/severity/channel/message exactly as created, uses the
    stable notification_id res-{event_id}, and completes the outbox
    row only on queued/muted (or obsolete-cancel). On error the row
    stays pending with last_error retained for lease recovery.
    Returns queued|muted|error|obsolete|claimed_elsewhere|missing."""
    from app.core.db import get_safe_conn
    from app.core import sd_next as _sdn
    conn = get_safe_conn()
    try:
        now = int(time.time())
        cur = conn.execute(
            "UPDATE sd_rule_outbox SET claimed_at=?, claim_owner=? "
            "WHERE event_id=? AND sent IS NULL AND "
            "(claimed_at IS NULL OR claimed_at < ?)",
            (now, _OUTBOX_OWNER, event_id, now - _OUTBOX_LEASE))
        conn.commit()
        if cur.rowcount != 1:
            exists = conn.execute(
                "SELECT sent FROM sd_rule_outbox WHERE event_id=?",
                (event_id,)).fetchone()
            if exists is None:
                return "missing"
            return "queued" if exists[0] is not None else "claimed_elsewhere"
        row = conn.execute(
            "SELECT event_id,node,rule_id,target,event,status,message,"
            "channel,host,metric,header,action_text,case_id,generation,"
            "severity FROM sd_rule_outbox WHERE event_id=?",
            (event_id,)).fetchone()
        if row is None:
            return "missing"
        (eid, node_id, rule_id, target, event, status, message, channel,
         host, metric, header, action_text, case_id, generation,
         severity) = row
        recovery = event == "RECOVERY_SUCCESS"
        if not recovery and case_id and not _sdn.may_escalate(
                conn, case_id, generation):
            conn.execute(
                "UPDATE sd_rule_outbox SET sent=?, last_error=? "
                "WHERE event_id=? AND sent IS NULL AND claim_owner=?",
                (int(time.time()), "obsolete: acknowledged/resolved/muted/changed",
                 event_id, _OUTBOX_OWNER))
            conn.commit()
            return "obsolete"
    except Exception as e:
        print(f"[resources] outbox dispatch failed: {e!r}")
        return "error"
    finally:
        conn.close()
    if not header:
        header, action_text = {
            "RESOURCE_CRITICAL": ("Hardware critical", "Limit exceeded"),
            "RESOURCE_WARNING": ("Hardware warning", "Limit exceeded"),
            "RECOVERY_SUCCESS": ("System recovered", "Resolved"),
        }.get(event, ("Resource alert", "Limit exceeded"))
    _qa = queue_alert(host or node_id, metric or target, header,
                      action_text or "Limit exceeded", message,
                      channel or "TELEGRAM", node_id=node_id,
                      case_id=case_id,
                      notification_id="res-%s" % event_id,
                      generation=generation, severity=severity,
                      event_type="recovery" if recovery else "alert")
    conn = get_safe_conn()
    try:
        if _qa in ("queued", "muted"):
            conn.execute(
                "UPDATE sd_rule_outbox SET sent=?, last_error=NULL "
                "WHERE event_id=? AND sent IS NULL AND claim_owner=?",
                (int(time.time()), event_id, _OUTBOX_OWNER))
        else:
            # Error retained; row stays pending for lease recovery.
            conn.execute(
                "UPDATE sd_rule_outbox SET last_error=? "
                "WHERE event_id=? AND sent IS NULL AND claim_owner=?",
                ("queue_alert returned %s" % _qa, event_id, _OUTBOX_OWNER))
        conn.commit()
    finally:
        conn.close()
    return _qa


def _dispatch_outbox_row(row):
    # Backwards-compatible shim: recovery rows go through the same
    # shared dispatcher by event_id, never a second implementation.
    return _dispatch_resource_outbox(row[0])


def _outbox_dispatcher_worker():
    # Recover pending notifications after restart/crash. Rows younger
    # than 15s are left to the heartbeat path that created them; the
    # shared dispatcher's claim makes double-dispatch impossible.
    while True:
        time.sleep(15)
        try:
            from app.core.db import get_safe_conn
            conn = get_safe_conn()
            try:
                rows = conn.execute(
                    "SELECT event_id FROM sd_rule_outbox WHERE sent IS NULL "
                    "AND created < ? ORDER BY revision LIMIT 50",
                    (int(time.time()) - 15,)).fetchall()
            finally:
                conn.close()
            for (event_id,) in rows:
                try:
                    _dispatch_resource_outbox(event_id)
                except Exception as e:
                    print(f"[resources] outbox dispatch failed: {e!r}")
        except Exception:
            pass  # table may not exist before startup migration; retry

threading.Thread(target=_outbox_dispatcher_worker, daemon=True).start()

async def _evaluate_resources(node_id, hostname, data):
    from app.core import alerts as _alerts_core
    from app.core.resource_projection import Observation
    snapshot = dict(data)
    top_processes = snapshot.get("top_processes", "")

    def load_resources():
        from app.core.db import get_safe_conn
        conn = get_safe_conn()
        try:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(resource_rules)")}
            if "sd_rule_id" not in cols:
                raise RuntimeError("resource_rules.sd_rule_id missing; run migration")
            rules = conn.execute(
                "SELECT node_id, metric, threshold, channel, duration, "
                "warning_threshold, sd_rule_id FROM resource_rules "
                "WHERE is_active = 1").fetchall()
        finally:
            conn.close()
        observations = []
        for r_node_id, metric_name, crit_limit, channel, duration_mins, warn_limit, rule_id in rules:
            if not (str(r_node_id) == "GLOBAL" or r_node_id == node_id
                    or r_node_id == hostname):
                continue
            upper = str(metric_name).upper()
            if "CPU" in upper:
                value, target = snapshot.get("cpu_usage"), "cpu"
            elif "RAM" in upper:
                value, target = snapshot.get("ram_usage"), "ram"
            elif "DISK" in upper:
                value, target = snapshot.get("disk_usage"), "disk"
            else:
                continue  # unsupported metric stays off this path
            if value is None:
                continue  # missing sample: tracker/incident untouched
            detail = f"{metric_name} is {value}% (warning {float(warn_limit or 0):g}%, critical {float(crit_limit):g}%)"
            if top_processes and target == "cpu":
                detail += f" | DIAGNOSTIC SNAPSHOT:\n{top_processes}"
            observations.append(Observation(
                rule_id=str(rule_id), target=target, value=value,
                warn=float(warn_limit or 0), critical=float(crit_limit),
                duration=int(duration_mins or 0) * 60,
                channel=str(channel or "TELEGRAM"), host=hostname,
                metric=str(metric_name), detail=detail))
        return observations, bool(maintenance_active(node_id))

    outcomes = await _resource_coordinator().submit(
        node_id, hostname, load_resources, _alerts_core.evaluate_rule,
        _initial_tracker, _clear_pending_timers)

    # After commit only: SD-024 one shared dispatcher for every
    # outbox event (same code as the recovery worker). Flap advisories
    # are not outbox events and stay advisory-only.
    for item, action, detail, event_id in outcomes:
        if event_id:
            await asyncio.to_thread(_dispatch_resource_outbox, event_id)
        elif action == "flapping_summary":
            msg = (f"{item.metric} changed state {detail} times in 10 minutes "
                   f"(flapping). Further alerts for this rule are suppressed "
                   f"until the value stabilises.")
            _log_advisory(node_id, hostname, "RESOURCE_FLAPPING", msg, "WARNING")
            queue_alert(hostname, item.metric, "Flapping detected",
                        "Flapping", msg, item.channel, node_id=node_id,
                        event_type="flapping")
        elif action == "suppressed_flapping":
            msg = f"{item.metric} alert suppressed: rule flapped {detail} times in 10 minutes."
            log_suppressed_delivery(hostname, item.metric, "Flapping detected",
                                    "Flapping", msg, item.channel, msg,
                                    node_id=node_id)

def _log_advisory(node_id, hostname, event_type, message, status):
    # Advisory audit row tagged sd_key='advisory' so the unmapped-event
    # detector does not count it as an unwired producer.
    try:
        from app.core.db import get_safe_conn
        conn = get_safe_conn()
        try:
            conn.execute(
                "INSERT INTO incident_logs (timestamp,node_id,hostname,service,"
                "incident_type,message,status,suppressed,sd_key) VALUES "
                "(datetime('now','localtime'),?,?,'SYSTEM',?,?,?,?, 'advisory')",
                (node_id, hostname, event_type, message, status,
                 1 if maintenance_active(node_id) else 0))
            conn.commit()
        finally:
            conn.close()
    except Exception as e:
        print(f"[resources] advisory log failed: {e!r}")

@router.post("/heartbeat")
async def receive_heartbeat(request: Request):
    data = await request.json()
    node_id = data.get("node_id", "Unknown-Node")
    hostname = data.get("hostname", node_id)
    now = datetime.datetime.now()

    forwarded = request.headers.get("x-forwarded-for")
    client_ip = forwarded.split(",")[0].strip() if forwarded else request.client.host

    # Old Dynamic Banned Nodes Logic
    if node_id in BANNED_NODES:
        try:
            conn = await get_async_db()
            try: await conn.execute("ALTER TABLE banned_nodes ADD COLUMN ban_time DATETIME")
            except: pass
            async with conn.execute("SELECT ban_time FROM banned_nodes WHERE node_id = ?", (node_id,)) as cursor:
                row = await cursor.fetchone()
            if row and row[0]:
                ban_time = datetime.datetime.fromisoformat(row[0])
                if (now - ban_time).total_seconds() > 30:
                    BANNED_NODES.discard(node_id)
                    await conn.execute("DELETE FROM banned_nodes WHERE node_id = ?", (node_id,))
                    await conn.commit()
                else:
                    await conn.close()
                    return {"status": "terminate"}
            else: BANNED_NODES.discard(node_id)
            await conn.close()
        except Exception as e:
            BANNED_NODES.discard(node_id)
            return {"status": "terminate"}

    # Unified install lifecycle (single source of truth): each heartbeat upserts its
    # install as active; revoked installs terminate pre-auth. A pending_uninstall
    # install proceeds ONLY while its uninstall command is still PENDING (graceful path).
    _iid2 = data.get("install_id")
    _confirmed_install = False
    try:
        if _iid2:
            _rc2 = await get_async_db()
            await _rc2.execute("CREATE TABLE IF NOT EXISTS installs (install_id TEXT PRIMARY KEY, node_id TEXT, status TEXT, created_at TEXT)")
            # Q3 (Claude): pre-auth = READ-ONLY. Never create active install from unauthenticated input.
            _istatus = None
            async with _rc2.execute(
                "SELECT status, EXISTS(SELECT 1 FROM confirmed_installs WHERE install_id=installs.install_id) "
                "FROM installs WHERE install_id=?", (_iid2,)
            ) as _cur2:
                _irow = await _cur2.fetchone()
                if _irow:
                    _istatus, _confirmed_install = _irow
            _terminate = (_istatus == "revoked")
            if not _terminate and _istatus == "pending_uninstall":
                _up = None
                async with _rc2.execute("SELECT 1 FROM command_queue WHERE install_id=? AND action='uninstall' AND status='PENDING'", (_iid2,)) as _cur3:
                    _up = await _cur3.fetchone()
                _terminate = not _up
            await _rc2.close()
            if _terminate:
                return {"status": "terminate"}
    except Exception as _e:
        import logging as _lg
        _lg.getLogger(__name__).warning("pre-auth installs check failed, failing closed: %r", _e)
        return {"status": "rejected", "reason": "revocation_check_failed"}
    # Pre-auth banned-token check (same chicken-egg fix as above).
    try:
        _bac = await get_async_db()
        await _bac.execute("CREATE TABLE IF NOT EXISTS banned_agents (node_id TEXT, token TEXT, PRIMARY KEY(node_id, token))")
        _banned = None
        async with _bac.execute("SELECT 1 FROM banned_agents WHERE node_id=? AND token=?", (node_id, data.get("agent_token"))) as _bacur:
            _banned = await _bacur.fetchone()
        await _bac.close()
        if _banned:
            return {"status": "terminate"}
    except Exception as _e:
        import logging as _lg2
        _lg2.getLogger(__name__).warning("pre-auth banned_agents check failed, failing closed: %r", _e)
        return {"status": "rejected", "reason": "revocation_check_failed"}
    # Roadmap Phase 0: one shared agent-auth decision (per-agent
    # secret first, migrated nodes refuse the fleet token).
    # See app/core/agent_auth.py. A successful
    # secret-authenticated heartbeat also completes a pending
    # migration: the agent has proven it holds the new secret.
    from app.core.agent_auth import authenticate_agent_async as _auth_hb
    _auth_conn = await get_async_db()
    try:
        _auth_ok, _auth_method, _auth_reason = await _auth_hb(
            _auth_conn, node_id, data.get("agent_secret", ""),
            data.get("agent_token", ""))
    finally:
        try:
            await _auth_conn.close()
        except Exception:
            pass
    if _auth_method == "secret":
        try:
            _mig_conn = await get_async_db()
            await _mig_conn.execute(
                "UPDATE agent_credentials SET migration_state='active' "
                "WHERE node_id=? AND migration_state='pending'", (node_id,))
            await _mig_conn.commit()
            await _mig_conn.close()
        except Exception:
            pass
    if not _auth_ok:
        return {"status": "rejected", "reason": _auth_reason or "invalid_agent_token"}
    if _auth_method == "fleet_token":
        # Legacy node on the shared token: migrate it to its own
        # per-agent secret automatically — no admin action, no UI.
        # An unknown node presenting the shared token is refused:
        # the token is only a migration handshake for nodes this
        # master already knows, never a new-install credential.
        try:
            from app.api.fleet_auth import maybe_auto_migrate_sync as _auto_mig
            _am_state = await asyncio.to_thread(_auto_mig, node_id)
        except Exception as _am_e:
            # Never take a known node offline over a migration
            # hiccup; the next heartbeat retries.
            import logging as _lg3
            _lg3.getLogger(__name__).warning(
                "auto-migration check failed for %s: %r", node_id, _am_e)
            _am_state = "error"
        if _am_state == "unknown":
            return {"status": "rejected",
                    "reason": "fleet_token_new_install_refused"}

    # Q3 (Claude): post-auth registration + immediate pending_uninstall short-circuit.
    # CRITICAL FIX: If this install (or node) is marked 'pending_uninstall', deliver
    # the uninstall command and return IMMEDIATELY BEFORE re-adding to REALTIME_NODES!
    if _iid2:
        try:
            _rc3 = await get_async_db()
            _cur_st = None
            async with _rc3.execute("SELECT status,node_id FROM installs WHERE install_id=?", (_iid2,)) as _c3:
                _r3 = await _c3.fetchone()
                if _r3 and _r3[1] != node_id:
                    await _rc3.close()
                    return {"status": "rejected", "reason": "install_mismatch"}
                if _r3:
                    _cur_st = _r3[0]
            if _cur_st == "pending_uninstall":
                REALTIME_NODES.pop(node_id, None)
                _DIRTY_NODES.discard(node_id)
                await _rc3.execute("DELETE FROM node_state WHERE node_id=?", (node_id,))
                _u_cmds = []
                async with _rc3.execute(
                    "SELECT cmd_id, action, payload FROM command_queue WHERE install_id=? AND action='uninstall' AND status='PENDING'",
                    (_iid2,)
                ) as _ucur:
                    for _ur in await _ucur.fetchall():
                        _u_cmds.append({"cmd_id": _ur[0], "action": _ur[1], "payload": json.loads(_ur[2])})
                for _uc in _u_cmds:
                    await _rc3.execute("UPDATE command_queue SET status='PROCESSING' WHERE cmd_id=?", (_uc["cmd_id"],))
                await _rc3.execute("UPDATE installs SET status='revoked' WHERE install_id=?", (_iid2,))
                await _rc3.commit()
                await _rc3.close()
                if _u_cmds:
                    return {"status": "success", "commands": _u_cmds}
                return {"status": "terminate"}

            await _rc3.execute(
                "INSERT OR IGNORE INTO installs(install_id, node_id, status, created_at) VALUES (?, ?, 'active', ?)",
                (_iid2, node_id, now.isoformat()))
            await _rc3.execute(
                "UPDATE installs SET status='revoked' WHERE node_id=? AND install_id != ? AND status='active'",
                (node_id, _iid2))
            await _rc3.commit()
            await _rc3.close()
        except Exception:
            pass

    # 🗑️ PENDING UNINSTALL
    try:
        _pu_conn = await get_async_db()
        _pu_hit = None
        _pu_cmds = []
        try:
            await _pu_conn.execute("CREATE TABLE IF NOT EXISTS pending_uninstalls (node_id TEXT PRIMARY KEY, hostname TEXT, requested_at TEXT)")
            await _pu_conn.execute("CREATE TABLE IF NOT EXISTS command_queue (cmd_id TEXT PRIMARY KEY, node_id TEXT, action TEXT, payload TEXT, status TEXT, result TEXT, timestamp DATETIME DEFAULT CURRENT_TIMESTAMP, install_id TEXT)")
            async with _pu_conn.execute("SELECT 1 FROM pending_uninstalls WHERE node_id=?", (node_id,)) as _pu_cur:
                _pu_hit = await _pu_cur.fetchone()
            if _iid2 and _pu_hit:
                # Unified lifecycle governs install_id agents; ignore stale node_id-keyed legacy rows.
                _pu_hit = None
            if _pu_hit:
                async with _pu_conn.execute("SELECT cmd_id, action, payload FROM command_queue WHERE node_id=? AND action='uninstall' AND status='PENDING'", (node_id,)) as _pu_cur2:
                    _pu_rows = await _pu_cur2.fetchall()
                    for _r in _pu_rows:
                        _pu_cmds.append({"cmd_id": _r[0], "action": _r[1], "payload": json.loads(_r[2])})
                for _c in _pu_cmds:
                    await _pu_conn.execute("UPDATE command_queue SET status='PROCESSING' WHERE cmd_id=?", (_c["cmd_id"],))
                await _pu_conn.commit()
        finally:
            await _pu_conn.close()
        if _pu_hit:
            if not _pu_cmds:
                return {"status": "terminate"}
            return {"status": "success", "commands": _pu_cmds}
    except Exception:
        pass

    # License node-limit (Phase 3, blueprint section 10.8): only a NEW
    # node that has never heartbeated is refused when the enrolment cap
    # is reached. A node already known keeps heartbeating — an expired
    # or over-limit licence never stops monitoring existing nodes. The
    # cap is the licensed limit while the licence is active or in its
    # 30-day grace period, and the free tier (5 nodes) otherwise.
    if node_id not in REALTIME_NODES:
        try:
            from app.core.license import can_enroll_new_node as _can_enroll
            _allowed, _reason = await asyncio.to_thread(
                _can_enroll, len(REALTIME_NODES))
        except Exception:
            # SD-028: licence enrollment fails closed for NEW nodes;
            # existing nodes never reach this branch.
            _allowed, _reason = False, "Licence check unavailable. New node enrollment is paused; existing nodes keep being monitored."
        if not _allowed:
            return {"status": "license_limit", "reason": _reason}

    is_new_connection = False
    if node_id not in REALTIME_NODES or not REALTIME_NODES[node_id].get("is_online"):
        is_new_connection = True

    data.pop("agent_token", None)
    from app.core.dashboard_guard import validated_payload
    data = validated_payload(data)
    REALTIME_NODES[node_id] = { **data, "id": node_id, "ip_address": client_ip, "last_heartbeat": now.isoformat(), "is_online": True }
    _DIRTY_NODES.add(node_id)
    ensure_flush_worker()  # safety net; worker also starts at app lifespan

    if is_new_connection:
        asyncio.create_task(async_log_lifecycle_event(node_id, hostname, "NODE_ONLINE", "Agent handshake verified. Connection established.", status="SUCCESS"))

    time_str = now.strftime('%H:%M:%S')
    LIVE_GRAPHS_CACHE[node_id].append({
        "time": time_str,
        "cpu": data.get("cpu_usage", 0),
        "ram": data.get("ram_usage", 0),
        "disk": data.get("disk_usage", 0)
    })

    asyncio.create_task(asyncio.to_thread(save_metric, node_id, hostname, data.get("cpu_usage", 0), data.get("ram_usage", 0), data.get("disk_usage", 0)))

    # Resource producer (GPT shell+resources package): ordered coordinator,
    # persistent tracker/revision, projection audit + outbox in one
    # transaction. Notifications dispatch only after commit. Missing
    # metric (None) skips its rule; valid 0 is accepted.
    try:
        await _evaluate_resources(node_id, hostname, data)
    except Exception as _res_e:
        print(f"[resources] evaluation failed for {node_id}: {_res_e!r}")

    pending_cmds = []
    try:
        conn = await get_async_db()
        if _iid2 and not _confirmed_install and _auth_method == "secret":
            await conn.execute(
                "INSERT OR IGNORE INTO confirmed_installs (install_id,node_id,first_seen) "
                "SELECT i.install_id,i.node_id,? FROM installs i "
                "JOIN install_ids d ON d.install_id=i.install_id "
                "JOIN enrollment_codes e ON e.code=d.token_used AND e.used_by_node_id=i.node_id "
                "WHERE i.install_id=? AND i.node_id=? AND i.status='active'",
                (now.isoformat(), _iid2, node_id))
            await conn.commit()
        await conn.execute("CREATE TABLE IF NOT EXISTS command_queue (cmd_id TEXT PRIMARY KEY, node_id TEXT, action TEXT, payload TEXT, status TEXT, result TEXT, timestamp DATETIME DEFAULT CURRENT_TIMESTAMP, install_id TEXT)")
        # Roadmap Phase 0: TTL is enforced HERE, at delivery — not only
        # by the service-command sweep, which runs only when a /svc
        # endpoint is hit. A PENDING command past its expires_at is
        # EXPIRED now and never reaches the agent, so a reboot queued
        # for an offline node cannot fire days later when it returns.
        # A PROCESSING row older than 15 minutes has no live agent
        # behind it (agents post results within seconds, the slowest
        # real flow finishes inside 240 s) and is marked TIMEOUT: it
        # is never re-delivered, so a reboot can never loop from this.
        # Both updates are best-effort and isolated: a failure here
        # (e.g. a database predating the expires_at column) must never
        # block command delivery below.
        try:
            _now_epoch = int(time.time())
            await conn.execute(
                "UPDATE command_queue SET status='EXPIRED' "
                "WHERE status='PENDING' AND expires_at IS NOT NULL "
                "AND expires_at < ?", (_now_epoch,))
            await conn.execute(
                "UPDATE command_queue SET status='TIMEOUT' "
                "WHERE status='PROCESSING' AND timestamp IS NOT NULL "
                "AND datetime(timestamp) < datetime('now', '-900 seconds')")
            await conn.commit()
        except Exception:
            pass
        # Install-scoped delivery: install_id agents get their own commands plus
        # machine-scoped (NULL) non-uninstall commands. Legacy NULL uninstalls
        # never reach install_id agents.
        if _iid2:
            _dq = "SELECT cmd_id, action, payload, sealed FROM command_queue WHERE node_id = ? AND status = 'PENDING' AND (install_id = ? OR (install_id IS NULL AND action != 'uninstall'))"
            _dparams = (node_id, _iid2)
        else:
            _dq = "SELECT cmd_id, action, payload, sealed FROM command_queue WHERE node_id = ? AND status = 'PENDING' AND install_id IS NULL"
            _dparams = (node_id,)
        async with conn.execute(_dq, _dparams) as cursor:
            rows = await cursor.fetchall()
            for r in rows:
                # Security Round (2026-11-18): a sealed command is
                # delivered as its envelope with sealed=1; the agent
                # unseals it before executing. An unsealed command is
                # delivered exactly as before, labelled sealed=0.
                try:
                    _sealed_flag = int(r[3] or 0)
                except Exception:
                    _sealed_flag = 0
                pending_cmds.append({"cmd_id": r[0], "action": r[1], "payload": json.loads(r[2]), "sealed": _sealed_flag})
        if pending_cmds:
            for cmd in pending_cmds:
                await conn.execute("UPDATE command_queue SET status='PROCESSING' WHERE cmd_id=?", (cmd["cmd_id"],))
            await conn.commit()
        await conn.close()
    except: pass

    # ── Service-rules version sync (zero-cost heartbeat piggybacking) ──────────
    # Agent sends its local rules_version + svc_snapshot ({svc: status} for watched
    # services only). Master updates service_catalog ONLY when a status changes
    # (dirty detection = zero unnecessary DB writes). If master version > agent's,
    # the full rules payload is embedded in the response so the agent resyncs
    # without an extra round-trip, keeping agent CPU < 0.1%.
    _rules_payload = None
    try:
        import time as _rt
        _agent_rules_ver = int(data.get("rules_version", 0) or 0)
        _svc_snapshot = data.get("svc_snapshot")  # {service_name: status}

        # ── Dirty-detection: update service_catalog only on state change ──────
        if _svc_snapshot and isinstance(_svc_snapshot, dict):
            _snap_conn = await get_async_db()
            try:
                _now_ts = int(_rt.time())
                _status_map = {
                    "running": "running", "up": "running", "active": "running",
                    "stopped": "stopped", "inactive": "stopped", "dead": "stopped",
                    "down": "stopped", "failed": "failed", "error": "failed",
                }
                for _svc_name, _svc_status in list(_svc_snapshot.items()):  # SD-028: process all
                    if not isinstance(_svc_name, str) or len(_svc_name) > 64:
                        continue
                    _norm = _status_map.get(str(_svc_status or "").lower(), "unknown")
                    # Only write on actual state change
                    _existing = None
                    async with _snap_conn.execute(
                        "SELECT status FROM service_catalog WHERE node_id=? AND service_name=?",
                        (node_id, _svc_name)
                    ) as _sc:
                        _existing = await _sc.fetchone()
                    if not _existing or _existing[0] != _norm:
                        await _snap_conn.execute(
                            "INSERT INTO service_catalog"
                            " (node_id, service_name, last_seen, status, display_name, start_type)"
                            " VALUES (?,?,?,?,?,?)"
                            " ON CONFLICT(node_id, service_name) DO UPDATE SET"
                            " status=excluded.status, last_seen=excluded.last_seen",
                            (node_id, _svc_name, _now_ts, _norm, _svc_name, "auto")
                        )
                await _snap_conn.commit()
            except Exception:
                pass
            finally:
                try:
                    await _snap_conn.close()
                except Exception:
                    pass

        # Services producer: policy-confirmed observations from this
        # snapshot (sync DB work in a thread, never breaks heartbeat).
        if _svc_snapshot and isinstance(_svc_snapshot, dict):
            try:
                await asyncio.to_thread(
                    _record_service_observations, node_id, hostname,
                    dict(_svc_snapshot))
            except Exception as _svc_e:
                print(f"[services] producer failed: {_svc_e!r}")

        # ── Rules version check: embed rules in response if agent is stale ────
        # Roadmap Phase 1 (1a): the master is the only authority. The
        # version is per-node and monotonic (service_rules_meta, never
        # just MAX(row version) — deleting the highest-version rule
        # must not drop the version below what an agent already
        # holds). The snapshot is sent whenever the versions DIFFER,
        # not only when the master is ahead: after a master restore
        # from an older backup the agent may be ahead, and the master
        # must re-assert its current state rather than trust the
        # agent's newer cache. The payload is sent even when the rule
        # list is EMPTY (all rules deleted): an empty snapshot is the
        # instruction "drop every cached rule". A service under an
        # active Watchdog v2 halt is reported with auto-heal off, so
        # an agent restart + resync cannot silently re-enable it.
        _rv_conn = await get_async_db()
        try:
            # Roadmap Phase 1 (1a): the rule tables are created by the
            # /svc/* endpoints, but a heartbeat can arrive first (a
            # fresh agent heartbeats before any admin opens the
            # Service Manager). Create them idempotently here so the
            # version queries below never fail on a missing table.
            await _rv_conn.execute(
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
            await _rv_conn.execute(
                "CREATE TABLE IF NOT EXISTS service_rules_meta ("
                " node_id TEXT PRIMARY KEY, version INTEGER NOT NULL DEFAULT 0,"
                " updated_at INTEGER NOT NULL DEFAULT 0)")
            await _rv_conn.commit()
            _master_ver = 0
            try:
                async with _rv_conn.execute(
                    "SELECT version FROM service_rules_meta WHERE node_id=?",
                    (node_id,)) as _rvm:
                    _mv = await _rvm.fetchone()
                    if _mv and _mv[0]:
                        _master_ver = int(_mv[0])
            except Exception:
                pass
            async with _rv_conn.execute(
                "SELECT MAX(version) FROM service_rules WHERE node_id=?", (node_id,)
            ) as _rvc:
                _rr = await _rvc.fetchone()
                if _rr and _rr[0]:
                    _master_ver = max(_master_ver, int(_rr[0]))
            if _master_ver != _agent_rules_ver:
                _rules_rows = []
                async with _rv_conn.execute(
                    "SELECT service_name, version, desired_state, auto_heal_on, retry_limit,"
                    " window_min, backoff_json, alert_channel, custom_message, maintenance_until"
                    " FROM service_rules WHERE node_id=?",
                    (node_id,)
                ) as _rrc:
                    async for _rrr in _rrc:
                        _rules_rows.append({
                            "service_name": _rrr[0], "version": _rrr[1],
                            "desired_state": _rrr[2], "auto_heal_on": bool(_rrr[3]),
                            "retry_limit": _rrr[4], "window_min": _rrr[5],
                            "backoff_json": _rrr[6], "alert_channel": _rrr[7],
                            "custom_message": _rrr[8], "maintenance_until": _rrr[9],
                            "halted": False,
                        })
                try:
                    _now_s = _rt.time()
                    async with _rv_conn.execute(
                        "SELECT service, expires_at FROM watchdog_halts WHERE node_id=?"
                        " AND resumed_at IS NULL"
                        " AND expires_at > datetime(?, 'unixepoch', 'localtime')",
                        (node_id, int(_now_s))) as _hc:
                        async for _hr in _hc:
                            try:
                                _exp = datetime.datetime.strptime(
                                    str(_hr[1]), "%Y-%m-%d %H:%M:%S")
                                _exp_epoch = int(_exp.timestamp())
                            except Exception:
                                _exp_epoch = int(_now_s) + 1800
                            for _row in _rules_rows:
                                if _row["service_name"] == _hr[0]:
                                    # Keep auto_heal_on as stored: the
                                    # halt is a time-boxed override, not
                                    # a rule change. The agent enforces
                                    # "no auto-start while halted_until
                                    # is in the future" itself, so the
                                    # halt ending needs no new version
                                    # and no master round-trip.
                                    _row["halted"] = True
                                    _row["halted_until"] = _exp_epoch
                except Exception:
                    pass
                _rules_payload = {"version": _master_ver, "rules": _rules_rows}
        except Exception:
            pass
        finally:
            try:
                await _rv_conn.close()
            except Exception:
                pass
    except Exception:
        pass
    # ── End service sync ────────────────────────────────────────────────────────

    # ── Telephony Pack v1 (Roadmap Phase 3, agent view) ─────────────────────
    # The agent reports its telephony snapshot inside the heartbeat it
    # already sends — but ONLY when the node is enrolled in a
    # telephony profile. process_agent_telephony() ignores payloads
    # from non-enrolled nodes, so a non-telephony node pays nothing
    # for this block (no table writes, no evaluation). The work runs
    # in a thread so a slow telephony write can never stall the
    # heartbeat, and it never raises: a failure here must never break
    # a heartbeat. Trunk-down alerts fired here carry the carrier
    # evidence and never trigger a restart (see app/core/telephony.py).
    _telephony = data.get("telephony")
    if isinstance(_telephony, dict) and _telephony:
        try:
            from app.api.telephony import process_agent_telephony as _tel_proc
            await asyncio.to_thread(_tel_proc, node_id, hostname,
                                    _telephony)
        except Exception:
            pass

    # ── Backup Manager Level 1 (Roadmap Phase 5 L1, agent view) ──────────
    # The agent reports its backup observations inside the heartbeat it
    # already sends — but ONLY when backup jobs are configured for this
    # node. process_agent_backup() ignores reports for unknown jobs and
    # for jobs that belong to another node, so a node with no jobs pays
    # nothing for this block (no table writes, no evaluation). The work
    # runs in a thread so a slow backup write can never stall the
    # heartbeat, and it never raises: a failure here must never break
    # a heartbeat. RPO breach / recovery alerts fired here go through
    # the Phase 4 engine (queue_alert) — see app/api/backup_monitor.py.
    _backups = data.get("backups")
    if isinstance(_backups, dict) and _backups:
        try:
            from app.api.backup_monitor import process_agent_backup as _bk_proc
            await asyncio.to_thread(_bk_proc, node_id, hostname,
                                    _backups)
        except Exception:
            pass

    # ── Backup Manager Level 2 (Roadmap Phase 5 L2, agent view) ──────────
    # The agent reports its orchestration results inside the heartbeat
    # it already sends — but ONLY when backup jobs with a policy are
    # configured for this node. process_agent_backup_l2() ignores
    # reports for unknown jobs and for jobs that belong to another
    # node, never raises, and runs in a thread so a slow backup
    # write can never stall the heartbeat. Run / restore-test
    # failure alerts fired here go through the Phase 4 engine
    # (queue_alert) — see app/core/backup_l2.py.
    _backups_l2 = data.get("backup_l2")
    if isinstance(_backups_l2, dict) and _backups_l2:
        try:
            from app.core import backup_l2 as _bk2
            await asyncio.to_thread(_bk2.process_agent_backup_l2, node_id,
                                    hostname, _backups_l2)
        except Exception:
            pass

    # ── Phase 7: patch scan ingest + staged-rollout health gate ───
    # The agent sends its cached patch scan (at most one real scan
    # per 6 h) inside the heartbeat it already sends. A node with no
    # scan sends nothing. The health gate runs here too: a patch job
    # waiting on this node dispatches its next server only now that
    # the previous node has heartbeated again after its install.
    # Neither step can break a heartbeat (both are best-effort).
    _patch = data.get("patch")
    if isinstance(_patch, dict) and _patch:
        try:
            from app.core import phase7 as _p7
            await asyncio.to_thread(_p7.ingest_agent_patch, node_id,
                                    hostname, _patch)
        except Exception:
            pass
    try:
        from app.core import phase7 as _p7
        _hb_map = {}
        for _nid, _nd in REALTIME_NODES.items():
            try:
                _hb_map[_nid] = datetime.datetime.fromisoformat(
                    str(_nd.get("last_heartbeat") or ""))
            except Exception:
                pass
        await asyncio.to_thread(_p7.advance_waiting_jobs, _hb_map)
    except Exception:
        pass

    # ── Phase 6: agent-update rollout evaluation ────────────────
    # While a rollout is running, each heartbeat evaluates it: wave
    # nodes that report the target version are marked updated, the
    # 15-minute health gate is checked, the next wave opens when the
    # gate passes, and a failed or silent wave node halts the
    # rollout (with a Phase 4 incident). Runs in a thread (sync
    # SQLite) and never raises: a failure here must never break a
    # heartbeat. No-op when no rollout is running — one cheap
    # list_rollouts read per heartbeat, nothing more.
    try:
        from app.core import agent_updates as _au
        _running = [r for r in _au.list_rollouts()
                    if r["status"] == "running"]
        for _ro in _running:
            await asyncio.to_thread(_au.evaluate_rollout, _ro["id"],
                                    REALTIME_NODES)
    except Exception:
        pass

    # ── Backup job definitions for the agent ──────────────────────────────
    # The Master is the only authority for which backup jobs a node must
    # check. The agent reports the fingerprint of the job list it
    # already holds (backup_jobs_version, 0 when it holds none); the
    # Master sends the definitions only when they differ, so an
    # unchanged fleet costs nothing extra per heartbeat. A node with no
    # jobs gets no backup_jobs key at all. The agent caches the list on
    # disk and checks the targets at most once a minute.
    _backup_jobs_payload = None
    try:
        from app.core import backup_monitor as _bk
        _agent_bk_ver = 0
        try:
            _agent_bk_ver = int(data.get("backup_jobs_version", 0) or 0)
        except (TypeError, ValueError):
            _agent_bk_ver = 0
        _master_bk_ver = _bk.jobs_version(node_id)
        if _master_bk_ver != _agent_bk_ver:
            _backup_jobs_payload = {"version": _master_bk_ver,
                                    "jobs": _bk.jobs_for_agent(node_id)}
    except Exception:
        _backup_jobs_payload = None

    resp = {"status": "success", "commands": pending_cmds}
    if _rules_payload:
        resp["rules_sync"] = _rules_payload
    if _backup_jobs_payload is not None:
        resp["backup_jobs"] = _backup_jobs_payload
    return resp
