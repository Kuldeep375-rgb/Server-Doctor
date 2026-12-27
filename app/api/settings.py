from fastapi import APIRouter, Depends
import requests
import sqlite3
import json
import smtplib
from email.mime.text import MIMEText
import aiosqlite
import os
from app.core.auth import require_permission

router = APIRouter(prefix="/api/v1/settings", tags=["System Configuration"])

# Integration (2026-11-16): the database path is configurable so a fresh
# install can use its own data directory. Default is unchanged.
DB_PATH = os.environ.get("SERVER_DOCTOR_DB_PATH", "/root/server-doctor/sentinel_graphs.db")

async def get_async_db():
    try:
        # Ensure directory exists just in case
        os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)) or ".", exist_ok=True)
        conn = await aiosqlite.connect(DB_PATH)
        conn.row_factory = aiosqlite.Row
        return conn
    except Exception as e:
        print(f"Async DB connection failed: {e}")
        return None

def get_db():
    # NB-INT-FINAL-1 (2026-11-17): the default 5 s SQLite timeout let a
    # write fail with "database is locked" while a WAL checkpoint / flush
    # held the lock under load. The central db.py connection already
    # waits 20 s; this one waits 60 s (busy_timeout is the same wait
    # expressed to SQLite itself, so it also applies to the CREATE below).
    # The 60 s wait is only safe because no caller runs this on the
    # event loop any more (nodes._fx_set_tag runs in a worker thread);
    # a 60 s wait on the loop once stalled the whole server.
    conn = sqlite3.connect(DB_PATH, timeout=60)
    conn.execute("PRAGMA busy_timeout = 60000")
    conn.execute('''CREATE TABLE IF NOT EXISTS system_settings
                    (channel TEXT PRIMARY KEY, config TEXT)''')
    conn.commit()
    return conn

@router.get("/integrations")
async def get_integrations(_auth = Depends(require_permission("settings"))):
    conn = get_db()
    cur = conn.execute("SELECT channel, config FROM system_settings WHERE channel != 'agent_token'")
    rows = cur.fetchall()
    conn.close()
    result = []
    for row in rows:
        try:
            config = json.loads(row[1])
        except Exception:
            config = {}
        if not isinstance(config, dict):
            config = {}
        # Security Round (2026-11-18): secrets are Fernet-encrypted
        # at rest — decrypt in memory, then mask, exactly as before.
        config = decrypt_config_dict(config)
        result.append({**_mask_config_dict(config), "channel": row[0]})
    return result

@router.post("/integrations")
async def save_integration(payload: dict, _auth = Depends(require_permission("settings"))):
    # Phase 2: a masked placeholder coming back from the Settings form
    # means "keep the stored secret" — never store the placeholder
    # itself as the secret.
    payload = _restore_masked_values(payload.get("channel"), payload)
    # Security Round (2026-11-18): encrypt secret fields at rest
    # before the row is written. Values already encrypted (restored
    # unchanged secrets) are left alone.
    payload = encrypt_config_dict(payload)
    conn = get_db()
    conn.execute("INSERT OR REPLACE INTO system_settings (channel, config) VALUES (?, ?)", (payload.get("channel"), json.dumps(payload)))
    conn.commit()
    conn.close()
    return {"status": "success"}

# Phase 2 — secret masking (B5). Secrets are never returned in clear
# text by GET /integrations and never appear in logs or error responses.
# The API returns a fixed placeholder for every secret value; the
# Settings form sends the placeholder back untouched when the operator
# did not change the secret, and the save path below restores the stored
# value instead of overwriting it with the placeholder.
SECRET_FIELD_NAMES = {
    "bot_token", "password", "twilio_auth", "api_key", "api_token",
    "secret", "client_secret", "pfx_password", "auth_token",
}
MASKED_VALUE = "••••••••"


def _is_secret_field(name: str) -> bool:
    return str(name).lower() in SECRET_FIELD_NAMES


# --- Secrets-at-rest (Security Round, 2026-11-18) --------------------
# Secret values are Fernet-encrypted (enc:v1: prefix) before the row
# is written and decrypted only in memory at use. Plain pre-round
# values read through unchanged and are encrypted on the next save.
# decrypt_config_dict is also used by the alert senders in
# receiver.py, which read system_settings directly.

def _encrypt_value(value):
    from app.core.secrets import encrypt_secret, is_encrypted
    if isinstance(value, str) and value and not is_encrypted(value):
        return encrypt_secret(value)
    return value


def _decrypt_value(value):
    from app.core.secrets import decrypt_secret, is_encrypted
    if isinstance(value, str) and is_encrypted(value):
        return decrypt_secret(value)
    return value


def encrypt_config_dict(config: dict) -> dict:
    if not isinstance(config, dict):
        return config
    out = dict(config)
    for key, value in list(out.items()):
        if _is_secret_field(key):
            out[key] = _encrypt_value(value)
        elif key == "webhook_url" and isinstance(value, str):
            try:
                inner = json.loads(value)
            except Exception:
                continue
            if isinstance(inner, dict):
                out[key] = json.dumps({
                    k: _encrypt_value(v) if _is_secret_field(k) else v
                    for k, v in inner.items()
                })
    return out


def decrypt_config_dict(config: dict) -> dict:
    if not isinstance(config, dict):
        return config
    out = dict(config)
    for key, value in list(out.items()):
        if _is_secret_field(key):
            out[key] = _decrypt_value(value)
        elif key == "webhook_url" and isinstance(value, str):
            try:
                inner = json.loads(value)
            except Exception:
                continue
            if isinstance(inner, dict):
                out[key] = json.dumps({
                    k: _decrypt_value(v) if _is_secret_field(k) else v
                    for k, v in inner.items()
                })
    return out


def _mask_config_dict(config: dict) -> dict:
    """Return a copy of an integration config with every secret value
    replaced by the fixed placeholder. Email/WhatsApp store their fields
    inside a JSON-encoded webhook_url string, so that nesting is masked
    too. Non-secret fields pass through unchanged."""
    masked = {}
    for key, value in config.items():
        if _is_secret_field(key) and value:
            masked[key] = MASKED_VALUE
        elif key == "webhook_url" and isinstance(value, str):
            try:
                inner = json.loads(value)
            except Exception:
                masked[key] = value
            else:
                if isinstance(inner, dict):
                    masked[key] = json.dumps(_mask_config_dict(inner))
                else:
                    masked[key] = value
        else:
            masked[key] = value
    return masked


def _restore_masked_values(channel, incoming: dict) -> dict:
    """Replace placeholder values in an incoming save payload with the
    stored secrets, so re-saving a form that displays masked secrets
    keeps the real values. Returns a new dict; the input is untouched."""
    if not channel or not isinstance(incoming, dict):
        return incoming
    try:
        conn = get_db()
        row = conn.execute(
            "SELECT config FROM system_settings WHERE channel = ?", (channel,)
        ).fetchone()
        conn.close()
        if not row:
            return incoming
        try:
            stored = json.loads(row[0])
        except Exception:
            return incoming
        if not isinstance(stored, dict):
            return incoming
        merged = dict(incoming)
        for key, value in list(merged.items()):
            if _is_secret_field(key) and value == MASKED_VALUE:
                merged[key] = stored.get(key, "")
            elif key == "webhook_url" and isinstance(value, str):
                try:
                    inner = json.loads(value)
                    stored_inner = json.loads(stored.get("webhook_url") or "{}")
                except Exception:
                    continue
                if isinstance(inner, dict) and isinstance(stored_inner, dict):
                    for inner_key, inner_value in list(inner.items()):
                        if _is_secret_field(inner_key) and inner_value == MASKED_VALUE:
                            inner[inner_key] = stored_inner.get(inner_key, "")
                    merged[key] = json.dumps(inner)
        return merged
    except Exception:
        return incoming


def _payload_has_masked_secret(payload: dict) -> bool:
    """True when a test request carries the masked placeholder instead of
    a real secret. Testing with the placeholder would send the literal
    placeholder to Telegram/SMTP/Twilio and fail confusingly, so the
    test endpoint refuses it with an honest message."""
    if not isinstance(payload, dict):
        return False
    for key, value in payload.items():
        if _is_secret_field(key) and value == MASKED_VALUE:
            return True
        if key == "webhook_url" and isinstance(value, str):
            try:
                inner = json.loads(value)
            except Exception:
                continue
            if isinstance(inner, dict):
                for inner_key, inner_value in inner.items():
                    if _is_secret_field(inner_key) and inner_value == MASKED_VALUE:
                        return True
    return False


@router.post("/integrations/test")
async def test_integration(payload: dict, _auth = Depends(require_permission("settings"))):
    channel = payload.get("channel")

    if _payload_has_masked_secret(payload):
        return {"status": "error", "message": "The stored secret is hidden. Enter the secret value to test the connection."}

    if channel == "telegram":
        bot_token = payload.get("bot_token")
        chat_id = payload.get("chat_id")
        if not bot_token or not chat_id: return {"status": "error", "message": "Bot token and Chat ID required."}
        try:
            test_msg = "🟢 *Server Doctor Alert System Verified!*\n\nServer Doctor is successfully connected to this channel. Watchdog auto-healing and critical alerts will be routed here."
            res = requests.post(f"https://api.telegram.org/bot{bot_token}/sendMessage", json={"chat_id": chat_id, "text": test_msg, "parse_mode": "Markdown"}, timeout=5)
            if res.status_code == 200: return {"status": "success"}
            return {"status": "error", "message": "Invalid Bot Token or Chat ID."}
        except Exception:
            # Phase 2: never return str(e) here — a requests error string
            # can contain the request URL, which embeds the bot token.
            return {"status": "error", "message": "Could not reach Telegram. Check the network connection."}

    elif channel == "email":
        smtp_host = payload.get("smtp_host")
        smtp_port = int(payload.get("smtp_port", 587))
        username = payload.get("username")
        password = payload.get("password")
        to_email = payload.get("to_email")

        if not all([smtp_host, username, password, to_email]):
            return {"status": "error", "message": "All SMTP fields are required."}

        try:
            msg = MIMEText("🟢 Server Doctor Alert System Verified!\n\nYour SMTP configuration is successful. Watchdog auto-healing and critical alerts will be routed to this inbox.")
            msg['Subject'] = "Server Doctor Integration Test"
            msg['From'] = f"Server Doctor <{username}>"
            msg['To'] = to_email

            # Audit fix NB-AUDIT-3: port 465 is implicit TLS, not
            # STARTTLS — the old code called starttls() on 465 and
            # every Gmail test on port 465 failed. 587 keeps STARTTLS.
            if smtp_port == 465:
                server = smtplib.SMTP_SSL(smtp_host, smtp_port)
            else:
                server = smtplib.SMTP(smtp_host, smtp_port)
                server.starttls()
            server.login(username, password)
            server.send_message(msg)
            server.quit()
            return {"status": "success"}
        except Exception:
            # Audit fix NB-AUDIT-4: never return str(e) here. An SMTP
            # error string can carry server text the operator did not
            # ask to see, and the other channel tests already return
            # generic messages (Phase 2 doctrine). The failure is
            # reported honestly without provider internals.
            return {"status": "error", "message": "SMTP connection or login failed. Check the SMTP host, port, username and app password."}

    elif channel == "whatsapp":
        sid = payload.get("twilio_sid")
        auth = payload.get("twilio_auth")
        from_no = payload.get("from_number")
        to_no = payload.get("to_number")

        if not all([sid, auth, from_no, to_no]):
            return {"status": "error", "message": "All Twilio fields are required."}

        try:
            url = f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json"
            text = "🟢 *Server Doctor Alert System Verified!*\n\nTwilio WhatsApp integration is successful. Critical alerts will be routed here."
            data = {"From": f"whatsapp:{from_no}", "To": f"whatsapp:{to_no}", "Body": text}
            res = requests.post(url, data=data, auth=(sid, auth), timeout=5)
            if res.status_code in [200, 201]:
                return {"status": "success"}
            return {"status": "error", "message": "Twilio rejected the request. Check the SID, auth token and numbers."}
        except Exception:
            # Phase 2: never return str(e) here — a requests error string
            # can contain the request URL, which embeds the Twilio SID.
            return {"status": "error", "message": "Could not reach Twilio. Check the network connection."}

    elif channel == "webhook":
        # Phase 4 (blueprint section 10.6): generic outbound webhook.
        # The URL is validated honestly — a bad URL is a clear error,
        # never a silent drop — and a test payload is posted so the
        # operator sees a real accept/reject from their endpoint.
        # The secret, when set, signs the test payload with HMAC;
        # it is never returned in the response.
        from app.core import alerts as _alerts_settings
        url = payload.get("url") or ""
        secret = payload.get("secret") or ""
        if _payload_has_masked_secret(payload):
            return {"status": "error", "message": "The stored secret is hidden. Enter the secret value to test the connection."}
        ok, error = _alerts_settings.validate_webhook_url(url)
        if not ok:
            return {"status": "error", "message": error}
        test_payload = _alerts_settings.build_webhook_payload(
            "test", "Server Doctor", "CONNECTION_TEST", "warning",
            "Server Doctor webhook test. If you can read this, alerts will reach this URL.")
        sent, detail = _alerts_settings.send_webhook(url, secret, test_payload)
        if sent:
            return {"status": "success"}
        return {"status": "error", "message": detail}

    return {"status": "error", "message": "Channel not supported yet."}
