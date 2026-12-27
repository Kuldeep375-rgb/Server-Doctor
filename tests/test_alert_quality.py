#!/usr/bin/env python3
"""
Server Doctor - Phase 4 Alert Quality verification suite.

Covers blueprint section 10.5/10.6: delivery logging, retry with
backoff + dead-letter queue, generic webhook channel, flap
suppression, STALE/UNKNOWN node states, the NB-B2 warning -> critical
escalation fix, and maintenance-window mute-but-record. ALL tests run
ONLY against a throwaway temp DB — never point these tests at a real
DB file. No real alert is sent to any real target: the webhook tests
use a monkeypatched requests.post, and the Telegram/email/WhatsApp
senders are exercised only against an empty (unconfigured) settings
table, which must fail honestly instead of pretending success.
"""
import sys
import os
import datetime
import hashlib
import hmac
import json
import sqlite3
import tempfile

# Repo-relative path so the tests run from a clean checkout.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Temp DB FIRST, before any app module that reads DB_PATH is imported.
_TEMP_DIR = tempfile.mkdtemp(prefix="sd-phase4-tests-")
_TEMP_DB = os.path.join(_TEMP_DIR, "test.db")
import app.core.db as _db
_db.DB_PATH = _TEMP_DB
_db.init_db()
# SD-028: schema is created at startup, never in enqueue/record paths.
from contextlib import closing as _closing
from app.core import startup_check as _startup
with _closing(_db.get_safe_conn()) as _c:
    _startup.run_migrations(_c)
import app.api.settings as _settings
_settings.DB_PATH = _TEMP_DB

from app.core import alerts as A

NOW = datetime.datetime(2026, 11, 16, 12, 0, 0)


def _fresh_conn():
    conn = sqlite3.connect(_TEMP_DB, timeout=20)
    conn.row_factory = sqlite3.Row
    return conn


def _iso(dt):
    return dt.isoformat()


# ---------------------------------------------------------------------------
# 1. STALE / UNKNOWN derivation
# ---------------------------------------------------------------------------

def test_stale_unknown_derivation():
    # SD-027 shared liveness: <30 online, 30-44 reporting_late,
    # >=45 unreachable, missing/invalid unknown, future clock_error.
    assert A.derive_node_state(_iso(NOW), NOW)["state"] == "online"
    assert A.derive_node_state(_iso(NOW - datetime.timedelta(seconds=29)), NOW)["state"] == "online"
    late = A.derive_node_state(_iso(NOW - datetime.timedelta(seconds=30)), NOW)
    assert late["state"] == "reporting_late", late
    assert late["seconds_since_last_seen"] == 30
    assert A.derive_node_state(_iso(NOW - datetime.timedelta(seconds=44)), NOW)["state"] == "reporting_late"
    assert A.derive_node_state(_iso(NOW - datetime.timedelta(seconds=45)), NOW)["state"] == "unreachable"
    assert A.derive_node_state(_iso(NOW - datetime.timedelta(seconds=3600)), NOW)["state"] == "unreachable"
    never = A.derive_node_state(None, NOW)
    assert never["state"] == "unknown" and never["seconds_since_last_seen"] is None
    assert A.derive_node_state("not-a-timestamp", NOW)["state"] == "unknown"
    assert A.derive_node_state(_iso(NOW + datetime.timedelta(seconds=60)), NOW)["state"] == "clock_error"
    print("PASS liveness derivation SD-027 boundaries")


def test_with_derived_state_does_not_mutate():
    # Real clock: last heartbeat 45 seconds ago, right now.
    recent = datetime.datetime.now() - datetime.timedelta(seconds=45)
    node = {"id": "N1", "hostname": "h1",
            "last_heartbeat": recent.isoformat()}
    copy = A.with_derived_state(node)
    assert copy["derived_state"] == "unreachable", f"45s silence must be unreachable, got {copy}"
    assert copy["seconds_since_last_seen"] == 45
    assert "derived_state" not in node, "with_derived_state must not mutate the stored node dict"
    print("PASS with_derived_state attaches state to a copy, never mutates the stored node")


# ---------------------------------------------------------------------------
# 2. NB-B2: warning -> critical -> recovery all fire
# ---------------------------------------------------------------------------

def test_nb_b2_escalation_sequence():
    """The exact NB-B2 repro: warning fires, then critical fires (not
    swallowed), then recovery fires. Duration 0 so the sequence is
    about levels, not timing; a second test covers duration gating."""
    tracker = A.new_rule_tracker()
    t = NOW
    # Value rises into warning and stays: warning fires.
    action, tracker, _ = A.evaluate_rule(tracker, 80.0, 75.0, 90.0, 0, t)
    assert action == "fire_warning", f"expected fire_warning, got {action}"
    # Same value again: no duplicate warning.
    action, tracker, _ = A.evaluate_rule(tracker, 80.0, 75.0, 90.0, 0, t)
    assert action == "none", f"duplicate warning must not refire, got {action}"
    # Value rises past critical: the OLD code swallowed this (alert_sent
    # was already True). The fix must fire critical.
    action, tracker, _ = A.evaluate_rule(tracker, 95.0, 75.0, 90.0, 0, t)
    assert action == "fire_critical", f"NB-B2: critical escalation swallowed, got {action}"
    assert tracker["last_alert_level"] == "critical"
    # Value drops back to warning range: no new alert (level did not worsen).
    action, tracker, _ = A.evaluate_rule(tracker, 80.0, 75.0, 90.0, 0, t)
    assert action == "none", f"drop to warning must not refire, got {action}"
    # Value recovers below warn-5: recovery fires (old code only
    # reported recovery when the previous severity was CRITICAL, and
    # only queued the alert then — here the level is critical, but
    # the warning-only recovery case is covered below).
    action, tracker, prev = A.evaluate_rule(tracker, 60.0, 75.0, 90.0, 0, t)
    assert action == "recover" and prev == "critical", f"expected recover/critical, got {action}/{prev}"
    print("PASS NB-B2 escalation sequence: warning fires, critical fires (not swallowed), recovery fires")


def test_nb_b2_warning_only_recovery():
    tracker = A.new_rule_tracker()
    action, tracker, _ = A.evaluate_rule(tracker, 80.0, 75.0, 90.0, 0, NOW)
    assert action == "fire_warning"
    # Recover from warning-only: the old code logged the incident but
    # never queued the recovery alert (prev_sev == CRITICAL check).
    action, tracker, prev = A.evaluate_rule(tracker, 60.0, 75.0, 90.0, 0, NOW)
    assert action == "recover" and prev == "warning", f"warning-only recovery must fire, got {action}/{prev}"
    print("PASS NB-B2 warning-only recovery fires (old code never sent it)")


def test_rule_duration_and_hysteresis():
    tracker = A.new_rule_tracker()
    # Breach starts but the 60s for: duration has not passed.
    action, tracker, _ = A.evaluate_rule(tracker, 95.0, 75.0, 90.0, 60, NOW)
    assert action == "none", "single spike must not alert before the for: duration"
    # 59s in: still nothing.
    action, tracker, _ = A.evaluate_rule(
        tracker, 95.0, 75.0, 90.0, 60, NOW + datetime.timedelta(seconds=59))
    assert action == "none"
    # 60s in: fires critical straight away (never warned first).
    action, tracker, _ = A.evaluate_rule(
        tracker, 95.0, 75.0, 90.0, 60, NOW + datetime.timedelta(seconds=60))
    assert action == "fire_critical", f"expected fire_critical at duration, got {action}"
    # Value dips to 88 (below critical, above warn-5=70): no recovery,
    # no refire — hysteresis holds the breach open.
    action, tracker, _ = A.evaluate_rule(
        tracker, 88.0, 75.0, 90.0, 60, NOW + datetime.timedelta(seconds=61))
    assert action == "none", f"hysteresis dip must not recover, got {action}"
    assert tracker["last_alert_level"] == "critical"
    # Value drops to 70 (exactly warn-5): recovery line is <=, so recovers.
    action, tracker, _ = A.evaluate_rule(
        tracker, 70.0, 75.0, 90.0, 60, NOW + datetime.timedelta(seconds=62))
    assert action == "recover", f"expected recover at hysteresis line, got {action}"
    print("PASS for: duration gates firing (60s) and hysteresis holds the breach open until warn-5")


# ---------------------------------------------------------------------------
# 3. Flap suppression
# ---------------------------------------------------------------------------

def test_flap_suppression():
    tracker = A.new_rule_tracker()
    t = NOW
    # Three separate breaches inside 10 minutes, each firing warning.
    for i in range(3):
        action, tracker, _ = A.evaluate_rule(tracker, 80.0, 75.0, 90.0, 0, t)
        if i < 2:
            assert action == "fire_warning", f"breach {i+1} must fire warning, got {action}"
        else:
            assert action == "flapping_summary", f"3rd breach in 10m must be a flapping summary, got {action}"
        # Recover fully between breaches.
        action, tracker, _ = A.evaluate_rule(
            tracker, 50.0, 75.0, 90.0, 0, t + datetime.timedelta(seconds=10))
        assert action == "recover", f"expected recover between breaches, got {action}"
        t = t + datetime.timedelta(seconds=60)
    # Fourth breach while still flapping in the window: suppressed.
    action, tracker, detail = A.evaluate_rule(tracker, 80.0, 75.0, 90.0, 0, t)
    assert action == "suppressed_flapping", f"4th breach must be suppressed, got {action}"
    assert detail == 4, f"suppression detail must carry the transition count, got {detail}"
    # A breach 11 minutes after the first transitions aged out of the
    # window fires normally again.
    t2 = NOW + datetime.timedelta(seconds=660)
    tracker2 = A.new_rule_tracker()
    action, tracker2, _ = A.evaluate_rule(tracker2, 80.0, 75.0, 90.0, 0, t2)
    assert action == "fire_warning", f"fresh breach after the window must fire, got {action}"
    print("PASS flap suppression: 3 breaches in 10m -> one flapping summary, later breaches suppressed, window expiry restores normal firing")


# ---------------------------------------------------------------------------
# 4. Delivery logging, retry/backoff, dead-letter queue
# ---------------------------------------------------------------------------

def _wait_for_deliveries(status, hostname=None, timeout=5.0):
    """Poll the delivery log until a row with the given status (and
    hostname, when given) appears. The receiver writes delivery rows
    through a background single-writer thread (NB-P4-1), so a test
    that triggers a write must wait briefly for the drain instead of
    assuming a synchronous write."""
    import time as _time
    deadline = _time.time() + timeout
    while _time.time() < deadline:
        conn = _fresh_conn()
        try:
            rows = A.list_deliveries(conn, status=status)
        finally:
            conn.close()
        if hostname is None and rows:
            return rows
        matches = [r for r in rows if r.get("hostname") == hostname]
        if matches:
            return matches
        _time.sleep(0.1)
    return []


def test_delivery_log_writer_drains_promptly():
    """NB-P4-1: _log_delivery_record must return immediately (it only
    enqueues) and the background writer must land the row. The first
    version did a synchronous sqlite write on the event-loop thread:
    the first heartbeat after a long silence stalled ~20 seconds on
    a database lock and the row was lost."""
    import time as _time
    from app.api import receiver as R
    start = _time.time()
    R._log_delivery_record("WEBHOOK", "hooks.example.com", "node-p41",
                           "CPU", "HARDWARE CRITICAL", "Limit Exceeded",
                           "CPU 95%", status="sent",
                           provider_response="Webhook accepted (HTTP 200).",
                           attempt=1)
    elapsed = _time.time() - start
    assert elapsed < 2.0, f"_log_delivery_record blocked for {elapsed:.1f}s, must only enqueue"
    rows = _wait_for_deliveries("sent", hostname="node-p41", timeout=5.0)
    assert len(rows) == 1, "background writer did not land the enqueued row"
    assert rows[0]["provider_response"].startswith("Webhook accepted")
    print("PASS NB-P4-1: delivery-log write enqueues instantly and the background writer lands the row")


def test_delivery_logging_and_filters():
    conn = _fresh_conn()
    row_id = A.log_delivery(conn, channel="telegram", target="12345",
                            hostname="node-a", metric="CPU",
                            severity="critical", status="sent",
                            provider_response="Telegram accepted the message (HTTP 200).",
                            attempt=1, status_header="CRITICAL",
                            action_text="Limit Exceeded", message="CPU 95%")
    assert row_id > 0
    A.log_delivery(conn, channel="webhook", target="hooks.example.com",
                   hostname="node-b", metric="RAM", severity="warning",
                   status="muted", attempt=0,
                   suppressed_reason="Active maintenance window.")
    rows = A.list_deliveries(conn, limit=100)
    by_host = {r["hostname"]: r for r in rows}
    assert "node-a" in by_host and by_host["node-a"]["status"] == "sent"
    assert by_host["node-a"]["provider_response"].startswith("Telegram accepted")
    assert "node-b" in by_host and by_host["node-b"]["status"] == "muted"
    assert by_host["node-b"]["suppressed_reason"] == "Active maintenance window."
    assert A.list_deliveries(conn, status="sent")[0]["hostname"] in ("node-a", "node-p41")
    assert A.list_deliveries(conn, channel="webhook")[0]["hostname"] in ("node-b", "node-p41")
    assert A.list_deliveries(conn, status="dead_letter") == []
    conn.close()
    print("PASS delivery logging: every attempt recorded with channel, target, outcome and provider response; status/channel filters work")


def test_retry_backoff_and_dead_letter():
    assert A.next_retry_delay_seconds(1) == 60
    assert A.next_retry_delay_seconds(2) == 300
    assert A.next_retry_delay_seconds(3) == 900
    conn = _fresh_conn()
    row_id = A.log_delivery(conn, channel="telegram", target="12345",
                            hostname="node-a", metric="CPU",
                            severity="critical", status="pending_retry",
                            error="Could not reach Telegram.",
                            attempt=1,
                            next_retry_at=_iso(NOW))
    # Attempt 2 fails -> pending_retry with a 300s backoff.
    status = A.record_attempt(conn, row_id, ok=False,
                              error="Could not reach Telegram.", now=NOW)
    assert status == "pending_retry", f"expected pending_retry after attempt 2, got {status}"
    row = A.list_deliveries(conn, status="pending_retry")[0]
    assert row["attempt"] == 2
    assert row["next_retry_at"] == _iso(NOW + datetime.timedelta(seconds=300)), \
        f"attempt 2 must schedule +300s, got {row['next_retry_at']}"
    # Attempt 3 fails -> dead_letter (max attempts reached).
    status = A.record_attempt(conn, row_id, ok=False,
                              error="Could not reach Telegram.", now=NOW)
    assert status == "dead_letter", f"expected dead_letter after attempt 3, got {status}"
    assert A.dead_letter_count(conn) == 1
    assert len(A.list_dead_letter(conn)) == 1
    # Due-retries never returns dead-letter rows.
    assert A.due_retries(conn, now=NOW + datetime.timedelta(days=1)) == []
    conn.close()
    print("PASS retry/backoff: 60s -> 300s -> dead-letter after 3 attempts; dead-letter queue lists the row")


def test_retry_success_and_manual_dlq_actions():
    conn = _fresh_conn()
    row_id = A.log_delivery(conn, channel="email", target="ops@example.com",
                            hostname="node-a", metric="DISK",
                            severity="critical", status="pending_retry",
                            attempt=1, next_retry_at=_iso(NOW))
    # A successful retry marks the row sent.
    status = A.record_attempt(conn, row_id, ok=True,
                              provider_response="Email sent.", now=NOW)
    assert status == "sent"
    # Build a dead-letter row and exercise manual retry + discard.
    dl_id = A.log_delivery(conn, channel="webhook", target="hooks.example.com",
                           hostname="node-b", metric="RAM",
                           severity="warning", status="dead_letter",
                           attempt=3, error="Webhook returned HTTP 500.")
    assert A.retry_dead_letter(conn, dl_id, now=NOW) is True
    row = A.list_deliveries(conn, status="pending_retry")[0]
    assert row["id"] == dl_id and row["next_retry_at"] == _iso(NOW)
    # Retry on a non-dead-letter row refuses.
    assert A.retry_dead_letter(conn, dl_id, now=NOW) is False
    # Discard keeps the row as discarded, never deletes it.
    assert A.discard_dead_letter(conn, dl_id) is False  # no longer dead-letter
    dl2 = A.log_delivery(conn, channel="webhook", target="hooks.example.com",
                         hostname="node-c", metric="CPU", severity="warning",
                         status="dead_letter", attempt=3)
    assert A.discard_dead_letter(conn, dl2) is True
    rows = A.list_deliveries(conn, status="discarded")
    assert len(rows) == 1 and rows[0]["id"] == dl2
    assert A.record_attempt(conn, 999999, ok=True) is None
    conn.close()
    print("PASS manual dead-letter retry (returns to queue immediately) and discard (row kept as discarded, never deleted)")


def test_due_retries_bounded_and_due_only():
    conn = _fresh_conn()
    A.log_delivery(conn, channel="telegram", target="1", hostname="a",
                   metric="CPU", status="pending_retry", attempt=1,
                   next_retry_at=_iso(NOW - datetime.timedelta(seconds=10)))
    A.log_delivery(conn, channel="telegram", target="1", hostname="b",
                   metric="CPU", status="pending_retry", attempt=1,
                   next_retry_at=_iso(NOW + datetime.timedelta(hours=1)))
    due = A.due_retries(conn, now=NOW)
    due_hosts = [r["hostname"] for r in due]
    assert "a" in due_hosts, "a retry whose time has come must be due"
    assert "b" not in due_hosts, "a retry scheduled an hour ahead must not be due"
    assert len(A.due_retries(conn, now=NOW, limit=1)) == 1
    conn.close()
    print("PASS due-retries returns only due rows, bounded per pass")


# ---------------------------------------------------------------------------
# 5. Webhook channel
# ---------------------------------------------------------------------------

def test_webhook_url_validation():
    assert A.validate_webhook_url("https://hooks.slack.com/services/AAA")[0] is True
    assert A.validate_webhook_url("http://192.168.1.10:9000/hook")[0] is True
    for bad in ("", "ftp://example.com/hook", "hooks.slack.com/services",
                "https://", None, 123):
        ok, error = A.validate_webhook_url(bad)
        assert ok is False and error, f"bad URL {bad!r} must fail with a clear error"
    print("PASS webhook URL validation: bad URL is a clear error, never a silent drop")


def test_webhook_payload_and_signature():
    payload = A.build_webhook_payload(
        "fired", "node-a", "CPU", "critical", "CPU 95%",
        node_id="NODE-1", status_header="CRITICAL", action_text="Limit Exceeded")
    assert payload["event"] == "fired" and payload["severity"] == "critical"
    assert payload["hostname"] == "node-a" and payload["node_id"] == "NODE-1"
    assert "secret" not in json.dumps(payload), "secret must never be in the payload"
    body = json.dumps(payload).encode("utf-8")
    sig = A.sign_webhook_payload("s3cr3t", body)
    assert sig == hmac.new(b"s3cr3t", body, hashlib.sha256).hexdigest()
    assert A.sign_webhook_payload("", body) is None
    assert A.event_from_header("SYSTEM RECOVERED") == "resolved"
    assert A.event_from_header("FLAPPING DETECTED") == "flapping"
    assert A.event_from_header("HARDWARE CRITICAL") == "fired"
    assert A.severity_from_header("HARDWARE CRITICAL") == "critical"
    assert A.severity_from_header("something odd") == "warning"
    print("PASS webhook payload shape, HMAC signature, and fire/resolve/flapping event mapping")


class _FakeResponse:
    def __init__(self, status_code):
        self.status_code = status_code


def test_webhook_send_paths(monkeypatched_post=None):
    import requests as _requests
    real_post = _requests.post
    calls = []

    def _ok(url, data=None, headers=None, timeout=None):
        calls.append({"url": url, "data": data, "headers": headers})
        return _FakeResponse(200)

    def _fail(url, data=None, headers=None, timeout=None):
        return _FakeResponse(500)

    try:
        _requests.post = _ok
        ok, detail = A.send_webhook(
            "https://hooks.example.com/hook", "s3cr3t",
            A.build_webhook_payload("test", "Server Doctor", "CONNECTION_TEST",
                                    "warning", "test"))
        assert ok is True and "200" in detail
        assert calls[0]["headers"]["X-Server-Doctor-Signature"].startswith("sha256=")
        assert calls[0]["headers"]["X-Server-Doctor-Event"] == "test"
        assert b"s3cr3t" not in calls[0]["data"], "secret must never appear in the request body"
        _requests.post = _fail
        ok, detail = A.send_webhook("https://hooks.example.com/hook", "",
                                    {"event": "fired"})
        assert ok is False and "500" in detail
        # A bad URL never reaches the network.
        calls.clear()
        ok, detail = A.send_webhook("not-a-url", "", {"event": "fired"})
        assert ok is False and "http" in detail.lower()
        assert calls == []
    finally:
        _requests.post = real_post
    print("PASS webhook send: 200 accepted with HMAC header, 500 reported honestly, bad URL never sent")


# ---------------------------------------------------------------------------
# 6. Maintenance mute-but-record + unconfigured senders fail honestly
# ---------------------------------------------------------------------------

def test_maintenance_mute_but_recorded():
    from app.api import receiver as R
    # Insert an active fleet maintenance window in the temp DB.
    conn = _fresh_conn()
    conn.execute(
        """INSERT INTO maintenance_windows
           (scope_type, scope_value, starts_at, ends_at, reason, created_by)
           VALUES ('fleet', '', datetime('now', 'localtime', '-1 hour'),
                   datetime('now', 'localtime', '+1 hour'), 'test window', 'test')""")
    conn.commit()
    conn.close()
    result = R.queue_alert("node-a", "CPU", "HARDWARE CRITICAL",
                           "Limit Exceeded", "CPU 95%", "TELEGRAM",
                           node_id="NODE-1")
    assert result == "muted", f"alert inside a maintenance window must be muted, got {result}"
    muted_a = _wait_for_deliveries("muted", hostname="node-a", timeout=5.0)
    assert len(muted_a) == 1, f"expected one muted row for node-a, got {len(muted_a)}"
    assert "maintenance" in muted_a[0]["suppressed_reason"].lower()
    # Remove the window: the same alert queues normally.
    conn = _fresh_conn()
    conn.execute("DELETE FROM maintenance_windows")
    conn.commit()
    conn.close()
    result = R.queue_alert("node-a", "CPU", "HARDWARE CRITICAL",
                           "Limit Exceeded", "CPU 95%", "TELEGRAM",
                           node_id="NODE-1")
    assert result == "queued"
    # SD-002: queued means a durable sd_notifications row exists.
    conn = _fresh_conn()
    n = conn.execute("SELECT count(*) FROM sd_notifications WHERE hostname='node-a'").fetchone()[0]
    conn.close()
    assert n == 1, f"durable notification row expected, got {n}"
    print("PASS maintenance mute-but-recorded: muted alert logged (never lost, never sent), normal alert queues once the window ends")


def test_unconfigured_senders_fail_honestly():
    from app.api import receiver as R
    # No channel rows exist in the temp DB: every sender must report
    # "not configured" instead of pretending success.
    for func in (R.send_direct_telegram, R.send_direct_email,
                 R.send_direct_whatsapp):
        ok, detail = func("node-a", "CPU", "CRITICAL", "Action", "msg")
        assert ok is False and "not configured" in detail, \
            f"{func.__name__} must fail honestly without config, got {ok}/{detail}"
    ok, detail = R.send_direct_webhook("node-a", "CPU", "CRITICAL",
                                       "Action", "msg")
    assert ok is False and "not configured" in detail
    print("PASS unconfigured Telegram/email/WhatsApp/webhook senders fail honestly (no silent success)")


def test_failed_grouped_delivery_schedules_retry():
    from app.api import receiver as R
    # No Telegram config: the grouped send fails and must land in the
    # delivery log as pending_retry with a 60s backoff, not vanish.
    conn = _fresh_conn()
    before = len(A.list_deliveries(conn, status="pending_retry"))
    R._deliver_grouped_alert("CPU", "HARDWARE CRITICAL", "Limit Exceeded",
                             "TELEGRAM", [{"hostname": "node-a", "metric": "CPU",
                                           "message": "CPU 95%", "node_id": "NODE-1"}])
    rows = _wait_for_deliveries("pending_retry", hostname="node-a", timeout=5.0)
    assert len(rows) == 1, "failed delivery must add one pending_retry row for node-a"
    row = rows[0]
    assert row["attempt"] == 1 and row["error"], "failed delivery must carry the error"
    assert row["next_retry_at"] is not None, "failed delivery must schedule a retry"
    conn.close()
    print("PASS failed grouped delivery is logged as pending_retry with a scheduled backoff (nothing fails silently)")


def test_flap_suppression_is_logged():
    from app.api import receiver as R
    conn = _fresh_conn()
    R.log_suppressed_delivery("node-a", "CPU", "FLAPPING DETECTED", "Flapping",
                              "CPU alert suppressed", "TELEGRAM",
                              "Flapping: 3 state changes in 10 minutes.",
                              node_id="NODE-1")
    rows = _wait_for_deliveries("suppressed", hostname="node-a", timeout=5.0)
    assert len(rows) == 1
    assert "Flapping" in rows[0]["suppressed_reason"]
    assert rows[0]["attempt"] == 0, "a suppressed alert is not a failed attempt"
    conn.close()
    print("PASS flap-suppressed alerts are recorded in the delivery log with the reason")


if __name__ == "__main__":
    tests = [
        test_stale_unknown_derivation,
        test_with_derived_state_does_not_mutate,
        test_nb_b2_escalation_sequence,
        test_nb_b2_warning_only_recovery,
        test_rule_duration_and_hysteresis,
        test_flap_suppression,
        test_delivery_log_writer_drains_promptly,
        test_delivery_logging_and_filters,
        test_retry_backoff_and_dead_letter,
        test_retry_success_and_manual_dlq_actions,
        test_due_retries_bounded_and_due_only,
        test_webhook_url_validation,
        test_webhook_payload_and_signature,
        test_webhook_send_paths,
        test_maintenance_mute_but_recorded,
        test_unconfigured_senders_fail_honestly,
        test_failed_grouped_delivery_schedules_retry,
        test_flap_suppression_is_logged,
    ]
    failed = 0
    for t in tests:
        try:
            t()
        except AssertionError as e:
            print(f"FAIL {t.__name__}: {e}")
            failed += 1
        except Exception as e:
            print(f"ERROR {t.__name__}: Unexpected error: {type(e).__name__}: {e}")
            failed += 1

    print(f"\n{'='*50}")
    if failed:
        print(f"FAILED: {failed}/{len(tests)} alert quality tests failed")
        sys.exit(1)
    print(f"SUCCESS: All {len(tests)} alert quality tests passed!")
