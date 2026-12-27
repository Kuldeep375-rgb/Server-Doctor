#!/usr/bin/env python3
"""
Server Doctor - Channel Fallback + Escalation Re-Notify verification suite.

Covers blueprint section 10.6 (2026-11-18): per-channel fallback
chains evaluated from the delivery log's real outcome, escalation
re-notify for unacknowledged incidents with per-severity intervals
and a repeat cap, and the failed-notification badge count. ALL tests
run ONLY against a throwaway temp DB — never point these tests at a
real DB file. No real alert is sent to any real target: every sender
is replaced by a recording fake; the only network-free channel
(Webhook) is exercised through the same fake.
"""
import sys
import os
import datetime
import json
import sqlite3
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Temp DB FIRST, before any app module that reads DB_PATH is imported.
_TEMP_DIR = tempfile.mkdtemp(prefix="sd-fallback-tests-")
_TEMP_DB = os.path.join(_TEMP_DIR, "test.db")
import app.core.db as _db
_db.DB_PATH = _TEMP_DB
_db.init_db()
import app.api.settings as _settings
_settings.DB_PATH = _TEMP_DB

from app.core import alerts as A
from app.api import receiver as R

NOW = datetime.datetime(2026, 11, 16, 12, 0, 0)
CFG = dict(A.DEFAULT_ESCALATION_CONFIG)


def _fresh_conn():
    conn = sqlite3.connect(_TEMP_DB, timeout=20)
    conn.row_factory = sqlite3.Row
    return conn


def _iso(dt):
    return dt.isoformat()


def _wait_for_deliveries(status, hostname=None, timeout=5.0):
    """Poll the delivery log until a row with the given status (and
    hostname, when given) appears. The receiver writes delivery rows
    through a background single-writer thread, so a test that
    triggers a write must wait briefly for the drain."""
    deadline = time.time() + timeout
    while time.time() < deadline:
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
        time.sleep(0.1)
    return []


def _seed_fallback_config(chains):
    conn = _fresh_conn()
    conn.execute(
        "INSERT OR REPLACE INTO system_settings VALUES (?, ?)",
        ("alert_fallback", json.dumps({"enabled": True, "chains": chains})))
    conn.commit()
    conn.close()


def _set_attempt(delivery_id, attempt, next_retry_at):
    conn = _fresh_conn()
    conn.execute(
        "UPDATE alert_deliveries SET attempt=?, next_retry_at=? WHERE id=?",
        (attempt, _iso(next_retry_at) if next_retry_at else None, delivery_id))
    conn.commit()
    conn.close()


class _FakeSender:
    """Records every send; per-channel outcomes set by the test."""

    def __init__(self):
        self.calls = []
        self.outcomes = {}

    def __call__(self, channel, hostname, metric, status_header,
                 action_text, message, node_id=""):
        self.calls.append({
            "channel": channel, "hostname": hostname, "metric": metric,
            "header": status_header, "message": message})
        ok = self.outcomes.get(channel, False)
        if ok:
            return True, "%s accepted the message." % channel
        return False, "Could not reach %s." % channel

    def calls_for(self, channel):
        return [c for c in self.calls if c["channel"] == channel]


# ---------------------------------------------------------------------------
# 1. Fallback chain validation + loop-proof selection (pure functions)
# ---------------------------------------------------------------------------

def test_fallback_chain_validation():
    ok, _ = A.validate_fallback_chains(
        {"EMAIL": ["WEBHOOK", "TELEGRAM"], "WEBHOOK": ["TELEGRAM"]})
    assert ok, "a well-formed chain must validate"
    ok, error = A.validate_fallback_chains({"EMAIL": ["PIGEON"]})
    assert not ok and "PIGEON" in error, error
    ok, error = A.validate_fallback_chains({"EMAIL": ["EMAIL"]})
    assert not ok and "itself" in error, error
    ok, error = A.validate_fallback_chains(
        {"EMAIL": ["WEBHOOK", "WEBHOOK"]})
    assert not ok and "twice" in error, error
    ok, error = A.validate_fallback_chains({"PIGEON": ["WEBHOOK"]})
    assert not ok and "PIGEON" in error, error
    ok, error = A.validate_fallback_chains("not-a-mapping")
    assert not ok, "a non-mapping config must be refused"
    ok, error = A.validate_fallback_chains({"EMAIL": "WEBHOOK"})
    assert not ok and "list" in error, error
    print("PASS fallback chain validation: unknown channel, self-reference, duplicate and non-mapping configs refused with plain-language reasons")


def test_next_fallback_channel_loop_proof():
    chains = {"EMAIL": ["WEBHOOK", "TELEGRAM"],
              "WEBHOOK": ["EMAIL"], "TELEGRAM": ["WEBHOOK"]}
    assert A.next_fallback_channel(chains, "EMAIL", []) == "WEBHOOK"
    assert A.next_fallback_channel(chains, "EMAIL", ["EMAIL"]) == "WEBHOOK"
    assert A.next_fallback_channel(chains, "EMAIL", ["EMAIL", "WEBHOOK"]) == "TELEGRAM"
    assert A.next_fallback_channel(
        chains, "EMAIL", ["EMAIL", "WEBHOOK", "TELEGRAM"]) is None
    # A cyclic config (WEBHOOK falls back to EMAIL) still terminates:
    # the tried list, not the config, is what stops the loop.
    assert A.next_fallback_channel(chains, "WEBHOOK", ["WEBHOOK", "EMAIL"]) is None
    assert A.next_fallback_channel(chains, "PIGEON", []) is None
    assert A.next_fallback_channel({}, "EMAIL", []) is None
    print("PASS next-fallback selection is loop-proof by construction: a channel already tried is never returned, whatever the config says")


# ---------------------------------------------------------------------------
# 2. Fallback through the real retry worker (simulated channels)
# ---------------------------------------------------------------------------

def test_fallback_fires_on_failure_and_never_resends_success():
    _seed_fallback_config({"EMAIL": ["WEBHOOK", "TELEGRAM"],
                           "WEBHOOK": ["TELEGRAM"],
                           "TELEGRAM": ["WEBHOOK"]})
    fake = _FakeSender()
    fake.outcomes = {"EMAIL": False, "WEBHOOK": True, "TELEGRAM": False}
    real_send = R._send_by_channel
    R._send_by_channel = fake
    try:
        # First send: EMAIL fails -> pending_retry.
        R._deliver_grouped_alert(
            "CPU", "HARDWARE CRITICAL", "Limit Exceeded", "EMAIL",
            [{"hostname": "node-fb1", "metric": "CPU",
              "message": "CPU 95%", "node_id": "NODE-FB1"}])
        rows = _wait_for_deliveries("pending_retry", hostname="node-fb1")
        assert len(rows) == 1, "failed first send must land as pending_retry"
        assert rows[0]["channel"] == "EMAIL" and rows[0]["attempt"] == 1
        # Exhaust EMAIL's retries on the next worker pass.
        _set_attempt(rows[0]["id"], 2, NOW - datetime.timedelta(seconds=1))
        R._retry_due_deliveries_once()
        # EMAIL is now "fallback", a WEBHOOK row is queued due now.
        conn = _fresh_conn()
        email_row = A.get_delivery(conn, rows[0]["id"])
        assert email_row["status"] == "fallback", \
            f"exhausted EMAIL row must move to 'fallback', got {email_row['status']}"
        webhooks = [r for r in A.list_deliveries(conn, limit=50)
                    if r["channel"] == "WEBHOOK"
                    and r["alert_key"] == email_row["alert_key"]]
        assert len(webhooks) == 1, "one WEBHOOK fallback row must be created"
        assert webhooks[0]["status"] == "pending_retry"
        assert webhooks[0]["attempt"] == 0, "fallback row starts a fresh retry budget"
        assert "EMAIL failed after 3 attempt" in webhooks[0]["error"], webhooks[0]["error"]
        conn.close()
        # Second worker pass: WEBHOOK succeeds -> sent. EMAIL is never
        # tried again and TELEGRAM is never tried at all.
        R._retry_due_deliveries_once()
        conn = _fresh_conn()
        webhook_row = A.get_delivery(conn, webhooks[0]["id"])
        assert webhook_row["status"] == "sent", \
            f"WEBHOOK fallback must deliver, got {webhook_row['status']}"
        # No dead-letter row for THIS notification (other tests share
        # this temp DB, so counts are scoped to this alert_key).
        mine_dlq = [r for r in A.list_dead_letter(conn)
                    if r["alert_key"] == email_row["alert_key"]]
        assert mine_dlq == [], \
            f"this notification must not reach the DLQ, got {mine_dlq}"
        conn.close()
        mine_email = [c for c in fake.calls
                      if c["channel"] == "EMAIL"
                      and c["hostname"] == "node-fb1"]
        assert len(mine_email) == 2, \
            f"EMAIL must be tried exactly twice for node-fb1 (first + one retry), got {len(mine_email)}"
        mine_webhook = [c for c in fake.calls
                        if c["channel"] == "WEBHOOK"
                        and c["hostname"] == "node-fb1"]
        assert len(mine_webhook) == 1, \
            f"WEBHOOK must be tried exactly once for node-fb1, got {len(mine_webhook)}"
        mine_telegram = [c for c in fake.calls
                         if c["channel"] == "TELEGRAM"
                         and c["hostname"] == "node-fb1"]
        assert mine_telegram == [], \
            "TELEGRAM must never be tried once WEBHOOK succeeded"
    finally:
        R._send_by_channel = real_send
    print("PASS fallback fires after retries exhaust (EMAIL fails -> WEBHOOK succeeds); the succeeded channel ends the chain and no channel is tried twice")


def test_all_channels_fail_lands_in_dlq_with_chain_history():
    _seed_fallback_config({"EMAIL": ["WEBHOOK", "TELEGRAM"],
                           "WEBHOOK": ["TELEGRAM"],
                           "TELEGRAM": ["WEBHOOK"]})
    fake = _FakeSender()  # every channel fails (default outcome False)
    real_send = R._send_by_channel
    R._send_by_channel = fake
    try:
        R._deliver_grouped_alert(
            "DISK", "HARDWARE CRITICAL", "Limit Exceeded", "EMAIL",
            [{"hostname": "node-fb2", "metric": "DISK",
              "message": "Disk 98%", "node_id": "NODE-FB2"}])
        rows = _wait_for_deliveries("pending_retry", hostname="node-fb2")
        assert len(rows) == 1
        email_id = rows[0]["id"]
        alert_key = rows[0]["alert_key"]
        # Exhaust EMAIL -> WEBHOOK row appears.
        _set_attempt(email_id, 2, NOW - datetime.timedelta(seconds=1))
        R._retry_due_deliveries_once()
        conn = _fresh_conn()
        webhook_rows = [r for r in A.list_deliveries(conn, limit=50)
                        if r["channel"] == "WEBHOOK"
                        and r["alert_key"] == alert_key]
        assert len(webhook_rows) == 1
        webhook_id = webhook_rows[0]["id"]
        conn.close()
        # Exhaust WEBHOOK -> TELEGRAM row appears.
        _set_attempt(webhook_id, 2, NOW - datetime.timedelta(seconds=1))
        R._retry_due_deliveries_once()
        conn = _fresh_conn()
        telegram_rows = [r for r in A.list_deliveries(conn, limit=50)
                         if r["channel"] == "TELEGRAM"
                         and r["alert_key"] == alert_key]
        assert len(telegram_rows) == 1
        telegram_id = telegram_rows[0]["id"]
        conn.close()
        # Exhaust TELEGRAM -> no channel left: DLQ with chain history.
        _set_attempt(telegram_id, 2, NOW - datetime.timedelta(seconds=1))
        R._retry_due_deliveries_once()
        conn = _fresh_conn()
        dlq = A.list_dead_letter(conn)
        mine = [r for r in dlq if r["alert_key"] == alert_key]
        assert len(mine) == 1, "exactly one DLQ row for this notification"
        assert mine[0]["channel"] == "TELEGRAM"
        for channel in ("EMAIL", "WEBHOOK", "TELEGRAM"):
            assert "%s failed after 3 attempt" % channel in mine[0]["error"], \
                f"DLQ error must carry the full chain history, got: {mine[0]['error']}"
        assert A.get_delivery(conn, email_id)["status"] == "fallback"
        assert A.get_delivery(conn, webhook_id)["status"] == "fallback"
        assert A.failed_notification_count(conn) >= 1
        conn.close()
        assert len([c for c in fake.calls
                    if c["channel"] == "EMAIL"
                    and c["hostname"] == "node-fb2"]) == 2
        assert len([c for c in fake.calls
                    if c["channel"] == "WEBHOOK"
                    and c["hostname"] == "node-fb2"]) == 1
        assert len([c for c in fake.calls
                    if c["channel"] == "TELEGRAM"
                    and c["hostname"] == "node-fb2"]) == 1
    finally:
        R._send_by_channel = real_send
    print("PASS all-fail lands in the DLQ with the full chain history (EMAIL -> WEBHOOK -> TELEGRAM, each failed after 3 attempts)")


def test_sent_row_blocks_fallback():
    conn = _fresh_conn()
    key = "NODE-X|CPU|HARDWARE CRITICAL"
    dl_id = A.log_delivery(conn, channel="email", target="ops@example.com",
                           hostname="node-x", metric="CPU",
                           severity="critical", status="dead_letter",
                           attempt=3, alert_key=key)
    # The same notification already got through on TELEGRAM (e.g. a
    # manual retry succeeded after the EMAIL row died).
    A.log_delivery(conn, channel="telegram", target="12345",
                   hostname="node-x", metric="CPU", severity="critical",
                   status="sent", attempt=1, alert_key=key)
    outcome, new_id, nxt = A.handle_exhausted_delivery(
        conn, dl_id, {"EMAIL": ["WEBHOOK", "TELEGRAM"]})
    assert (outcome, new_id, nxt) == (None, None, None), \
        "a sent row for the same notification must block any fallback"
    assert A.get_delivery(conn, dl_id)["status"] == "dead_letter"
    # A non-dead-letter row is never a fallback candidate either.
    pending_id = A.log_delivery(conn, channel="email", target="ops@example.com",
                                hostname="node-y", metric="CPU",
                                status="pending_retry", attempt=1,
                                alert_key="NODE-Y|CPU|HARDWARE CRITICAL")
    assert A.handle_exhausted_delivery(
        conn, pending_id, {"EMAIL": ["WEBHOOK"]}) == (None, None, None)
    assert A.handle_exhausted_delivery(
        conn, 999999, {"EMAIL": ["WEBHOOK"]}) == (None, None, None)
    conn.close()
    print("PASS fallback never re-sends to a notification that already succeeded, and never acts on a non-dead-letter row")


def test_cyclic_config_cannot_loop():
    conn = _fresh_conn()
    key = "NODE-Z|CPU|HARDWARE CRITICAL"
    # EMAIL was already tried for this notification (its row moved to
    # "fallback" when WEBHOOK took over).
    A.log_delivery(conn, channel="email", target="ops@example.com",
                   hostname="node-z", metric="CPU", status="fallback",
                   attempt=3, alert_key=key)
    dl_id = A.log_delivery(conn, channel="webhook", target="hooks.example.com",
                           hostname="node-z", metric="CPU",
                           status="dead_letter", attempt=3, alert_key=key)
    # Deliberately cyclic config: WEBHOOK -> EMAIL -> WEBHOOK ...
    # The tried list (EMAIL already tried, WEBHOOK dead-letter) leaves
    # no untried channel, so the row stays dead-letter.
    outcome, new_id, nxt = A.handle_exhausted_delivery(
        conn, dl_id, {"WEBHOOK": ["EMAIL"], "EMAIL": ["WEBHOOK"]})
    assert outcome == "dead_letter" and new_id is None and nxt is None, \
        f"cyclic config must terminate with the row dead-letter, got {outcome}/{new_id}/{nxt}"
    assert A.get_delivery(conn, dl_id)["status"] == "dead_letter"
    conn.close()
    print("PASS a cyclic fallback config cannot loop: the tried-channels list from the delivery log terminates the chain")


# ---------------------------------------------------------------------------
# 3. Escalation re-notify (core state machine)
# ---------------------------------------------------------------------------

def test_escalation_timing_per_severity():
    conn = _fresh_conn()
    crit = A.register_incident(
        conn, "NODE-E1|CPU", "node-e1", "NODE-E1", "CPU", "critical",
        "EMAIL", "HARDWARE CRITICAL", "Limit Exceeded", "CPU 95%",
        CFG, now=NOW)
    assert crit is not None
    # Critical first delay is 30 minutes: not due at +29, due at +30.
    assert A.due_escalations(conn, CFG, now=NOW + datetime.timedelta(minutes=29)) == []
    due = A.due_escalations(conn, CFG, now=NOW + datetime.timedelta(minutes=30))
    assert [r["id"] for r in due] == [crit]
    # Warning first delay is 120 minutes. At +119 only the critical
    # incident is due; at +120 the warning one joins it.
    warn = A.register_incident(
        conn, "NODE-E2|RAM", "node-e2", "NODE-E2", "RAM", "warning",
        "EMAIL", "HARDWARE WARNING", "Limit Exceeded", "RAM 88%",
        CFG, now=NOW)
    due = A.due_escalations(conn, CFG, now=NOW + datetime.timedelta(minutes=119))
    assert [r["id"] for r in due] == [crit], \
        f"at +119m only the critical incident is due, got {[r['id'] for r in due]}"
    due = A.due_escalations(conn, CFG, now=NOW + datetime.timedelta(minutes=120))
    assert warn in [r["id"] for r in due]
    conn.close()
    print("PASS escalation timing is per severity: critical first re-notify at 30 min, warning at 120 min")


def test_escalation_repeat_interval_and_cap():
    conn = _fresh_conn()
    cfg = dict(CFG)
    cfg["max_repeats"] = 2
    esc_id = A.register_incident(
        conn, "NODE-E3|CPU", "node-e3", "NODE-E3", "CPU", "critical",
        "EMAIL", "HARDWARE CRITICAL", "Limit Exceeded", "CPU 95%",
        cfg, now=NOW)
    t = NOW + datetime.timedelta(minutes=30)
    # Repeat 1: next re-notify 60 minutes later (critical repeat).
    count = A.record_escalation_sent(conn, esc_id, cfg, now=t)
    assert count == 1
    row = A.get_escalation(conn, esc_id)
    assert row["next_escalation_at"] == _iso(t + datetime.timedelta(minutes=60)), \
        f"critical repeat must be +60m, got {row['next_escalation_at']}"
    # Repeat 2 (the cap): next is cleared, never scheduled again.
    t2 = t + datetime.timedelta(minutes=60)
    count = A.record_escalation_sent(conn, esc_id, cfg, now=t2)
    assert count == 2
    row = A.get_escalation(conn, esc_id)
    assert row["next_escalation_at"] is None, \
        "after the cap the incident must schedule no further re-notify"
    assert A.due_escalations(conn, cfg, now=t2 + datetime.timedelta(days=1)) == []
    assert A.escalation_cap_note(cfg).startswith("At most 2 reminders")
    conn.close()
    print("PASS escalation repeats at the per-severity interval (critical +60m) and stops at the cap (max 2, then no further schedule)")


def test_escalation_stops_on_ack_and_never_renotifies_resolved():
    conn = _fresh_conn()
    esc_id = A.register_incident(
        conn, "NODE-E4|CPU", "node-e4", "NODE-E4", "CPU", "critical",
        "EMAIL", "HARDWARE CRITICAL", "Limit Exceeded", "CPU 95%",
        CFG, now=NOW)
    # Ack before the first re-notify: nothing is ever due again.
    assert A.acknowledge_incident(conn, esc_id, by="admin",
                                  now=NOW + datetime.timedelta(minutes=10)) is True
    due_ids = [r["id"] for r in A.due_escalations(
        conn, CFG, now=NOW + datetime.timedelta(days=1))]
    assert esc_id not in due_ids, "an acknowledged incident must never be due again"
    assert A.record_escalation_sent(conn, esc_id, CFG, now=NOW) is None
    assert A.acknowledge_incident(conn, esc_id, by="admin") is False
    # A second incident: resolve stops it the same way.
    esc2 = A.register_incident(
        conn, "NODE-E5|CPU", "node-e5", "NODE-E5", "CPU", "critical",
        "EMAIL", "HARDWARE CRITICAL", "Limit Exceeded", "CPU 95%",
        CFG, now=NOW)
    assert A.resolve_incident(conn, "NODE-E5|CPU",
                              now=NOW + datetime.timedelta(minutes=5)) is True
    due_ids = [r["id"] for r in A.due_escalations(
        conn, CFG, now=NOW + datetime.timedelta(days=1))]
    assert esc2 not in due_ids, "a resolved incident must never be due again"
    row = A.get_escalation(conn, esc2)
    assert row["status"] == "resolved" and row["resolved_at"] is not None
    assert A.resolve_incident(conn, "NODE-E5|CPU") is False
    conn.close()
    print("PASS acknowledging stops all further repeats immediately; a resolved incident never re-notifies")


def test_escalation_severity_worsening_rearms():
    conn = _fresh_conn()
    esc_id = A.register_incident(
        conn, "NODE-E6|CPU", "node-e6", "NODE-E6", "CPU", "warning",
        "EMAIL", "HARDWARE WARNING", "Limit Exceeded", "CPU 80%",
        CFG, now=NOW)
    # One warning repeat already sent.
    A.record_escalation_sent(conn, esc_id, CFG,
                            now=NOW + datetime.timedelta(minutes=120))
    row = A.get_escalation(conn, esc_id)
    assert row["escalation_count"] == 1
    # The same incident worsens to critical: count resets and the
    # timer re-arms at the critical first delay (30 min from now).
    t2 = NOW + datetime.timedelta(minutes=130)
    A.register_incident(
        conn, "NODE-E6|CPU", "node-e6", "NODE-E6", "CPU", "critical",
        "EMAIL", "HARDWARE CRITICAL", "Limit Exceeded", "CPU 96%",
        CFG, now=t2)
    row = A.get_escalation(conn, esc_id)
    assert row["severity"] == "critical"
    assert row["escalation_count"] == 0, "worsening severity must reset the repeat count"
    assert row["next_escalation_at"] == _iso(t2 + datetime.timedelta(minutes=30))
    # A re-fire at the same severity does NOT reset the timer.
    A.register_incident(
        conn, "NODE-E6|CPU", "node-e6", "NODE-E6", "CPU", "critical",
        "EMAIL", "HARDWARE CRITICAL", "Limit Exceeded", "CPU 96%",
        CFG, now=t2 + datetime.timedelta(minutes=5))
    row = A.get_escalation(conn, esc_id)
    assert row["next_escalation_at"] == _iso(t2 + datetime.timedelta(minutes=30)), \
        "a same-severity re-fire must leave the running timer alone"
    conn.close()
    print("PASS warning -> critical re-arms the escalation timer at the critical delay with a reset count; a same-severity re-fire leaves the timer alone")


def test_escalation_config_validation():
    ok, _ = A.validate_escalation_config(dict(CFG))
    assert ok
    bad = dict(CFG)
    bad["first_delay_minutes"] = {"critical": 0, "warning": 120}
    ok, error = A.validate_escalation_config(bad)
    assert not ok and "at least 1 minute" in error, error
    bad = dict(CFG)
    bad["max_repeats"] = 25
    ok, error = A.validate_escalation_config(bad)
    assert not ok and "0 to 24" in error, error
    bad = dict(CFG)
    bad["max_repeats"] = -1
    assert A.validate_escalation_config(bad)[0] is False
    # A partial save keeps the defaults for the missing half.
    merged = A.normalise_escalation_config(
        {"enabled": True, "first_delay_minutes": {"critical": 15},
         "repeat_minutes": {"critical": 30}, "max_repeats": 3})
    assert merged["first_delay_minutes"]["warning"] == 120
    assert merged["repeat_minutes"]["warning"] == 240
    assert merged["first_delay_minutes"]["critical"] == 15
    print("PASS escalation config validation: intervals must be >= 1 minute, max repeats 0-24, partial saves keep defaults")


# ---------------------------------------------------------------------------
# 4. Escalation worker (receiver-level, simulated channel)
# ---------------------------------------------------------------------------

def test_escalation_worker_sends_once_labelled_and_stops_on_ack():
    # The API test may have saved a different escalation config, so
    # pin the defaults back first: this test asserts "1 of 5".
    conn = _fresh_conn()
    conn.execute(
        "INSERT OR REPLACE INTO system_settings VALUES (?, ?)",
        ("alert_escalation", json.dumps(CFG)))
    conn.commit()
    conn.close()
    fake = _FakeSender()
    fake.outcomes = {"EMAIL": True}
    real_send = R._send_by_channel
    R._send_by_channel = fake
    try:
        conn = _fresh_conn()
        esc_id = A.register_incident(
            conn, "NODE-E7|CPU", "node-e7", "NODE-E7", "CPU", "critical",
            "EMAIL", "HARDWARE CRITICAL", "Limit Exceeded", "CPU 95%",
            CFG, now=datetime.datetime.now() - datetime.timedelta(minutes=31))
        conn.close()
        R._escalation_worker_once()
        # Other tests share this temp DB and may have left due open
        # incidents behind, so the assertion is scoped to this
        # incident's hostname: exactly one re-notify for node-e7.
        mine = [c for c in fake.calls if c["hostname"] == "node-e7"]
        assert len(mine) == 1, f"one re-notify must be sent for node-e7, got {len(mine)}"
        call = mine[0]
        assert call["channel"] == "EMAIL"
        assert call["header"].startswith("ESCALATED"), \
            f"re-notify header must be labelled ESCALATED, got {call['header']!r}"
        assert "Escalation 1 of 5" in call["message"]
        assert "still unacknowledged" in call["message"]
        rows = _wait_for_deliveries("sent", hostname="node-e7")
        assert len(rows) == 1 and rows[0]["status_header"].startswith("ESCALATED"), \
            "the re-notify must be logged in the delivery log as an escalation"
        # Acknowledge: the worker must never send again.
        conn = _fresh_conn()
        assert A.acknowledge_incident(conn, esc_id, by="admin") is True
        conn.close()
        R._escalation_worker_once()
        mine = [c for c in fake.calls if c["hostname"] == "node-e7"]
        assert len(mine) == 1, "acknowledging must stop all further repeats immediately"
    finally:
        R._send_by_channel = real_send
    print("PASS escalation worker sends exactly one labelled re-notify for a due unacknowledged critical and stops the moment it is acknowledged")


# ---------------------------------------------------------------------------
# 5. Badge count matches the delivery log exactly
# ---------------------------------------------------------------------------

def test_badge_count_matches_delivery_log():
    conn = _fresh_conn()
    # Other tests share this temp DB, so the badge assertions below
    # are deltas against the count before this test seeds its rows.
    baseline = A.failed_notification_count(conn)
    dl1 = A.log_delivery(conn, channel="email", target="ops@example.com",
                         hostname="node-b1", metric="CPU",
                         status="dead_letter", attempt=3)
    dl2 = A.log_delivery(conn, channel="webhook", target="hooks.example.com",
                         hostname="node-b2", metric="RAM",
                         status="dead_letter", attempt=3)
    A.log_delivery(conn, channel="telegram", target="12345",
                   hostname="node-b3", metric="CPU", status="sent", attempt=1)
    A.log_delivery(conn, channel="email", target="ops@example.com",
                   hostname="node-b4", metric="CPU",
                   status="pending_retry", attempt=1)
    A.log_delivery(conn, channel="email", target="ops@example.com",
                   hostname="node-b5", metric="CPU", status="discarded",
                   attempt=3)
    A.log_delivery(conn, channel="email", target="ops@example.com",
                   hostname="node-b6", metric="CPU", status="fallback",
                   attempt=3)
    assert A.failed_notification_count(conn) == baseline + 2, \
        "badge must count exactly the dead-letter rows (sent, retrying, discarded and in-flight-fallback rows are not failures)"
    # Retry one dead-letter row: it leaves the DLQ, the count drops.
    assert A.retry_dead_letter(conn, dl1) is True
    assert A.failed_notification_count(conn) == baseline + 1
    # Discard the other: the count returns to baseline.
    assert A.discard_dead_letter(conn, dl2) is True
    assert A.failed_notification_count(conn) == baseline
    conn.close()
    print("PASS badge count matches the delivery log exactly (dead-letter only), and clears when rows are retried or discarded")


# ---------------------------------------------------------------------------
# 6. Badge + config API (through the real endpoints)
# ---------------------------------------------------------------------------

def _mini_app():
    from fastapi import FastAPI
    from app.api import auth as auth_api
    from app.api import alerts as alerts_api
    app = FastAPI()
    app.include_router(auth_api.router)
    app.include_router(alerts_api.router)
    return app


def test_badge_and_config_api():
    from fastapi.testclient import TestClient
    client = TestClient(_mini_app(), raise_server_exceptions=False)
    res = client.post("/api/v1/auth/login",
                      json={"username": "admin", "password": "admin@123"})
    assert res.status_code == 200, res.text
    headers = {"Authorization": f"Bearer {res.json()['access_token']}"}

    # Badge before seeding (other tests share this temp DB, so the
    # assertion is a delta, not an absolute count).
    before = client.get("/api/v1/alerts/badge", headers=headers)
    assert before.status_code == 200, before.text
    base_failed = before.json()["failed_count"]
    base_dlq = before.json()["dead_letter_count"]

    conn = _fresh_conn()
    A.log_delivery(conn, channel="email", target="ops@example.com",
                   hostname="node-api1", metric="CPU",
                   status="dead_letter", attempt=3)
    conn.close()

    badge = client.get("/api/v1/alerts/badge", headers=headers)
    assert badge.status_code == 200, badge.text
    assert badge.json()["failed_count"] == base_failed + 1, badge.json()
    assert badge.json()["dead_letter_count"] == base_dlq + 1

    # Fallback config: invalid chains refused, valid chains saved.
    bad = client.put("/api/v1/alerts/fallback-config",
                     json={"enabled": True,
                           "chains": {"EMAIL": ["EMAIL"]}}, headers=headers)
    assert bad.status_code == 200 and bad.json()["status"] == "error", bad.text
    assert "itself" in bad.json()["message"]
    good = client.put("/api/v1/alerts/fallback-config",
                      json={"enabled": True,
                            "chains": {"EMAIL": ["WEBHOOK", "TELEGRAM"],
                                       "WEBHOOK": ["TELEGRAM"]}},
                      headers=headers)
    assert good.status_code == 200 and good.json()["status"] == "success", good.text
    got = client.get("/api/v1/alerts/fallback-config", headers=headers)
    assert got.json()["chains"]["EMAIL"] == ["WEBHOOK", "TELEGRAM"], got.json()

    # Escalation config: invalid intervals refused, valid saved.
    bad_esc = client.put("/api/v1/alerts/escalation-config",
                         json={"enabled": True,
                               "first_delay_minutes": {"critical": 0, "warning": 120},
                               "repeat_minutes": {"critical": 60, "warning": 240},
                               "max_repeats": 5}, headers=headers)
    assert bad_esc.json()["status"] == "error", bad_esc.text
    good_esc = client.put("/api/v1/alerts/escalation-config",
                          json={"enabled": True,
                                "first_delay_minutes": {"critical": 15, "warning": 90},
                                "repeat_minutes": {"critical": 45, "warning": 180},
                                "max_repeats": 3}, headers=headers)
    assert good_esc.status_code == 200 and good_esc.json()["status"] == "success", good_esc.text
    assert good_esc.json()["max_repeats"] == 3
    assert good_esc.json()["cap_note"].startswith("At most 3 reminders")
    got_esc = client.get("/api/v1/alerts/escalation-config", headers=headers)
    assert got_esc.json()["first_delay_minutes"]["critical"] == 15

    # Escalations list + acknowledge through the API.
    conn = _fresh_conn()
    esc_id = A.register_incident(
        conn, "NODE-API|CPU", "node-api", "NODE-API", "CPU", "critical",
        "EMAIL", "HARDWARE CRITICAL", "Limit Exceeded", "CPU 95%",
        CFG, now=NOW)
    conn.close()
    lst = client.get("/api/v1/alerts/escalations", headers=headers)
    assert lst.status_code == 200, lst.text
    assert any(e["id"] == esc_id for e in lst.json()["escalations"]), lst.json()
    ack = client.post(f"/api/v1/alerts/escalations/{esc_id}/acknowledge",
                      headers=headers)
    assert ack.status_code == 200 and ack.json()["status"] == "success", ack.text
    ack2 = client.post(f"/api/v1/alerts/escalations/{esc_id}/acknowledge",
                       headers=headers)
    assert ack2.json()["status"] == "error", "acknowledging twice must fail honestly"
    print("PASS badge + config + escalation-ack API: badge counts the real dead-letter rows; invalid configs refused; valid configs saved and read back; acknowledge works once")


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_") and callable(v)]
    failed = 0
    for fn in tests:
        try:
            fn()
        except Exception as exc:
            failed += 1
            print(f"FAIL {fn.__name__}: {exc!r}")
    print(f"{len(tests) - failed}/{len(tests)} channel-fallback tests passed")
    sys.exit(1 if failed else 0)
