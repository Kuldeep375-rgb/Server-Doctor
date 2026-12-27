"""Package 05 acceptance tests (P0 clone merge).

Temp/in-memory DBs only. No network, no provider I/O: SNMP transport
and queue_alert are mocked. Each suite runs in its own process.
"""
import json
import os
import sqlite3
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch

from app.core import check_producers, dashboard_store, sd05, sd_next

NOW = 1_700_000_000


def make_db(path=":memory:"):
    d = sqlite3.connect(path)
    d.executescript("""
    CREATE TABLE incident_logs(timestamp,node_id,hostname,service,
        incident_type,message,status,suppressed);
    CREATE TABLE node_metrics(timestamp,cpu,ram,disk);
    CREATE TABLE telephony_node_profiles(node_id,profile_key,enabled);
    CREATE TABLE network_devices(id,poll_interval_sec,enabled);
    CREATE TABLE resource_rules(node_id,metric,sd_rule_id,is_active);
    CREATE TABLE service_rules(node_id,service_name,desired_state);
    INSERT INTO network_devices VALUES('sw',60,1);
    INSERT INTO telephony_node_profiles VALUES('pbx','freepbx_asterisk',1);
    """)
    dashboard_store.migrate(d)
    sd_next.migrate(d)
    check_producers.migrate(d)
    sd05.migrate(d)
    return d


class Acceptance(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        self.addCleanup(self.db.close)

    def pub(self, family, owner, source, levels, now=NOW, muted=False,
            rev=None, channel="TELEGRAM"):
        return sd05.publish(self.db, family, owner, source, owner,
                            rev or sd05.reserve(self.db), now, levels,
                            muted, channel, now)

    def cases(self):
        return self.db.execute(
            "SELECT node,condition,severity,muted FROM sd_cases "
            "WHERE ended IS NULL").fetchall()

    def events(self):
        return self.db.execute(
            "SELECT action,channel,label FROM sd_check_events "
            "ORDER BY id").fetchall()

    def coverage(self, now=NOW, fleet=(), blockers=()):
        with self.db:
            self.db.execute("BEGIN")
            return sd05.coverage(self.db, list(fleet), now, [], blockers)

    # --- telephony -------------------------------------------------
    def test_trunk_fail_and_recover(self):
        a = self.pub("telephony", "pbx", "agent",
                     {"ami": "ok", "trunk:carrier": "critical"})
        self.assertEqual(a["trunk:carrier"], "CRITICAL")
        self.assertEqual(len(self.cases()), 1)
        a = self.pub("telephony", "pbx", "agent",
                     {"ami": "ok", "trunk:carrier": "ok"}, now=NOW + 60)
        self.assertEqual(a["trunk:carrier"], "RESOLVED")
        self.assertEqual(self.cases(), [])
        self.assertEqual([e[0] for e in self.events()],
                         ["CRITICAL", "RESOLVED"])

    def test_ami_fail_is_warning_not_trunk_critical(self):
        levels = sd05.pbx({"ami_reachable": False, "ami_logged_in": False},
                          {"ami": True}, [])
        self.assertEqual(levels, {"ami": "warning"})
        self.pub("telephony", "pbx", "agent", levels)
        self.assertEqual([c[2] for c in self.cases()], ["warning"])
        # Auth failure is also a probe warning, never critical.
        levels = sd05.pbx({"ami_reachable": True, "ami_logged_in": False},
                          {"ami": True}, [])
        self.assertEqual(levels, {"ami": "warning"})

    def test_agent_fail_external_available_independent(self):
        self.pub("telephony", "pbx", "agent",
                 {"ami": "ok", "trunk:carrier": "critical"})
        # External view healthy must not resolve the agent trunk case.
        self.pub("telephony", "pbx", "external",
                 {"ami": "ok", "trunk:carrier": "ok"})
        open_cases = self.cases()
        self.assertEqual(len(open_cases), 1)
        self.assertIn("agent:freepbx_asterisk", open_cases[0][1])

    def test_required_trunk_missing_from_snapshot(self):
        with self.db:
            sd05.watch(self.db, "telephony", "pbx", "agent",
                       "trunk:required")
        self.pub("telephony", "pbx", "agent", {"ami": "ok"})
        self.pub("telephony", "pbx", "external", {"ami": "ok"})
        cov = self.coverage()
        self.assertFalse(cov["ready"])
        self.assertTrue(any("Telephony checks" in g for g in cov["gaps"]))
        self.assertEqual(self.cases(), [])  # missing != fabricated fail

    def test_esl_warning_and_recovery(self):
        with self.db:
            self.db.execute("UPDATE telephony_node_profiles "
                            "SET profile_key='freeswitch'")
        self.pub("telephony", "pbx", "agent",
                 sd05.pbx({"esl_reachable": False}, {"ami": False}, []))
        self.assertEqual([c[2] for c in self.cases()], ["warning"])
        a = self.pub("telephony", "pbx", "agent",
                     sd05.pbx({"esl_reachable": True}, {"ami": False}, []),
                     now=NOW + 60)
        self.assertEqual(a["esl"], "RESOLVED")
        self.assertEqual(self.cases(), [])

    def test_mysql_profile_never_esl_incident(self):
        with self.db:
            self.db.execute("UPDATE telephony_node_profiles "
                            "SET profile_key='mysql_mariadb'")
        self.assertIsNone(sd05.config(self.db, "telephony", "pbx", "agent"))
        a = self.pub("telephony", "pbx", "agent", {"esl": "warning"})
        self.assertEqual(a, {})
        self.assertEqual(self.cases(), [])
        cov = self.coverage()
        self.assertFalse(cov["ready"])
        self.assertTrue(any("not supported" in g
                            for g in cov["gaps"]))

    def test_profile_removal_open_incident_not_recovered(self):
        self.pub("telephony", "pbx", "agent",
                 {"ami": "ok", "trunk:carrier": "critical"})
        with self.db:
            self.db.execute("DELETE FROM telephony_node_profiles")
        self.assertEqual(len(self.cases()), 1)  # still open, honest
        cov = self.coverage()
        self.assertFalse(cov["ready"])
        self.assertTrue(any("Retired monitor" in g for g in cov["gaps"]))

    def test_unknown_preserves_open_case(self):
        self.pub("telephony", "pbx", "agent",
                 {"ami": "ok", "trunk:carrier": "critical"})
        a = self.pub("telephony", "pbx", "agent", {"ami": "unknown"},
                     now=NOW + 60)
        self.assertEqual(a["trunk:carrier"], "gap")
        self.assertEqual(len(self.cases()), 1)

    # --- network ---------------------------------------------------
    def test_snmp_auth_fail_warning_not_device_off(self):
        levels = sd05.network({"error": "authentication failed",
                               "status": "degraded"})
        self.assertEqual(levels, {"device": "warning"})
        self.pub("network", "sw", "snmp", levels)
        self.assertEqual([c[2] for c in self.cases()], ["warning"])
        self.assertTrue(self.cases()[0][0].startswith("network:"))

    def test_interface_fail_recover_and_unused_port(self):
        with self.db:
            sd05.watch(self.db, "network", "sw", "snmp", "iface:1")
        a = self.pub("network", "sw", "snmp",
                     {"device": "ok", "iface:1": "critical",
                      "iface:9": "critical"})
        self.assertEqual(a["iface:1"], "CRITICAL")
        self.assertNotIn("iface:9", a)  # unused port unmonitored
        self.assertEqual(len(self.cases()), 1)
        a = self.pub("network", "sw", "snmp",
                     {"device": "ok", "iface:1": "ok"}, now=NOW + 60)
        self.assertEqual(a["iface:1"], "RESOLVED")
        self.assertEqual(self.cases(), [])

    def test_no_duplicate_legacy_and_new_notifications(self):
        from app.core import network
        d = self.db
        d.execute("DROP TABLE network_devices")
        network.ensure_network_tables(d)
        with patch.object(network, "_encrypt", return_value=""):
            network.create_device(d, "sw", "Switch", "192.0.2.1",
                                  community="fixture")
        with patch.object(network, "_device_credentials",
                          return_value=("", {})), \
             patch.object(network, "snmp_get",
                          return_value={"error": "timeout"}), \
             patch.object(network, "_alert_transition") as legacy, \
             patch("app.core.db.maintenance_active", return_value=False):
            network.poll_device(d, {"id": "sw", "host": "192.0.2.1"},
                                now=int(time.time()))
        legacy.assert_not_called()
        self.assertEqual(len(self.events()), 1)
        legacy_rows = d.execute(
            "SELECT count(*) FROM incident_logs WHERE sd_key IS NULL "
            "AND upper(service)='NETWORK'").fetchone()[0]
        self.assertEqual(legacy_rows, 0)

    # --- maintenance / ordering / coverage -------------------------
    def test_maintenance_multi_cycle(self):
        self.pub("network", "sw", "snmp", {"device": "warning"},
                 muted=True)
        self.assertEqual(len(self.cases()), 1)
        self.assertEqual(self.cases()[0][3], 1)  # muted case visible
        self.assertEqual(self.events(), [])
        a = self.pub("network", "sw", "snmp", {"device": "ok"},
                     now=NOW + 60, muted=True)
        self.assertEqual(a["device"], "RESOLVED")
        self.assertEqual(self.events(), [])  # muted recovery not sent
        a = self.pub("network", "sw", "snmp", {"device": "warning"},
                     now=NOW + 120, muted=False)
        self.assertEqual(a["device"], "WARNING")
        self.assertEqual(len(self.events()), 1)

    def test_older_after_newer_rejected(self):
        old, new = sd05.reserve(self.db), sd05.reserve(self.db)
        self.pub("telephony", "pbx", "agent",
                 {"ami": "ok", "trunk:carrier": "critical"}, rev=new)
        a = self.pub("telephony", "pbx", "agent",
                     {"ami": "ok", "trunk:carrier": "ok"}, rev=old)
        self.assertEqual(a["ami"], "replay")
        self.assertEqual(len(self.cases()), 1)

    def test_healthy_stale_healthy_and_freshness_windows(self):
        self.pub("network", "sw", "snmp", {"device": "ok"})
        self.pub("telephony", "pbx", "agent", {"ami": "ok"})
        self.pub("telephony", "pbx", "external", {"ami": "ok"})
        self.assertTrue(self.coverage(NOW + 60)["ready"])
        # network ttl max(90,3*60)=180, telephony 180
        self.assertFalse(self.coverage(NOW + 181)["ready"])
        self.pub("network", "sw", "snmp", {"device": "ok"}, now=NOW + 200)
        self.pub("telephony", "pbx", "agent", {"ami": "ok"}, now=NOW + 200)
        self.pub("telephony", "pbx", "external", {"ami": "ok"},
                 now=NOW + 200)
        self.assertTrue(self.coverage(NOW + 210)["ready"])

    def test_fresh_zero_monitors_ready(self):
        d = make_db()
        self.addCleanup(d.close)
        with d:
            d.execute("DELETE FROM network_devices")
            d.execute("DELETE FROM telephony_node_profiles")
        with d:
            d.execute("BEGIN")
            cov = sd05.coverage(d, [], NOW, [], [])
        self.assertTrue(cov["ready"])
        self.assertEqual(cov["gaps"], [])

    def test_coverage_query_failure_is_visible(self):
        stripped = sqlite3.connect(":memory:")
        self.addCleanup(stripped.close)
        stripped.executescript("""
        CREATE TABLE incident_logs(timestamp,node_id,hostname,service,
            incident_type,message,status,suppressed);
        CREATE TABLE node_metrics(timestamp,cpu,ram,disk);""")
        dashboard_store.migrate(stripped)
        sd_next.migrate(stripped)

        def mod(**kw):
            m = types.ModuleType("fixture")
            vars(m).update(kw)
            return m

        user = lambda: {"role": "ADMINISTRATOR", "username": "tester"}
        mocks = {
            "app.core.state": mod(REALTIME_NODES={}),
            "app.core.auth": mod(get_current_user=user,
                                 require_permission=lambda _: user),
            "app.core.db": mod(
                get_safe_conn=lambda: _NoClose(stripped),
                maintenance_active=lambda _: False),
            "app.core.alerts": mod(failed_notification_count=lambda _: 0),
        }
        sys.modules.pop("app.api.dashboard", None)
        with patch.dict(sys.modules, mocks):
            from app.api import dashboard
            body = json.loads(dashboard.build_snapshot([], NOW))
        sys.modules.pop("app.api.dashboard", None)
        self.assertIn("Monitoring coverage unavailable.", body["gaps"])
        self.assertFalse(body["coverage_ready"])

    def test_configured_channel_not_hardcoded(self):
        self.db.execute("CREATE TABLE node_services(node_id,channel)")
        self.db.execute("INSERT INTO node_services VALUES('pbx','EMAIL')")
        self.db.commit()
        with patch("app.core.db.maintenance_active", return_value=False):
            sd05.emit(self.db, "telephony", "pbx", "agent", "PBX",
                      sd05.reserve(self.db), NOW,
                      {"ami": "warning"}, now=NOW)
        self.assertEqual(self.events()[0][1], "EMAIL")

    def test_coverage_100_nodes_fast(self):
        fleet = [dict(id="n%d" % i, host="h%d" % i, state="online")
                 for i in range(100)]
        started = time.monotonic()
        cov = self.coverage(fleet=fleet)
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 2.0)
        self.assertEqual(cov["totals"].get("heartbeat"), 100)


class _NoClose:
    """Proxy so build_snapshot's closing() does not close the fixture."""
    def __init__(self, conn):
        self._conn = conn

    def __getattr__(self, name):
        return getattr(self._conn, name)

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type is None:
            self._conn.commit()
        else:
            self._conn.rollback()
        return False


class RestartAndAck(unittest.TestCase):
    """Pending notification survives restart; ACK during retry cancels."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "clone.sqlite")
        d = make_db(self.path)
        sd05.publish(d, "network", "sw", "snmp", "Switch",
                     sd05.reserve(d), NOW, {"device": "warning"},
                     False, "TELEGRAM", NOW)
        d.close()  # simulated restart: event still pending

    def dispatch(self, queue_result, calls):
        fake = types.ModuleType("app.api.receiver")

        def queue_alert(*args, **kwargs):
            calls.append((args, kwargs))
            return queue_result

        fake.queue_alert = queue_alert
        with patch.dict(sys.modules, {"app.api.receiver": fake}), \
             patch.object(check_producers, "_conn",
                          lambda: sqlite3.connect(self.path)):
            return check_producers.dispatch_check_events()

    def event_row(self):
        d = sqlite3.connect(self.path)
        try:
            return d.execute(
                "SELECT accepted,claimed_at,case_id,generation "
                "FROM sd_check_events").fetchone()
        finally:
            d.close()

    def test_restart_pending_notification_dispatched_once(self):
        self.assertIsNone(self.event_row()[0])
        calls = []
        self.assertEqual(self.dispatch("queued", calls), 1)
        self.assertEqual(len(calls), 1)
        self.assertIsNotNone(self.event_row()[0])
        calls2 = []
        self.assertEqual(self.dispatch("queued", calls2), 0)
        self.assertEqual(calls2, [])  # no duplicate after restart

    def test_ack_during_retry_cancels_send(self):
        calls = []
        # First attempt fails at provider: event stays pending (lease).
        self.assertEqual(self.dispatch("error", calls), 0)
        self.assertEqual(len(calls), 1)
        accepted, claimed_at, case_id, generation = self.event_row()
        self.assertIsNone(accepted)
        d = sqlite3.connect(self.path)
        try:
            acked = sd_next.ack_case(d, case_id, "operator", "warning",
                                     generation)
            self.assertIsNotNone(acked)
            # Lease expires, dispatcher retries.
            d.execute("UPDATE sd_check_events SET claimed_at=?",
                      (int(time.time()) - 10000,))
            d.commit()
        finally:
            d.close()
        calls2 = []
        self.assertEqual(self.dispatch("queued", calls2), 0)
        self.assertEqual(calls2, [])  # ACKed: never sent
        self.assertLess(self.event_row()[0], 0)  # cancelled marker


if __name__ == "__main__":
    unittest.main()
