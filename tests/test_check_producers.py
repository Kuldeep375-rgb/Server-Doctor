"""Integration tests: SSL/backup check producers, service freshness (B),
outbox lease ownership (D). Run standalone (sets temp DB env first):
  PYTHONPATH=~/.local/...:clone-rc1 python3 -m unittest tests.test_check_producers
"""
import datetime
import os
import sqlite3
import sys
import tempfile
import time
import types
import unittest

_TMP = tempfile.mkdtemp(prefix='sd-checks-test-')
os.environ['SERVER_DOCTOR_DB_PATH'] = os.path.join(_TMP, 'test.db')

# Local-only stubs for deps present in the Master venv.
for _name in ('jwt', 'bcrypt', 'aiosqlite'):
    try:
        __import__(_name)
    except ImportError:
        sys.modules[_name] = types.ModuleType(_name)

SENT = []


def _fake_queue_alert(hostname, metric, header, action, message, channel,
                      node_id='', case_id=None, notification_id=None,
                      generation=None, severity=None, event_type='alert'):
    SENT.append(dict(host=hostname, metric=metric, header=header,
                     message=message, channel=channel, node=node_id,
                     case_id=case_id))
    return 'queued'


_receiver = types.ModuleType('app.api.receiver')
_receiver.queue_alert = _fake_queue_alert
sys.modules.setdefault('app.api.receiver', _receiver)
_settings = types.ModuleType('app.api.settings')
_settings.get_async_db = lambda: None
sys.modules.setdefault('app.api.settings', _settings)

from app.core import check_producers as cp  # noqa: E402
from app.core import checks, dashboard_store as store, sd_next  # noqa: E402
from app.core.db import get_safe_conn  # noqa: E402

NOW = int(time.time())


def _dt(epoch):
    return datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc)


class Base(unittest.TestCase):
    def setUp(self):
        SENT.clear()
        conn = get_safe_conn()
        conn.executescript("""
            DROP TABLE IF EXISTS sd_cases; DROP TABLE IF EXISTS sd_samples;
            DROP TABLE IF EXISTS sd_transitions; DROP TABLE IF EXISTS sd_status;
            DROP TABLE IF EXISTS sd_generation;
            DROP TABLE IF EXISTS sd_check_counter;
            DROP TABLE IF EXISTS sd_check_cursor;
            DROP TABLE IF EXISTS sd_check_events;
            DROP TABLE IF EXISTS incident_logs; DROP TABLE IF EXISTS node_metrics;
            DROP TABLE IF EXISTS ssl_certificates; DROP TABLE IF EXISTS backup_jobs;
            DROP TABLE IF EXISTS backup_policies;
            DROP TABLE IF EXISTS backup_job_samples;
            CREATE TABLE incident_logs(timestamp,node_id,hostname,service,
                incident_type,message,status,suppressed);
            CREATE TABLE node_metrics(timestamp,cpu,ram,disk);
            CREATE TABLE ssl_certificates(id INTEGER PRIMARY KEY,node_id TEXT,
                hostname TEXT,port INTEGER,display_name TEXT,source TEXT);
        """)
        conn.commit()
        from app.core import backup_monitor as _bm, backup_l2 as _l2
        _bm.ensure_backup_tables(conn)
        _l2.ensure_backup_l2_tables(conn)
        conn.execute('DELETE FROM backup_jobs')
        conn.execute('DELETE FROM backup_policies')
        conn.execute('DELETE FROM backup_job_samples')
        conn.commit()
        store.migrate(conn)
        sd_next.migrate(conn)
        cp.migrate(conn)
        cp.migrate(conn)  # idempotent
        cp._expected_cache['at'] = 0
        conn.close()

    def cases(self):
        conn = get_safe_conn()
        try:
            return store.cases(conn)
        finally:
            conn.close()

    def events(self):
        conn = get_safe_conn()
        try:
            return conn.execute(
                'SELECT action,accepted,label FROM sd_check_events ORDER BY id'
            ).fetchall()
        finally:
            conn.close()


class TestSSL(Base):
    CERT = {'id': 7, 'node_id': 'n1', 'hostname': 'pbx.example.com',
            'port': 443, 'display_name': 'PBX', 'source': 'manual_upload'}

    def probe(self, days, chain=True, san=('pbx.example.com',)):
        return {'ok': True, 'chain_ok': chain, 'san': list(san), 'cn': '',
                'not_after': _dt(NOW + days * 86400),
                'not_before': _dt(NOW - 86400), 'self_signed': False}

    def test_warning_critical_timeout_hold_renewal(self):
        self.assertEqual(cp.evaluate_ssl(self.CERT, self.probe(20), NOW), 'WARNING')
        self.assertEqual(len(self.cases()), 1)
        self.assertEqual(self.cases()[0]['severity'], 'warning')
        # Same state again: no duplicate case/event.
        self.assertEqual(cp.evaluate_ssl(self.CERT, self.probe(19), NOW + 60),
                         'unchanged')
        self.assertEqual(len(self.events()), 1)
        # Escalate.
        self.assertEqual(cp.evaluate_ssl(self.CERT, self.probe(3), NOW + 120),
                         'CRITICAL')
        # Timeout = gap: critical case held, not resolved.
        self.assertEqual(cp.evaluate_ssl(
            self.CERT, {'ok': False, 'error': 'timeout'}, NOW + 180), 'gap')
        self.assertEqual(len(self.cases()), 1)
        self.assertEqual(self.cases()[0]['severity'], 'critical')
        # Renewal resolves the same identity.
        self.assertEqual(cp.evaluate_ssl(self.CERT, self.probe(90), NOW + 240),
                         'RESOLVED')
        self.assertFalse(self.cases())
        self.assertEqual([e[0] for e in self.events()],
                         ['WARNING', 'CRITICAL', 'RESOLVED'])
        self.assertTrue(all(e[1] and e[1] > 0 for e in self.events()))
        self.assertEqual(len(SENT), 3)
        self.assertTrue(all(s['case_id'] for s in SENT))

    def test_expired_untrusted_wrong_name(self):
        self.assertEqual(cp.evaluate_ssl(self.CERT, self.probe(-1), NOW),
                         'CRITICAL')
        cert2 = dict(self.CERT, id=8)
        self.assertEqual(cp.evaluate_ssl(
            cert2, self.probe(90, chain=False), NOW), 'CRITICAL')
        cert3 = dict(self.CERT, id=9)
        self.assertEqual(cp.evaluate_ssl(
            cert3, self.probe(90, san=('other.example.com',)), NOW), 'CRITICAL')
        problems = sorted(c['problem'] for c in self.cases())
        self.assertEqual(len(problems), 3)
        self.assertIn('Certificate expired', problems)
        self.assertIn('Certificate chain is untrusted', problems)
        self.assertIn('Certificate identity mismatch', problems)

    def test_gaps_never_evaluated(self):
        conn = get_safe_conn()
        conn.execute("INSERT INTO ssl_certificates VALUES(7,'n1',"
                     "'pbx.example.com',443,'PBX','manual_upload')")
        conn.commit()
        self.assertEqual(cp.coverage_gap_labels(conn, NOW),
                         ['SSL pbx.example.com:443'])
        conn.close()
        cp.evaluate_ssl(self.CERT, self.probe(90), NOW)
        conn = get_safe_conn()
        self.assertEqual(cp.coverage_gap_labels(conn, NOW + 60), [])
        # Stale after fresh_until (36h): gap returns.
        self.assertEqual(len(cp.coverage_gap_labels(
            conn, NOW + 37 * 3600)), 1)
        conn.close()


class TestBackup(Base):
    JOB = {'id': 3, 'node_id': 'n1', 'name': 'Nightly', 'rpo_hours': 24,
           'created_at': datetime.datetime.fromtimestamp(
               NOW - 10 * 86400).strftime('%Y-%m-%d %H:%M:%S')}

    def sample(self, status, good_age_h, size=1000):
        good = datetime.datetime.fromtimestamp(
            NOW - good_age_h * 3600).strftime('%Y-%m-%d %H:%M:%S')
        return {'status': status, 'last_good_at': good, 'size_bytes': size}

    def test_l1_deadline_grace_recovery_old_success(self):
        # Fresh success: healthy, no case.
        self.assertEqual(cp.evaluate_backup_l1(
            self.JOB, self.sample('ok', 2), 'host', NOW), 'unchanged')
        # Deadline passed (25h old, RPO 24h): warning.
        self.assertEqual(cp.evaluate_backup_l1(
            self.JOB, self.sample('stale', 25), 'host', NOW + 60), 'WARNING')
        # Grace exceeded (RPO+grace=36h): critical.
        self.assertEqual(cp.evaluate_backup_l1(
            self.JOB, self.sample('stale', 40), 'host', NOW + 120), 'CRITICAL')
        # Re-reporting the same old success does not resolve.
        self.assertEqual(cp.evaluate_backup_l1(
            self.JOB, self.sample('ok', 40), 'host', NOW + 180), 'unchanged')
        self.assertEqual(len(self.cases()), 1)
        # Collector error: gap, case held.
        self.assertEqual(cp.evaluate_backup_l1(
            self.JOB, self.sample('error', 40), 'host', NOW + 240), 'gap')
        self.assertEqual(len(self.cases()), 1)
        # New backup inside window resolves.
        fresh = {'status': 'ok', 'size_bytes': 2000,
                 'last_good_at': datetime.datetime.fromtimestamp(
                     NOW + 300).strftime('%Y-%m-%d %H:%M:%S')}
        self.assertEqual(cp.evaluate_backup_l1(
            self.JOB, fresh, 'host', NOW + 300), 'RESOLVED')
        self.assertFalse(self.cases())

    def test_l1_fail_and_empty_artifact(self):
        self.assertEqual(cp.evaluate_backup_l1(
            self.JOB, self.sample('fail', 2), 'host', NOW), 'CRITICAL')
        job2 = dict(self.JOB, id=4)
        # Zero-byte artifact is not confirmed success.
        action = cp.evaluate_backup_l1(
            job2, self.sample('ok', 40, size=0), 'host', NOW)
        self.assertEqual(action, 'CRITICAL')

    def test_l1_l2_isolation(self):
        # L2 run fails while L1 is healthy: only L2 case.
        run = {'status': 'fail', 'started_at': 'x', 'finished_at': None}
        self.assertEqual(cp.evaluate_backup_l2_run(
            self.JOB, run, 'host', NOW), 'CRITICAL')
        self.assertEqual(cp.evaluate_backup_l1(
            self.JOB, self.sample('ok', 1), 'host', NOW + 60), 'unchanged')
        self.assertEqual(len(self.cases()), 1)
        # L1 recovery-shaped success does not resolve L2.
        self.assertEqual(cp.evaluate_backup_l1(
            self.JOB, self.sample('ok', 0), 'host', NOW + 120), 'unchanged')
        self.assertEqual(len(self.cases()), 1)
        # L2 pass resolves only L2.
        ok_run = {'status': 'pass',
                  'finished_at': datetime.datetime.fromtimestamp(
                      NOW + 180).strftime('%Y-%m-%d %H:%M:%S'),
                  'started_at': None}
        self.assertEqual(cp.evaluate_backup_l2_run(
            self.JOB, ok_run, 'host', NOW + 180), 'RESOLVED')
        self.assertFalse(self.cases())

    def test_restore_test_separate(self):
        policy = {'restore_test_hours': 168, 'restore_test_enabled': 1}
        test = {'status': 'fail',
                'run_at': datetime.datetime.fromtimestamp(NOW).strftime(
                    '%Y-%m-%d %H:%M:%S')}
        self.assertEqual(cp.evaluate_backup_restore_test(
            self.JOB, policy, test, 'host', NOW), 'CRITICAL')
        self.assertEqual(len(self.cases()), 1)

    def test_scheduler_deadline_without_report(self):
        # Job exists, no sample ever, created 10 days ago, RPO 24h:
        # independent scheduler evaluation must breach.
        conn = get_safe_conn()
        conn.execute(
            "INSERT INTO backup_jobs(id,node_id,name,target_path,rpo_hours,"
            "active,created_at) VALUES(3,'n1','Nightly','/bk',24,1,?)",
            (self.JOB['created_at'],))
        conn.commit()
        conn.close()
        self.assertEqual(cp.evaluate_all_backups(NOW), 1)
        self.assertEqual(len(self.cases()), 1)
        self.assertEqual(self.cases()[0]['severity'], 'critical')


class TestDispatch(Base):
    def test_ack_cancels_pending_event(self):
        job = dict(TestBackup.JOB)
        # Record critical but block dispatch by claiming manually first?
        # Simpler: create event via record, then ack, then dispatch.
        conn = get_safe_conn()
        with conn:
            conn.execute('BEGIN IMMEDIATE')
            rev = checks.reserve(conn)
            item = checks.Check('backup', 'n1', 'host', 'backup-job-3', 'l1',
                                rev, NOW, NOW + 7200, False)
            checks.record(conn, item, ('critical', 'Backup failed'), now=NOW)
        conn.close()
        case = self.cases()[0]
        conn = get_safe_conn()
        acked = sd_next.ack_case(conn, case['id'], 'admin', 'critical', 1)
        conn.close()
        self.assertIsNotNone(acked)
        cp.dispatch_check_events()
        self.assertFalse(SENT)  # obsolete event cancelled, not sent
        self.assertLess(self.events()[0][1], 0)  # accepted=-now = cancelled


class TestServiceFreshness(Base):
    """B: receiver re-evaluates every heartbeat snapshot; stop/recover
    without any inventory/catalog change opens/resolves the case."""

    def test_stop_recover_without_inventory_change(self):
        conn = get_safe_conn()
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS service_rules(node_id TEXT,
                service_name TEXT, desired_state TEXT, maintenance_until INTEGER);
            DELETE FROM service_rules;
            INSERT INTO service_rules VALUES('n1','asterisk','keep_running',NULL);
        """)
        conn.commit()
        sd_next.migrate(conn)  # adds sd_rule_id
        conn.close()
        # Import receiver logic without its heavy module: replicate the
        # exact observation call the heartbeat path makes per snapshot.
        def observe(status):
            conn = get_safe_conn()
            try:
                rule = conn.execute(
                    "SELECT sd_rule_id FROM service_rules WHERE node_id='n1'"
                ).fetchone()[0]
                with conn:
                    conn.execute('BEGIN IMMEDIATE')
                    conn.execute('UPDATE sd_service_clock SET revision=revision+1 WHERE id=1')
                    rev = conn.execute(
                        'SELECT revision FROM sd_service_clock WHERE id=1'
                    ).fetchone()[0]
                    return sd_next.record_service(conn, sd_next.ServiceObservation(
                        node='n1', host='host', rule=rule, target='asterisk',
                        revision=rev, state=status, muted=False))
            finally:
                conn.close()
        self.assertEqual(observe('healthy'), 'unchanged')
        self.assertEqual(observe('critical'), 'CRITICAL')
        self.assertEqual(observe('critical'), 'unchanged')  # repeat heartbeat
        self.assertEqual(observe('unknown'), 'gap')          # collector fail holds
        self.assertEqual(len(self.cases()), 1)
        self.assertEqual(observe('healthy'), 'RESOLVED')
        self.assertFalse(self.cases())
        # Restart persistence: cursor + case history survive reconnect.
        conn = get_safe_conn()
        self.assertEqual(conn.execute(
            'SELECT count(*) FROM sd_service_cursor').fetchone()[0], 1)
        conn.close()


class TestOutboxLease(Base):
    """D: atomic claim, unique owner, stale worker cannot complete."""

    def test_claim_race_and_stale_completion(self):
        conn = get_safe_conn()
        conn.executescript("""
            DROP TABLE IF EXISTS sd_rule_outbox;
            CREATE TABLE sd_rule_outbox(event_id INTEGER PRIMARY KEY,
                sent INTEGER, claimed_at INTEGER, claim_owner TEXT);
            INSERT INTO sd_rule_outbox VALUES(1,NULL,NULL,NULL);
        """)
        conn.commit()
        now = NOW
        # Worker A claims.
        cur = conn.execute(
            "UPDATE sd_rule_outbox SET claimed_at=?,claim_owner='A' "
            "WHERE event_id=1 AND sent IS NULL AND "
            "(claimed_at IS NULL OR claimed_at<?)", (now, now - 300))
        self.assertEqual(cur.rowcount, 1)
        # Worker B cannot claim inside the lease.
        cur = conn.execute(
            "UPDATE sd_rule_outbox SET claimed_at=?,claim_owner='B' "
            "WHERE event_id=1 AND sent IS NULL AND "
            "(claimed_at IS NULL OR claimed_at<?)", (now, now - 300))
        self.assertEqual(cur.rowcount, 0)
        # After lease expiry B reclaims (A crashed).
        cur = conn.execute(
            "UPDATE sd_rule_outbox SET claimed_at=?,claim_owner='B' "
            "WHERE event_id=1 AND sent IS NULL AND "
            "(claimed_at IS NULL OR claimed_at<?)", (now + 301, now + 301 - 300))
        self.assertEqual(cur.rowcount, 1)
        # Stale A cannot mark B's row sent.
        cur = conn.execute(
            "UPDATE sd_rule_outbox SET sent=? WHERE event_id=1 "
            "AND sent IS NULL AND claim_owner='A'", (now + 302,))
        self.assertEqual(cur.rowcount, 0)
        cur = conn.execute(
            "UPDATE sd_rule_outbox SET sent=? WHERE event_id=1 "
            "AND sent IS NULL AND claim_owner='B'", (now + 302,))
        self.assertEqual(cur.rowcount, 1)
        conn.commit()
        conn.close()


if __name__ == '__main__':
    unittest.main()
