"""P0 audit regression tests SD-001,002,003,004,006,007. Temp DB only."""
import datetime, os, sqlite3, sys, tempfile, time, types, unittest
_TMP = tempfile.mkdtemp(prefix='sd-p0-test-')
os.environ['SERVER_DOCTOR_DB_PATH'] = os.path.join(_TMP, 'test.db')
for _n in ('jwt','bcrypt','aiosqlite'):
    try: __import__(_n)
    except ImportError: sys.modules[_n] = types.ModuleType(_n)
_receiver = types.ModuleType('app.api.receiver'); _receiver.queue_alert = lambda *a, **k: 'queued'
sys.modules.setdefault('app.api.receiver', _receiver)
_settings = types.ModuleType('app.api.settings'); _settings.get_async_db = lambda: None
sys.modules.setdefault('app.api.settings', _settings)

from app.core import checks, dashboard_store as store, sd_next  # noqa
from app.core.db import get_safe_conn  # noqa
NOW = int(time.time())

def fresh():
    conn = get_safe_conn()
    conn.executescript("""
      DROP TABLE IF EXISTS sd_cases; DROP TABLE IF EXISTS sd_samples;
      DROP TABLE IF EXISTS sd_transitions; DROP TABLE IF EXISTS sd_status;
      DROP TABLE IF EXISTS sd_generation; DROP TABLE IF EXISTS sd_check_counter;
      DROP TABLE IF EXISTS sd_check_cursor; DROP TABLE IF EXISTS sd_check_events;
      DROP TABLE IF EXISTS sd_service_cursor; DROP TABLE IF EXISTS sd_service_events;
      DROP TABLE IF EXISTS sd_service_clock; DROP TABLE IF EXISTS sd_notifications;
      DROP TABLE IF EXISTS incident_logs; DROP TABLE IF EXISTS node_metrics;
      DROP TABLE IF EXISTS nodes; DROP TABLE IF EXISTS agent_credentials;
      DROP TABLE IF EXISTS node_state; DROP TABLE IF EXISTS alert_escalations;
      CREATE TABLE incident_logs(timestamp,node_id,hostname,service,incident_type,
        message,status,suppressed,acknowledged_by,acknowledged_at);
      CREATE TABLE node_metrics(timestamp,cpu,ram,disk);
      CREATE TABLE nodes(id TEXT PRIMARY KEY, hostname TEXT);
      CREATE TABLE agent_credentials(node_id TEXT PRIMARY KEY, secret_hash TEXT, created_at TEXT, revoked_at TEXT, migration_state TEXT DEFAULT 'active');
      CREATE TABLE node_state(node_id TEXT PRIMARY KEY, data TEXT, updated_at TEXT);
    """)
    conn.commit()
    from app.core import startup_check; startup_check.run_migrations(conn)
    return conn

class SD001(unittest.TestCase):
    def test_service_rule_mute_survives_heartbeat_reconcile(self):
        c = fresh()
        with c:
            c.execute('BEGIN IMMEDIATE')
            sd_next.record_service(c, sd_next.ServiceObservation(
                'n1','h1','rule1','asterisk',1,'critical',True))
        row = c.execute("SELECT muted FROM sd_cases WHERE node='n1'").fetchone()
        self.assertEqual(row[0], 1)
        # Heartbeat evaluator: node NOT in maintenance -> must not unmute service case
        last = datetime.datetime.fromtimestamp(NOW, datetime.timezone.utc).isoformat()
        store.reconcile(c, [('n1','h1',last)], NOW, lambda node: False)
        row = c.execute("SELECT muted FROM sd_cases WHERE node='n1' AND condition LIKE '%service%'").fetchone()
        self.assertEqual(row[0], 1, 'heartbeat reconcile overwrote service-rule maintenance')
        # Node maintenance on, then off: service mute still holds
        store.reconcile(c, [('n1','h1',last)], NOW, lambda node: True)
        store.reconcile(c, [('n1','h1',last)], NOW, lambda node: False)
        row = c.execute("SELECT muted FROM sd_cases WHERE node='n1' AND condition LIKE '%service%'").fetchone()
        self.assertEqual(row[0], 1)
        c.close()

    def test_scope_mute_applies_and_clears(self):
        c = fresh()
        with c:
            c.execute('BEGIN IMMEDIATE')
            sd_next.record_service(c, sd_next.ServiceObservation(
                'n1','h1','rule1','asterisk',1,'critical',False))
        last = datetime.datetime.fromtimestamp(NOW, datetime.timezone.utc).isoformat()
        store.reconcile(c, [('n1','h1',last)], NOW, lambda node: True)
        self.assertEqual(c.execute("SELECT muted FROM sd_cases WHERE node='n1'").fetchone()[0], 1)
        store.reconcile(c, [('n1','h1',last)], NOW, lambda node: False)
        self.assertEqual(c.execute("SELECT muted FROM sd_cases WHERE node='n1'").fetchone()[0], 0)
        c.close()

class SD002(unittest.TestCase):
    def test_durable_queue_kill_stages(self):
        from app.core import notification_queue as nq
        c = fresh(); nq.migrate(c)
        nid = nq.enqueue(c, channel='TELEGRAM', hostname='h1', metric='cpu',
                         header='CRITICAL', action='x', message='m', node_id='n1',
                         case_id='case1', generation=1, severity='critical', now=NOW)
        c.commit(); c.close()
        # restart: row survives, claimable
        c = get_safe_conn(); rows = nq.claim_due(c, owner='w1', now=NOW, lease=60)
        self.assertEqual([r['id'] for r in rows], [nid])
        # crash while claimed: lease expiry -> reclaim by another worker
        rows2 = nq.claim_due(c, owner='w2', now=NOW+61, lease=60)
        self.assertEqual([r['id'] for r in rows2], [nid])
        # stale owner cannot mark delivered
        self.assertFalse(nq.mark_delivered(c, nid, owner='w1', provider_response='ok', now=NOW+62))
        self.assertTrue(nq.mark_delivered(c, nid, owner='w2', provider_response='ok', now=NOW+62))
        # delivered never reclaimed
        self.assertEqual(nq.claim_due(c, owner='w3', now=NOW+9999, lease=60), [])
        # duplicate enqueue same stable id = one row
        nq.enqueue(c, notification_id=nid, channel='TELEGRAM', hostname='h1', metric='cpu',
                   header='CRITICAL', action='x', message='m', node_id='n1')
        c.commit()
        self.assertEqual(c.execute('SELECT count(*) FROM sd_notifications').fetchone()[0], 1)
        # failure -> retry scheduled, then dead after max attempts
        nid2 = nq.enqueue(c, channel='TELEGRAM', hostname='h1', metric='cpu',
                          header='CRITICAL', action='x', message='m2', node_id='n1', now=NOW)
        c.commit()
        for i in range(4):
            got = nq.claim_due(c, owner='w1', now=NOW+10000+i*10000, lease=60)
            self.assertTrue(any(r['id']==nid2 for r in got))
            nq.mark_failed(c, nid2, owner='w1', error='boom', now=NOW+10000+i*10000)
        st = c.execute('SELECT status FROM sd_notifications WHERE id=?', (nid2,)).fetchone()[0]
        self.assertEqual(st, 'dead')
        c.close()

class SD003(unittest.TestCase):
    def test_ack_case_generation_and_audit_readonly(self):
        c = fresh()
        with c:
            c.execute('BEGIN IMMEDIATE')
            sd_next.record_service(c, sd_next.ServiceObservation(
                'n1','h1','rule1','asterisk',1,'critical',False))
        cid, gen = c.execute('SELECT c.id,g.generation FROM sd_cases c JOIN sd_generation g ON g.case_id=c.id').fetchone()
        self.assertTrue(sd_next.may_escalate(c, cid, gen))
        res = sd_next.ack_case(c, cid, 'admin', 'critical', gen)
        self.assertEqual(res['by'], 'admin')
        self.assertFalse(sd_next.may_escalate(c, cid, gen))
        # SD-022: audit endpoint is read-only, never acks a case
        src = open(os.path.join(os.path.dirname(__file__),'..','app','api','audit.py')).read()
        self.assertNotIn('ack_case', src)
        self.assertIn('Audit history is read-only. Acknowledge the active incident instead.', src)
        c.close()

class SD004(unittest.TestCase):
    def test_startup_verify_degraded_and_fresh(self):
        from app.core import startup_check
        c = fresh()
        # fresh install: genuinely empty -> ok, no degraded
        rep = startup_check.verify(c, {})
        self.assertTrue(rep['ok']); self.assertEqual(rep['degraded'], [])
        # enrolled never connected + invalid node_state -> degraded visible, not ok-empty
        c.execute("INSERT INTO nodes VALUES('n9','ghost')")
        c.execute("INSERT INTO agent_credentials(node_id) VALUES('n9')")
        c.execute("INSERT INTO node_state VALUES('n8','{invalid json','')")
        c.commit()
        rep = startup_check.verify(c, {})
        self.assertTrue(rep['ok'])
        self.assertTrue(any('never connected' in d for d in rep['degraded']))
        self.assertTrue(any('invalid' in d for d in rep['degraded']))
        c.close()

class SD006(unittest.TestCase):
    def test_ssl_states(self):
        from app.core import check_producers as cp
        from app.api.ssl import _domain_matches
        cert = {'id':1,'node_id':'n1','hostname':'192.168.56.20','port':8443,'source':'self_signed'}
        probe = {'ok':True,'chain_ok':False,'self_signed':True,'san':[],'ip_san':['192.168.56.20'],
                 'cn':'192.168.56.20','not_after':datetime.datetime.fromtimestamp(NOW+86400*90,datetime.timezone.utc),
                 'not_before':datetime.datetime.fromtimestamp(NOW-86400,datetime.timezone.utc)}
        outcome,_ = cp.ssl_outcome(cert, probe, NOW)
        self.assertEqual(outcome, 'untrusted', 'self-signed must not be trusted')
        probe['chain_ok'] = True
        self.assertEqual(cp.ssl_outcome(cert, probe, NOW)[0], 'verified')
        probe['ip_san'] = ['192.168.56.21']
        self.assertEqual(cp.ssl_outcome(cert, probe, NOW)[0], 'wrong_name')
        self.assertFalse(_domain_matches('a.b.example.com', ['*.example.com'], ''))
        self.assertTrue(_domain_matches('a.example.com', ['*.example.com'], ''))
        self.assertFalse(_domain_matches('192.168.56.20', ['192.168.56.20'], '192.168.56.20'))
        self.assertTrue(_domain_matches('192.168.56.20', [], '', ['192.168.56.20']))
        self.assertEqual(cp.ssl_outcome(cert, {'ok':False}, NOW)[0], 'unreachable')

class SD007(unittest.TestCase):
    def test_ordering_and_expired_cannot_recover(self):
        c = fresh()
        def rec(rev, state, observed, fresh_until):
            with c:
                c.execute('BEGIN IMMEDIATE')
                return checks.record(c, checks.Check('ssl','n1','h1','ssl-cert-1','h:443',
                    rev, observed, fresh_until, False), (state,'r'), now=NOW)
        self.assertEqual(rec(5,'critical',NOW,NOW+3600),'CRITICAL')
        # older revision healthy rejected
        self.assertEqual(rec(4,'healthy',NOW,NOW+3600),'replay')
        self.assertIsNotNone(c.execute("SELECT id FROM sd_cases WHERE ended IS NULL").fetchone())
        # expired observation (fresh_until passed) cannot recover
        self.assertEqual(rec(6,'healthy',NOW-7200,NOW-3600),'gap')
        self.assertIsNotNone(c.execute("SELECT id FROM sd_cases WHERE ended IS NULL").fetchone())
        c.close()

if __name__ == '__main__':
    unittest.main()
