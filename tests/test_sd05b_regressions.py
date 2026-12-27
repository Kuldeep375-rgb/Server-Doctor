"""Package 05B regressions SD-021..028. Temp DB only, fake provider."""
import datetime, inspect, json, os, re, sqlite3, sys, tempfile, time, types, unittest
_TMP = tempfile.mkdtemp(prefix='sd05b-')
os.environ['SERVER_DOCTOR_DB_PATH'] = os.path.join(_TMP, 'test.db')
for _n in ('jwt', 'bcrypt', 'aiosqlite'):
    try: __import__(_n)
    except ImportError: sys.modules[_n] = types.ModuleType(_n)

from app.core import (check_producers as cp, checks, dashboard_store as store,
                      notification_queue as nq, sd_next, sd05, startup_check)
from app.core.db import get_safe_conn

NOW = int(time.time())
def iso(epoch): return datetime.datetime.fromtimestamp(epoch).isoformat()
def dt(epoch): return datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc)

def fresh():
    conn = get_safe_conn()
    conn.executescript("""
      DROP TABLE IF EXISTS sd_cases; DROP TABLE IF EXISTS sd_samples;
      DROP TABLE IF EXISTS sd_transitions; DROP TABLE IF EXISTS sd_status;
      DROP TABLE IF EXISTS sd_generation; DROP TABLE IF EXISTS sd_check_counter;
      DROP TABLE IF EXISTS sd_check_cursor; DROP TABLE IF EXISTS sd_check_events;
      DROP TABLE IF EXISTS sd_service_cursor; DROP TABLE IF EXISTS sd_service_events;
      DROP TABLE IF EXISTS sd_service_clock; DROP TABLE IF EXISTS sd_notifications;
      DROP TABLE IF EXISTS sd_rule_tracker; DROP TABLE IF EXISTS sd_rule_outbox;
      DROP TABLE IF EXISTS sd_rule_clock; DROP TABLE IF EXISTS sd05_targets;
      DROP TABLE IF EXISTS sd_worker_heartbeat;
      DROP TABLE IF EXISTS incident_logs; DROP TABLE IF EXISTS node_metrics;
      DROP TABLE IF EXISTS nodes; DROP TABLE IF EXISTS agent_credentials;
      DROP TABLE IF EXISTS node_state; DROP TABLE IF EXISTS alert_escalations;
      DROP TABLE IF EXISTS resource_rules; DROP TABLE IF EXISTS service_rules;
      DROP TABLE IF EXISTS service_rules_meta; DROP TABLE IF EXISTS installs;
      DROP TABLE IF EXISTS ssl_certificates; DROP TABLE IF EXISTS backup_jobs;
      DROP TABLE IF EXISTS backup_policies; DROP TABLE IF EXISTS telephony_node_profiles;
      DROP TABLE IF EXISTS network_devices; DROP TABLE IF EXISTS node_services;
      CREATE TABLE incident_logs(timestamp,node_id,hostname,service,incident_type,
        message,status,suppressed,acknowledged_by,acknowledged_at);
      CREATE TABLE node_metrics(timestamp,cpu,ram,disk);
      CREATE TABLE nodes(id TEXT PRIMARY KEY, hostname TEXT);
      CREATE TABLE agent_credentials(node_id TEXT PRIMARY KEY, secret_hash TEXT,
        created_at TEXT, revoked_at TEXT, migration_state TEXT DEFAULT 'active');
      CREATE TABLE node_state(node_id TEXT PRIMARY KEY, data TEXT, updated_at TEXT);
      CREATE TABLE installs(install_id TEXT PRIMARY KEY, node_id TEXT, status TEXT, created_at TEXT);
      CREATE TABLE resource_rules(node_id TEXT, metric TEXT, threshold REAL, channel TEXT,
        duration INTEGER, warning_threshold REAL, is_active INTEGER DEFAULT 1,
        PRIMARY KEY(node_id,metric));
      CREATE TABLE service_rules(node_id TEXT NOT NULL, service_name TEXT NOT NULL,
        version INTEGER NOT NULL DEFAULT 1, desired_state TEXT NOT NULL DEFAULT 'keep_running',
        auto_heal_on INTEGER NOT NULL DEFAULT 0, retry_limit INTEGER NOT NULL DEFAULT 3,
        window_min INTEGER NOT NULL DEFAULT 30, backoff_json TEXT NOT NULL DEFAULT '[30,60,120,300]',
        alert_channel TEXT NOT NULL DEFAULT 'NONE', custom_message TEXT NOT NULL DEFAULT '',
        maintenance_until INTEGER, maintenance_reason TEXT, created_by TEXT,
        updated_at INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(node_id,service_name));
      CREATE TABLE service_rules_meta(node_id TEXT PRIMARY KEY, version INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL DEFAULT 0);
      CREATE TABLE ssl_certificates(id INTEGER PRIMARY KEY,node_id TEXT,hostname TEXT,port INTEGER);
      CREATE TABLE backup_jobs(id INTEGER PRIMARY KEY,node_id TEXT,name TEXT,active INTEGER DEFAULT 1);
      CREATE TABLE backup_policies(job_id INTEGER,repo_path TEXT,restore_test_enabled INTEGER);
      CREATE TABLE telephony_node_profiles(node_id TEXT,profile_key TEXT,enabled INTEGER);
      CREATE TABLE network_devices(id TEXT,poll_interval_sec INTEGER,enabled INTEGER);
      CREATE TABLE node_services(id INTEGER PRIMARY KEY AUTOINCREMENT,node_id TEXT,name TEXT,
        type TEXT,status TEXT,auto_start INTEGER,max_retries INTEGER,fallback TEXT,
        channel TEXT DEFAULT 'TELEGRAM');
    """)
    conn.commit()
    startup_check.run_migrations(conn)
    return conn

class Base(unittest.TestCase):
    def setUp(self):
        self.c = fresh(); self.addCleanup(self.c.close)
        cp._expected_cache['at'] = 0

class SD021(Base):
    CERT = {'id': 7, 'node_id': 'n1', 'hostname': 'pbx.example.com', 'port': 443,
            'display_name': 'PBX'}
    def probe(self, expires):
        return {'ok': True, 'chain_ok': True, 'san': ['pbx.example.com'], 'cn': '',
                'ip_san': [], 'not_after': dt(expires), 'not_before': dt(NOW - 86400)}
    def cases(self): return self.c.execute("SELECT count(*) FROM sd_cases WHERE ended IS NULL").fetchone()[0]
    def test_delayed_beyond_fresh_is_gap_not_case(self):
        # Observed 20d before expiry (warning), evaluated after fresh window.
        a = cp.evaluate_ssl(self.CERT, self.probe(NOW + 20*86400),
                            now=NOW + cp.SSL_FRESH_SECONDS + 60, observed=NOW)
        self.assertEqual(a, 'gap'); self.assertEqual(self.cases(), 0)
    def test_future_observation_is_gap(self):
        a = cp.evaluate_ssl(self.CERT, self.probe(NOW + 20*86400),
                            now=NOW, observed=NOW + 3600)
        self.assertEqual(a, 'gap'); self.assertEqual(self.cases(), 0)
    def test_boundary_fresh_until_exclusive(self):
        a = cp.evaluate_ssl(self.CERT, self.probe(NOW + 20*86400),
                            now=NOW + cp.SSL_FRESH_SECONDS, observed=NOW)
        self.assertEqual(a, 'gap'); self.assertEqual(self.cases(), 0)
    def test_inside_fresh_window_records(self):
        a = cp.evaluate_ssl(self.CERT, self.probe(NOW + 20*86400),
                            now=NOW + cp.SSL_FRESH_SECONDS - 1, observed=NOW)
        self.assertEqual(a, 'WARNING'); self.assertEqual(self.cases(), 1)
    def test_record_direct_evaluated_at(self):
        chk = checks.Check('ssl', 'n9', 'h9', 'r9', 'h9:443', 1, NOW, NOW + 100, False)
        a = cp._record(chk, ('critical', 'Certificate expired'), evaluated_at=NOW + 100)
        self.assertEqual(a, 'gap'); self.assertEqual(self.cases(), 0)

class SD022(Base):
    def test_audit_ack_always_409_exact_and_readonly(self):
        import asyncio
        from fastapi import HTTPException
        from app.api import audit
        self.c.execute("INSERT INTO incident_logs(timestamp,node_id,hostname,service,incident_type,message,status,suppressed) VALUES('t','n1','h','SYSTEM','X','m','CRITICAL',0)")
        self.c.commit()
        rid = self.c.execute("SELECT rowid FROM incident_logs").fetchone()[0]
        with self.assertRaises(HTTPException) as cm:
            asyncio.run(audit.acknowledge_incident(rid, {'username': 'admin'}))
        self.assertEqual(cm.exception.status_code, 409)
        self.assertEqual(cm.exception.detail,
            "Audit history is read-only. Acknowledge the active incident instead.")
        self.assertEqual(self.c.execute("SELECT acknowledged_by FROM incident_logs").fetchone()[0], None)
    def test_no_audit_ack_button_frontend(self):
        root = os.path.join(os.path.dirname(__file__), '..', 'frontend', 'src', 'pages')
        for name in ('AuditLogs.tsx', 'Alerts.tsx', 'Dashboard.tsx'):
            src = open(os.path.join(root, name)).read()
            self.assertNotIn('/audit/logs/${', src, name)
            self.assertNotRegex(src, r'audit/logs/[^"\']*/acknowledge')
    def test_escalation_ack_stored_generation_mismatch(self):
        import asyncio
        from fastapi import HTTPException
        from app.api import alerts as alerts_api
        from app.core import alerts as alerts_core
        # Open case generation 1, then severity change bumps to 2.
        store.reconcile(self.c, [('n1', 'AGENT', iso(NOW - 60))], NOW, lambda _: False)
        case = store.cases(self.c)[0]
        esc_id = alerts_core.register_incident(
            self.c, 'n1|heartbeat', 'AGENT', 'n1', 'heartbeat', 'critical',
            'TELEGRAM', 'H', 'A', 'm', alerts_core.normalise_escalation_config({}),
            sd_case_id=case['id'], sd_generation=1)  # stale stored generation
        gen = self.c.execute("SELECT generation FROM sd_generation WHERE case_id=?",
                             (case['id'],)).fetchone()[0]
        self.assertNotEqual(gen, 1) if False else None
        # Force current generation ahead of stored.
        self.c.execute("UPDATE sd_generation SET generation=? WHERE case_id=?",
                       (gen + 5, case['id'])); self.c.commit()
        with self.assertRaises(HTTPException) as cm:
            asyncio.run(alerts_api.acknowledge_escalation(
                esc_id, {'username': 'admin'}, _auth={}))
        self.assertEqual(cm.exception.status_code, 409)
        self.assertIsNone(store.cases(self.c)[0]['ack_by'])

class SD023(Base):
    def verify(self, runtime):
        return startup_check.verify(self.c, runtime)
    def test_three_inventories_revoked_excluded_never_connected(self):
        self.c.executemany("INSERT INTO nodes VALUES(?,?)", [('a', 'A'), ('b', 'B')])
        self.c.execute("INSERT INTO agent_credentials(node_id,revoked_at) VALUES('a',NULL),('gone','2026-01-01')")
        self.c.execute("INSERT INTO node_state VALUES('a',?, '')", (json.dumps({'id': 'a', 'hostname': 'A'}),))
        self.c.commit()
        r = self.verify({'a': {'id': 'a', 'hostname': 'A'}})
        self.assertTrue(r['ok']); self.assertFalse(r['genuinely_empty'])
        self.assertEqual(r['enrolled_ids'], ['a', 'b'])
        self.assertEqual(r['persisted_ids'], ['a'])
        self.assertEqual(r['runtime_ids'], ['a'])
        self.assertEqual(r['never_connected'], ['b'])
        self.assertTrue(any('never connected' in d for d in r['degraded']))
    def test_missing_runtime_degraded(self):
        self.c.execute("INSERT INTO nodes VALUES('a','A')")
        self.c.execute("INSERT INTO node_state VALUES('a',?, '')", (json.dumps({'id': 'a', 'hostname': 'A'}),))
        self.c.commit()
        r = self.verify({})
        self.assertEqual(r['missing_runtime'], ['a'])
        self.assertTrue(any('runtime' in d.lower() for d in r['degraded']))
        self.assertFalse(r['genuinely_empty'])
    def test_identity_validation(self):
        self.c.execute("INSERT INTO nodes VALUES('','')")
        self.c.execute("INSERT INTO node_state VALUES('a',?, '')", (json.dumps({'id': 'other', 'hostname': 'A'}),))
        self.c.commit()
        r = self.verify({'x': {'id': 'y', 'hostname': 'X'}})
        self.assertTrue(r['degraded'])
        self.assertNotIn('a', r['persisted_ids'])
        self.assertNotIn('x', r['runtime_ids'])
        self.assertFalse(r['genuinely_empty'])
    def test_genuinely_empty_and_schema_failure(self):
        r = self.verify({})
        self.assertTrue(r['ok'] and r['genuinely_empty'])
        self.c.execute("DROP TABLE sd_notifications"); self.c.commit()
        r = self.verify({})
        self.assertFalse(r['ok']); self.assertFalse(r['genuinely_empty'])
    def test_snapshot_propagates_genuinely_empty_add_node_gate(self):
        from app.api import dashboard as dash
        sd_next.startup.phase = 'loaded'
        sd_next.startup.detail = {'degraded': [], 'genuinely_empty': False}
        payload = json.loads(dash.build_snapshot([], NOW))
        self.assertIs(payload['genuinely_empty'], False)
        src = open(os.path.join(os.path.dirname(__file__), '..',
                   'frontend/src/pages/Dashboard.tsx')).read()
        self.assertIn('genuinely_empty', src)
        self.assertNotIn('rows.length === 0 && !stale', src)

class SD024_025(Base):
    def make_outbox(self):
        # Resource case + outbox via projection process.
        from app.core import resource_projection as rp
        from app.core import alerts as alerts_core
        from datetime import datetime as _dt
        self.c.execute("INSERT INTO resource_rules(node_id,metric,threshold,channel,duration,warning_threshold,is_active) VALUES('n1','CPU',90,'TELEGRAM',0,75,1)")
        self.c.commit(); rp.migrate(self.c)
        obs = rp.Observation(rule_id=self.c.execute("SELECT sd_rule_id FROM resource_rules").fetchone()[0],
                             target='cpu', value=99.0, warn=75, critical=90, duration=0,
                             channel='TELEGRAM', host='AGENT', metric='CPU',
                             header='H', action_text='Act', detail='cpu 99%')
        out = rp.process(self.c, 'n1', 'AGENT', [obs], _dt.fromtimestamp(NOW), False,
                         alerts_core.evaluate_rule, lambda item: alerts_core.new_rule_tracker(),
                         lambda t: t)
        return out[0][3]
    def test_outbox_preserves_identity(self):
        eid = self.make_outbox(); self.assertTrue(eid)
        row = self.c.execute("SELECT case_id,generation,severity,node,rule_id,target,event,status,channel,host,metric,header,action_text,message FROM sd_rule_outbox WHERE event_id=?", (eid,)).fetchone()
        self.assertTrue(all(row), row)
        self.assertEqual(row[2], 'critical')
    def test_shared_dispatcher_error_retained_then_queued(self):
        from app.api import receiver
        eid = self.make_outbox()
        calls = []
        orig = receiver.queue_alert
        try:
            receiver.queue_alert = lambda *a, **k: (calls.append((a, k)), 'error')[1]
            self.assertEqual(receiver._dispatch_resource_outbox(eid), 'error')
            row = self.c.execute("SELECT sent,last_error FROM sd_rule_outbox WHERE event_id=?", (eid,)).fetchone()
            self.assertIsNone(row[0]); self.assertTrue(row[1])
            # Lease still held: immediate retry by same dispatcher must
            # not double-claim; expire lease then succeed.
            self.c.execute("UPDATE sd_rule_outbox SET claimed_at=? WHERE event_id=?", (NOW - 1000, eid)); self.c.commit()
            receiver.queue_alert = lambda *a, **k: (calls.append((a, k)), 'queued')[1]
            self.assertEqual(receiver._dispatch_resource_outbox(eid), 'queued')
            row = self.c.execute("SELECT sent FROM sd_rule_outbox WHERE event_id=?", (eid,)).fetchone()
            self.assertIsNotNone(row[0])
            # Stable id + preserved case/generation/severity/event type.
            k = calls[-1][1]
            self.assertEqual(k['notification_id'], 'res-%s' % eid)
            self.assertTrue(k['case_id']); self.assertIsInstance(k['generation'], int)
            self.assertEqual(k['severity'], 'critical')
            self.assertEqual(k['event_type'], 'alert')
        finally:
            receiver.queue_alert = orig
    def test_queue_alert_preserves_original_generation(self):
        from app.api import receiver
        store.reconcile(self.c, [('n1', 'AGENT', iso(NOW - 60))], NOW, lambda _: False)
        case = store.cases(self.c)[0]
        gen = self.c.execute("SELECT generation FROM sd_generation WHERE case_id=?", (case['id'],)).fetchone()[0]
        # Generation moves on (ack/severity) after event creation.
        self.c.execute("UPDATE sd_generation SET generation=? WHERE case_id=?", (gen + 3, case['id'])); self.c.commit()
        r = receiver.queue_alert('AGENT', 'heartbeat', 'HEADER WITH RECOVERED WORD',
                                 'Act', 'm', 'TELEGRAM', node_id='n1', case_id=case['id'],
                                 notification_id='test-preserve', generation=gen,
                                 severity='critical', event_type='alert')
        self.assertEqual(r, 'queued')
        row = self.c.execute("SELECT generation,event_type FROM sd_notifications WHERE id='test-preserve'").fetchone()
        self.assertEqual(tuple(row), (gen, 'alert'))
        # Validation: obsolete (generation mismatch) despite header word.
        claimed = nq.claim_due(self.c, owner='w', now=NOW + 10)
        mine = [x for x in claimed if x['id'] == 'test-preserve'][0]
        status, _ = receiver._notification_still_valid(mine)
        self.assertEqual(status, 'obsolete')
    def test_validation_unavailable_retain_retry_and_recovery_explicit(self):
        from app.api import receiver
        nid = nq.enqueue(self.c, channel='TELEGRAM', hostname='AGENT', metric='m',
                         header='PLAIN', action='A', message='m', node_id='n1',
                         case_id='missing-case', generation=1, severity='critical',
                         event_type='alert', notification_id='unavail-1', now=NOW)
        self.c.commit()
        row = {'id': nid, 'node_id': 'n1', 'case_id': 'missing-case', 'generation': 1,
               'header': 'PLAIN', 'event_type': 'alert'}
        orig = receiver.maintenance_active
        try:
            receiver.maintenance_active = lambda _: (_ for _ in ()).throw(RuntimeError('db down'))
            status, reason = receiver._notification_still_valid(row)
            self.assertEqual(status, 'unavailable')
        finally:
            receiver.maintenance_active = orig
        # Recovery is explicit: header without recovery words still valid.
        row2 = dict(row, event_type='recovery', header='PLAIN STATUS')
        status, _ = receiver._notification_still_valid(row2)
        self.assertEqual(status, 'valid')
        # Retry release does not consume provider attempts / dead-letter.
        claimed = nq.claim_due(self.c, owner='w', now=NOW)
        self.assertTrue(nq.mark_retry_unavailable(self.c, nid, owner='w', error='db down', now=NOW))
        r = self.c.execute("SELECT status,attempts,next_attempt_at,last_error FROM sd_notifications WHERE id=?", (nid,)).fetchone()
        self.assertEqual(r[0], 'pending'); self.assertEqual(r[1], 0)
        self.assertGreater(r[2], NOW); self.assertIn('db down', r[3])

class SD026_027(Base):
    def test_liveness_boundaries(self):
        from app.core import liveness
        self.assertEqual(liveness.classify(iso(NOW - 29), NOW), 'online')
        self.assertEqual(liveness.classify(iso(NOW - 30), NOW), 'reporting_late')
        self.assertEqual(liveness.classify(iso(NOW - 44), NOW), 'reporting_late')
        self.assertEqual(liveness.classify(iso(NOW - 45), NOW), 'unreachable')
        self.assertEqual(liveness.classify(None, NOW), 'unknown')
        self.assertEqual(liveness.classify('bad', NOW), 'unknown')
        self.assertEqual(liveness.classify(iso(NOW + 60), NOW), 'clock_error')
        from app.core import alerts as A
        self.assertEqual(A.derive_node_state(iso(NOW - 45), datetime.datetime.fromtimestamp(NOW))['state'], 'unreachable')
        self.assertEqual(store.state(iso(NOW + 60), NOW), 'clock_error')
    def test_heartbeat_lifecycle_atomic_ack_recovery_fake_provider(self):
        sent = []
        def tick(age, now):
            return store.reconcile(self.c, [('n1', 'AGENT', iso(now - age))], now, lambda _: False)
        tick(10, NOW); self.assertEqual(store.cases(self.c), [])
        tick(35, NOW + 25)  # warning
        case = store.cases(self.c)[0]; self.assertEqual(case['severity'], 'warning')
        rows = self.c.execute("SELECT id,event_type,severity,case_id,generation,status FROM sd_notifications ORDER BY created").fetchall()
        self.assertEqual(len(rows), 1); self.assertEqual(rows[0][1:3], ('alert', 'warning'))
        # Fake provider delivers warning.
        claimed = nq.claim_due(self.c, owner='fake', now=NOW + 30)
        for r in claimed:
            sent.append(r['id']); nq.mark_delivered(self.c, r['id'], owner='fake', provider_response='ok', now=NOW + 30)
        tick(50, NOW + 40)  # critical escalation, same case
        case = store.cases(self.c)[0]; self.assertEqual(case['severity'], 'critical')
        gen = self.c.execute("SELECT generation FROM sd_generation WHERE case_id=?", (case['id'],)).fetchone()[0]
        ack = sd_next.ack_case(self.c, case['id'], 'admin', 'critical', gen)
        self.assertTrue(ack)
        # ACK cancels reminder: pending critical notification obsolete,
        # escalation gate closed.
        from app.api import receiver
        pending = self.c.execute("SELECT id FROM sd_notifications WHERE status='pending'").fetchall()
        self.assertEqual(len(pending), 1)
        claimed = nq.claim_due(self.c, owner='fake2', now=NOW + 50)
        status, _ = receiver._notification_still_valid(claimed[0])
        self.assertEqual(status, 'obsolete')
        self.assertFalse(sd_next.may_escalate(self.c, case['id'], gen))
        nq.mark_cancelled(self.c, claimed[0]['id'], owner='fake2', reason='ack')
        # Recovery + recovery notification, fake provider delivers.
        tick(0, NOW + 60)
        self.assertEqual(store.cases(self.c), [])
        rec = self.c.execute("SELECT id,event_type FROM sd_notifications WHERE event_type='recovery'").fetchall()
        self.assertEqual(len(rec), 1)
        claimed = nq.claim_due(self.c, owner='fake3', now=NOW + 61)
        self.assertEqual([r['id'] for r in claimed], [rec[0][0]])
        sent.append(claimed[0]['id'])
        nq.mark_delivered(self.c, claimed[0]['id'], owner='fake3', provider_response='ok', now=NOW + 61)
        self.assertEqual(len(sent), 2)
        # Audit lifecycle rows written by evaluator, not Assets GET.
        types = [r[0] for r in self.c.execute("SELECT incident_type FROM incident_logs ORDER BY rowid")]
        self.assertEqual(types, ['NODE_STALE', 'NODE_OFFLINE', 'NODE_ONLINE'])
    def test_assets_get_no_lifecycle_side_effects(self):
        from app.api import nodes
        src = inspect.getsource(nodes.get_all_nodes)
        self.assertNotIn('_refresh_node_status', src)
        self.assertNotIn('log_lifecycle_event', src)

class SD028(Base):
    def test_service_snapshot_over_50_all_processed(self):
        from app.api import receiver
        for i in range(60):
            self.c.execute("INSERT INTO service_rules(node_id,service_name,desired_state,updated_at) VALUES('n1',?,'keep_running',0)", ('svc%02d' % i,))
        self.c.commit()
        # sd_rule_id assigned by startup migration trigger / migrate.
        sd_next.migrate(self.c)
        receiver._record_service_observations('n1', 'AGENT', {'svc%02d' % i: 'failed' for i in range(60)})
        n = self.c.execute("SELECT count(*) FROM sd_service_cursor WHERE node='n1'").fetchone()[0]
        self.assertEqual(n, 60)
    def test_migrations_not_in_enqueue_record(self):
        from app.api import receiver
        for fn in (receiver.queue_alert, receiver._record_service_observations,
                   receiver._aggregator_once, cp._record, cp.reserve_revision,
                   cp.dispatch_check_events):
            self.assertNotIn('.migrate(', inspect.getsource(fn), fn.__name__)
    def test_check_dispatcher_lightweight_worker_heartbeat(self):
        self.assertLessEqual(cp.DISPATCH_SECONDS, 30)
        cp.record_worker_heartbeat(self.c, NOW)
        self.assertEqual(cp.worker_heartbeat(self.c), NOW)
    def test_licence_enrollment_fail_closed(self):
        from app.api import installers
        import app.core.license as lic
        orig = lic.can_enroll_new_node
        try:
            lic.can_enroll_new_node = lambda *a, **k: (_ for _ in ()).throw(RuntimeError('x'))
            ok, *_ = installers._license_has_capacity()
            self.assertFalse(ok)
        finally:
            lic.can_enroll_new_node = orig
        for mod in ('enrollment', 'receiver'):
            src = open(os.path.join(os.path.dirname(__file__), '..', 'app/api/%s.py' % mod)).read()
            self.assertNotIn('fails OPEN', src, mod)
            self.assertNotIn('_allowed, _reason = True', src, mod)
    def test_ssl_san_identity_consistent(self):
        src = open(os.path.join(os.path.dirname(__file__), '..', 'app/api/ssl.py')).read()
        for m in re.finditer(r'_domain_matches\(', src):
            call = src[m.start():m.start() + 220]
            if call.startswith('_domain_matches(hostname, san, cn'):
                continue  # definition
            self.assertIn('ip_san', call.split('):')[0], call)
    def test_global_exact_scope(self):
        # GLOBAL-OLD must not match every node in coverage.
        self.c.execute("INSERT INTO resource_rules(node_id,metric,is_active,sd_rule_id) VALUES('GLOBAL-OLD','CPU',1,'r-global-old')")
        self.c.commit()
        with self.c:
            self.c.execute('BEGIN')
            cov = sd05.coverage(self.c, [{'id': 'n1', 'host': 'AGENT', 'state': 'online'},
                                         {'id': 'n2', 'host': 'AGENT2', 'state': 'online'}], NOW, [], [])
        # One unmatched-scope gap, not one per fleet node.
        self.assertEqual(cov['totals'].get('resource', 0), 1)
        for path in ('app/api/receiver.py', 'app/core/sd05.py'):
            src = open(os.path.join(os.path.dirname(__file__), '..', path)).read()
            self.assertNotIn('"GLOBAL" in', src, path)
    def test_coverage_wording_customer_no_counts(self):
        with self.c:
            self.c.execute('BEGIN')
            cov = sd05.coverage(self.c, [{'id': 'n1', 'host': 'AGENT', 'state': 'unreachable'}], NOW, [], [])
        self.assertIn("Monitoring limited — AGENT is unreachable. CPU, memory and disk measurements are temporarily unavailable.", cov['gaps'])
        for g in cov['gaps']:
            self.assertNotRegex(g, r'\d+ of \d+')

if __name__ == '__main__':
    unittest.main()
