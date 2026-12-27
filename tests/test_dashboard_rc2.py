import unittest, sqlite3, tempfile, time, datetime, threading, sys, types, asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from app.core import dashboard_store as s
from app.core.dashboard_guard import validated_payload
from app.core import sd_next

class TestDashboard(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.file=d.name+'/test.db'
        self.db=c=sqlite3.connect(self.file)
        self.addCleanup(c.close)
        c.executescript("""CREATE TABLE incident_logs(timestamp,node_id,hostname,service,incident_type,message,status,suppressed);
            CREATE TABLE node_metrics(timestamp,cpu,ram,disk);""")
        s.migrate(c)
        s.migrate(c)
        sd_next.migrate(c)
        sd_next.migrate(c)
        from app.core import notification_queue
        notification_queue.migrate(c)  # startup schema (SD-026/028)
        # Startup readiness fixture (DASH-09): inventory restored.
        sd_next.startup.phase='loaded'
        self.addCleanup(setattr, sd_next.startup, 'phase', 'loading')
        self.now=int(time.time())

    def sample(self,age,m=False):
        stamp=datetime.datetime.fromtimestamp(self.now-age).isoformat() if age is not None else None
        s.reconcile(self.db,[('n','host',stamp)],self.now,lambda _:m)
        return s.cases(self.db)

    def event(self,rev,level,target='cpu',mute=False):
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            return s.publish(self.db,node='n',host='host',family='resource',rule='r',target=target,event='RESOURCE',status=level,
                             message=target,revision=rev,muted=mute)

    def test_heartbeat(self):
        self.assertFalse(self.sample(29))
        item=self.sample(30)[0]
        self.assertEqual(item['severity'],'warning')
        self.assertEqual(self.sample(44)[0]['id'],item['id'])
        s.acknowledge(self.db,item['id'],'admin','warning')
        up=self.sample(45)[0]
        self.assertEqual((up['id'],up['severity'],up['ack_by']),(item['id'],'critical',None))
        self.assertEqual(len(self.sample(120)),1)
        self.assertFalse(self.sample(0))
        self.assertNotEqual(item['id'],self.sample(50)[0]['id'])
    def test_stale_return(self):
        self.sample(31)
        self.assertFalse(self.sample(0))
        self.assertEqual(s.state(None,self.now),'unknown')
        self.assertEqual(s.state('bad',self.now),'unknown')
    def test_identity(self):
        a=self.event(1,'WARNING')
        self.event(2,'CRITICAL')
        self.event(1,'CRITICAL','ram')
        self.event(1,'SUCCESS')
        self.assertEqual(len(s.cases(self.db)),2)
        self.event(3,'RESOLVED')
        self.assertEqual([x['problem'] for x in s.cases(self.db)],['ram'])
        self.assertIsNone(s.acknowledge(self.db,a,'admin','critical'))
    def test_mute(self):
        self.assertFalse(self.sample(80,True))
        self.assertTrue(self.sample(81))
        self.assertFalse(self.sample(85,True))
        self.assertFalse(self.sample(1,True))
        self.assertFalse(self.sample(1))
    def test_race(self):
        cid=self.event(1,'CRITICAL')
        def hit(i):
            with closing(sqlite3.connect(self.file)) as c:
                return s.acknowledge(c,cid,str(i),'critical')['by']
        with ThreadPoolExecutor(8) as pool:
            self.assertEqual(len(set(pool.map(hit,range(12)))),1)
        self.assertEqual(self.db.execute("select count(*) from sd_transitions where action='ack'").fetchone()[0],1)
    def test_guard(self):
        d=validated_payload(dict(agent_secret='fixture',agent_token='fixture',cpu_usage=0,ram_usage=float('nan'),services=[{'password':'fixture'}]))
        self.assertNotIn('fixture',str(d))
        self.assertEqual(d['cpu_usage'],0)
        self.assertIsNone(d['ram_usage'])
        self.assertIsNone(d['disk_usage'])
    def test_unmapped(self):
        self.db.executemany('INSERT INTO incident_logs(service,status) VALUES(?,?)',[('License','WARNING'),('PBX','WARNING')])
        self.assertEqual(self.db.execute('SELECT pending FROM sd_status').fetchone()[0],1)
    def test_history(self):
        self.db.execute("insert into node_metrics values(datetime('now','-10 minutes'),0,null,85)")
        points=s.history(self.db,'24h')
        self.assertEqual(len(points),288)
        self.assertEqual([p['cpu'] for p in points if p['cpu'] is not None],[0])
        self.assertTrue(all(p['ram'] is None for p in points))
    def test_restart_and_retention(self):
        self.event(1,'CRITICAL')
        self.db.execute('DELETE FROM incident_logs')
        self.db.commit()
        with closing(sqlite3.connect(self.file)) as c:
            self.assertEqual(len(s.cases(c)),1)
    def test_http(self):
        from fastapi import FastAPI,HTTPException
        from fastapi.testclient import TestClient
        from unittest.mock import patch
        def user():return {'role':'ADMINISTRATOR','username':'tester'}
        def mod(**kw):
            m=types.ModuleType('fixture')
            vars(m).update(kw)
            return m
        nodes={str(i):dict(hostname=str(i),last_heartbeat=datetime.datetime.now().isoformat(),agent_secret='never-return') for i in range(100)}
        mocks={'app.core.state':mod(REALTIME_NODES=nodes),
            'app.core.auth':mod(get_current_user=user,require_permission=lambda _:user),
            'app.core.db':mod(get_safe_conn=lambda:sqlite3.connect(self.file),maintenance_active=lambda _:False),
            'app.core.alerts':mod(failed_notification_count=lambda _:3)}
        with patch.dict(sys.modules,mocks):
            from app.api import dashboard as api
            app=FastAPI()
            app.include_router(api.router)
            cid=self.event(1,'CRITICAL')
            url='/api/v1/dashboard/'
            with TestClient(app) as client:
                snap=client.get(url+'snapshot')
                self.assertNotIn('never-return',snap.text)
                self.assertEqual(len(snap.json()['nodes']),100)
                self.assertEqual(snap.json()['failed'],3)
                self.assertIn('x-snapshot-age-ms',snap.headers)
                with patch.object(api, 'get_safe_conn', side_effect=AssertionError('poll hit SQL')):
                    for _ in range(10):
                        self.assertEqual(client.get(url+'snapshot').status_code,200)
                expired = api.Snapshot(snap.content,time.monotonic()-16)
                with patch.object(api,'_latest',expired):
                    self.assertEqual(client.get(url+'snapshot').status_code,503)
                with patch.object(api,'_failed',True):
                    self.assertEqual(client.get(url+'snapshot').status_code,503)
                self.assertEqual(client.post(url+'cases/'+cid+'/ack?severity=critical&generation=1').json()['by'],'tester')
                self.assertEqual(client.get(url+'history?period=bad').status_code,422)
                self.assertEqual(client.get(url+'history.csv').status_code,200)
                app.dependency_overrides[user]=lambda:{'role':'VIEWER'}
                self.assertEqual(client.get(url+'snapshot').status_code,403)
    def test_backfill(self):
        c=self.db
        c.execute('DROP TRIGGER sd_5m_insert')
        c.executemany("insert into node_metrics values(datetime('now','-3 hours'),?,NULL,50)",[(0,),(100,),(50,),(None,),(-1,)])
        c.commit()
        s.migrate(c)
        s.migrate(c)
        self.assertEqual([r['cpu'] for r in s.history(c,'7d') if r['cpu'] is not None],[50])
    def test_health_snapshot(self):
        from app.core.dashboard_fleet import sample
        stamp=datetime.datetime.now().isoformat()
        r=sample([dict(last_heartbeat=stamp,cpu_usage=76),dict(last_heartbeat=stamp,cpu_usage=None)])
        self.assertEqual(r['cpu'],76)
        self.assertIsNone(r['ram'])
    def test_rollback(self):
        self.db.execute('BEGIN IMMEDIATE')
        s.change(self.db,'n','h','test','problem','critical',self.now)
        self.db.rollback()
        self.assertFalse(s.cases(self.db))

    def test_idle_budget(self):
        rows = [(str(i), str(i), datetime.datetime.now().isoformat()) for i in range(100)]
        statements = []
        self.db.set_trace_callback(statements.append)
        s.reconcile(self.db, rows, self.now, lambda _: self.fail('Unexpected maintenance lookup'))
        self.assertEqual(len(statements), 4)  # read, begin, marker update, commit

    def test_maintenance_without_node_failure(self):
        self.event(1,'WARNING')
        self.assertFalse(self.sample(1,True))
        self.assertEqual(self.sample(1,False)[0]['problem'],'cpu')

    def test_unusable_time_does_not_recover(self):
        existing = self.sample(90)[0]['id']
        self.assertEqual(self.sample(None)[0]['id'],existing)
        self.assertEqual(self.sample(-100)[0]['id'],existing)

    def _client(self, nodes):
        from fastapi import FastAPI
        from fastapi.testclient import TestClient
        from unittest.mock import patch
        def user():return {'role':'ADMINISTRATOR','username':'tester'}
        def mod(**kw):
            m=types.ModuleType('fixture'); vars(m).update(kw); return m
        mocks={'app.core.state':mod(REALTIME_NODES=nodes),
            'app.core.auth':mod(get_current_user=user,require_permission=lambda _:user),
            'app.core.db':mod(get_safe_conn=lambda:sqlite3.connect(self.file),maintenance_active=lambda _:False),
            'app.core.alerts':mod(failed_notification_count=lambda _:0)}
        ctx=patch.dict(sys.modules,mocks); ctx.start(); self.addCleanup(ctx.stop)
        from app.api import dashboard as api
        app=FastAPI(); app.include_router(api.router)
        return api, TestClient(app)

    def test_startup_loading_and_failed_503(self):
        api, client = self._client({})
        with client:
            for phase in ('loading','failed'):
                sd_next.startup.phase=phase
                r=client.get('/api/v1/dashboard/snapshot')
                self.assertEqual(r.status_code,503,phase)
                self.assertEqual(r.json()['detail'],{'inventory':phase})
            sd_next.startup.phase='loaded'

    def test_startup_empty_fleet_onboarding(self):
        api, client = self._client({})
        with client:
            r=client.get('/api/v1/dashboard/snapshot')
            self.assertEqual(r.status_code,200)
            self.assertEqual(r.json()['nodes'],[])

    def test_startup_populated_snapshot(self):
        stamp=datetime.datetime.now().isoformat()
        api, client = self._client({'n1':dict(hostname='h1',last_heartbeat=stamp)})
        with client:
            r=client.get('/api/v1/dashboard/snapshot')
            self.assertEqual(r.status_code,200)
            self.assertEqual([n['id'] for n in r.json()['nodes']],['n1'])
