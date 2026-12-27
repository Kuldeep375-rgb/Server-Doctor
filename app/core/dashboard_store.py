"""SQLite incident projection. All times here are UTC epoch seconds."""
import time
import json
import uuid
from datetime import datetime

DDL = """
CREATE INDEX IF NOT EXISTS sd_audit_node ON incident_logs(node_id,incident_type,timestamp);
CREATE INDEX IF NOT EXISTS sd_audit_time ON incident_logs(timestamp);
CREATE INDEX IF NOT EXISTS sd_metric_time ON node_metrics(timestamp);
CREATE TABLE IF NOT EXISTS sd_cases(
 id TEXT PRIMARY KEY, node TEXT NOT NULL, host TEXT NOT NULL, condition TEXT NOT NULL,
 problem TEXT NOT NULL, severity TEXT NOT NULL CHECK(severity IN ('critical','warning')),
 started INTEGER NOT NULL, changed INTEGER NOT NULL, ended INTEGER,
 ack_by TEXT, ack_at INTEGER, muted INTEGER NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX IF NOT EXISTS sd_active ON sd_cases(node,condition) WHERE ended IS NULL;
CREATE INDEX IF NOT EXISTS sd_priority ON sd_cases(muted,severity,started) WHERE ended IS NULL;
CREATE TABLE IF NOT EXISTS sd_transitions(
 seq INTEGER PRIMARY KEY, case_id TEXT NOT NULL, at INTEGER NOT NULL,
 action TEXT NOT NULL, actor TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sd_samples(
 node TEXT NOT NULL, condition TEXT NOT NULL, revision INTEGER NOT NULL,
 PRIMARY KEY(node,condition));
CREATE TABLE IF NOT EXISTS sd_status(
 id INTEGER PRIMARY KEY CHECK(id=1), tick INTEGER, pending INTEGER DEFAULT 0,
 ready INTEGER DEFAULT 0);
INSERT OR IGNORE INTO sd_status(id) VALUES(1);
"""
def migrate(c):
    # Run offline once. Transactional, including trigger installation.
    c.execute("BEGIN IMMEDIATE")
    try:
        for s in DDL.split(';'):
            if s.strip():
                c.execute(s)
        # SD-001: effective mute = scope (fleet/group/node) OR producer
        # (service/rule). Separate columns so heartbeat reconcile can
        # never overwrite a producer mute and vice versa.
        _cols={r[1] for r in c.execute("PRAGMA table_info(sd_cases)")}
        if 'producer_muted' not in _cols:
            c.execute("ALTER TABLE sd_cases ADD COLUMN producer_muted INTEGER NOT NULL DEFAULT 0")
            c.execute("UPDATE sd_cases SET producer_muted=muted")
        if 'scope_muted' not in _cols:
            c.execute("ALTER TABLE sd_cases ADD COLUMN scope_muted INTEGER NOT NULL DEFAULT 0")
        if 'sd_key' not in {r[1] for r in c.execute("PRAGMA table_info(incident_logs)")}:
            c.execute("ALTER TABLE incident_logs ADD COLUMN sd_key TEXT")
        c.execute("""CREATE TRIGGER IF NOT EXISTS sd_unmapped AFTER INSERT ON incident_logs
        WHEN NEW.sd_key IS NULL AND upper(coalesce(NEW.service,'')) NOT IN ('LICENSE','LICENCE')
        AND upper(coalesce(NEW.incident_type,'')) NOT IN ('NODE_STALE','NODE_OFFLINE','NODE_UNKNOWN','NODE_ONLINE')
        AND upper(coalesce(NEW.status,'')) NOT IN ('INFO','INFORMATION')
        BEGIN UPDATE sd_status SET pending=pending+1 WHERE id=1; END""")
        install_rollups(c)
        c.commit()
    except Exception:
        c.rollback()
        raise

def change(c,node,host,key,problem,level,now,muted=False,scope_muted=None):
    # Caller owns write transaction. A mute never resolves a case.
    r=c.execute("""SELECT id,severity,muted,problem,host,producer_muted,scope_muted FROM sd_cases
        WHERE node=? AND condition=? AND ended IS NULL""",(node,key)).fetchone()
    scope = bool(r[6]) if (r and scope_muted is None) else bool(scope_muted)
    effective = bool(muted) or scope
    if not r and not level:
        return
    if not r:
        cid=uuid.uuid4().hex
        c.execute("""INSERT INTO sd_cases(id,node,host,condition,problem,severity,started,changed,muted,producer_muted,scope_muted)
        VALUES(?,?,?,?,?,?,?,?,?,?,?)""",(cid,node,host,key,problem,level,now,now,int(effective),int(muted),int(scope)))
        action='open:'+level
    else:
        cid=r[0]
        if not level:
            c.execute("UPDATE sd_cases SET ended=?,changed=? WHERE id=?",(now,now,cid))
            action='resolved'
        elif (r[1],r[2],r[3],r[4],r[5],r[6])==(level,int(effective),problem,host,int(muted),int(scope)):
            return
        else:
            reset=level=='critical' and r[1]!='critical'
            c.execute("""UPDATE sd_cases SET host=?,problem=?,severity=?,muted=?,producer_muted=?,scope_muted=?,changed=?,
                ack_by=CASE WHEN ? THEN NULL ELSE ack_by END,
                ack_at=CASE WHEN ? THEN NULL ELSE ack_at END WHERE id=?""",
                (host,problem,level,int(effective),int(muted),int(scope),now,reset,reset,cid))
            action='update:'+level
    c.execute("INSERT INTO sd_transitions(case_id,at,action,actor) VALUES(?,?,?,?)",
              (cid,now,action+(':maintenance' if effective else ''),'engine'))
    return cid

def publish(c, *, node, host, family, rule, target, event, status, message, revision, muted, scope_muted=None):
    """Replace one resource/service audit insert. Caller uses BEGIN IMMEDIATE.
    revision is a persistent increasing observation sequence for this condition."""
    if not node or not family or not rule or not target or not isinstance(revision,int):
        raise ValueError('Missing stable identity or observation sequence')
    level={'WARNING':'warning','CRITICAL':'critical','SUCCESS':None,'RESOLVED':None}[status]
    if event=='RESOURCE_FLAPPING':
        raise ValueError('Flapping is a delivery advisory, not a health transition')
    key=json.dumps([str(family),str(rule),str(target)],separators=(',',':'))
    newer=c.execute("""INSERT INTO sd_samples VALUES(?,?,?)
        ON CONFLICT(node,condition) DO UPDATE SET revision=excluded.revision
        WHERE excluded.revision>sd_samples.revision""",(node,key,revision)).rowcount
    if not newer:
        return
    c.execute("""INSERT INTO incident_logs(timestamp,node_id,hostname,service,incident_type,
        message,status,suppressed,sd_key) VALUES(datetime('now','localtime'),?,?,?,?,?,?,?,?)""",
        (node,host,family,event,message,status,int(bool(muted) or bool(scope_muted)),key))
    return change(c,node,host,key,message,level,int(time.time()),muted,scope_muted=scope_muted)

def state(last,now):
    from app.core import liveness
    return liveness.classify(last, now)

def reconcile(c, rows, now, maintenance):
    """Only evaluate maintenance for active cases and new heartbeat problems.

    One writer owns heartbeat transitions. A rule arriving concurrently supplies
    its own mute flag and will be reconciled on the next tick.
    """
    active = {}
    for node, condition, muted in c.execute(
        'SELECT node, condition, muted FROM sd_cases WHERE ended IS NULL'
    ):
        active.setdefault(node, {})[condition] = bool(muted)

    fleet = []
    work = []
    for node, host, last in rows:
        status = state(last, now)
        fleet.append(dict(id=node, host=host, state=status))
        previous = active.get(node, {})
        if not previous and status in ('online', 'unknown', 'clock_error'):
            continue
        muted = bool(maintenance(node))
        work.append((node, host, status, previous, muted))

    # Never lock SQLite while calling the external maintenance helper.
    with c:
        c.execute('BEGIN IMMEDIATE')
        for node, host, status, previous, muted in work:
            # SD-001: heartbeat owns SCOPE mute only; producer mute preserved.
            c.execute("""UPDATE sd_cases SET scope_muted=?,
                         muted=CASE WHEN producer_muted=1 OR ?=1 THEN 1 ELSE 0 END
                         WHERE node=? AND ended IS NULL AND scope_muted<>?""",
                      (int(muted), int(muted), node, int(muted)))
            if status in ('unknown', 'clock_error'):
                continue
            if status == 'online' and 'heartbeat' not in previous:
                continue
            level = {'online': None, 'reporting_late': 'warning',
                     'unreachable': 'critical'}[status]
            message = ('Agent reporting late' if status == 'reporting_late'
                       else 'Agent unreachable' if status == 'unreachable'
                       else 'Agent reporting again')
            # SD-026: transition + durable notification event commit
            # atomically in this transaction. change() returns None
            # when nothing changed, so repeat ticks never re-notify.
            before = c.execute(
                "SELECT id,severity FROM sd_cases WHERE node=? AND "
                "condition='heartbeat' AND ended IS NULL", (node,)).fetchone()
            cid = change(c, node, host, 'heartbeat', message, level, now,
                         False, scope_muted=muted)
            if cid:
                c.execute(
                    "INSERT INTO incident_logs(timestamp,node_id,hostname,"
                    "service,incident_type,message,status,suppressed,sd_key) "
                    "VALUES(datetime('now','localtime'),?,?,'SYSTEM',?,?,?,?,"
                    "'heartbeat')",
                    (node, host,
                     'NODE_ONLINE' if level is None else
                     'NODE_OFFLINE' if level == 'critical' else 'NODE_STALE',
                     message,
                     'SUCCESS' if level is None else level.upper(),
                     int(muted)))
            if cid and not muted:
                generation = c.execute(
                    'SELECT generation FROM sd_generation WHERE case_id=?',
                    (cid,)).fetchone()[0]
                recovery = level is None
                header = ('Agent recovered' if recovery else
                          'Agent unreachable' if level == 'critical'
                          else 'Agent reporting late')
                detail = (
                    f'{host} is reporting again.' if recovery else
                    f'Monitoring limited \u2014 {host} is unreachable. CPU, '
                    'memory and disk measurements are temporarily '
                    'unavailable.' if level == 'critical' else
                    f'{host} is reporting late. Measurements may be delayed.')
                channel = 'TELEGRAM'
                if c.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                             "AND name='node_services'").fetchone():
                    row = c.execute(
                        "SELECT channel FROM node_services WHERE node_id=? "
                        "AND channel IS NOT NULL AND channel != '' LIMIT 1",
                        (node,)).fetchone()
                    if row and row[0]:
                        channel = str(row[0]).upper()
                from app.core import notification_queue as _nq
                _nq.enqueue(
                    c, channel=channel, hostname=host, metric='heartbeat',
                    header=header, action='Check the agent' if not recovery else 'No action needed',
                    message=detail, node_id=node, case_id=cid,
                    generation=generation,
                    severity=level or (before[1] if before else 'warning'),
                    event_type='recovery' if recovery else 'alert',
                    notification_id='hb-%s-%s-%s' % (cid, generation,
                        'recovery' if recovery else level), now=now)

        c.execute('UPDATE sd_status SET tick=? WHERE id=1', (now,))
    return fleet

def acknowledge(c,cid,actor,expected):
    now=int(time.time())
    with c:
        c.execute('BEGIN IMMEDIATE')
        row=c.execute('SELECT severity,ack_by,ack_at FROM sd_cases WHERE id=? AND ended IS NULL AND muted=0',(cid,)).fetchone()
        if not row or row[0]!=expected:
            return None
        if row[1]:
            return dict(by=row[1],at=row[2])
        c.execute('UPDATE sd_cases SET ack_by=?,ack_at=? WHERE id=?',(actor,now,cid))
        c.execute("INSERT INTO sd_transitions(case_id,at,action,actor) VALUES(?,?,'ack',?)",(cid,now,actor))
        return dict(by=actor,at=now)

def cases(c):
    return [dict(id=r[0],node=r[1],host=r[2],problem=r[3],severity=r[4],
        started=r[5],ack_by=r[6],ack_at=r[7],condition=r[8],lifecycle='open')
        for r in c.execute("""SELECT id,node,host,problem,severity,started,ack_by,ack_at,condition
        FROM sd_cases WHERE ended IS NULL AND muted=0
        ORDER BY severity='critical' DESC,ack_by IS NOT NULL,started,id""")]

ROLL_COLUMNS='bucket,sc,nc,sr,nr,sd,nd'
def contributions(prefix):
    pieces=[]
    for name in ('cpu','ram','disk'):
        col=prefix+name
        valid=f"typeof({col}) IN ('real','integer') AND {col} BETWEEN 0 AND 100"
        pieces.extend([f'CASE WHEN {valid} THEN {col} ELSE 0 END',f'CASE WHEN {valid} THEN 1 ELSE 0 END'])
    return pieces

def install_rollups(c):
    # Contract: append-only UTC measurements. Rebuild on edits, erasure or a scope change.
    c.execute("""CREATE TABLE IF NOT EXISTS sd_5m(bucket INTEGER PRIMARY KEY,
        sc REAL,nc INTEGER,sr REAL,nr INTEGER,sd REAL,nd INTEGER)""")
    if c.execute("SELECT 1 FROM sqlite_master WHERE type='trigger' AND name='sd_5m_insert'").fetchone():
        return
    c.execute('DELETE FROM sd_5m')
    sums=','.join('SUM('+v+')' for v in contributions(''))
    c.execute(f"""INSERT INTO sd_5m SELECT CAST(strftime('%s',timestamp) AS INTEGER)/300,{sums}
        FROM node_metrics WHERE timestamp>=datetime('now','-31 days') AND strftime('%s',timestamp) IS NOT NULL
        GROUP BY 1""")
    updates=','.join(f'{k}={k}+excluded.{k}' for k in ROLL_COLUMNS.split(',')[1:])
    c.execute(f"""CREATE TRIGGER sd_5m_insert AFTER INSERT ON node_metrics
        WHEN strftime('%s',NEW.timestamp) IS NOT NULL
        BEGIN INSERT INTO sd_5m VALUES(CAST(strftime('%s',NEW.timestamp) AS INTEGER)/300,
            {','.join(contributions('NEW.'))}) ON CONFLICT(bucket) DO UPDATE SET {updates};
        DELETE FROM sd_5m WHERE bucket<CAST(strftime('%s','now','-31 days') AS INTEGER)/300; END""")

def history(c,period):
    days,bucket={'24h':(1,300),'7d':(7,1800),'30d':(30,7200)}[period]
    end=int(time.time())//bucket*bucket
    start=end-days*86400
    sql="""SELECT bucket/? AS t,SUM(sc)*1.0/NULLIF(SUM(nc),0),
           SUM(sr)*1.0/NULLIF(SUM(nr),0),SUM(sd)*1.0/NULLIF(SUM(nd),0)
           FROM sd_5m WHERE bucket>=? AND bucket<? GROUP BY t ORDER BY t"""
    data={r[0]:tuple(r[1:]) for r in c.execute(sql,(bucket//300,start//300,end//300))}
    return [dict(at=t,**{k:(None if x is None else round(x,1))
                          for k,x in zip(('cpu','ram','disk'),v)})
            for t in range(start,end,bucket)
            for v in [data.get(t//bucket,(None,None,None))]]
