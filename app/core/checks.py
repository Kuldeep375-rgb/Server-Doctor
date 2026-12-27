"""Durable SSL and backup observations. RC2 store + sd_next migration required."""
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import time
from app.core import dashboard_store as store


@dataclass(frozen=True)
class Check:
    family: str       # ssl or backup
    node: str         # stable monitoring owner
    host: str         # safe display label, no URLs/credentials
    rule: str         # immutable policy ID
    target: str       # immutable monitored endpoint or job ID
    revision: int     # persisted at check start, never completion order
    observed: int     # UTC epoch seconds
    fresh_until: int  # UTC epoch seconds per scheduler
    muted: bool  # scope (fleet/group/node) maintenance, SD-001


def migrate(db):
    with db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("SELECT generation FROM sd_generation LIMIT 0")
        db.execute("""CREATE TABLE IF NOT EXISTS sd_check_counter(
            id INTEGER PRIMARY KEY CHECK(id=1), rev INTEGER NOT NULL)""")
        db.execute("INSERT OR IGNORE INTO sd_check_counter VALUES(1,0)")
        db.execute("""UPDATE sd_check_counter SET rev=max(rev,
            coalesce((SELECT max(revision) FROM sd_samples),0)) WHERE id=1""")
        db.execute("""CREATE TABLE IF NOT EXISTS sd_check_cursor(
            node TEXT NOT NULL, condition TEXT NOT NULL, rev INTEGER NOT NULL,
            observed INTEGER NOT NULL, fresh_until INTEGER NOT NULL, state TEXT NOT NULL,
            reason TEXT NOT NULL, PRIMARY KEY(node,condition))""")
        db.execute("""CREATE TABLE IF NOT EXISTS sd_check_events(
            id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT NOT NULL,
            generation INTEGER NOT NULL, node TEXT NOT NULL, condition TEXT NOT NULL,
            rev INTEGER NOT NULL, action TEXT NOT NULL, created INTEGER NOT NULL,
            accepted INTEGER, UNIQUE(node,condition,rev))""")
        db.execute("""CREATE INDEX IF NOT EXISTS sd_check_pending ON sd_check_events(id)
                      WHERE accepted IS NULL""")


def reserve(db):
    """Call in the scheduler's durable job-creation transaction. Reuse for retries."""
    if not db.in_transaction:
        raise RuntimeError('Start a transaction before allocating a revision')
    db.execute('UPDATE sd_check_counter SET rev=rev+1 WHERE id=1')
    return db.execute('SELECT rev FROM sd_check_counter WHERE id=1').fetchone()[0]


def identity(family, rule, target):
    return json.dumps([family,rule,target],separators=(',',':'))


def tls_result(outcome, expires, now, warning_days=30, critical_days=7):
    """Only pass verified after trust chain, time and SAN verification of the intended endpoint."""
    if not 0 <= critical_days < warning_days:
        raise ValueError('Bad expiry thresholds')
    failures = {'expired':'Certificate expired','wrong_name':'Certificate identity mismatch',
                'untrusted':'Certificate chain is untrusted','not_yet_valid':'Certificate not yet valid'}
    if outcome in failures:
        return 'critical',failures[outcome]
    if outcome == 'unreachable':
        return 'unknown','Certificate endpoint unreachable'
    if outcome != 'verified' or type(expires) is not int:
        return 'unknown','Certificate verification incomplete'
    seconds = expires - now
    if seconds <= 0:
        return 'critical','Certificate expired'
    date = datetime.fromtimestamp(expires,timezone.utc).date().isoformat()
    if seconds <= critical_days * 86400:
        return 'critical','Certificate expires '+date+' UTC'
    if seconds <= warning_days * 86400:
        return 'warning','Certificate expires '+date+' UTC'
    return 'healthy','Certificate verified'


def backup_result(outcome, matches_run, artifact_confirmed, due, grace, now):
    """Evaluate the applicable scheduled occurrence; due is expected completion, not start."""
    if type(due) is not int or type(grace) is not int or grace < 0:
        raise ValueError('Missing schedule or invalid grace')
    if outcome == 'unavailable':
        return 'unknown','Backup evidence unavailable'
    if matches_run is True:
        if outcome in ('failed','corrupt'):
            return 'critical','Backup failed or integrity check failed'
        if outcome == 'success' and artifact_confirmed is True:
            return 'healthy','Scheduled backup confirmed'
    if outcome not in ('success','missing','running','failed','corrupt'):
        return 'unknown','Backup evidence incomplete'
    if now >= due + grace:
        return 'critical','Backup overdue without verified completion'
    if now >= due:
        return 'warning','Backup completion overdue'
    return 'unknown','No completed observation yet'


def record(db, check, result, now=None):
    """Caller uses BEGIN IMMEDIATE. Pass a normalized result, never untrusted log content."""
    if not db.in_transaction:
        raise RuntimeError('Write transaction required')
    now = int(time.time()) if now is None else now
    c = check
    if c.family not in ('ssl','backup','telephony','network') or type(c.muted) is not bool:
        raise ValueError('Invalid producer or maintenance state')
    if not all(isinstance(v,str) and v.strip() for v in (c.node,c.host,c.rule,c.target)):
        raise ValueError('Stable identity required')
    if any(type(v) is not int or not 0 < v < 2**63 for v in (c.revision,c.observed,c.fresh_until)):
        raise ValueError('Invalid revision or timestamps')
    state, reason = result
    if state not in ('unknown','healthy','warning','critical'):
        raise ValueError('Invalid state')
    key = identity(c.family,c.rule,c.target)
    if not c.observed <= now < c.fresh_until:
        state, reason = 'unknown','Stale result or clock mismatch'
    updated = db.execute("""INSERT INTO sd_check_cursor VALUES(?,?,?,?,?,?,?)
        ON CONFLICT(node,condition) DO UPDATE SET rev=excluded.rev,observed=excluded.observed,
        fresh_until=excluded.fresh_until,state=excluded.state,reason=excluded.reason
        WHERE excluded.rev>sd_check_cursor.rev""",
        (c.node,key,c.revision,c.observed,c.fresh_until,state,reason)).rowcount
    if not updated:
        return 'replay'
    if state=='unknown':
        return 'gap'
    old = db.execute("""SELECT id,severity,problem FROM sd_cases
        WHERE node=? AND condition=? AND ended IS NULL""",(c.node,key)).fetchone()
    if not old and state=='healthy':
        return 'unchanged'
    if old and old[1]==state:
        db.execute("""UPDATE sd_cases SET scope_muted=?,
            muted=CASE WHEN producer_muted=1 OR ?=1 THEN 1 ELSE 0 END,
            host=?,problem=? WHERE id=?""",
                   (int(c.muted),int(c.muted),c.host,reason,old[0]))
        return 'unchanged'
    status = 'RESOLVED' if state=='healthy' else state.upper()
    cid = store.publish(db,node=c.node,host=c.host,family=c.family,rule=c.rule,target=c.target,
        event=c.family.upper()+'_'+status,status=status,message=reason,revision=c.revision,muted=False,scope_muted=c.muted)
    if not cid:
        raise RuntimeError('Projection mismatch; roll back and reconcile')
    if not c.muted:
        generation = db.execute('SELECT generation FROM sd_generation WHERE case_id=?',(cid,)).fetchone()[0]
        db.execute("""INSERT INTO sd_check_events(case_id,generation,node,condition,rev,action,created)
                      VALUES(?,?,?,?,?,?,?)""",(cid,generation,c.node,key,c.revision,status,now))
    return status


def gaps(db, expected, now):
    """expected is the authoritative enabled (node,family,rule,target) set."""
    actual={(n,k):(t,end,state) for n,k,t,end,state in db.execute(
        'SELECT node,condition,observed,fresh_until,state FROM sd_check_cursor')}
    missing=[]
    for node,family,rule,target in expected:
        entry=actual.get((node,identity(family,rule,target)))
        if not entry or not entry[0]<=now<entry[1] or entry[2]=='unknown':
            missing.append((node,family,rule,target))
    return missing
