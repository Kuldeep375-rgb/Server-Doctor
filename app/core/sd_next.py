"""Clone adapter. Import as app.core.sd_next alongside RC2 dashboard_store."""
from dataclasses import dataclass
from datetime import datetime, timezone
from zoneinfo import ZoneInfo
import csv
import io
import json
import time
from fastapi import HTTPException
from app.core import dashboard_store as store


def migrate(db):
    """Run once offline, after RC2. Repeated runs preserve generations."""
    with db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS sd_generation(
            case_id TEXT PRIMARY KEY, generation INTEGER NOT NULL DEFAULT 1)""")
        db.execute("INSERT OR IGNORE INTO sd_generation(case_id) SELECT id FROM sd_cases WHERE ended IS NULL")
        db.execute("""CREATE TRIGGER IF NOT EXISTS sd_new_generation AFTER INSERT ON sd_cases
            BEGIN INSERT INTO sd_generation(case_id) VALUES(NEW.id); END""")
        db.execute("""CREATE TRIGGER IF NOT EXISTS sd_invalidate_reminders
            AFTER UPDATE OF ack_by,ended,severity,muted ON sd_cases
            WHEN OLD.ack_by IS NOT NEW.ack_by OR OLD.ended IS NOT NEW.ended
              OR OLD.severity IS NOT NEW.severity OR OLD.muted IS NOT NEW.muted
            BEGIN UPDATE sd_generation SET generation=generation+1 WHERE case_id=NEW.id; END""")
        db.execute("""CREATE TABLE IF NOT EXISTS sd_service_cursor(
            node TEXT NOT NULL, rule TEXT NOT NULL, target TEXT NOT NULL,
            revision INTEGER NOT NULL, state TEXT NOT NULL, checked INTEGER NOT NULL,
            PRIMARY KEY(node,rule,target))""")
        db.execute("""CREATE TABLE IF NOT EXISTS sd_service_events(
            event_id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT NOT NULL,
            generation INTEGER NOT NULL, node TEXT NOT NULL, rule TEXT NOT NULL,
            target TEXT NOT NULL, revision INTEGER NOT NULL, action TEXT NOT NULL,
            created INTEGER NOT NULL, accepted INTEGER,
            UNIQUE(node,rule,target,revision))""")
        db.execute("""CREATE INDEX IF NOT EXISTS sd_service_pending
            ON sd_service_events(event_id) WHERE accepted IS NULL""")
        # Andy wiring: escalation rows carry the exact case + generation
        # they were scheduled under, so ACK/resolve/mute/severity change
        # invalidates pending reminders via may_escalate().
        tables = {r[0] for r in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if 'alert_escalations' in tables:
            cols = {r[1] for r in db.execute('PRAGMA table_info(alert_escalations)')}
            if 'sd_case_id' not in cols:
                db.execute('ALTER TABLE alert_escalations ADD COLUMN sd_case_id TEXT')
            if 'sd_generation' not in cols:
                db.execute('ALTER TABLE alert_escalations ADD COLUMN sd_generation INTEGER')
        # Services producer: stable policy identity + persistent revision clock.
        if 'service_rules' in tables:
            cols = {r[1] for r in db.execute('PRAGMA table_info(service_rules)')}
            if 'sd_rule_id' not in cols:
                db.execute('ALTER TABLE service_rules ADD COLUMN sd_rule_id TEXT')
            db.execute("""UPDATE service_rules SET sd_rule_id=lower(hex(randomblob(16)))
                            WHERE sd_rule_id IS NULL OR sd_rule_id=''""")
            db.execute('CREATE UNIQUE INDEX IF NOT EXISTS sd_svc_rule_unique '
                       'ON service_rules(sd_rule_id)')
            db.execute("""CREATE TRIGGER IF NOT EXISTS sd_svc_rule_new
                AFTER INSERT ON service_rules
                WHEN NEW.sd_rule_id IS NULL OR NEW.sd_rule_id=''
                BEGIN UPDATE service_rules SET sd_rule_id=lower(hex(randomblob(16)))
                WHERE rowid=NEW.rowid; END""")
        db.execute("""CREATE TABLE IF NOT EXISTS sd_service_clock(
            id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL)""")
        db.execute('INSERT OR IGNORE INTO sd_service_clock VALUES(1,0)')
        db.execute("""UPDATE sd_service_clock SET revision=max(revision,
            coalesce((SELECT max(revision) FROM sd_service_cursor),0)) WHERE id=1""")
        if 'sd_service_events' in tables:
            cols = {r[1] for r in db.execute('PRAGMA table_info(sd_service_events)')}
            if 'claimed_at' not in cols:
                db.execute('ALTER TABLE sd_service_events ADD COLUMN claimed_at INTEGER')
            if 'claim_owner' not in cols:
                db.execute('ALTER TABLE sd_service_events ADD COLUMN claim_owner TEXT')
        # Outbox dispatcher atomic claim/lease columns.
        if 'sd_rule_outbox' in tables:
            cols = {r[1] for r in db.execute('PRAGMA table_info(sd_rule_outbox)')}
            if 'claimed_at' not in cols:
                db.execute('ALTER TABLE sd_rule_outbox ADD COLUMN claimed_at INTEGER')
            if 'claim_owner' not in cols:
                db.execute('ALTER TABLE sd_rule_outbox ADD COLUMN claim_owner TEXT')


def dispatch_token(db, case_id):
    """None blocks an escalation. Never apply this to recovery notifications."""
    row = db.execute("""SELECT g.generation FROM sd_cases c
        JOIN sd_generation g ON g.case_id=c.id WHERE c.id=?
        AND c.ended IS NULL AND c.muted=0 AND c.ack_by IS NULL""", (case_id,)).fetchone()
    return None if row is None else row[0]


def may_escalate(db, case_id, generation):
    return generation is not None and generation == dispatch_token(db, case_id)


def ack_case(db, case_id, actor, severity, generation):
    """Both APIs must pass the authenticated actor and version rendered to the user."""
    if not actor or severity not in ('warning','critical'):
        raise ValueError('Invalid acknowledgement')
    with db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute("""SELECT c.ack_by,c.ack_at,g.generation FROM sd_cases c
            JOIN sd_generation g ON g.case_id=c.id WHERE c.id=? AND c.severity=?
            AND c.ended IS NULL AND c.muted=0""",(case_id,severity)).fetchone()
        if not row:
            return None
        if row[0]:
            return dict(by=row[0], at=row[1])
        if generation != row[2]:
            return None
        now = int(time.time())
        db.execute('UPDATE sd_cases SET ack_by=?,ack_at=? WHERE id=?',(actor,now,case_id))
        db.execute("""INSERT INTO sd_transitions(case_id,at,action,actor)
                      VALUES(?,?,'ack',?)""",(case_id,now,actor))
        return dict(by=actor,at=now)


@dataclass(frozen=True)
class ServiceObservation:
    # Effective states from the existing policy engine, never raw OS statuses.
    node: str
    host: str
    rule: str
    target: str
    revision: int
    state: str
    muted: bool  # producer (service/rule) maintenance only, SD-001
    scope_muted: bool = False  # fleet/group/node maintenance


def record_service(db, observation):
    """Apply inside an existing BEGIN IMMEDIATE. No network I/O or implicit commit."""
    o = observation
    if not db.in_transaction:
        raise RuntimeError('Caller must own the write transaction')
    if not all(isinstance(v,str) and v.strip() for v in (o.node,o.host,o.rule,o.target)):
        raise ValueError('Missing service identity')
    if type(o.revision) is not int or not 0 < o.revision < 2**63 or type(o.muted) is not bool:
        raise ValueError('Invalid revision or maintenance flag')
    if o.state not in ('healthy','warning','critical','unknown'):
        raise ValueError('Invalid service state')
    identity = (o.node, o.rule, o.target)
    key = json.dumps(['service',o.rule,o.target],separators=(',',':'))
    now = int(time.time())
    changed = db.execute("""INSERT INTO sd_service_cursor VALUES(?,?,?,?,?,?)
        ON CONFLICT(node,rule,target) DO UPDATE SET revision=excluded.revision,
        state=excluded.state, checked=excluded.checked
        WHERE excluded.revision>sd_service_cursor.revision""",
        (*identity,o.revision,o.state,now)).rowcount
    if not changed:
        return 'replay'
    if o.state == 'unknown':
        return 'gap'
    active = db.execute("""SELECT id,severity,producer_muted,scope_muted FROM sd_cases
        WHERE node=? AND condition=? AND ended IS NULL""",(o.node,key)).fetchone()
    previous = active[1] if active else 'healthy'
    if previous == o.state:
        if active and (bool(active[2]) != o.muted or bool(active[3]) != o.scope_muted):
            db.execute("""UPDATE sd_cases SET producer_muted=?,scope_muted=?,
                muted=CASE WHEN ?=1 OR ?=1 THEN 1 ELSE 0 END,changed=? WHERE id=?""",
                (int(o.muted),int(o.scope_muted),int(o.muted),int(o.scope_muted),now,active[0]))
            db.execute("INSERT INTO sd_transitions(case_id,at,action,actor) VALUES(?,?,?,?)",
                       (active[0],now,'maintenance' if (o.muted or o.scope_muted) else 'maintenance-ended','engine'))
        return 'unchanged'
    result = 'RESOLVED' if o.state == 'healthy' else o.state.upper()
    highest = db.execute('SELECT revision FROM sd_samples WHERE node=? AND condition=?',
                         (o.node,key)).fetchone()
    if highest and highest[0] >= o.revision:
        raise RuntimeError('Reconcile service sequence before cutover')
    case_id = store.publish(db,node=o.node,host=o.host,family='service',rule=o.rule,
        target=o.target,event='SERVICE_'+result,status=result,
        message=f'{o.target} · {o.state}',revision=o.revision,muted=o.muted,scope_muted=o.scope_muted)
    if not case_id:
        raise RuntimeError('Missing case identity')
    if not (o.muted or o.scope_muted):
        generation = db.execute('SELECT generation FROM sd_generation WHERE case_id=?',
                                (case_id,)).fetchone()[0]
        db.execute("""INSERT INTO sd_service_events
            (case_id,generation,node,rule,target,revision,action,created)
            VALUES(?,?,?,?,?,?,?,?)""",(case_id,generation,*identity,o.revision,result,now))
    return result


class Startup:
    """One instance per process. Call on the event loop, outside the SQLite worker."""
    def __init__(self):
        self.phase = 'loading'
        self.detail = {}  # degraded reasons / inventory report (SD-004)

    async def restore(self, load, verify):
        self.phase = 'loading'
        try:
            await load()
            if not await verify():
                raise RuntimeError('Inventory validation failed')
        except Exception:
            self.phase = 'failed'
            raise
        self.phase = 'degraded' if self.detail.get('degraded') else 'loaded'

    def require_loaded(self):
        if self.phase not in ('loaded', 'degraded'):
            raise HTTPException(503,detail={'inventory':self.phase},
                headers={'Retry-After':'5','Cache-Control':'no-store'})


startup = Startup()


def require_fleet_admin(user):
    if user.get('role') != 'ADMINISTRATOR':
        raise HTTPException(403, 'Full-fleet administrator access required')
    return user


def history_csv(points, zone='Asia/Kolkata'):
    """Numeric values in percentage points. CSV timestamps identify interval starts."""
    tz = ZoneInfo(zone)
    buf = io.StringIO(newline='')
    out = csv.writer(buf)
    out.writerow([f'Bucket start ({zone})','Bucket start (UTC)','Mean CPU (%)',
                  'Mean memory (%)','Mean disk (%)'])
    for point in points:
        instant = datetime.fromtimestamp(point['at'], timezone.utc)
        values = []
        for key in ('cpu','ram','disk'):
            value = point[key]
            if value is None:
                values.append('')
            elif type(value) in (float,int) and 0 <= value <= 100:
                values.append(format(value,'.1f'))
            else:
                raise ValueError('Invalid aggregate')
        out.writerow([instant.astimezone(tz).isoformat(timespec='seconds'),
                      instant.isoformat(timespec='seconds').replace('+00:00','Z'),*values])
    return buf.getvalue().encode('utf-8-sig')
