"""Resource projection for RC2. One ordered owner per node. SQLite stores authoritative tracker state."""
import asyncio
import collections
import json
import math
import time
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
from uuid import uuid4

from app.core.dashboard_rules import transition


def migrate(conn):
    """Offline migration for the existing resource_rules table. Never renumber existing IDs."""
    with conn:
        conn.execute('BEGIN IMMEDIATE')
        columns = {r[1] for r in conn.execute('PRAGMA table_info(resource_rules)')}
        if not columns:
            raise RuntimeError('Missing resource_rules')
        if 'sd_rule_id' not in columns:
            conn.execute('ALTER TABLE resource_rules ADD COLUMN sd_rule_id TEXT')
        conn.execute("""UPDATE resource_rules SET sd_rule_id=lower(hex(randomblob(16)))
                        WHERE sd_rule_id IS NULL OR sd_rule_id=''""")
        conn.execute('CREATE UNIQUE INDEX IF NOT EXISTS sd_rule_unique ON resource_rules(sd_rule_id)')
        conn.execute("""CREATE TRIGGER IF NOT EXISTS sd_rule_new AFTER INSERT ON resource_rules
            WHEN NEW.sd_rule_id IS NULL OR NEW.sd_rule_id=''
            BEGIN UPDATE resource_rules SET sd_rule_id=lower(hex(randomblob(16)))
            WHERE rowid=NEW.rowid; END""")
        conn.execute("""CREATE TRIGGER IF NOT EXISTS sd_rule_stable BEFORE UPDATE OF sd_rule_id ON resource_rules
            WHEN OLD.sd_rule_id IS NOT NULL AND OLD.sd_rule_id<>'' AND NEW.sd_rule_id IS NOT OLD.sd_rule_id
            BEGIN SELECT RAISE(ABORT,'Rule IDs are immutable'); END""")
        conn.execute("""CREATE TABLE IF NOT EXISTS sd_rule_clock(
            id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL)""")
        conn.execute('INSERT OR IGNORE INTO sd_rule_clock VALUES(1,0)')
        conn.execute("""UPDATE sd_rule_clock SET revision=max(revision,
                      coalesce((SELECT max(revision) FROM sd_samples),0)) WHERE id=1""")
        conn.execute("""CREATE TABLE IF NOT EXISTS sd_rule_tracker(
            node TEXT NOT NULL, rule_id TEXT NOT NULL, target TEXT NOT NULL,
            revision INTEGER NOT NULL, tracker TEXT NOT NULL, observed_ms INTEGER NOT NULL,
            PRIMARY KEY(node,rule_id,target))""")
        conn.execute("""CREATE TABLE IF NOT EXISTS sd_rule_outbox(
            event_id TEXT PRIMARY KEY, revision INTEGER NOT NULL, node TEXT NOT NULL,
            rule_id TEXT NOT NULL, target TEXT NOT NULL, event TEXT NOT NULL,
            status TEXT NOT NULL, message TEXT NOT NULL, created INTEGER NOT NULL,
            sent INTEGER, UNIQUE(revision,node,rule_id,target))""")
        conn.execute("""CREATE INDEX IF NOT EXISTS sd_dispatch_pending
            ON sd_rule_outbox(revision) WHERE sent IS NULL""")
        outbox_cols = {r[1] for r in conn.execute('PRAGMA table_info(sd_rule_outbox)')}
        for col in ('channel', 'host', 'metric', 'header', 'action_text',
                    'case_id', 'severity', 'last_error'):
            if col not in outbox_cols:
                conn.execute(f'ALTER TABLE sd_rule_outbox ADD COLUMN {col} TEXT')
        if 'generation' not in outbox_cols:
            conn.execute('ALTER TABLE sd_rule_outbox ADD COLUMN generation INTEGER')
        if 'claimed_at' not in outbox_cols:
            conn.execute('ALTER TABLE sd_rule_outbox ADD COLUMN claimed_at INTEGER')
        if 'claim_owner' not in outbox_cols:
            conn.execute('ALTER TABLE sd_rule_outbox ADD COLUMN claim_owner TEXT')


@dataclass(frozen=True)
class Observation:
    rule_id: str
    target: str
    value: float | None
    warn: float
    critical: float
    duration: int
    channel: str = 'TELEGRAM'
    host: str = ''
    metric: str = ''
    header: str = ''
    action_text: str = ''
    detail: str = ''


EVENTS = {
    'fire_warning': ('RESOURCE_WARNING', 'WARNING'),
    'fire_critical': ('RESOURCE_CRITICAL', 'CRITICAL'),
    'recover': ('RECOVERY_SUCCESS', 'SUCCESS'),
}


def encode(value):
    if isinstance(value, datetime):
        return {'__sd_datetime__': value.isoformat()}
    if isinstance(value, collections.deque):
        return {'__sd_deque__': list(value), 'maxlen': value.maxlen}
    raise TypeError(f'Unsupported tracker field {type(value).__name__}')


def decode(obj):
    if set(obj) == {'__sd_datetime__'}:
        return datetime.fromisoformat(obj['__sd_datetime__'])
    if set(obj) == {'__sd_deque__', 'maxlen'}:
        return collections.deque(obj['__sd_deque__'], maxlen=obj['maxlen'])
    return obj


def usable(value):
    return type(value) in (float, int) and 0 <= value <= 100 and math.isfinite(value)


def process(conn, node, host, observations, observed, muted, evaluate, initial, reset_gap):
    """One short transaction per accepted batch. Never do network I/O in evaluate.
    initial(item) supplies a fresh existing tracker. reset_gap(tracker) clears
    only pending timers, preserving ongoing severity. Both must be pure."""
    batch = [item for item in observations if usable(item.value)]
    if not batch:
        return []
    keys = {(item.rule_id, item.target) for item in batch}
    if len(keys) != len(batch) or any(not rule or not target for rule, target in keys):
        raise ValueError('Duplicate or missing resource identity')
    if not node or not isinstance(muted, bool):
        raise ValueError('Missing node or maintenance state')
    observed_ms = int(observed.timestamp() * 1000)
    outcomes = []
    with conn:
        conn.execute('BEGIN IMMEDIATE')
        conn.execute('UPDATE sd_rule_clock SET revision=revision+1 WHERE id=1')
        revision = conn.execute('SELECT revision FROM sd_rule_clock WHERE id=1').fetchone()[0]
        previous = {(r[0], r[1]): (r[2], r[3]) for r in conn.execute(
            'SELECT rule_id,target,tracker,observed_ms FROM sd_rule_tracker WHERE node=?', (node,))}
        for item in batch:
            prior = previous.get((item.rule_id, item.target))
            if prior is None:
                tracker = initial(item)
            else:
                raw, last_ms = prior
                if observed_ms < last_ms:
                    raise ValueError('Observation clock moved backwards. Reconcile node.')
                tracker = json.loads(raw, object_hook=decode)
                if observed_ms - last_ms >= 30000:
                    tracker = reset_gap(tracker)

            action, tracker, detail = evaluate(tracker, item.value, item.warn,
                                               item.critical, item.duration, observed)
            event_id = None
            if action in EVENTS:
                event, status = EVENTS[action]
                message = item.detail or f'{item.target} {item.value:g}% · {status.lower()}'
                case_id = transition(node, host, 'resource', item.rule_id,
                                     item.target, event, status, message,
                                     revision, conn=conn, muted=muted)
                if not muted:
                    # SD-024: preserve the exact case/generation/severity
                    # this event was created under, for both dispatch
                    # paths (heartbeat + recovery).
                    generation = None
                    if case_id:
                        row = conn.execute(
                            'SELECT generation FROM sd_generation WHERE case_id=?',
                            (case_id,)).fetchone()
                        generation = row[0] if row else None
                    severity = {'WARNING': 'warning', 'CRITICAL': 'critical',
                                'SUCCESS': None}.get(status)
                    if status == 'SUCCESS' and case_id:
                        row = conn.execute(
                            'SELECT severity FROM sd_cases WHERE id=?',
                            (case_id,)).fetchone()
                        severity = row[0] if row else None
                    event_id = uuid4().hex
                    conn.execute("""INSERT INTO sd_rule_outbox
                        (event_id,revision,node,rule_id,target,event,status,message,created,
                         channel,host,metric,header,action_text,case_id,generation,severity)
                        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (event_id, revision, node, item.rule_id, item.target,
                         event, status, message, int(time.time()),
                         item.channel, item.host or host, item.metric or item.target,
                         item.header or {
                             'RESOURCE_CRITICAL': 'Hardware critical',
                             'RESOURCE_WARNING': 'Hardware warning',
                             'RECOVERY_SUCCESS': 'System recovered',
                         }.get(event, 'Resource alert'),
                         item.action_text or (
                             'Resolved' if event == 'RECOVERY_SUCCESS'
                             else 'Limit exceeded'),
                         case_id, generation,
                         severity))
            elif action not in ('none','flapping_summary','suppressed_flapping'):
                raise ValueError(f'Unexpected resource action {action}')

            if action == 'recover':
                tracker = initial(item)
            serialized = json.dumps(tracker, default=encode, allow_nan=False)
            conn.execute("""INSERT INTO sd_rule_tracker
                (node,rule_id,target,revision,tracker,observed_ms) VALUES(?,?,?,?,?,?)
                ON CONFLICT(node,rule_id,target) DO UPDATE SET
                  revision=excluded.revision,tracker=excluded.tracker,observed_ms=excluded.observed_ms""",
                (node, item.rule_id, item.target, revision, serialized, observed_ms))
            outcomes.append((item, action, detail, event_id))
    return outcomes


# Construct on the same event loop as receive_heartbeat. Fixed stripes bound memory.
class OrderedResources:
    def __init__(self):
        self.locks = [asyncio.Lock() for _ in range(64)]

    async def submit(self, node, host, load, evaluate, initial, reset_gap):
        """Enter directly at verified receipt, before any await that could reorder samples.
        load() uses the immutable heartbeat copy and returns (observations, maintenance_flag)."""
        observed = datetime.now()

        def work():
            from app.core.db import get_safe_conn
            observations, muted = load()
            with closing(get_safe_conn()) as conn:
                return process(conn, node, host, observations, observed, muted,
                               evaluate, initial, reset_gap)

        async def ordered():
            async with self.locks[hash(node) % len(self.locks)]:
                return await asyncio.to_thread(work)

        task = asyncio.create_task(ordered())
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            # A thread may already own a write transaction. Let the owner finish.
            await task
            raise
