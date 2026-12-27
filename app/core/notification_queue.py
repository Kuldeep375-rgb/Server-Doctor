"""Durable notification queue (SD-002).

Every notification is a SQLite row before any send attempt. Delivery is
at-least-once: a crash after the provider accepted but before the
delivered mark can resend, carrying the same stable notification ID
(in the delivery log alert_key and message footer) so duplicates are
identifiable. Exactly-once is impossible without provider idempotency.
Claim lease: exactly one worker owns a row; an expired claim (crashed
worker) is reclaimable; a stale owner cannot complete another's row.
"""
import time
import uuid

MAX_ATTEMPTS = 4
BACKOFF = (60, 300, 900)  # after attempt 1,2,3


def migrate(db):
    with db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS sd_notifications(
            id TEXT PRIMARY KEY, created INTEGER NOT NULL,
            channel TEXT NOT NULL, hostname TEXT NOT NULL, metric TEXT NOT NULL,
            header TEXT NOT NULL, action TEXT NOT NULL, message TEXT NOT NULL,
            node_id TEXT NOT NULL DEFAULT '', case_id TEXT, generation INTEGER,
            severity TEXT, status TEXT NOT NULL DEFAULT 'pending',
            attempts INTEGER NOT NULL DEFAULT 0,
            claim_owner TEXT, claimed_at INTEGER, lease_until INTEGER,
            next_attempt_at INTEGER NOT NULL DEFAULT 0,
            delivered_at INTEGER, provider_response TEXT, last_error TEXT,
            event_type TEXT NOT NULL DEFAULT 'alert')""")
        cols = {r[1] for r in db.execute('PRAGMA table_info(sd_notifications)')}
        if 'event_type' not in cols:
            db.execute("ALTER TABLE sd_notifications ADD COLUMN "
                       "event_type TEXT NOT NULL DEFAULT 'alert'")
        db.execute("""CREATE INDEX IF NOT EXISTS sd_notif_due
            ON sd_notifications(status, next_attempt_at)""")


def enqueue(db, *, channel, hostname, metric, header, action, message,
            node_id='', case_id=None, generation=None, severity=None,
            notification_id=None, now=None, event_type='alert'):
    """Insert durable row (caller commits). Same stable ID = one row."""
    now = int(time.time()) if now is None else int(now)
    nid = notification_id or uuid.uuid4().hex
    db.execute("""INSERT OR IGNORE INTO sd_notifications
        (id,created,channel,hostname,metric,header,action,message,node_id,
         case_id,generation,severity,next_attempt_at,event_type)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (nid, now, str(channel).upper(), str(hostname), str(metric),
         str(header), str(action), str(message), str(node_id or ''),
         case_id, generation, severity, now,
         str(event_type or 'alert').lower()))
    return nid


def claim_due(db, *, owner, now=None, lease=300, limit=50):
    """Atomically claim due pending rows and expired claims."""
    now = int(time.time()) if now is None else int(now)
    claimed = []
    with db:
        db.execute("BEGIN IMMEDIATE")
        rows = db.execute(
            """SELECT id FROM sd_notifications
               WHERE (status='pending' AND next_attempt_at<=?)
                  OR (status='claimed' AND lease_until<?)
               ORDER BY created LIMIT ?""", (now, now, limit)).fetchall()
        for (nid,) in rows:
            cur = db.execute(
                """UPDATE sd_notifications SET status='claimed', claim_owner=?,
                   claimed_at=?, lease_until=?, attempts=attempts+1
                   WHERE id=? AND ((status='pending' AND next_attempt_at<=?)
                      OR (status='claimed' AND lease_until<?))""",
                (owner, now, now + lease, nid, now, now))
            if cur.rowcount == 1:
                claimed.append(nid)
    if not claimed:
        return []
    cols = ('id','created','channel','hostname','metric','header','action',
            'message','node_id','case_id','generation','severity','attempts',
            'event_type')
    out = []
    for nid in claimed:
        row = db.execute(
            'SELECT %s FROM sd_notifications WHERE id=?' % ','.join(cols),
            (nid,)).fetchone()
        out.append(dict(zip(cols, row)))
    return out


def _finish(db, nid, owner, sql, params):
    with db:
        db.execute("BEGIN IMMEDIATE")
        cur = db.execute(sql, (*params, nid, owner))
        return cur.rowcount == 1


def mark_delivered(db, nid, *, owner, provider_response='', now=None):
    """Only after provider response. Owner-checked."""
    now = int(time.time()) if now is None else int(now)
    return _finish(db, nid, owner,
        """UPDATE sd_notifications SET status='delivered', delivered_at=?,
           provider_response=?, claim_owner=NULL WHERE id=? AND claim_owner=?
           AND status='claimed'""", (now, str(provider_response)[:500]))


def mark_failed(db, nid, *, owner, error='', now=None):
    now = int(time.time()) if now is None else int(now)
    row = db.execute('SELECT attempts FROM sd_notifications WHERE id=?',
                     (nid,)).fetchone()
    attempts = row[0] if row else MAX_ATTEMPTS
    if attempts >= MAX_ATTEMPTS:
        return _finish(db, nid, owner,
            """UPDATE sd_notifications SET status='dead', last_error=?,
               claim_owner=NULL WHERE id=? AND claim_owner=? AND status='claimed'""",
            (str(error)[:500],))
    delay = BACKOFF[min(attempts - 1, len(BACKOFF) - 1)] if attempts >= 1 else 60
    return _finish(db, nid, owner,
        """UPDATE sd_notifications SET status='pending', last_error=?,
           next_attempt_at=?, claim_owner=NULL WHERE id=? AND claim_owner=?
           AND status='claimed'""", (str(error)[:500], now + delay))


def mark_cancelled(db, nid, *, owner, reason='', now=None):
    return _finish(db, nid, owner,
        """UPDATE sd_notifications SET status='cancelled', last_error=?,
           claim_owner=NULL WHERE id=? AND claim_owner=? AND status='claimed'""",
        (str(reason)[:500],))


def mark_retry_unavailable(db, nid, *, owner, error='', now=None, delay=60):
    """SD-025: validation unavailable -> retain and retry. This is not a
    provider attempt, so the claim's attempt increment is returned and
    the row can never dead-letter solely because validation was down."""
    now = int(time.time()) if now is None else int(now)
    return _finish(db, nid, owner,
        """UPDATE sd_notifications SET status='pending', last_error=?,
           next_attempt_at=?, claim_owner=NULL, claimed_at=NULL,
           lease_until=NULL, attempts=max(attempts-1,0)
           WHERE id=? AND claim_owner=? AND status='claimed'""",
        (str(error)[:500], now + int(delay)))
