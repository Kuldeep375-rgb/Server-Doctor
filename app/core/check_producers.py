"""SSL + backup producers wired into the GPT checks engine (app.core.checks).

One incident path: checks.record -> sd_cases + sd_check_events, dispatched
here through queue_alert with case_id. The legacy per-module
queue_alert+save_incident transitions for SSL expiry / backup RPO / L2 run
and restore-test are replaced by this module (no double-write). Size
anomaly and wizard-restore outcomes stay incident-log only, as before.

Identities are stable and destination-specific:
  ssl:    node=<node_id|external> rule=ssl-cert-<id> target=<host>:<port>
  backup: node=<node_id> rule=backup-job-<id> target=l1|l2-run|l2-restore-test
L1 success never resolves an L2 failure and vice versa.

Times: checks use UTC epoch seconds. Backup tables store local naive
strings; they are converted with the local timezone exactly once here.
"""
import datetime
import json
import threading
import time
import uuid
from contextlib import closing

from app.core import checks, sd_next

SSL_FRESH_SECONDS = 36 * 3600        # daily probe + slack
BACKUP_FRESH_SECONDS = 2 * 3600      # scheduler evaluates every 15 min
SCHEDULER_SECONDS = 900
DISPATCH_SECONDS = 15  # SD-028 lightweight check-event dispatch
LEASE_SECONDS = 300
_OWNER = 'checks-' + uuid.uuid4().hex[:12]
_worker_started = False
_expected_cache = {'at': 0, 'value': ([], {})}


def migrate(conn):
    """checks.migrate + dispatcher claim/label columns. Idempotent."""
    checks.migrate(conn)
    with conn:
        conn.execute('BEGIN IMMEDIATE')
        cols = {r[1] for r in conn.execute('PRAGMA table_info(sd_check_events)')}
        for col, decl in (('claimed_at', 'INTEGER'), ('claim_owner', 'TEXT'),
                          ('channel', 'TEXT'), ('label', 'TEXT')):
            if col not in cols:
                conn.execute(f'ALTER TABLE sd_check_events ADD COLUMN {col} {decl}')
        conn.execute('''CREATE TABLE IF NOT EXISTS sd_worker_heartbeat(
            worker TEXT PRIMARY KEY, heartbeat_at INTEGER NOT NULL)''')


def _conn():
    from app.core.db import get_safe_conn
    return get_safe_conn()


def _muted(node_id):
    if not node_id:
        return False
    try:
        from app.core.db import maintenance_active
        return bool(maintenance_active(node_id))
    except Exception:
        return False


def reserve_revision():
    """SD-007: allocate the observation revision when the check is
    SCHEDULED (before probe/execution), so a slow older check can
    never overwrite a newer result when it finally completes."""
    with closing(_conn()) as conn:
        with conn:
            conn.execute('BEGIN IMMEDIATE')
            return checks.reserve(conn)


def _record(check, result, channel='TELEGRAM', label='', revision=None,
            evaluated_at=None):
    """Record with the scheduling-time revision (reserve here only for
    legacy callers that did not schedule). Dispatches after commit.
    SD-021: evaluated_at is when this result is being recorded (now),
    never check.observed -- a delayed/future observation must be
    judged stale by checks.record, not silently treated as fresh."""
    evaluated = int(time.time()) if evaluated_at is None else int(evaluated_at)
    with closing(_conn()) as conn:
        with conn:
            conn.execute('BEGIN IMMEDIATE')
            if revision is None:
                revision = checks.reserve(conn)
            item = checks.Check(check.family, check.node, check.host, check.rule,
                                check.target, revision, check.observed,
                                check.fresh_until, check.muted)
            action = checks.record(conn, item, result, now=evaluated)
            conn.execute(
                'UPDATE sd_check_events SET channel=?, label=? '
                'WHERE node=? AND condition=? AND rev=?',
                (channel, label, item.node,
                 checks.identity(item.family, item.rule, item.target), revision))
    dispatch_check_events()
    return action


# ---------------------------------------------------------------------------
# SSL producer
# ---------------------------------------------------------------------------

def ssl_identity(cert):
    node = str(cert.get('node_id') or 'external')
    rule = 'ssl-cert-%s' % cert['id']
    target = '%s:%s' % (cert.get('hostname') or '', cert.get('port') or 443)
    return node, rule, target


def ssl_outcome(cert, probe, now):
    """Normalize a _probe_cert result into (outcome, expires_epoch).
    Only confirmed validation failures are critical; a failed probe is a
    monitoring gap (unknown) and never resolves an open case."""
    if not probe or not probe.get('ok'):
        return 'unreachable', None
    not_after = probe.get('not_after')
    not_before = probe.get('not_before')
    expires = int(not_after.timestamp()) if not_after else None
    if not_before and int(not_before.timestamp()) > now:
        return 'not_yet_valid', expires
    if expires is not None and expires <= now:
        return 'expired', expires
    from app.api.ssl import _domain_matches
    if not _domain_matches(cert.get('hostname') or '', probe.get('san') or [],
                           probe.get('cn') or '', probe.get('ip_san') or []):
        return 'wrong_name', expires
    # SD-006: self-signed is NOT trusted. Only a chain verified against
    # the system store or the configured private-CA trust store counts.
    if not probe.get('chain_ok'):
        return 'untrusted', expires
    return 'verified', expires


def evaluate_ssl(cert, probe, now=None, revision=None, observed=None):
    """Record one SSL observation. Returns the record action."""
    now = int(time.time()) if now is None else int(now)
    obs = int(observed) if observed is not None else now
    node, rule, target = ssl_identity(cert)
    outcome, expires = ssl_outcome(cert, probe, obs)
    result = checks.tls_result(outcome, expires, obs)
    host = str(cert.get('display_name') or cert.get('hostname') or target)
    from app.api.ssl import _alert_channel
    channel = _alert_channel(cert.get('node_id') or '')
    return _record(
        checks.Check('ssl', node, host, rule, target, 1, obs,
                     obs + SSL_FRESH_SECONDS, _muted(cert.get('node_id'))),
        result, channel=channel, label='SSL %s' % target, revision=revision,
        evaluated_at=now)


# ---------------------------------------------------------------------------
# Backup producers (L1 observation, L2 run, L2 restore test)
# ---------------------------------------------------------------------------

def _epoch(value):
    """Local naive 'YYYY-MM-DD HH:MM:SS' (or epoch) -> epoch seconds."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return int(value)
    try:
        return int(datetime.datetime.fromisoformat(str(value)).timestamp())
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _grace(window_seconds):
    return int(min(24 * 3600, max(3600, window_seconds // 2)))


def backup_identity(job, target):
    return str(job['node_id']), 'backup-job-%s' % job['id'], target


def _backup_check(job, target, host, now):
    node, rule, tgt = backup_identity(job, target)
    return checks.Check('backup', node, host, rule, tgt, 1, now,
                        now + BACKUP_FRESH_SECONDS, _muted(job['node_id']))


def evaluate_backup_l1(job, sample, host, now=None):
    """sample: latest backup_job_samples row dict or None.
    A success only counts when a good backup landed inside the current
    RPO window; re-reporting an old success cannot resolve a failure."""
    now = int(time.time()) if now is None else int(now)
    rpo = int(float(job.get('rpo_hours') or 24) * 3600)
    grace = _grace(rpo)
    label = "Backup '%s'" % (job.get('name') or job['id'])
    if sample is None:
        due = (_epoch(job.get('created_at')) or now) + rpo
        result = checks.backup_result('missing', False, False, due, grace, now)
    else:
        status = str(sample.get('status') or 'unknown').lower()
        last_good = _epoch(sample.get('last_good_at'))
        if status == 'fail':
            result = checks.backup_result('failed', True, False, now, grace, now)
        elif status in ('error', 'unknown'):
            result = checks.backup_result('unavailable', False, False, now, grace, now)
        elif last_good is None:
            due = (_epoch(job.get('created_at')) or now) + rpo
            result = checks.backup_result('missing', False, False, due, grace, now)
        else:
            matches = last_good > now - rpo
            size = sample.get('size_bytes')
            artifact = size is None or (isinstance(size, (int, float)) and size > 0)
            result = checks.backup_result(
                'success', matches, bool(artifact), last_good + rpo, grace, now)
    return _record(_backup_check(job, 'l1', host, now), result, label=label, evaluated_at=now)


def evaluate_backup_l2_run(job, run, host, now=None):
    """run: latest backup_runs row dict or None. Separate identity from L1."""
    now = int(time.time()) if now is None else int(now)
    rpo = int(float(job.get('rpo_hours') or 24) * 3600)
    grace = _grace(rpo)
    label = "Backup run '%s'" % (job.get('name') or job['id'])
    if run is None:
        due = (_epoch(job.get('created_at')) or now) + rpo
        result = checks.backup_result('missing', False, False, due, grace, now)
    else:
        status = str(run.get('status') or 'fail').lower()
        finished = _epoch(run.get('finished_at')) or _epoch(run.get('started_at'))
        if status == 'fail':
            result = checks.backup_result('failed', True, False, now, grace, now)
        elif status == 'skipped':
            result = checks.backup_result('unavailable', False, False, now, grace, now)
        elif status == 'pass' and finished is not None:
            matches = finished > now - rpo
            result = checks.backup_result(
                'success', matches, True, finished + rpo, grace, now)
        else:
            result = checks.backup_result('unavailable', False, False, now, grace, now)
    return _record(_backup_check(job, 'l2-run', host, now), result, label=label, evaluated_at=now)


def evaluate_backup_restore_test(job, policy, test, host, now=None):
    """Restore drills are their own condition; a good backup does not
    prove restorability and a passed test does not resolve a backup case."""
    now = int(time.time()) if now is None else int(now)
    interval = int(float((policy or {}).get('restore_test_hours') or 168) * 3600)
    grace = _grace(interval)
    label = "Restore test '%s'" % (job.get('name') or job['id'])
    if test is None:
        due = (_epoch(job.get('created_at')) or now) + interval
        result = checks.backup_result('missing', False, False, due, grace, now)
    else:
        status = str(test.get('status') or 'skipped').lower()
        run_at = _epoch(test.get('run_at'))
        if status == 'fail':
            result = checks.backup_result('failed', True, False, now, grace, now)
        elif status == 'pass' and run_at is not None:
            matches = run_at > now - interval
            result = checks.backup_result(
                'success', matches, True, run_at + interval, grace, now)
        else:
            result = checks.backup_result('unavailable', False, False, now, grace, now)
    return _record(_backup_check(job, 'l2-restore-test', host, now), result,
                   label=label, evaluated_at=now)


def evaluate_all_backups(now=None):
    """Independent deadline evaluation: runs even when no agent report
    arrives, so a silent backup worker still breaches. Returns count."""
    now = int(time.time()) if now is None else int(now)
    from app.core import backup_monitor as bm
    from app.core import backup_l2 as l2
    from app.core.db import get_node_hostname
    count = 0
    for job in bm.list_jobs(active_only=True):
        host = get_node_hostname(job['node_id']) or str(job['node_id'])
        try:
            with closing(_conn()) as conn:
                sample = conn.execute(
                    'SELECT * FROM backup_job_samples WHERE job_id=? '
                    'ORDER BY observed_at DESC, id DESC LIMIT 1',
                    (job['id'],)).fetchone()
            evaluate_backup_l1(job, dict(sample) if sample else None, host, now)
            count += 1
        except Exception as exc:
            print('[checks] backup L1 evaluate failed job=%s: %r' % (job['id'], exc))
        try:
            policy = l2.get_policy(job['id'])
        except Exception:
            policy = None
        if policy and (policy.get('repo_path') or '').strip():
            try:
                evaluate_backup_l2_run(job, l2.last_run(job['id']), host, now)
                count += 1
            except Exception as exc:
                print('[checks] backup L2 evaluate failed job=%s: %r' % (job['id'], exc))
            if policy.get('restore_test_enabled'):
                try:
                    evaluate_backup_restore_test(
                        job, policy, l2.last_restore_test(job['id']), host, now)
                    count += 1
                except Exception as exc:
                    print('[checks] restore-test evaluate failed job=%s: %r'
                          % (job['id'], exc))
    return count


# ---------------------------------------------------------------------------
# Coverage gaps (expected vs observed) for the Dashboard banner
# ---------------------------------------------------------------------------

def expected_checks(conn):
    """Authoritative enabled (node,family,rule,target) set + labels.
    Never returns empty just because discovery failed: callers treat an
    exception as unavailable, not as zero expected checks."""
    expected, labels = [], {}
    tables = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    if 'ssl_certificates' in tables:
        for row in conn.execute(
                'SELECT id,node_id,hostname,port FROM ssl_certificates'):
            cert = {'id': row[0], 'node_id': row[1], 'hostname': row[2],
                    'port': row[3]}
            node, rule, target = ssl_identity(cert)
            key = (node, 'ssl', rule, target)
            expected.append(key)
            labels[key] = 'SSL %s' % target
    if 'backup_jobs' in tables:
        policies = {}
        if 'backup_policies' in tables:
            for row in conn.execute(
                    'SELECT job_id,repo_path,restore_test_enabled '
                    'FROM backup_policies'):
                policies[row[0]] = row
        for row in conn.execute(
                'SELECT id,node_id,name FROM backup_jobs WHERE active=1'):
            job = {'id': row[0], 'node_id': row[1], 'name': row[2]}
            targets = ['l1']
            policy = policies.get(row[0])
            if policy and (policy[1] or '').strip():
                targets.append('l2-run')
                if policy[2]:
                    targets.append('l2-restore-test')
            for target in targets:
                node, rule, tgt = backup_identity(job, target)
                key = (node, 'backup', rule, tgt)
                expected.append(key)
                labels[key] = "Backup '%s' (%s)" % (row[2], target)
    return expected, labels


def coverage_gap_labels(conn, now=None):
    """Labels of expected checks never evaluated, stale, or unknown.
    Cached expected-set for 60s; cursor state read fresh each call."""
    now = int(time.time()) if now is None else int(now)
    if now - _expected_cache['at'] >= 60:
        _expected_cache['value'] = expected_checks(conn)
        _expected_cache['at'] = now
    expected, labels = _expected_cache['value']
    if not expected:
        return []
    return [labels.get(tuple(item), str(item[3]))
            for item in checks.gaps(conn, expected, now)]


# ---------------------------------------------------------------------------
# Event dispatch: atomic claim + lease, generation gate, queue handoff
# ---------------------------------------------------------------------------

_HEADERS = {
    ('ssl', 'CRITICAL'): ('SSL CERTIFICATE PROBLEM', 'Renew or replace it now'),
    ('ssl', 'WARNING'): ('SSL CERTIFICATE EXPIRING', 'Plan the renewal'),
    ('ssl', 'RESOLVED'): ('SSL CERTIFICATE HEALTHY', 'No action needed'),
    ('backup', 'CRITICAL'): ('BACKUP PROBLEM', 'Check the backup job now'),
    ('backup', 'WARNING'): ('BACKUP OVERDUE', 'Check the backup job'),
    ('backup', 'RESOLVED'): ('BACKUP RECOVERED', 'No action needed'),
    ('telephony', 'CRITICAL'): ('TELEPHONY PROBLEM', 'Check the PBX now'),
    ('telephony', 'WARNING'): ('TELEPHONY WARNING', 'Check the PBX'),
    ('telephony', 'RESOLVED'): ('TELEPHONY RECOVERED', 'No action needed'),
    ('network', 'CRITICAL'): ('NETWORK PROBLEM', 'Check the device now'),
    ('network', 'WARNING'): ('NETWORK WARNING', 'Check the device'),
    ('network', 'RESOLVED'): ('NETWORK RECOVERED', 'No action needed'),
}


def dispatch_check_events():
    """Claim pending sd_check_events and hand them to queue_alert.
    A stale generation (acked/resolved/muted/escalated since creation)
    cancels a non-recovery event instead of sending it."""
    try:
        from app.api.receiver import queue_alert
    except Exception:
        return 0
    sent = 0
    try:
        with closing(_conn()) as conn:
            now = int(time.time())
            rows = conn.execute(
                'SELECT id,case_id,generation,node,condition,action,channel,label '
                'FROM sd_check_events WHERE accepted IS NULL '
                'ORDER BY id LIMIT 50').fetchall()
            claimed = []
            for row in rows:
                cur = conn.execute(
                    'UPDATE sd_check_events SET claimed_at=?, claim_owner=? '
                    'WHERE id=? AND accepted IS NULL AND '
                    '(claimed_at IS NULL OR claimed_at < ?)',
                    (now, _OWNER, row[0], now - LEASE_SECONDS))
                if cur.rowcount == 1:
                    claimed.append(row)
            conn.commit()
            meta = {}
            for row in claimed:
                case = conn.execute(
                    'SELECT host,problem FROM sd_cases WHERE id=?',
                    (row[1],)).fetchone()
                meta[row[0]] = case
                if row[5] != 'RESOLVED' and not sd_next.may_escalate(
                        conn, row[1], row[2]):
                    conn.execute(
                        'UPDATE sd_check_events SET accepted=? '
                        'WHERE id=? AND claim_owner=? AND accepted IS NULL',
                        (-now, row[0], _OWNER))  # cancelled: obsolete
                    meta[row[0]] = None
            conn.commit()
        for row in claimed:
            case = meta.get(row[0])
            if case is None:
                continue
            host, problem = case[0], case[1]
            try:
                family = json.loads(row[4])[0]
            except Exception:
                family = 'backup'
            header, action_text = _HEADERS.get(
                (family, row[5]), ('MONITORING ALERT', 'Check now'))
            label = row[7] or family
            # Network case owner is network:<device id>; maintenance
            # scope resolves against the RAW device id.
            _scope_id = row[3][len('network:'):] \
                if row[3].startswith('network:') else row[3]
            _qa = queue_alert(host, label, header, action_text,
                        '%s | Node: %s | %s' % (problem, row[3], label),
                        row[6] or 'TELEGRAM', node_id=_scope_id, case_id=row[1],
                        notification_id='chk-%s' % row[0],
                        generation=row[2],
                        severity=('critical' if row[5] == 'CRITICAL' else
                                  'warning' if row[5] == 'WARNING' else None),
                        event_type='recovery' if row[5] == 'RESOLVED' else 'alert')
            if _qa == 'error':
                continue  # lease recovery will retry; do not ack event
            with closing(_conn()) as conn:
                # Only the claim owner may complete the row; a stale
                # worker whose lease was reclaimed cannot mark it sent.
                conn.execute(
                    'UPDATE sd_check_events SET accepted=? '
                    'WHERE id=? AND claim_owner=? AND accepted IS NULL',
                    (int(time.time()), row[0], _OWNER))
                conn.commit()
            sent += 1
    except Exception as exc:
        print('[checks] event dispatch failed: %r' % (exc,))
    return sent


def record_worker_heartbeat(conn, now=None, worker='checks'):
    now = int(time.time()) if now is None else int(now)
    with conn:
        conn.execute('BEGIN IMMEDIATE')
        conn.execute(
            'INSERT INTO sd_worker_heartbeat(worker,heartbeat_at) VALUES(?,?) '
            'ON CONFLICT(worker) DO UPDATE SET heartbeat_at=excluded.heartbeat_at',
            (worker, now))
    return now


def worker_heartbeat(conn, worker='checks'):
    try:
        row = conn.execute(
            'SELECT heartbeat_at FROM sd_worker_heartbeat WHERE worker=?',
            (worker,)).fetchone()
    except Exception:
        return None
    return row[0] if row else None


_last_purge = 0


def _purge_old_records(now):
    # Housekeeping moved out of the Assets GET (SD-027): at most daily.
    global _last_purge
    if now - _last_purge < 86400:
        return
    _last_purge = now
    try:
        with closing(_conn()) as conn:
            with conn:
                conn.execute('BEGIN IMMEDIATE')
                conn.execute("DELETE FROM incident_logs WHERE "
                             "datetime(timestamp) < datetime('now','localtime','-30 days')")
                conn.execute("DELETE FROM node_metrics WHERE "
                             "datetime(timestamp) < datetime('now','-30 days')")
    except Exception:
        pass


def _worker_loop():
    # Migrations run at startup before workers start (main lifespan);
    # no initial sleep. Dispatch is lightweight (DISPATCH_SECONDS),
    # backup deadline evaluation stays on SCHEDULER_SECONDS, and the
    # worker heartbeat is explicit evidence, not inferred freshness.
    last_backup = 0
    while True:
        now = int(time.time())
        try:
            with closing(_conn()) as conn:
                record_worker_heartbeat(conn, now)
        except Exception:
            pass
        if now - last_backup >= SCHEDULER_SECONDS:
            last_backup = now
            try:
                evaluate_all_backups()
            except Exception as exc:
                print('[checks] backup scheduler failed: %r' % (exc,))
        try:
            dispatch_check_events()
        except Exception:
            pass
        _purge_old_records(now)
        time.sleep(DISPATCH_SECONDS)


def ensure_check_workers():
    """Start the backup deadline scheduler (daemon, idempotent)."""
    global _worker_started
    if _worker_started:
        return
    _worker_started = True
    try:
        threading.Thread(target=_worker_loop, daemon=True).start()
    except Exception:
        pass
