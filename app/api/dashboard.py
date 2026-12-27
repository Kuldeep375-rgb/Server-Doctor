"""Dashboard v2. See README for integration gates and legacy route preservation."""
import asyncio
import csv
import io
import logging
import time
from contextlib import closing, asynccontextmanager
from dataclasses import dataclass
from datetime import datetime,timezone
from functools import lru_cache
from threading import Lock
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Response
from app.core.state import REALTIME_NODES
from app.core.db import get_safe_conn,maintenance_active
from app.core.auth import get_current_user,require_permission
from app.core import dashboard_store as store, sd_next
from app.core.alerts import failed_notification_count

log = logging.getLogger(__name__)
Period = Literal['24h', '7d', '30d']
INTERVAL = 5
MAX_AGE = 15


@dataclass(frozen=True)
class Snapshot:
    # The bytes are safe to share only within the full-fleet administrator scope.
    body: bytes
    sampled: float


_latest = None
_failed = True
_wake = None
_refresh_lock = None


def admin(user=Depends(get_current_user)):
    return sd_next.require_fleet_admin(user)


def build_snapshot(rows, now):
    """Once per evaluation, independent of the number of browser tabs."""
    import json
    meta = {row[0]: (row[3], row[4]) for row in rows}
    with closing(get_safe_conn()) as conn:
        fleet = store.reconcile(conn, [row[:3] for row in rows], now, maintenance_active)
        for node in fleet:
            node['ip'], node['location'] = meta.get(node['id'], ('', ''))
        conn.execute('BEGIN')
        checked, pending, ready = conn.execute(
            'SELECT tick, pending, ready FROM sd_status WHERE id=1'
        ).fetchone()
        cases = store.cases(conn)
        try:
            versions = dict(conn.execute(
                'SELECT c.id,g.generation FROM sd_cases c '
                'JOIN sd_generation g ON c.id=g.case_id '
                'WHERE c.ended IS NULL AND c.muted=0').fetchall())
        except Exception:
            versions = {}
        for case in cases:
            case['generation'] = versions.get(case['id'], 1)
        for case in cases:
            case['ip'], case['location'] = meta.get(case['node'], ('', ''))
        muted = conn.execute(
            'SELECT count(*) FROM sd_cases WHERE ended IS NULL AND muted=1'
        ).fetchone()[0]
        # SD-008 (Package 05): coverage in the SAME read transaction
        # as the snapshot. Readiness is derived each evaluation from
        # capability/freshness evidence (expected checks fresh) plus
        # blockers -- the old sd_status.ready rollout lock is no
        # longer an input and is never written here. Pending
        # (unmapped events) is preserved until reconciled; P0
        # restore/startup degradation merges into blockers. Worker
        # health evidence is producer freshness itself (a dead
        # worker goes stale and gaps). A coverage failure is a
        # visible gap, never silent.
        try:
            from app.core import sd05, check_producers
            _tables = {r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            _required = {'ssl_certificates', 'backup_jobs',
                         'telephony_node_profiles', 'network_devices',
                         'service_rules', 'resource_rules', 'sd05_targets',
                         'sd_check_cursor', 'sd_service_cursor',
                         'sd_rule_tracker'}
            _missing = sorted(_required - _tables)
            if _missing:
                raise RuntimeError(
                    'Coverage schema missing: ' + ', '.join(_missing))
            other, _labels = check_producers.expected_checks(conn)
            blockers = []
            if pending:
                blockers.append(
                    'Unmapped monitoring events require review.')
            for _d in (sd_next.startup.detail or {}).get('degraded', []):
                blockers.append('Startup degraded: ' + str(_d))
            # SD-028: explicit worker heartbeat evidence.
            _hb = check_producers.worker_heartbeat(conn)
            if _hb is None or now - _hb > 120:
                blockers.append(
                    'Monitoring checks are delayed. The check worker '
                    'heartbeat is missing or stale.')
            coverage = sd05.coverage(conn, fleet, now, other, blockers,
                                     labels=_labels)
        except Exception:
            log.exception('Coverage calculation failed')
            coverage = {'ready': False,
                        'gaps': ['Monitoring coverage unavailable.']}
        conn.rollback()
        try:
            failed = int(failed_notification_count(conn))
            if failed < 0:
                raise ValueError('Negative failure count')
        except Exception:
            log.exception('Delivery count unavailable')
            failed = None

    gaps = list(coverage['gaps'])
    if failed is None:
        gaps.append('Notification delivery status unavailable.')
    if muted:
        gaps.append('Some open incidents are in maintenance.')
    heartbeat_cases = {case['node'] for case in cases if case['condition'] == 'heartbeat'}
    if any(case['started'] > now for case in cases):
        gaps.append('Clock mismatch. Check server time.')
    for node in fleet:
        if node['state'] == 'unreachable' and node['id'] not in heartbeat_cases:
            msg = (f"Monitoring limited \u2014 {node['host']} is unreachable. "
                   'CPU, memory and disk measurements are temporarily '
                   'unavailable.')
            if msg not in gaps:
                gaps.append(msg)
    payload = dict(at=now, checked=checked, nodes=fleet, incidents=cases,
                   failed=failed, gaps=gaps,
                   coverage_ready=bool(coverage.get('ready')),
                   genuinely_empty=bool(
                       (sd_next.startup.detail or {}).get('genuinely_empty'))
                   and not fleet)
    return json.dumps(payload, allow_nan=False, separators=(',', ':')).encode()


async def refresh():
    global _latest, _failed
    if sd_next.startup.phase not in ('loaded', 'degraded'):
        _failed = True
        return
    async with _refresh_lock:
        started = time.monotonic()
        now = int(time.time())
        # Copy scalar values on the main loop before transferring to the DB thread.
        try:
            rows = [(str(key), str(node.get('hostname') or key), node.get('last_heartbeat'),
                     str(node.get('ip_address') or node.get('ip') or ''),
                     str(node.get('location') or node.get('group') or ''))
                for key, node in list(REALTIME_NODES.items())]
            body = await asyncio.to_thread(build_snapshot, rows, now)
        except Exception:
            _failed = True
            log.exception('Dashboard evaluation failed')
            return
        _latest = Snapshot(body, started)
        _failed = False


async def evaluate(stop_event, initial):
    while not stop_event.is_set():
        _wake.clear()
        start = time.monotonic()
        await refresh()
        initial.set()
        if stop_event.is_set():
            return
        delay = max(1, INTERVAL - (time.monotonic() - start))
        try:
            await asyncio.wait_for(_wake.wait(), timeout=delay)
        except asyncio.TimeoutError:
            pass


@asynccontextmanager
async def lifespan(app):
    global _wake, _refresh_lock, _latest, _failed
    if _wake is not None:
        raise RuntimeError('Dashboard evaluator already started')
    _wake = asyncio.Event()
    _refresh_lock = asyncio.Lock()
    _latest = None
    _failed = True
    cached.cache_clear()
    stop = asyncio.Event()
    initial = asyncio.Event()
    task = asyncio.create_task(evaluate(stop, initial))
    try:
        await initial.wait()
        yield
    finally:
        stop.set()
        _wake.set()
        try:
            await task
        finally:
            _wake = None
            _latest = None


router = APIRouter(prefix='/api/v1/dashboard', tags=['Dashboard'], lifespan=lifespan)


@router.get('/snapshot')
async def snapshot(user=Depends(admin)):
    sd_next.startup.require_loaded()
    current = _latest
    headers = {'Cache-Control': 'private, no-store', 'Access-Control-Expose-Headers': 'X-Snapshot-Age-Ms'}
    if current is None or _failed:
        raise HTTPException(503, 'Monitoring evaluation unavailable', headers=headers)
    age = time.monotonic() - current.sampled
    if age >= MAX_AGE:
        raise HTTPException(503, 'Monitoring evaluation expired', headers=headers)
    headers['X-Snapshot-Age-Ms'] = str(int(age * 1000))
    return Response(current.body, media_type='application/json', headers=headers)


@router.post('/cases/{cid}/ack')
async def ack(cid: str, generation: int, severity: Literal['warning', 'critical'], user=Depends(admin)):
    sd_next.startup.require_loaded()
    actor = user.get('username') or user.get('email')
    if not actor:
        raise HTTPException(403, 'Named operator required')

    def commit():
        with closing(get_safe_conn()) as conn:
            return sd_next.ack_case(conn, cid, str(actor), severity, generation)

    result = await asyncio.to_thread(commit)
    if result is None:
        raise HTTPException(409, 'Incident changed. Refresh before acknowledging.')
    await refresh()
    return result


_history_lock=Lock()

def series(period,minute):
    if not _history_lock.acquire(timeout=2):
        raise HTTPException(503,'Historical report busy')
    try:
        return cached(period,minute)
    finally:
        _history_lock.release()

@lru_cache(maxsize=6)
def cached(period,minute):
    with closing(get_safe_conn()) as c:
        deadline=time.monotonic()+22
        c.set_progress_handler(lambda: int(time.monotonic()>deadline),10000)
        return store.history(c,period)

@router.get('/history')
def history(response:Response,period:Period='24h',user=Depends(admin)):
    response.headers['Cache-Control']='private, no-store'
    return dict(period=period,points=series(period,int(time.time())//300))

@router.get('/history.csv')
def report(period:Period='24h',user=Depends(admin),permission=Depends(require_permission('report_dashboard'))):
    # Admin-only (admin dep); require_permission grants implicit admin,
    # so the explicit policy is: administrator may download. Client matches.
    points = series(period, int(time.time()) // 300)
    body = sd_next.history_csv(points, 'Asia/Kolkata')
    return Response(body, media_type='text/csv', headers={
        'Cache-Control': 'no-store',
        'Content-Disposition': f'attachment; filename="Fleet-{period}.csv"'
    })
