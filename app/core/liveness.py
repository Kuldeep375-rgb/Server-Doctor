"""Shared liveness classification (SD-027). One implementation for
Dashboard, Assets, reports and incidents.

<30s online, 30-44s reporting_late, >=45s unreachable,
missing/invalid unknown, future timestamp clock_error.
"""
import datetime

ONLINE_BEFORE_SEC = 30
UNREACHABLE_AFTER_SEC = 45
# Small clock skew tolerance: a heartbeat a couple of seconds in the
# future is still online; beyond that it is a clock error, never green.
FUTURE_TOLERANCE_SEC = 2

STATES = ('online', 'reporting_late', 'unreachable', 'unknown', 'clock_error')


def _epoch(value):
    if value is None:
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, datetime.datetime):
        return value.timestamp()
    try:
        return datetime.datetime.fromisoformat(str(value)).timestamp()
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def classify(last_heartbeat, now=None):
    """now: epoch seconds or datetime; defaults to current time."""
    last = _epoch(last_heartbeat)
    if last is None:
        return 'unknown'
    if now is None:
        now_epoch = datetime.datetime.now().timestamp()
    elif isinstance(now, datetime.datetime):
        now_epoch = now.timestamp()
    else:
        now_epoch = float(now)
    age = now_epoch - last
    if age < -FUTURE_TOLERANCE_SEC:
        return 'clock_error'
    if age < ONLINE_BEFORE_SEC:
        return 'online'
    if age < UNREACHABLE_AFTER_SEC:
        return 'reporting_late'
    return 'unreachable'


def age_seconds(last_heartbeat, now=None):
    last = _epoch(last_heartbeat)
    if last is None:
        return None
    if now is None:
        now_epoch = datetime.datetime.now().timestamp()
    elif isinstance(now, datetime.datetime):
        now_epoch = now.timestamp()
    else:
        now_epoch = float(now)
    return int(now_epoch - last)
