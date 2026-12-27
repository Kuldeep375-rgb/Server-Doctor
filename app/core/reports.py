# Monthly client report — pure computation over stored data.
#
# Roadmap Phase 2 (2026-11-17), roadmap M7 / Phase 2: a client-ready
# monthly report, per fleet and per node. Everything here is computed
# from rows already stored in the database — nothing is invented, and
# nothing in this module talks to an agent or adds per-heartbeat work.
#
# Honesty rules built into every function:
# - A node with no metric rows in the period has uptime None, never 0.
#   The caller must render "No data in this period".
# - MTTR is the mean time from an incident's first problem record to
#   its recovery record, over incidents that both opened and closed
#   inside the period. Incidents still open at the end of the period
#   are listed as unresolved and never averaged in. Incidents that
#   opened before the period are listed (marked as such) and excluded
#   from MTTR, because their true start is outside the data shown.
# - Service uptime is measured from recorded crash and recovery
#   events only. A service with no recorded crash in the period is
#   reported as "No interruptions recorded", never as 100%.
# - Metrics and incidents older than 30 days are deleted by the
#   system (daily purge), so a monthly report can only cover months
#   that fall inside that window. The report states the earliest
#   date it can see.
#
# Client-facing copy: professional English, no internal jargon.
# The words "watchdog", "flap" and "DLQ" must never appear in any
# string this module returns (they are internal names). Incident
# types are translated to plain language by plain_incident_label().

import calendar
import datetime
import html
import re

# SD-027: same unreachable threshold as the shared liveness rule.
from app.core.liveness import UNREACHABLE_AFTER_SEC as OFFLINE_GAP_SEC  # noqa: E402

# How far back stored metrics and incidents reach. The daily purge
# deletes node_metrics and incident_logs older than this.
RETENTION_DAYS = 30

# Statuses in incident_logs that open an incident, and statuses that
# close one. Anything else (INFO, AUDIT and similar bookkeeping rows)
# is not an incident and is ignored here.
PROBLEM_STATUSES = {"CRITICAL", "WARNING", "FAILED", "RESOLVING", "ACTIVE"}
RECOVERY_STATUSES = {"SUCCESS", "RESOLVED"}

_SEVERITY_RANK = {"CRITICAL": 3, "FAILED": 3, "WARNING": 2, "RESOLVING": 2, "ACTIVE": 2}

# Plain-language names for incident types. Anything not listed falls
# back to a cleaned-up version of the type name (see
# plain_incident_label); no internal name ever reaches the client.
_INCIDENT_LABELS = {
    "NODE_OFFLINE": "Server went offline",
    "NODE_STALE": "Server stopped reporting",
    "NODE_UNKNOWN": "Server unreachable — no recent data",
    "NODE_ONLINE": "Server back online",
    "RESOURCE_CRITICAL": "Resource limit exceeded",
    "RESOURCE_WARNING": "Resource limit exceeded",
    "RESOURCE_FLAPPING": "Repeated resource alerts",
    "RECOVERY_SUCCESS": "Service recovered",
    "CRASH_RESTART": "Service stopped unexpectedly",
    "WATCHDOG_HALTED": "Automatic restarts paused for this service",
    "WATCHDOG_RESTART_SKIPPED": "Automatic restart held back",
    "WATCHDOG_RESUMED": "Automatic restarts resumed",
    "SSL_EXPIRY_WARNING": "Certificate expiring",
    "SSL_EXPIRY_CRITICAL": "Certificate expiring soon",
    "SSL_RENEWAL_FAILED": "Certificate renewal failed",
    "SSL_RENEWED": "Certificate renewed",
    "LICENSE_USAGE": "Licence usage warning",
    "MAINTENANCE_WINDOW": "Maintenance window",
    "AUDIT": "Configuration change",
}

_MONTH_RE = re.compile(r"^(\d{4})-(\d{2})$")
_TS_FORMATS = ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S.%f")


def parse_timestamp(value):
    """Parse a stored timestamp string into a naive datetime (local time).

    Metrics, incidents and restart events are stored in local time
    ('%Y-%m-%d %H:%M:%S'). Returns None when the value cannot be read.
    """
    if value is None:
        return None
    if isinstance(value, datetime.datetime):
        return value.replace(tzinfo=None)
    text = str(value).strip()
    for fmt in _TS_FORMATS:
        try:
            return datetime.datetime.strptime(text, fmt)
        except ValueError:
            continue
    try:
        dt = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
        return dt.replace(tzinfo=None)
    except ValueError:
        return None


def parse_cert_date(value):
    """Parse a certificate expiry value into a date (calendar day).

    Certificate dates are stored in UTC; the report compares them at
    day granularity, so timezone offsets cannot move a certificate
    across the boundary by an hour. Returns None when unreadable.
    """
    dt = parse_timestamp(value)
    if dt is None:
        return None
    if isinstance(value, str) and ("T" in value or value.strip().endswith("Z")):
        return dt.date()
    return dt.date()


def format_duration(seconds):
    """Human duration: 45s -> '45s', 90m -> '1h 30m', 3.5d -> '3d 12h'."""
    if seconds is None:
        return "—"
    seconds = int(round(seconds))
    if seconds < 60:
        return "%ds" % seconds
    minutes, sec = divmod(seconds, 60)
    if minutes < 60:
        return "%dm %ds" % (minutes, sec) if sec else "%dm" % minutes
    hours, minutes = divmod(minutes, 60)
    if hours < 48:
        return "%dh %dm" % (hours, minutes)
    days, hours = divmod(hours, 24)
    return "%dd %dh" % (days, hours)


def plain_incident_label(incident_type):
    """Plain-language name for an incident type (never internal jargon)."""
    label = _INCIDENT_LABELS.get(str(incident_type or ""))
    if label:
        return label
    text = str(incident_type or "Unknown event").replace("_", " ").strip().title()
    text = text.replace("Watchdog", "Automatic restart").replace("Flapping", "Repeated alerts")
    return text or "Unknown event"


def severity_label(status):
    rank = _SEVERITY_RANK.get(str(status or "").upper(), 1)
    return "Critical" if rank >= 3 else "Warning" if rank == 2 else "Information"


# ---------------------------------------------------------------- month

def parse_month(value):
    """Validate 'YYYY-MM' and return (start, end, label).

    start is the 1st of the month at 00:00, end is the 1st of the next
    month at 00:00 (exclusive). Raises ValueError on bad input.
    """
    match = _MONTH_RE.match(str(value or "").strip())
    if not match:
        raise ValueError("Month must be in YYYY-MM format, for example 2026-11.")
    year, month = int(match.group(1)), int(match.group(2))
    if month < 1 or month > 12:
        raise ValueError("Month must be in YYYY-MM format, for example 2026-11.")
    start = datetime.datetime(year, month, 1)
    if month == 12:
        end = datetime.datetime(year + 1, 1, 1)
    else:
        end = datetime.datetime(year, month + 1, 1)
    label = start.strftime("%B %Y")
    return start, end, label


def available_months(now=None):
    """Months a report can cover, given the 30-day retention limit.

    Returns one entry per calendar month that overlaps
    [now - 30 days, now], each with the earliest date data exists for
    that month. A month older than the retention window is never
    listed: its data has been deleted, and the report says so instead
    of showing an empty month as if nothing happened.
    """
    now = now or datetime.datetime.now()
    earliest = now - datetime.timedelta(days=RETENTION_DAYS)
    months = []
    cursor = datetime.datetime(earliest.year, earliest.month, 1)
    last = datetime.datetime(now.year, now.month, 1)
    while cursor <= last:
        start, end, label = parse_month(cursor.strftime("%Y-%m"))
        months.append({
            "month": cursor.strftime("%Y-%m"),
            "label": label,
            "current": cursor.year == now.year and cursor.month == now.month,
            "data_from": max(start, earliest).strftime("%Y-%m-%d"),
            "complete": end <= now,
        })
        if cursor.month == 12:
            cursor = datetime.datetime(cursor.year + 1, 1, 1)
        else:
            cursor = datetime.datetime(cursor.year, cursor.month + 1, 1)
    return months


# ---------------------------------------------------------------- uptime

def compute_uptime(samples, period_start, period_end, now=None):
    """Uptime % for one node over a period, from its metric timestamps.

    samples: sorted naive datetimes of the node's metric rows inside
    [period_start, period_end]. Returns None when there are no samples
    (no data — the caller must say so, never show 0%).

    The measured window runs from the first sample (a node cannot be
    "down" before it first reported) to the end of the period, or to
    now for the current month. Any gap between samples longer than
    OFFLINE_GAP_SEC counts as downtime, minus the 45-second grace;
    the same applies to the trailing gap after the last sample.
    """
    now = now or datetime.datetime.now()
    samples = sorted(s for s in samples if s is not None)
    if not samples:
        return None
    window_start = samples[0]
    window_end = min(period_end, now) if period_end > now else period_end
    total = (window_end - window_start).total_seconds()
    if total <= 0:
        return None
    downtime = 0.0
    for prev, cur in zip(samples, samples[1:]):
        gap = (cur - prev).total_seconds()
        if gap > OFFLINE_GAP_SEC:
            downtime += gap - OFFLINE_GAP_SEC
    trailing = (window_end - samples[-1]).total_seconds()
    if trailing > OFFLINE_GAP_SEC:
        downtime += trailing - OFFLINE_GAP_SEC
    downtime = min(downtime, total)
    possible = (min(period_end, now) - period_start).total_seconds()
    coverage = (total / possible * 100.0) if possible > 0 else 0.0
    return {
        "uptime_pct": round(max(0.0, min(100.0, (total - downtime) / total * 100.0)), 2),
        "downtime_seconds": int(round(downtime)),
        "downtime_text": format_duration(downtime),
        "coverage_pct": round(max(0.0, min(100.0, coverage)), 1),
        "samples": len(samples),
        "first_seen": samples[0].strftime("%Y-%m-%d %H:%M"),
        "last_seen": samples[-1].strftime("%Y-%m-%d %H:%M"),
        "has_data": True,
    }


# ---------------------------------------------------------------- incidents / MTTR

def build_episodes(rows, period_start, period_end):
    """Group incident rows into episodes and compute MTTR honestly.

    rows: dicts with timestamp (datetime), node_id, hostname, service,
    incident_type, message, status — any order; sorted here.

    An episode opens on the first problem record for a node and stays
    open while further problem records arrive for that node; the first
    recovery record closes it. Only episodes overlapping the period
    are returned. MTTR is the mean (recovered - first seen) over
    episodes that both opened and closed inside the period; incidents
    still open at the end of the period, and incidents that opened
    before the period, are listed but never averaged into MTTR.
    """
    ordered = sorted(rows, key=lambda r: r["timestamp"])
    open_episodes = {}
    episodes = []
    for row in ordered:
        node_id = row["node_id"]
        status = str(row.get("status") or "").upper()
        ts = row["timestamp"]
        if status in RECOVERY_STATUSES:
            ep = open_episodes.pop(node_id, None)
            if ep is not None:
                ep["recovered_at"] = ts
                episodes.append(ep)
            continue
        if status not in PROBLEM_STATUSES:
            continue
        ep = open_episodes.get(node_id)
        if ep is None:
            ep = {
                "node_id": node_id,
                "hostname": row.get("hostname") or node_id,
                "first_seen": ts,
                "recovered_at": None,
                "severity_rank": 0,
                "types": set(),
                "services": set(),
                "messages": [],
            }
            open_episodes[node_id] = ep
        ep["severity_rank"] = max(ep["severity_rank"], _SEVERITY_RANK.get(status, 1))
        if row.get("incident_type"):
            ep["types"].add(str(row["incident_type"]))
        if row.get("service"):
            ep["services"].add(str(row["service"]))
        if row.get("message"):
            ep["messages"].append(str(row["message"]))
    episodes.extend(open_episodes.values())
    episodes.sort(key=lambda e: e["first_seen"])

    in_period = []
    for ep in episodes:
        first = ep["first_seen"]
        recovered = ep["recovered_at"]
        if first > period_end:
            continue
        if recovered is not None and recovered < period_start:
            continue
        ep["started_before_period"] = first < period_start
        ep["resolved"] = recovered is not None
        ep["duration_seconds"] = (
            int((recovered - first).total_seconds()) if recovered else None
        )
        in_period.append(ep)

    mttr_rows = [
        e for e in in_period
        if e["resolved"] and not e["started_before_period"]
        and e["recovered_at"] <= period_end
    ]
    mttr_seconds = None
    if mttr_rows:
        mttr_seconds = sum(e["duration_seconds"] for e in mttr_rows) / len(mttr_rows)

    out = []
    for ep in in_period:
        out.append({
            "node_id": ep["node_id"],
            "hostname": ep["hostname"],
            "first_seen": ep["first_seen"].strftime("%Y-%m-%d %H:%M"),
            "recovered_at": ep["recovered_at"].strftime("%Y-%m-%d %H:%M") if ep["recovered_at"] else None,
            "resolved": ep["resolved"],
            "started_before_period": ep["started_before_period"],
            "severity": "Critical" if ep["severity_rank"] >= 3 else "Warning" if ep["severity_rank"] == 2 else "Information",
            "types": sorted(plain_incident_label(t) for t in ep["types"]),
            "services": sorted(ep["services"]),
            "duration_seconds": ep["duration_seconds"],
            "duration_text": format_duration(ep["duration_seconds"]) if ep["duration_seconds"] is not None else "Still open",
            "summary": ep["messages"][0] if ep["messages"] else "",
        })
    resolved = [e for e in out if e["resolved"]]
    return {
        "episodes": out,
        "total": len(out),
        "resolved_count": len(resolved),
        "unresolved_count": len(out) - len(resolved),
        "mttr_seconds": mttr_seconds,
        "mttr_text": format_duration(mttr_seconds) if mttr_seconds is not None else None,
        "mttr_count": len(mttr_rows),
        "excluded_before_period": len([e for e in out if e["started_before_period"]]),
    }


# ---------------------------------------------------------------- resource trend

def daily_trend(rows, period_start, period_end):
    """Daily average CPU / RAM / disk over the period, plus a summary.

    rows: (timestamp datetime, cpu, ram, disk) tuples. Days with no
    rows are listed with null values — a gap in the trend is shown as
    a gap, never filled in with an average.
    """
    by_day = {}
    for ts, cpu, ram, disk in rows:
        if ts is None:
            continue
        day = ts.date().isoformat()
        bucket = by_day.setdefault(day, {"cpu": [], "ram": [], "disk": [], "max_disk": None})
        for key, value in (("cpu", cpu), ("ram", ram), ("disk", disk)):
            if value is not None:
                bucket[key].append(float(value))
        if disk is not None:
            bucket["max_disk"] = disk if bucket["max_disk"] is None else max(bucket["max_disk"], float(disk))
    days = []
    cursor = period_start.date()
    last_day = period_end.date() - datetime.timedelta(days=1)
    while cursor <= last_day:
        key = cursor.isoformat()
        bucket = by_day.get(key)
        if bucket and bucket["cpu"]:
            days.append({
                "date": key,
                "avg_cpu": round(sum(bucket["cpu"]) / len(bucket["cpu"]), 1),
                "avg_ram": round(sum(bucket["ram"]) / len(bucket["ram"]), 1) if bucket["ram"] else None,
                "avg_disk": round(sum(bucket["disk"]) / len(bucket["disk"]), 1) if bucket["disk"] else None,
                "max_disk": round(bucket["max_disk"], 1) if bucket["max_disk"] is not None else None,
                "samples": len(bucket["cpu"]),
                "has_data": True,
            })
        else:
            days.append({"date": key, "avg_cpu": None, "avg_ram": None,
                         "avg_disk": None, "max_disk": None, "samples": 0,
                         "has_data": False})
        cursor += datetime.timedelta(days=1)
    with_data = [d for d in days if d["has_data"]]
    all_cpu = [cpu for (ts, cpu, ram, disk) in rows if cpu is not None]
    all_ram = [ram for (ts, cpu, ram, disk) in rows if ram is not None]
    all_disk = [disk for (ts, cpu, ram, disk) in rows if disk is not None]
    summary = {
        "avg_cpu": round(sum(all_cpu) / len(all_cpu), 1) if all_cpu else None,
        "avg_ram": round(sum(all_ram) / len(all_ram), 1) if all_ram else None,
        "avg_disk": round(sum(all_disk) / len(all_disk), 1) if all_disk else None,
        "peak_disk": round(max(all_disk), 1) if all_disk else None,
        "days_with_data": len(with_data),
        "days_in_period": len(days),
    }
    if len(with_data) >= 2:
        summary["first_day_avg_cpu"] = with_data[0]["avg_cpu"]
        summary["last_day_avg_cpu"] = with_data[-1]["avg_cpu"]
        summary["cpu_change_points"] = round(
            with_data[-1]["avg_cpu"] - with_data[0]["avg_cpu"], 1)
    else:
        summary["first_day_avg_cpu"] = with_data[0]["avg_cpu"] if with_data else None
        summary["last_day_avg_cpu"] = summary["first_day_avg_cpu"]
        summary["cpu_change_points"] = None
    return {"days": days, "summary": summary}


# ---------------------------------------------------------------- services

# Restart-event names that mean "a restart was held back": the crash
# was recorded, but no restart was attempted (maintenance window, a
# full disk, or the automatic restarts were paused for the service).
_SKIP_EVENTS = {
    "restart_skipped_maintenance",
    "restart_skipped_disk_full",
    "restart_suppressed_halted",
    "restart_suppressed_manual_stop",
}


def service_reliability(events, period_start, period_end, watched_names):
    """Per-service reliability for one node over the period.

    events: (service, event, created_at datetime) tuples from the
    restart-event log. watched_names: services on the node's
    watchlist. Services are listed when they are watched OR when they
    have events in the period (a service that crashed matters even if
    it was never added to the watchlist).

    Downtime is measured from recorded crash events to the next
    recovery event. A crash with no recovery by the end of the period
    counts as down until the period end and is flagged still down.
    Restarts = crashes minus restarts held back (maintenance, full
    disk, or paused automatic restarts) minus halts: those crashes
    never produced a restart attempt. Uptime % is only reported when
    at least one event exists for the service; otherwise the honest
    answer is "No interruptions recorded", not 100%.
    """
    period_seconds = (period_end - period_start).total_seconds()
    by_service = {}
    for name in watched_names:
        by_service.setdefault(str(name), {
            "crashes": 0, "skipped": 0, "halts": 0, "recoveries": 0,
            "down_intervals": [], "down_open": None, "has_event_in_period": False,
        })
    for service, event, ts in sorted(events, key=lambda e: e[2]):
        entry = by_service.setdefault(str(service), {
            "crashes": 0, "skipped": 0, "halts": 0, "recoveries": 0,
            "down_intervals": [], "down_open": None, "has_event_in_period": False,
        })
        in_period = period_start <= ts <= period_end
        if in_period:
            entry["has_event_in_period"] = True
        # Events from before the period are only used to pair a crash
        # that started earlier with a recovery inside the period; they
        # never count towards this period's totals.
        if event == "crash":
            if in_period:
                entry["crashes"] += 1
            if entry["down_open"] is None:
                entry["down_open"] = max(ts, period_start)
        elif event in _SKIP_EVENTS:
            if in_period:
                entry["skipped"] += 1
        elif event == "halt":
            if in_period:
                entry["halts"] += 1
        elif event == "recovery":
            if in_period:
                entry["recoveries"] += 1
            if entry["down_open"] is not None:
                start = max(entry["down_open"], period_start)
                end = min(ts, period_end)
                if end > start:
                    entry["down_intervals"].append((start, end))
                entry["down_open"] = None
    out = []
    for name in sorted(by_service):
        entry = by_service[name]
        still_down = False
        if entry["down_open"] is not None:
            start = max(entry["down_open"], period_start)
            if period_end > start:
                entry["down_intervals"].append((start, period_end))
            still_down = True
        downtime = sum((e - s).total_seconds() for s, e in entry["down_intervals"])
        restarts = max(0, entry["crashes"] - entry["skipped"] - entry["halts"])
        uptime_pct = None
        if entry["has_event_in_period"] and period_seconds > 0:
            uptime_pct = round(max(0.0, min(100.0, (period_seconds - downtime) / period_seconds * 100.0)), 2)
        out.append({
            "service": name,
            "watched": name in [str(w) for w in watched_names],
            "crashes": entry["crashes"],
            "restarts": restarts,
            "restarts_held_back": entry["skipped"],
            "halts": entry["halts"],
            "recoveries": entry["recoveries"],
            "downtime_seconds": int(round(downtime)),
            "downtime_text": format_duration(downtime),
            "uptime_pct": uptime_pct,
            "still_down": still_down,
        })
    return out


# ---------------------------------------------------------------- SSL

def ssl_summary(certs, period_start, period_end, today=None):
    """Certificate status for the report period.

    certs: dicts with node_id, hostname, port, display_name,
    not_after (date or None), live_ok, source. Categories, by the
    expiry day: already expired; expired during this period; expiring
    later in this period; healthy (expiry after the period); unknown
    expiry date (reported as such, never guessed).
    """
    today = today or datetime.date.today()
    start_day = period_start.date()
    end_day = (period_end - datetime.timedelta(days=1)).date()
    groups = {"expired": [], "expired_in_period": [], "expiring_in_period": [],
              "healthy": [], "unknown": []}
    for cert in certs:
        not_after = cert.get("not_after")
        item = {
            "hostname": cert.get("hostname") or cert.get("display_name") or "Unknown address",
            "port": cert.get("port"),
            "display_name": cert.get("display_name") or cert.get("hostname") or "Unknown address",
            "node_id": cert.get("node_id") or "",
            "not_after": not_after.isoformat() if isinstance(not_after, datetime.date) else None,
            "live_ok": bool(cert.get("live_ok")),
            "source": cert.get("source") or "",
        }
        if not_after is None:
            groups["unknown"].append(item)
        elif not_after <= today:
            groups["expired"].append(item)
            if start_day <= not_after <= end_day:
                groups["expired_in_period"].append(item)
        elif start_day <= not_after <= end_day:
            groups["expiring_in_period"].append(item)
        else:
            groups["healthy"].append(item)
    for key in groups:
        groups[key].sort(key=lambda c: (c["not_after"] is None, c["not_after"] or ""))
    groups["healthy_count"] = len(groups["healthy"])
    groups["total"] = sum(len(groups[k]) for k in
                          ("expired", "expiring_in_period", "healthy", "unknown"))
    return groups


# ---------------------------------------------------------------- backup

def backup_summary(records, now=None):
    """Backup status. The stored backup records are backups of this
    monitoring database itself. Per-server backup state comes from
    Backup Manager Level 1 (app/core/backup_monitor.py) and is
    attached by the API layer as ``node_backups`` /
    ``node_scorecard`` (single-server report) or as fleet breach
    counts; this function never invents a per-server backup state.
    RPO target for the monitoring database itself is one day:
    a verified backup is expected at least daily.
    """
    now = now or datetime.datetime.now()
    good = [r for r in records if r.get("verified") and r.get("file_exists")]
    good.sort(key=lambda r: r["created_at"])
    _per_server_note = (
        "Backup monitoring for individual servers is covered by "
        "Backup Manager Level 1 and Level 2: each server's backup jobs, RPO "
        "state and 3-2-1-1-0 scorecard are on the Backup Monitoring "
        "page, and Level 2 adds the last restore test per job (a "
        "restore test proves the backup actually restores; a job "
        "with no restore test yet says so). This section covers the "
        "monitoring database itself; per-server backup state for "
        "this server is listed with it below when jobs are configured.")
    if not good:
        return {
            "last_good_at": None,
            "last_good_age_hours": None,
            "rpo_state": "No backup yet",
            "rpo_note": "No verified backup of the monitoring database exists yet.",
            "records_count": len(records),
            "per_server_note": _per_server_note,
        }
    last = good[-1]
    age_hours = (now - last["created_at"]).total_seconds() / 3600.0
    if age_hours <= 24:
        state, note = ("Within target",
                       "The latest verified backup is less than a day old.")
    else:
        state, note = ("Older than target",
                       "The latest verified backup is more than a day old. "
                       "A backup is expected at least once a day.")
    return {
        "last_good_at": last["created_at"].strftime("%Y-%m-%d %H:%M"),
        "last_good_age_hours": round(age_hours, 1),
        "rpo_state": state,
        "rpo_note": note,
        "records_count": len(records),
        "per_server_note": _per_server_note,
    }


# ---------------------------------------------------------------- HTML

def _esc(value):
    return html.escape(str(value if value is not None else ""))


def _pct(value):
    return ("%.2f%%" % value) if value is not None else "No data in this period"


def _num(value):
    return ("%.1f" % value) if value is not None else "—"


_REPORT_CSS = """
@page { size: A4; margin: 18mm 15mm; }
* { box-sizing: border-box; }
body { font-family: Georgia, 'Times New Roman', serif; color: #111; font-size: 11pt; line-height: 1.45; margin: 0; }
h1 { font-size: 20pt; margin: 0 0 2mm 0; }
h2 { font-size: 13pt; margin: 7mm 0 2mm 0; border-bottom: 1.5pt solid #111; padding-bottom: 1mm; break-after: avoid; }
h3 { font-size: 11pt; margin: 5mm 0 1mm 0; break-after: avoid; }
p { margin: 1.5mm 0; }
.header { border-bottom: 3pt solid #111; padding-bottom: 4mm; margin-bottom: 5mm; }
.company { font-size: 10pt; letter-spacing: 2pt; text-transform: uppercase; color: #444; }
.meta { color: #444; font-size: 10pt; }
table { width: 100%; border-collapse: collapse; margin: 2mm 0 4mm 0; font-size: 10pt; }
th, td { border: 0.5pt solid #999; padding: 1.6mm 2mm; text-align: left; vertical-align: top; }
th { background: #eee; font-weight: bold; }
tr { break-inside: avoid; }
.summary { display: flex; gap: 4mm; margin: 3mm 0; }
.summary .box { flex: 1; border: 0.75pt solid #999; padding: 3mm; text-align: center; }
.summary .big { font-size: 16pt; font-weight: bold; }
.summary .lbl { font-size: 8.5pt; text-transform: uppercase; letter-spacing: 1pt; color: #444; }
.note { background: #f5f5f5; border-left: 3pt solid #888; padding: 2.5mm 3mm; margin: 3mm 0; font-size: 10pt; }
.nodata { color: #555; font-style: italic; }
.footer { margin-top: 8mm; border-top: 0.75pt solid #999; padding-top: 2mm; font-size: 9pt; color: #555; }
@media print {
  body { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  th { background: #eee !important; }
  .note { background: #f5f5f5 !important; }
}
"""

_MTTR_DEFINITION = (
    "Mean time to recovery (MTTR) is the average time from when an incident "
    "was first seen to when the server or service was confirmed working again. "
    "Only incidents that both started and finished inside this report period "
    "are included in the average. Incidents still open at the end of the "
    "period are listed separately and are not part of the average."
)


def render_report_html(report):
    """Render the full printable client document as standalone HTML.

    A plain document with its own print stylesheet: no sidebar, no app
    chrome, just the report. The owner prints it (or saves it as PDF
    from the browser) and hands it to the client.
    """
    scope = report["scope"]
    title = "Monthly Service Report"
    scope_line = "Whole fleet" if scope == "fleet" else "Server: %s" % report.get("node_name", "")
    period = report["period_label"]
    if not report["period_complete"]:
        period += " (to date)"
    parts = []
    parts.append("<!DOCTYPE html><html><head><meta charset=\"utf-8\">")
    parts.append("<title>%s — %s — %s</title>" % (_esc(title), _esc(scope_line), _esc(period)))
    parts.append("<style>%s</style></head><body>" % _REPORT_CSS)
    parts.append("<div class=\"header\">")
    parts.append("<div class=\"company\">Deep Softwares</div>")
    parts.append("<h1>%s</h1>" % _esc(title))
    parts.append("<p class=\"meta\">%s &middot; %s &middot; Generated %s</p>" % (
        _esc(scope_line), _esc(period), _esc(report["generated_at"])))
    parts.append("</div>")

    s = report["summary"]
    parts.append("<div class=\"summary\">")
    parts.append("<div class=\"box\"><div class=\"big\">%s</div><div class=\"lbl\">Fleet uptime</div></div>" % _esc(_pct(s["fleet_uptime_pct"])))
    parts.append("<div class=\"box\"><div class=\"big\">%s</div><div class=\"lbl\">Incidents</div></div>" % _esc(str(s["incidents_total"])))
    parts.append("<div class=\"box\"><div class=\"big\">%s</div><div class=\"lbl\">Average recovery time</div></div>" % _esc(s["mttr_text"] or "No resolved incidents"))
    parts.append("<div class=\"box\"><div class=\"big\">%s</div><div class=\"lbl\">Servers in report</div></div>" % _esc(str(s["nodes_total"])))
    parts.append("</div>")
    if not report["period_complete"]:
        parts.append("<p class=\"note\">This report covers %s up to the moment it was "
                     "generated. Figures will change as the month continues.</p>" % _esc(period))
    parts.append("<p class=\"note\">Data limit: server metrics and incident records are "
                 "kept for 30 days. This report can see data from %s onwards; "
                 "anything older has been deleted by the system and is not shown.</p>"
                 % _esc(report["data_from"]))

    # Uptime
    parts.append("<h2>Server uptime</h2>")
    parts.append("<p>Uptime is measured from the data each server actually sent. "
                 "A gap of more than 45 seconds between reports counts as downtime.</p>")
    uptime_rows = report["uptime"]
    if not uptime_rows:
        parts.append("<p class=\"nodata\">No servers in this report.</p>")
    else:
        parts.append("<table><tr><th>Server</th><th>Uptime</th><th>Downtime</th>"
                     "<th>Data coverage</th><th>First / last report</th></tr>")
        for row in uptime_rows:
            if row["has_data"]:
                parts.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s &ndash; %s</td></tr>" % (
                    _esc(row["hostname"]), _esc(_pct(row["uptime_pct"])),
                    _esc(row["downtime_text"]), _esc("%.1f%% of the period" % row["coverage_pct"]),
                    _esc(row["first_seen"]), _esc(row["last_seen"])))
            else:
                parts.append("<tr><td>%s</td><td class=\"nodata\" colspan=\"4\">"
                             "No data in this period</td></tr>" % _esc(row["hostname"]))
        parts.append("</table>")

    # Incidents + MTTR
    parts.append("<h2>Incidents and recovery time</h2>")
    parts.append("<p>%s</p>" % _esc(_MTTR_DEFINITION))
    parts.append("<p>Incidents in this period: %d resolved, %d still open.</p>" % (
        report["incidents"]["resolved_count"], report["incidents"]["unresolved_count"]))
    eps = report["incidents"]["episodes"]
    if not eps:
        parts.append("<p class=\"nodata\">No incidents recorded in this period.</p>")
    else:
        parts.append("<table><tr><th>Server</th><th>First seen</th><th>Recovered</th>"
                     "<th>Severity</th><th>What happened</th><th>Duration</th></tr>")
        for ep in eps:
            recovered = _esc(ep["recovered_at"]) if ep["recovered_at"] else "Still open"
            what = ", ".join(ep["types"]) or "Incident"
            if ep["started_before_period"]:
                what += " (started before this period)"
            parts.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                _esc(ep["hostname"]), _esc(ep["first_seen"]), recovered,
                _esc(ep["severity"]), _esc(what), _esc(ep["duration_text"])))
        parts.append("</table>")

    # Resource trend
    parts.append("<h2>Resource trend</h2>")
    trend = report["trend"]
    summ = trend["summary"]
    if summ["days_with_data"] == 0:
        parts.append("<p class=\"nodata\">No resource data in this period.</p>")
    else:
        parts.append("<p>Average CPU %s%%, average memory %s%%, average disk %s%%. "
                     "Highest disk usage reached %s%%. CPU moved %s points from the "
                     "first day with data to the last.</p>" % (
                         _esc(_num(summ["avg_cpu"])), _esc(_num(summ["avg_ram"])),
                         _esc(_num(summ["avg_disk"])), _esc(_num(summ["peak_disk"])),
                         _esc(_num(summ["cpu_change_points"]))))
        parts.append("<table><tr><th>Date</th><th>Average CPU</th><th>Average memory</th>"
                     "<th>Average disk</th><th>Highest disk</th></tr>")
        for day in trend["days"]:
            if day["has_data"]:
                parts.append("<tr><td>%s</td><td>%s%%</td><td>%s%%</td><td>%s%%</td><td>%s%%</td></tr>" % (
                    _esc(day["date"]), _esc(_num(day["avg_cpu"])), _esc(_num(day["avg_ram"])),
                    _esc(_num(day["avg_disk"])), _esc(_num(day["max_disk"]))))
            else:
                parts.append("<tr><td>%s</td><td class=\"nodata\" colspan=\"4\">No data</td></tr>" % _esc(day["date"]))
        parts.append("</table>")

    # Services
    parts.append("<h2>Service reliability</h2>")
    parts.append("<p>For each service on the watchlist: how often it stopped, how "
                 "often it was restarted, and how long it was down. Uptime is "
                 "measured from recorded stop and recovery events; a service with "
                 "no recorded stop in the period is shown as having no interruptions, "
                 "not as 100%% uptime. A restart counts once per stop, except when "
                 "the restart was held back — during maintenance, when the disk was "
                 "full, or while automatic restarts were paused for that service.</p>")
    services = report["services"]
    if not services:
        parts.append("<p class=\"nodata\">No services on the watchlist for this report.</p>")
    else:
        parts.append("<table><tr><th>Server</th><th>Service</th><th>Stops</th><th>Restarts</th>"
                     "<th>Restarts held back</th><th>Downtime</th><th>Uptime</th></tr>")
        for svc in services:
            uptime = ("%.2f%%" % svc["uptime_pct"]) if svc["uptime_pct"] is not None else "No interruptions recorded"
            if svc["still_down"]:
                uptime += " (still down)"
            parts.append("<tr><td>%s</td><td>%s</td><td>%d</td><td>%d</td><td>%d</td><td>%s</td><td>%s</td></tr>" % (
                _esc(svc["hostname"]), _esc(svc["service"]), svc["crashes"], svc["restarts"],
                svc["restarts_held_back"], _esc(svc["downtime_text"]), _esc(uptime)))
        parts.append("</table>")

    # Backup
    parts.append("<h2>Backups</h2>")
    backup = report["backup"]
    parts.append("<p>%s</p>" % _esc(backup["per_server_note"]))
    if backup["last_good_at"]:
        parts.append("<p>Latest verified backup of the monitoring database: %s "
                     "(%s hours ago). Status: %s \u2014 %s</p>" % (
                         _esc(backup["last_good_at"]), _esc(str(backup["last_good_age_hours"])),
                         _esc(backup["rpo_state"]), _esc(backup["rpo_note"])))
    else:
        parts.append("<p class=\"nodata\">%s</p>" % _esc(backup["rpo_note"]))
    _node_jobs = backup.get("node_backups") or []
    if _node_jobs:
        _sc = backup.get("node_scorecard") or {}
        parts.append("<p>Backup jobs on this server: %d. 3-2-1-1-0 score: %s.</p>" % (
            len(_node_jobs), _esc(_sc.get("score_text", ""))))
        _node_l2 = {str(_s.get("job_id")): _s for _s in (backup.get("node_l2") or [])}
        for _job in _node_jobs:
            _age = _job.get("last_good_age_hours")
            _age_text = ("%s hours ago" % _age) if _age is not None else "no good backup observed yet"
            parts.append("<p>Job %s: %s. Last good backup %s. RPO target %s hours.</p>" % (
                _esc(_job.get("name", "")), _esc(str(_job.get("status", ""))),
                _esc(_age_text), _esc(str(_job.get("rpo_hours", "")))))
            _l2 = _node_l2.get(str(_job.get("job_id")))
            if _l2 is not None:
                _test = _l2.get("last_restore_test")
                if _test:
                    parts.append("<p>Last restore test: %s on %s.</p>" % (
                        _esc(str(_test.get("status", ""))),
                        _esc(str(_test.get("run_at", "")))))
                elif _l2.get("policy"):
                    parts.append("<p class=\"nodata\">No restore test has run for this job yet.</p>")
    if backup.get("nodes_in_rpo_breach"):
        parts.append("<p>%d server(s) with backup jobs are past their RPO target.</p>" % backup["nodes_in_rpo_breach"])
    if backup.get("nodes_with_failed_restore_test"):
        parts.append("<p>%d server(s) have a failed restore test — a backup that does not restore is an error.</p>" % backup["nodes_with_failed_restore_test"])
    # SSL
    parts.append("<h2>Certificates</h2>")
    ssl = report["ssl"]
    parts.append("<p>%d certificate(s) tracked. %d already expired, %d expired during "
                 "this period, %d expire later in this period, %d healthy.</p>" % (
                     ssl["total"], len(ssl["expired"]), len(ssl["expired_in_period"]),
                     len(ssl["expiring_in_period"]), ssl["healthy_count"]))
    if ssl["expired"] or ssl["expiring_in_period"] or ssl["expired_in_period"]:
        parts.append("<table><tr><th>Address</th><th>Server</th><th>Expires</th><th>Status</th></tr>")
        for cert in ssl["expired"]:
            status = "Expired during this period" if cert in ssl["expired_in_period"] else "Already expired"
            parts.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                _esc(cert["display_name"]), _esc(cert["node_id"] or "Monitored address"),
                _esc(cert["not_after"] or "Unknown"), _esc(status)))
        for cert in ssl["expiring_in_period"]:
            parts.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>Expires in this period</td></tr>" % (
                _esc(cert["display_name"]), _esc(cert["node_id"] or "Monitored address"),
                _esc(cert["not_after"] or "Unknown")))
        parts.append("</table>")
    else:
        parts.append("<p>No certificates expired or came up for expiry in this period.</p>")
    if ssl["unknown"]:
        parts.append("<p class=\"nodata\">%d certificate(s) have no readable expiry date and "
                     "are not counted above.</p>" % len(ssl["unknown"]))

    # Methodology footer
    parts.append("<h2>How this report is put together</h2>")
    for line in report["methodology"]:
        parts.append("<p>%s</p>" % _esc(line))
    parts.append("<div class=\"footer\">Deep Softwares &middot; Monthly Service Report &middot; "
                 "Generated %s &middot; All figures come from data recorded by the "
                 "monitoring system; nothing in this report is estimated or filled in.</div>"
                 % _esc(report["generated_at"]))
    parts.append("</body></html>")
    return "".join(parts)


METHODOLOGY_LINES = [
    "Uptime is measured from the data each server actually sent. A gap of more "
    "than 45 seconds between reports counts as downtime. A server that sent no "
    "data in the period is shown as having no data, never as 0% uptime.",
    _MTTR_DEFINITION,
    "Resource figures are daily averages of the recorded CPU, memory and disk "
    "values. Days with no data are shown as gaps, not filled in.",
    "Service reliability is measured from recorded stop and recovery events. "
    "A service with no recorded stop in the period is shown as having no "
    "interruptions. Restarts are counted once per stop, except when the restart "
    "was held back during maintenance, when the disk was full, or while "
    "automatic restarts were paused for that service.",
    "Backup status covers backups of the monitoring database itself. "
    "Backup monitoring for individual servers is not built yet, so no "
    "per-server backup state is shown.",
    "Certificate status is taken from the certificate records held by the "
    "system. A certificate whose expiry date cannot be read is reported as "
    "unknown, never guessed.",
    "Server metrics and incident records are kept for 30 days. A report for a "
    "month older than that cannot be produced, because the data has been deleted.",
]
