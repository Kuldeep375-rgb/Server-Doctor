# Monthly client report API — Roadmap Phase 2 (2026-11-17), roadmap M7.
#
# A client-ready monthly report, per fleet and per node, computed on
# the master from stored data only. Zero new agent work, zero new
# per-heartbeat work: every number here comes from node_metrics,
# incident_logs, watchdog_restarts, ssl_certificates and
# backup_records rows the system already keeps.
#
# Permissions (same keys as the existing CSV reports, so existing
# roles keep working): the fleet report needs "report_dashboard",
# a single-server report needs "report_node".
#
# Output: JSON for the on-screen page, and a standalone printable
# HTML document (its own print stylesheet, no sidebar or app chrome)
# that the owner prints or saves as PDF and hands to the client.
# PDF generation would need a new heavy dependency; the printable
# HTML is the simpler robust option and the browser's own print-to-PDF
# produces the client document.
#
# Data limit, stated in every report: metrics and incidents are kept
# for 30 days, so only months inside that window can be reported.

import datetime

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import HTMLResponse

from app.core import reports as _r
from app.core.auth import require_permission
from app.core.db import get_safe_conn
from app.core.state import REALTIME_NODES

router = APIRouter(prefix="/api/v1/reports", tags=["Reports"])

_TS = "%Y-%m-%d %H:%M:%S"


def _fmt(dt):
    return dt.strftime(_TS)


def _known_nodes(conn):
    """All servers the system knows about: the nodes table, any node
    with stored metrics, and any node currently reporting."""
    nodes = {}
    try:
        for row in conn.execute("SELECT id, hostname FROM nodes").fetchall():
            nodes[row[0]] = row[1] or row[0]
    except Exception:
        pass
    try:
        for row in conn.execute(
                "SELECT node_id, MAX(hostname) FROM node_metrics GROUP BY node_id"
        ).fetchall():
            if row[0] not in nodes or not nodes.get(row[0]):
                nodes[row[0]] = row[1] or row[0]
    except Exception:
        pass
    for node_id, node in REALTIME_NODES.items():
        if node_id not in nodes:
            nodes[node_id] = node.get("hostname") or node_id
    return nodes


def _clean_hostname(node_id, hostname):
    if hostname:
        return hostname
    return str(node_id).replace("_", " ").strip() or str(node_id)


def _resolve_month(month):
    """Validate the month and enforce the 30-day retention window."""
    try:
        start, end, label = _r.parse_month(month)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    now = datetime.datetime.now()
    earliest = now - datetime.timedelta(days=_r.RETENTION_DAYS)
    if start >= now:
        raise HTTPException(
            status_code=400,
            detail="That month has not started yet. Choose the current month or an earlier one.")
    if end <= earliest:
        raise HTTPException(
            status_code=400,
            detail="Reports are only available for months within the last 30 days. "
                   "Metrics and incident records older than 30 days are deleted by "
                   "the system, so %s can no longer be reported." % label)
    return start, end, label, now, earliest


def _build_report(month, scope, node_id=None):
    start, end, label, now, earliest = _resolve_month(month)
    conn = get_safe_conn()
    try:
        nodes = _known_nodes(conn)
        if scope == "node":
            if not node_id or node_id not in nodes:
                raise HTTPException(status_code=404, detail="Unknown server.")
            wanted = [node_id]
        else:
            wanted = sorted(nodes)

        # --- metrics (uptime + trend), per node ---
        uptime_rows = []
        fleet_samples = []
        node_trend_rows = []
        for nid in wanted:
            cur = conn.execute(
                "SELECT timestamp, cpu, ram, disk FROM node_metrics "
                "WHERE node_id=? AND timestamp >= ? AND timestamp < ? "
                "ORDER BY timestamp ASC",
                (nid, _fmt(start), _fmt(end)))
            rows = [( _r.parse_timestamp(r[0]), r[1], r[2], r[3]) for r in cur.fetchall()]
            rows = [r for r in rows if r[0] is not None]
            fleet_samples.extend(rows)
            if scope == "node":
                node_trend_rows = rows
            calc = _r.compute_uptime([r[0] for r in rows], start, end, now=now)
            if calc is None:
                uptime_rows.append({
                    "node_id": nid, "hostname": _clean_hostname(nid, nodes.get(nid)),
                    "has_data": False, "uptime_pct": None, "downtime_seconds": None,
                    "downtime_text": None, "coverage_pct": 0.0, "samples": 0,
                    "first_seen": None, "last_seen": None,
                })
            else:
                uptime_rows.append({
                    "node_id": nid, "hostname": _clean_hostname(nid, nodes.get(nid)),
                    **calc,
                })

        with_data = [r for r in uptime_rows if r["has_data"]]
        fleet_uptime = None
        if with_data:
            fleet_uptime = round(
                sum(r["uptime_pct"] for r in with_data) / len(with_data), 2)

        # --- incidents (episodes + MTTR) ---
        lookback = start - datetime.timedelta(days=_r.RETENTION_DAYS)
        cur = conn.execute(
            "SELECT timestamp, node_id, hostname, service, incident_type, message, status "
            "FROM incident_logs WHERE timestamp >= ? AND timestamp < ? ORDER BY timestamp ASC",
            (_fmt(lookback), _fmt(end)))
        incident_rows = []
        for r in cur.fetchall():
            ts = _r.parse_timestamp(r[0])
            if ts is None:
                continue
            incident_rows.append({
                "timestamp": ts, "node_id": r[1], "hostname": r[2],
                "service": r[3], "incident_type": r[4], "message": r[5],
                "status": r[6],
            })
        if scope == "node":
            incident_rows = [r for r in incident_rows if r["node_id"] == node_id]
        incidents = _r.build_episodes(incident_rows, start, end)

        # --- resource trend ---
        trend_rows = node_trend_rows if scope == "node" else fleet_samples
        trend = _r.daily_trend(trend_rows, start, end)

        # --- service reliability ---
        services = []
        for nid in wanted:
            watched = set()
            try:
                for r in conn.execute(
                        "SELECT name FROM node_services WHERE node_id=?", (nid,)).fetchall():
                    if r[0]:
                        watched.add(str(r[0]))
            except Exception:
                pass
            try:
                for r in conn.execute(
                        "SELECT service_name FROM service_rules WHERE node_id=?", (nid,)).fetchall():
                    if r[0]:
                        watched.add(str(r[0]))
            except Exception:
                pass
            try:
                cur = conn.execute(
                    "SELECT service, event, created_at FROM watchdog_restarts "
                    "WHERE node_id=? AND created_at >= ? AND created_at < ?",
                    (nid, _fmt(lookback), _fmt(end)))
                events = []
                for r in cur.fetchall():
                    ts = _r.parse_timestamp(r[2])
                    if ts is not None:
                        events.append((r[0], r[1], ts))
            except Exception:
                events = []
            current_status = {}
            try:
                for r in conn.execute(
                        "SELECT service_name, status FROM service_catalog WHERE node_id=?",
                        (nid,)).fetchall():
                    if r[0]:
                        current_status[str(r[0])] = r[1]
            except Exception:
                pass
            for svc in _r.service_reliability(events, start, end, watched):
                svc["node_id"] = nid
                svc["hostname"] = _clean_hostname(nid, nodes.get(nid))
                svc["current_status"] = current_status.get(svc["service"])
                services.append(svc)
        services.sort(key=lambda s: (s["hostname"].lower(), s["service"].lower()))

        # --- backups (monitoring database itself; see reports.backup_summary) ---
        backup_records = []
        try:
            for r in conn.execute(
                    "SELECT created_at, verified, filename, size_bytes FROM backup_records"
            ).fetchall():
                ts = _r.parse_timestamp(r[0])
                if ts is None:
                    continue
                import os
                from app.api.backup import _backup_dir as _bdir
                backup_records.append({
                    "created_at": ts,
                    "verified": bool(r[1]),
                    "file_exists": os.path.exists(os.path.join(_bdir(), r[2] or "")),
                    "filename": r[2],
                    "size_bytes": r[3],
                })
        except Exception:
            backup_records = []
        backup = _r.backup_summary(backup_records, now=now)

        # --- per-server backups (Backup Manager Level 1) ---
        # The monitoring-database backup above is the fleet-level
        # record; the per-server jobs, RPO states and scorecard come
        # from the Level 1 monitor. A missing table or no jobs means
        # an empty, honest section — never an invented state.
        try:
            from app.core import backup_monitor as _bm
            from app.core import backup_l2 as _l2
            if scope == "node" and node_id:
                _nb = _bm.node_status(node_id, now=now)
                backup["node_backups"] = _nb["jobs"]
                backup["node_scorecard"] = _nb["scorecard"]
                backup["nodes_with_backup_jobs"] = 1 if _nb["jobs"] else 0
                backup["nodes_in_rpo_breach"] = sum(
                    1 for j in _nb["jobs"] if j["status"] in ("breach", "fail"))
                backup["node_l2"] = [_l2.job_l2_status(j) for j in _nb["jobs"]]
                backup["nodes_with_failed_restore_test"] = 0
            else:
                _with_jobs = 0
                _in_breach = 0
                _failed_test_nodes = 0
                _seen_nodes = set()
                for _job in _bm.list_jobs(active_only=True):
                    _seen_nodes.add(_job["node_id"])
                for _nid in sorted(_seen_nodes):
                    _ns = _bm.node_status(_nid, now=now)
                    if _ns["jobs"]:
                        _with_jobs += 1
                        if any(j["status"] in ("breach", "fail") for j in _ns["jobs"]):
                            _in_breach += 1
                        for _j in _ns["jobs"]:
                            _test = _l2.last_restore_test(_j["job_id"])
                            if _test and _test.get("status") == "fail":
                                _failed_test_nodes += 1
                                break
                backup["nodes_with_backup_jobs"] = _with_jobs
                backup["nodes_in_rpo_breach"] = _in_breach
                backup["nodes_with_failed_restore_test"] = _failed_test_nodes
        except Exception:
            backup["nodes_with_backup_jobs"] = 0
            backup["nodes_in_rpo_breach"] = 0
            backup["nodes_with_failed_restore_test"] = 0

        # --- certificates ---
        certs = []
        try:
            for r in conn.execute(
                    "SELECT node_id, hostname, port, display_name, not_after, live_ok, source "
                    "FROM ssl_certificates").fetchall():
                certs.append({
                    "node_id": r[0] or "",
                    "hostname": r[1] or "",
                    "port": r[2],
                    "display_name": r[3] or r[1] or "",
                    "not_after": _r.parse_cert_date(r[4]),
                    "live_ok": bool(r[5]),
                    "source": r[6] or "",
                })
        except Exception:
            certs = []
        if scope == "node":
            certs = [c for c in certs if c["node_id"] == node_id]
        ssl = _r.ssl_summary(certs, start, end)

        report = {
            "company": "Deep Softwares",
            "title": "Monthly Service Report",
            "scope": scope,
            "node_id": node_id if scope == "node" else None,
            "node_name": _clean_hostname(node_id, nodes.get(node_id)) if scope == "node" else None,
            "month": month,
            "period_label": label,
            "period_start": start.strftime("%Y-%m-%d"),
            "period_end": (end - datetime.timedelta(days=1)).strftime("%Y-%m-%d"),
            "period_complete": end <= now,
            "generated_at": now.strftime("%d-%m-%Y %H:%M:%S"),
            "data_from": max(start, earliest).strftime("%Y-%m-%d"),
            "retention_days": _r.RETENTION_DAYS,
            "summary": {
                "nodes_total": len(wanted),
                "nodes_with_data": len(with_data),
                "fleet_uptime_pct": fleet_uptime,
                "incidents_total": incidents["total"],
                "incidents_resolved": incidents["resolved_count"],
                "incidents_unresolved": incidents["unresolved_count"],
                "mttr_seconds": incidents["mttr_seconds"],
                "mttr_text": incidents["mttr_text"],
            },
            "uptime": uptime_rows,
            "incidents": incidents,
            "trend": trend,
            "services": services,
            "backup": backup,
            "ssl": ssl,
            "methodology": _r.METHODOLOGY_LINES,
            "has_data": bool(with_data or incidents["total"] or services or certs),
        }
        return report
    finally:
        try:
            conn.close()
        except Exception:
            pass


@router.get("/months")
async def list_months(_auth=Depends(require_permission("report_dashboard"))):
    """Months a report can cover (current month + months inside the
    30-day retention window), with the earliest date data exists for."""
    return {"months": _r.available_months(), "retention_days": _r.RETENTION_DAYS}


@router.get("/monthly")
async def monthly_report(month: str = "", scope: str = "fleet", node_id: str = "",
                         _auth=Depends(require_permission("report_dashboard"))):
    """Fleet monthly report as JSON. For a single server, use
    /monthly/node instead (permission report_node)."""
    if scope == "node":
        raise HTTPException(
            status_code=400,
            detail="Use /api/v1/reports/monthly/node for a single-server report.")
    month = month or datetime.datetime.now().strftime("%Y-%m")
    return _build_report(month, "fleet")


@router.get("/monthly/node")
async def monthly_node_report(month: str = "", node_id: str = "",
                              _auth=Depends(require_permission("report_node"))):
    """Single-server monthly report as JSON."""
    month = month or datetime.datetime.now().strftime("%Y-%m")
    if not node_id:
        raise HTTPException(status_code=400, detail="node_id is required.")
    return _build_report(month, "node", node_id=node_id)


@router.get("/monthly/print", response_class=HTMLResponse)
async def monthly_report_print(month: str = "", scope: str = "fleet", node_id: str = "",
                               _auth=Depends(require_permission("report_dashboard"))):
    """The printable client document: standalone HTML with its own
    print stylesheet (no sidebar, no app chrome). The owner prints it
    or saves it as PDF from the browser and hands it to the client."""
    month = month or datetime.datetime.now().strftime("%Y-%m")
    if scope == "node":
        if not node_id:
            raise HTTPException(status_code=400, detail="node_id is required.")
        report = _build_report(month, "node", node_id=node_id)
    else:
        report = _build_report(month, "fleet")
    return HTMLResponse(content=_r.render_report_html(report))


@router.get("/monthly/node/print", response_class=HTMLResponse)
async def monthly_node_report_print(month: str = "", node_id: str = "",
                                    _auth=Depends(require_permission("report_node"))):
    """Printable single-server report (same document, one server)."""
    month = month or datetime.datetime.now().strftime("%Y-%m")
    if not node_id:
        raise HTTPException(status_code=400, detail="node_id is required.")
    report = _build_report(month, "node", node_id=node_id)
    return HTMLResponse(content=_r.render_report_html(report))
