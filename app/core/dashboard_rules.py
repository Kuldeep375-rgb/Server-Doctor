"""Compatibility wrapper and transaction-aware projection writer."""
from contextlib import closing
from app.core.dashboard_store import publish


def transition(node_id, hostname, family, rule_id, target, incident_type,
               status, message, revision, *, conn=None, muted=None):
    """Use conn and muted when tracker state and audit must commit together."""
    if conn is None:
        from app.core.db import get_safe_conn, maintenance_active
        suppressed = bool(maintenance_active(node_id))
        with closing(get_safe_conn()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            return transition(node_id, hostname, family, rule_id, target,
                              incident_type, status, message, revision,
                              conn=db, muted=suppressed)
    if not conn.in_transaction or not isinstance(muted, bool):
        raise ValueError('An active transaction and explicit maintenance state are required')
    return publish(conn, node=str(node_id), host=str(hostname), family=family,
                   rule=rule_id, target=target, event=incident_type, status=status,
                   message=message, revision=revision, muted=False, scope_muted=muted)
