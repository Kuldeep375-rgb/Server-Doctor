"""Startup verification (SD-004/SD-023): explicit schema/inventory check.

Hard failure (ok=False): required schema missing, migration failure or
integrity check fails -> dashboard stays 503, never a false empty fleet.
Degraded (ok=True, degraded=[...]): restore incomplete in a visible
way. Three inventories are compared: enrolled (nodes + non-revoked
credentials + active installs), persisted (valid node_state records)
and runtime (valid REALTIME_NODES entries). Enrolled nodes in neither
persisted nor runtime are never_connected; persisted/enrolled nodes
missing from runtime are missing_runtime (degraded). Zero-node
onboarding is only genuine when all three inventories are empty and
no invalid identity records were seen.
"""
import json

REQUIRED_TABLES = (
    'sd_cases', 'sd_status', 'sd_generation', 'sd_samples',
    'incident_logs', 'node_metrics', 'sd_notifications',
    'sd_check_counter', 'sd_check_cursor', 'sd_check_events',
    'sd_service_cursor', 'sd_service_events', 'sd_service_clock',
    'sd_rule_tracker', 'sd_rule_outbox', 'sd_rule_clock',
    'sd05_targets', 'sd_worker_heartbeat', 'alert_escalations',
    'nodes', 'agent_credentials', 'node_state', 'resource_rules',
    'service_rules', 'service_rules_meta',
)


def run_migrations(conn):
    """Fresh-install automatic migration, idempotent, startup only
    (SD-028: enqueue/record paths never migrate). Any failure raises:
    migration/schema missing is a startup failure (SD-023)."""
    # Base inventory/rule tables (init_db creates most; service_rules
    # was previously created lazily by endpoints -- startup owns it now).
    conn.executescript('''
      CREATE TABLE IF NOT EXISTS nodes(id TEXT PRIMARY KEY, hostname TEXT);
      CREATE TABLE IF NOT EXISTS agent_credentials(node_id TEXT PRIMARY KEY,
        secret_hash TEXT, created_at TEXT, revoked_at TEXT,
        migration_state TEXT DEFAULT 'active');
      CREATE TABLE IF NOT EXISTS node_state(node_id TEXT PRIMARY KEY,
        data TEXT, updated_at TEXT);
      CREATE TABLE IF NOT EXISTS resource_rules(node_id TEXT, metric TEXT,
        threshold REAL, channel TEXT, duration INTEGER,
        warning_threshold REAL, is_active INTEGER DEFAULT 1,
        PRIMARY KEY(node_id, metric));
      CREATE TABLE IF NOT EXISTS service_rules(node_id TEXT NOT NULL,
        service_name TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1,
        desired_state TEXT NOT NULL DEFAULT 'keep_running',
        auto_heal_on INTEGER NOT NULL DEFAULT 0,
        retry_limit INTEGER NOT NULL DEFAULT 3,
        window_min INTEGER NOT NULL DEFAULT 30,
        backoff_json TEXT NOT NULL DEFAULT '[30,60,120,300]',
        alert_channel TEXT NOT NULL DEFAULT 'NONE',
        custom_message TEXT NOT NULL DEFAULT '', maintenance_until INTEGER,
        maintenance_reason TEXT, created_by TEXT,
        updated_at INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY(node_id, service_name));
      CREATE TABLE IF NOT EXISTS service_rules_meta(node_id TEXT PRIMARY KEY,
        version INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0);
      CREATE TABLE IF NOT EXISTS incident_logs(timestamp,node_id,hostname,
        service,incident_type,message,status,suppressed);
      CREATE TABLE IF NOT EXISTS node_metrics(timestamp,cpu,ram,disk);
    ''')
    conn.commit()
    from app.core import dashboard_store, sd_next, checks, notification_queue
    dashboard_store.migrate(conn)
    sd_next.migrate(conn)
    checks.migrate(conn)
    notification_queue.migrate(conn)
    from app.core import check_producers, telephony as _tel, network as _net
    from app.core import sd05 as _sd05, alerts as _alerts
    check_producers.migrate(conn)
    _tel.ensure_telephony_tables(conn)
    _net.ensure_network_tables(conn)
    conn.commit()
    _sd05.migrate(conn)
    # Resource projection: missing resource_rules is a startup failure,
    # never swallowed (init_db creates it before the lifespan runs).
    from app.core.resource_projection import migrate as _rm
    _rm(conn)
    _alerts.ensure_escalation_table(conn)
    _alerts.ensure_delivery_tables(conn)
    conn.commit()


def _valid_id(value):
    return isinstance(value, str) and bool(value.strip()) and len(value) <= 256


def _identity_ok(node_id, record):
    """Identity fields validated: record must be an object whose id /
    node_id (when present) matches its inventory key, with a usable
    hostname when present."""
    if not _valid_id(node_id) or not isinstance(record, dict):
        return False
    for field in ('id', 'node_id'):
        if record.get(field) is not None and str(record[field]) != node_id:
            return False
    host = record.get('hostname')
    if host is not None and not (isinstance(host, str) and host.strip()):
        return False
    return True


def verify(conn, realtime):
    degraded = []
    tables = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    missing = [t for t in REQUIRED_TABLES if t not in tables]
    if missing:
        return {'ok': False, 'degraded': ['Missing schema: ' + ', '.join(missing)],
                'enrolled': 0, 'restored': 0, 'never_connected': [],
                'enrolled_ids': [], 'persisted_ids': [], 'runtime_ids': [],
                'missing_runtime': [], 'genuinely_empty': False}
    try:
        integrity = conn.execute('PRAGMA quick_check').fetchone()[0]
    except Exception as exc:
        integrity = 'error: %r' % (exc,)
    if integrity != 'ok':
        return {'ok': False, 'degraded': ['Database integrity check failed'],
                'enrolled': 0, 'restored': 0, 'never_connected': [],
                'enrolled_ids': [], 'persisted_ids': [], 'runtime_ids': [],
                'missing_runtime': [], 'genuinely_empty': False}

    invalid = 0
    # --- enrolled inventory (revoked credentials/installs excluded) ---
    enrolled = set()
    for row in conn.execute('SELECT id, hostname FROM nodes'):
        if _valid_id(row[0]) and (row[1] is None or str(row[1]).strip()):
            enrolled.add(str(row[0]))
        else:
            invalid += 1
    cred_cols = {r[1] for r in conn.execute('PRAGMA table_info(agent_credentials)')}
    if 'revoked_at' in cred_cols:
        rows = conn.execute(
            'SELECT node_id FROM agent_credentials WHERE revoked_at IS NULL')
    else:
        rows = conn.execute('SELECT node_id FROM agent_credentials')
    for (node_id,) in rows:
        if _valid_id(node_id):
            enrolled.add(str(node_id))
        else:
            invalid += 1
    if 'installs' in tables:
        for (node_id,) in conn.execute(
                "SELECT node_id FROM installs WHERE status='active'"):
            if _valid_id(node_id):
                enrolled.add(str(node_id))

    # --- persisted inventory ---
    persisted = set()
    for node_id, data in conn.execute('SELECT node_id, data FROM node_state'):
        try:
            parsed = json.loads(data)
        except Exception:
            invalid += 1
            continue
        if _identity_ok(str(node_id) if node_id is not None else '', parsed):
            persisted.add(str(node_id))
        else:
            invalid += 1

    # --- runtime inventory ---
    runtime = set()
    for key, node in (realtime or {}).items():
        if _identity_ok(str(key) if key is not None else '', node):
            runtime.add(str(key))
        else:
            invalid += 1
    for node in (realtime or {}).values():
        if isinstance(node, dict) and ('agent_secret' in node or 'agent_token' in node):
            degraded.append('Credential material found in restored node state (scrubbed)')
            break
    if invalid:
        degraded.append(
            '%d invalid persisted/runtime node record(s) could not be restored'
            % invalid)

    never = sorted(enrolled - persisted - runtime)
    if never:
        degraded.append('%d enrolled node(s) never connected: %s'
                        % (len(never), ', '.join(never[:5])))
    missing_runtime = sorted((enrolled | persisted) - runtime - set(never))
    if missing_runtime:
        degraded.append(
            '%d enrolled/persisted node(s) missing from runtime state: %s'
            % (len(missing_runtime), ', '.join(missing_runtime[:5])))
    unknown_runtime = sorted(runtime - enrolled - persisted)
    if unknown_runtime:
        degraded.append(
            '%d runtime node(s) with no enrolled/persisted record: %s'
            % (len(unknown_runtime), ', '.join(unknown_runtime[:5])))
    genuinely_empty = not enrolled and not persisted and not runtime and not invalid
    return {'ok': True, 'degraded': degraded, 'enrolled': len(enrolled),
            'restored': len(persisted), 'never_connected': never,
            'enrolled_ids': sorted(enrolled),
            'persisted_ids': sorted(persisted),
            'runtime_ids': sorted(runtime),
            'missing_runtime': missing_runtime,
            'genuinely_empty': genuinely_empty}
