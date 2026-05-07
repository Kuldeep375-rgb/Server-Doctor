import sqlite3
import datetime
import os
from app.core.state import LIVE_GRAPHS_CACHE, FLEET_LIVE_CACHE

DB_PATH = "/root/server-doctor/sentinel_graphs.db"

def get_safe_conn():
    conn = sqlite3.connect(DB_PATH, timeout=20)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    return conn

def init_db():
    try:
        conn = get_safe_conn()
        conn.execute('''CREATE TABLE IF NOT EXISTS node_metrics
                        (timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                         node_id TEXT, cpu REAL, ram REAL, disk REAL)''')
        conn.execute("CREATE INDEX IF NOT EXISTS idx_node_metrics_time ON node_metrics(timestamp)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_node_metrics_node ON node_metrics(node_id)")
        conn.execute('''CREATE TABLE IF NOT EXISTS incident_logs
                        (timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                         node_id TEXT, hostname TEXT, service TEXT,
                         incident_type TEXT, message TEXT, status TEXT)''')
        conn.execute('''CREATE TABLE IF NOT EXISTS command_audit_logs
                        (timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                         admin TEXT, target TEXT, command TEXT, status TEXT)''')
        conn.execute('''CREATE TABLE IF NOT EXISTS resource_rules
                        (node_id TEXT, metric TEXT, threshold REAL, channel TEXT, duration INTEGER, warning_threshold REAL, is_active INTEGER DEFAULT 1, PRIMARY KEY (node_id, metric))''')
        conn.execute('''CREATE TABLE IF NOT EXISTS system_settings
                        (channel TEXT PRIMARY KEY, config TEXT)''')
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"DB Init Error: {e}")

def save_metric(node_id, cpu, ram, disk):
    try:
        conn = get_safe_conn()
        conn.execute("INSERT INTO node_metrics (node_id, cpu, ram, disk) VALUES (?, ?, ?, ?)", (node_id, cpu, ram, disk))
        conn.commit()
        conn.close()
    except Exception as e:
        pass

def save_incident(node_id, hostname, service, incident_type, message, status="RESOLVED"):
    try:
        conn = get_safe_conn()
        current_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        conn.execute("""
            INSERT INTO incident_logs (timestamp, node_id, hostname, service, incident_type, message, status)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (current_time, node_id, hostname, service, incident_type, message, status))
        conn.commit()
        conn.close()
    except Exception as e:
        pass

def get_node_graph_data(node_id, time_range="live"):
    try:
        # 🚀 BIG TOOL FIX: Zero-Latency Interception
        if time_range == "live":
            return list(LIVE_GRAPHS_CACHE.get(node_id, []))

        conn = get_safe_conn()
        fmt = "%Y-%m-%d %H:00" if time_range == "24h" else "%Y-%m-%d"
        hours = "-24 hours" if time_range == "24h" else "-7 days" if time_range == "7d" else "-30 days"
        query = f"SELECT strftime('{fmt}', timestamp, 'localtime') as t, ROUND(AVG(cpu),1), ROUND(AVG(ram),1), ROUND(AVG(disk),1) FROM node_metrics WHERE node_id=? AND timestamp >= datetime('now', '{hours}') GROUP BY t ORDER BY timestamp DESC"
        cur = conn.execute(query, (node_id,))
        rows = cur.fetchall()
        conn.close()
        return [{"time": r[0], "cpu": r[1], "ram": r[2], "disk": r[3]} for r in reversed(rows)]
    except Exception as e:
        return []

def get_aggregated_fleet_data(time_range="live"):
    try:
        # 🚀 BIG TOOL FIX: Zero-Latency Interception
        if time_range == "live":
            return list(FLEET_LIVE_CACHE)

        conn = get_safe_conn()
        fmt = "%Y-%m-%d %H:00" if time_range == "24h" else "%Y-%m-%d"
        hours = "-24 hours" if time_range == "24h" else "-7 days" if time_range == "7d" else "-30 days"
        query = f"""
            SELECT strftime('{fmt}', timestamp, 'localtime') as t,
                   ROUND(AVG(cpu),1), ROUND(AVG(ram),1), ROUND(AVG(disk),1)
            FROM node_metrics
            WHERE timestamp >= datetime('now', '{hours}')
            GROUP BY t ORDER BY timestamp DESC
        """
        cur = conn.execute(query)
        rows = cur.fetchall()
        conn.close()
        return [{"time": r[0], "cpu": r[1], "ram": r[2], "disk": r[3]} for r in reversed(rows)]
    except Exception as e:
        return []

def get_incident_audit_logs():
    try:
        conn = get_safe_conn()
        cur = conn.execute("SELECT timestamp, hostname, service, incident_type, message, status FROM incident_logs ORDER BY timestamp DESC LIMIT 100")
        rows = cur.fetchall()
        conn.close()
        return [{
            "timestamp": r[0], "node_id": r[1], "service": r[2],
            "type": r[3], "message": r[4], "status": r[5]
        } for r in rows]
    except Exception as e:
        return []

def get_enterprise_report_data(time_range="live"):
    try:
        conn = get_safe_conn()
        if time_range == "live":
            time_expr = "substr(strftime('%H:%M:%S', timestamp, 'localtime'), 1, 7) || '0'"
            hours = "-1 hour"
        else:
            fmt = "%Y-%m-%d %H:00" if time_range == "24h" else "%Y-%m-%d"
            time_expr = f"strftime('{fmt}', timestamp, 'localtime')"
            hours = "-24 hours" if time_range == "24h" else "-7 days" if time_range == "7d" else "-30 days"

        query = f"""
            SELECT {time_expr} as t, node_id,
                   ROUND(AVG(cpu),1), ROUND(AVG(ram),1), ROUND(AVG(disk),1)
            FROM node_metrics
            WHERE timestamp >= datetime('now', '{hours}')
            GROUP BY t, node_id
            ORDER BY t DESC, node_id ASC
        """
        cur = conn.execute(query)
        rows = cur.fetchall()

        report_data = []
        timestamps = {}

        for r in rows:
            t, n_id, cpu, ram, disk = r
            if t not in timestamps: timestamps[t] = []
            timestamps[t].append({"node": n_id, "cpu": cpu, "ram": ram, "disk": disk})

        for t, nodes in timestamps.items():
            c_cpu = [n['cpu'] for n in nodes]
            c_ram = [n['ram'] for n in nodes]
            c_disk = [n['disk'] for n in nodes]
            fleet_cpu = round(sum(c_cpu)/len(c_cpu), 1) if c_cpu else 0
            fleet_ram = round(sum(c_ram)/len(c_ram), 1) if c_ram else 0
            fleet_disk = round(sum(c_disk)/len(c_disk), 1) if c_disk else 0

            report_data.append({"t": t, "scope": "FLEET", "type": "AVERAGE", "cpu": fleet_cpu, "ram": fleet_ram, "disk": fleet_disk})
            for n in nodes:
                report_data.append({"t": t, "scope": n['node'], "type": "RAW", "cpu": n['cpu'], "ram": n['ram'], "disk": n['disk']})

        conn.close()
        return report_data
    except Exception as e:
        return []
