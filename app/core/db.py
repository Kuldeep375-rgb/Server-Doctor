import sqlite3
import datetime
import json
import os
import base64
from app.core.state import LIVE_GRAPHS_CACHE, FLEET_LIVE_CACHE

DB_PATH = "/root/server-doctor/sentinel_graphs.db"

# 🟢 Naya module ya permission add karna ho, bas yahan key add karo
ALL_FEATURES = [
    "dashboard", "servers", "servers_control", "service_manager", "telemetry", "analytics",
    "network", "healing", "terminal", "alerts", "license", "settings",
    "report_dashboard", "report_node", "report_telemetry", "report_audit"
]

def maintenance_active(node_id: str) -> bool:
    """Check if node is under an active maintenance window (master clock).
    Union suppression: node scope OR tag scope OR fleet scope. Any match = suppressed."""
    try:
        conn = get_safe_conn()
        # Get node's tag
        _tr = conn.execute("SELECT tag FROM node_tags WHERE node_id=?", (node_id,)).fetchone()
        _tag = _tr[0] if _tr and _tr[0] else ""
        _row = conn.execute("""
            SELECT 1 FROM maintenance_windows
            WHERE starts_at <= datetime('now', 'localtime')
              AND ends_at >= datetime('now', 'localtime')
              AND (
                scope_type = 'fleet'
                OR (scope_type = 'node' AND scope_value = ?)
                OR (scope_type = 'tag' AND scope_value = ? AND ? != '')
              )
            LIMIT 1
        """, (node_id, _tag, _tag)).fetchone()
        conn.close()
        return bool(_row)
    except Exception:
        return False

def get_safe_conn():
    conn = sqlite3.connect(DB_PATH, timeout=20)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.row_factory = sqlite3.Row
    return conn

def _encode_val(val: str) -> str:
    if not val: return ""
    return base64.b64encode(val.encode('utf-8')).decode('utf-8')

def _decode_val(val: str) -> str:
    if not val: return ""
    try:
        return base64.b64decode(val.encode('utf-8')).decode('utf-8')
    except:
        return val

def _clean_node_name(node_id, hostname=None):
    if hostname:
        return hostname
    clean = node_id or "Unknown"
    for prefix in ("NODE-LINUX-", "NODE-WIN-"):
        if clean.startswith(prefix):
            return clean[len(prefix):]
    return clean

def init_db():
    try:
        conn = get_safe_conn()
        conn.execute('''CREATE TABLE IF NOT EXISTS node_metrics
                        (timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                         node_id TEXT, hostname TEXT, cpu REAL, ram REAL, disk REAL)''')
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
        conn.execute('''CREATE TABLE IF NOT EXISTS license_vault
                        (hardware_key TEXT, license_key TEXT, company TEXT, expiry TEXT, status TEXT DEFAULT 'LOCKED')''')
        conn.execute('''CREATE TABLE IF NOT EXISTS node_state
                        (node_id TEXT PRIMARY KEY, data TEXT, updated_at TEXT)''')

        conn.execute('''CREATE TABLE IF NOT EXISTS users
                        (id INTEGER PRIMARY KEY AUTOINCREMENT,
                         username TEXT UNIQUE NOT NULL,
                         password_hash TEXT NOT NULL,
                         full_name TEXT,
                         email TEXT,
                         role TEXT DEFAULT 'OPERATOR',
                         permissions TEXT DEFAULT '[]',
                         created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                         last_login DATETIME)''')

        try:
            conn.execute("ALTER TABLE license_vault ADD COLUMN reg_date TEXT")
        except:
            pass
        try:
            conn.execute("ALTER TABLE license_vault ADD COLUMN max_nodes TEXT")
        except:
            pass
        try:
            conn.execute("ALTER TABLE users ADD COLUMN permissions TEXT DEFAULT '[]'")
        except:
            pass
        try:
            conn.execute("ALTER TABLE node_metrics ADD COLUMN hostname TEXT")
        except:
            pass

        conn.commit()

        conn.execute(
            "UPDATE users SET permissions = ? WHERE role = 'ADMINISTRATOR'",
            (json.dumps(ALL_FEATURES),)
        )
        conn.commit()

        # DEFAULT_GLOBAL_THRESHOLDS_SEEDED: keep backend incident rules synced with frontend/src/lib/thresholds.ts
        try:
            _rcnt = conn.execute("SELECT COUNT(*) as cnt FROM resource_rules").fetchone()["cnt"]
            if _rcnt == 0:
                _defaults = [
                    ("GLOBAL", "CPU", 90.0, "TELEGRAM", 1, 75.0, 1),
                    ("GLOBAL", "RAM", 90.0, "TELEGRAM", 1, 85.0, 1),
                    ("GLOBAL", "DISK", 90.0, "TELEGRAM", 1, 85.0, 1),
                ]
                conn.executemany(
                    "INSERT OR IGNORE INTO resource_rules (node_id, metric, threshold, channel, duration, warning_threshold, is_active) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    _defaults
                )
                conn.commit()
        except Exception:
            pass

        cur = conn.execute("SELECT COUNT(*) as cnt FROM users")
        if cur.fetchone()["cnt"] == 0:
            from app.core.auth import hash_password
            default_hash = hash_password("admin")
            conn.execute(
                "INSERT INTO users (username, password_hash, full_name, email, role, permissions) VALUES (?, ?, ?, ?, ?, ?)",
                ("admin", default_hash, "Super Admin", "admin@server-doctor.io", "ADMINISTRATOR", json.dumps(ALL_FEATURES))
            )
            conn.commit()
            print("Default user created: admin/admin - CHANGE THIS PASSWORD IMMEDIATELY")

        conn.close()
    except Exception as e:
        print(f"DB Init Error: {e}")

def _row_to_user_dict(row):
    d = dict(row)
    try:
        d["permissions"] = json.loads(d.get("permissions") or "[]")
    except:
        d["permissions"] = []
    d.pop("password_hash", None)
    return d

def get_user_by_username(username: str):
    try:
        conn = get_safe_conn()
        cur = conn.execute("SELECT * FROM users WHERE username = ?", (username,))
        row = cur.fetchone()
        conn.close()
        if row:
            return dict(row)
        return None
    except Exception as e:
        print(f"get_user_by_username Error: {e}")
        return None

def update_last_login(user_id):
    try:
        conn = get_safe_conn()
        conn.execute("UPDATE users SET last_login = ? WHERE id = ?",
                     (datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), user_id))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"update_last_login Error: {e}")

def get_user_by_id(user_id):
    try:
        conn = get_safe_conn()
        cur = conn.execute("SELECT id, username, full_name, email, role, permissions, created_at, last_login FROM users WHERE id = ?", (user_id,))
        row = cur.fetchone()
        conn.close()
        if row:
            return _row_to_user_dict(row)
        return None
    except Exception as e:
        print(f"get_user_by_id Error: {e}")
        return None

def get_all_users():
    try:
        conn = get_safe_conn()
        cur = conn.execute("SELECT id, username, full_name, email, role, permissions, created_at, last_login FROM users ORDER BY id ASC")
        rows = cur.fetchall()
        conn.close()
        return [_row_to_user_dict(r) for r in rows]
    except Exception as e:
        print(f"get_all_users Error: {e}")
        return []

def create_user(username, password_hash, full_name, email, role, permissions_list):
    try:
        conn = get_safe_conn()
        conn.execute(
            "INSERT INTO users (username, password_hash, full_name, email, role, permissions) VALUES (?, ?, ?, ?, ?, ?)",
            (username, password_hash, full_name, email, role, json.dumps(permissions_list))
        )
        conn.commit()
        new_id = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()["id"]
        conn.close()
        return new_id
    except sqlite3.IntegrityError:
        return None
    except Exception as e:
        print(f"create_user Error: {e}")
        return None

def update_user(user_id, full_name, email, role, permissions_list, username=None):
    try:
        conn = get_safe_conn()
        if username:
            conn.execute(
                "UPDATE users SET username = ?, full_name = ?, email = ?, role = ?, permissions = ? WHERE id = ?",
                (username, full_name, email, role, json.dumps(permissions_list), user_id)
            )
        else:
            conn.execute(
                "UPDATE users SET full_name = ?, email = ?, role = ?, permissions = ? WHERE id = ?",
                (full_name, email, role, json.dumps(permissions_list), user_id)
            )
        conn.commit()
        conn.close()
        return True
    except sqlite3.IntegrityError:
        return False
    except Exception as e:
        print(f"update_user Error: {e}")
        return False

def delete_user(user_id):
    try:
        conn = get_safe_conn()
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        print(f"delete_user Error: {e}")
        return False

def count_admins():
    try:
        conn = get_safe_conn()
        cur = conn.execute("SELECT COUNT(*) as cnt FROM users WHERE role = 'ADMINISTRATOR'")
        cnt = cur.fetchone()["cnt"]
        conn.close()
        return cnt
    except Exception as e:
        return 0

def admin_set_password(user_id, new_password_hash):
    try:
        conn = get_safe_conn()
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_password_hash, user_id))
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        print(f"admin_set_password Error: {e}")
        return False

def update_user_password(user_id, new_password_hash):
    return admin_set_password(user_id, new_password_hash)

def save_metric(node_id, hostname, cpu, ram, disk):
    try:
        conn = get_safe_conn()
        conn.execute("INSERT INTO node_metrics (node_id, hostname, cpu, ram, disk) VALUES (?, ?, ?, ?, ?)", (node_id, hostname, cpu, ram, disk))
        conn.commit()
        conn.close()
    except Exception as e:
        pass

def save_incident(node_id, hostname, service, incident_type, message, status="RESOLVED"):
    try:
        conn = get_safe_conn()
        current_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        _supp = 1 if maintenance_active(node_id) else 0
        conn.execute("""
            INSERT INTO incident_logs (timestamp, node_id, hostname, service, incident_type, message, status, suppressed)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (current_time, node_id, hostname, service, incident_type, message, status, _supp))
        conn.commit()
        conn.close()
    except Exception as e:
        pass

def get_node_hostname(node_id):
    try:
        conn = get_safe_conn()
        cur = conn.execute(
            "SELECT hostname FROM node_metrics WHERE node_id=? AND hostname IS NOT NULL AND hostname != '' ORDER BY timestamp DESC LIMIT 1",
            (node_id,)
        )
        row = cur.fetchone()
        conn.close()
        if row and row["hostname"]:
            return row["hostname"]
    except Exception:
        pass
    return _clean_node_name(node_id)

def get_node_graph_data(node_id, time_range="live"):
    try:
        if time_range == "live":
            return list(LIVE_GRAPHS_CACHE.get(node_id, []))
        conn = get_safe_conn()
        fmt = "%Y-%m-%d %H:00" if time_range == "24h" else "%Y-%m-%d"
        hours = "-24 hours" if time_range == "24h" else "-7 days" if time_range == "7d" else "-30 days"
        query = f"""
            SELECT strftime('{fmt}', timestamp, 'localtime') as t,
                   ROUND(AVG(cpu),1) as cpu, ROUND(AVG(ram),1) as ram, ROUND(AVG(disk),1) as disk
            FROM node_metrics
            WHERE node_id=? AND timestamp >= datetime('now', '{hours}')
            GROUP BY t ORDER BY t ASC
        """
        cur = conn.execute(query, (node_id,))
        rows = cur.fetchall()
        conn.close()
        return [{"time": r["t"], "cpu": r["cpu"], "ram": r["ram"], "disk": r["disk"]} for r in rows]
    except Exception as e:
        return []

def get_aggregated_fleet_data(time_range="live"):
    try:
        if time_range == "live":
            return list(FLEET_LIVE_CACHE)
        conn = get_safe_conn()
        fmt = "%Y-%m-%d %H:00" if time_range == "24h" else "%Y-%m-%d"
        hours = "-24 hours" if time_range == "24h" else "-7 days" if time_range == "7d" else "-30 days"
        query = f"""
            SELECT strftime('{fmt}', timestamp, 'localtime') as t,
                   ROUND(AVG(cpu),1) as cpu, ROUND(AVG(ram),1) as ram, ROUND(AVG(disk),1) as disk
            FROM node_metrics
            WHERE timestamp >= datetime('now', '{hours}')
            GROUP BY t ORDER BY t ASC
        """
        cur = conn.execute(query)
        rows = cur.fetchall()
        conn.close()
        return [{"time": r["t"], "cpu": r["cpu"], "ram": r["ram"], "disk": r["disk"]} for r in rows]
    except Exception as e:
        return []

# Matches heartbeat-offline detection threshold in app/api/nodes.py (_refresh_node_status)
OFFLINE_GAP_THRESHOLD_SEC = 45

def get_node_uptime(node_id, time_range="30d"):
    """Uptime % derived from node_metrics row continuity (gap-detection).
    A gap between consecutive metric rows larger than OFFLINE_GAP_THRESHOLD_SEC
    counts as downtime. Returns None when there is no metric data for this
    node in the window - caller must show 'No data', never fabricate a number."""
    try:
        days_map = {"7d": "-7 days", "30d": "-30 days", "90d": "-90 days"}
        window = days_map.get(time_range, "-30 days")
        conn = get_safe_conn()
        cur = conn.execute(
            "SELECT timestamp FROM node_metrics WHERE node_id=? AND timestamp >= datetime('now', ?) ORDER BY timestamp ASC",
            (node_id, window)
        )
        rows = cur.fetchall()
        conn.close()
        if not rows:
            return None

        timestamps = [datetime.datetime.strptime(r["timestamp"], "%Y-%m-%d %H:%M:%S") for r in rows]
        window_start = timestamps[0]
        window_end = datetime.datetime.utcnow()
        total_sec = (window_end - window_start).total_seconds()
        if total_sec <= 0:
            return None

        downtime_sec = 0.0
        for i in range(1, len(timestamps)):
            gap = (timestamps[i] - timestamps[i - 1]).total_seconds()
            if gap > OFFLINE_GAP_THRESHOLD_SEC:
                downtime_sec += gap - OFFLINE_GAP_THRESHOLD_SEC

        trailing_gap = (window_end - timestamps[-1]).total_seconds()
        if trailing_gap > OFFLINE_GAP_THRESHOLD_SEC:
            downtime_sec += trailing_gap - OFFLINE_GAP_THRESHOLD_SEC

        pct = (total_sec - downtime_sec) / total_sec * 100
        return round(max(0.0, min(100.0, pct)), 2)
    except Exception:
        return None

def get_report_summary(time_range="live"):
    try:
        data = get_aggregated_fleet_data(time_range)
        if not data:
            return {"records": 0, "avg_cpu": 0, "avg_ram": 0, "avg_disk": 0, "peak_cpu": 0, "peak_ram": 0, "peak_disk": 0}
        cpus = [d["cpu"] for d in data if d.get("cpu") is not None]
        rams = [d["ram"] for d in data if d.get("ram") is not None]
        disks = [d["disk"] for d in data if d.get("disk") is not None]
        return {
            "records": len(data),
            "avg_cpu": round(sum(cpus)/len(cpus), 1) if cpus else 0,
            "avg_ram": round(sum(rams)/len(rams), 1) if rams else 0,
            "avg_disk": round(sum(disks)/len(disks), 1) if disks else 0,
            "peak_cpu": round(max(cpus), 1) if cpus else 0,
            "peak_ram": round(max(rams), 1) if rams else 0,
            "peak_disk": round(max(disks), 1) if disks else 0,
        }
    except Exception:
        return {"records": 0, "avg_cpu": 0, "avg_ram": 0, "avg_disk": 0, "peak_cpu": 0, "peak_ram": 0, "peak_disk": 0}

def get_incident_audit_logs():
    try:
        conn = get_safe_conn()
        cur = conn.execute("SELECT rowid, timestamp, node_id, hostname, node_ip, service, incident_type, message, status, occurrence_count, acknowledged_by, acknowledged_at FROM incident_logs ORDER BY timestamp DESC LIMIT 200")
        rows = cur.fetchall()
        conn.close()
        return [{
            "rowid": r[0], "timestamp": r[1], "node_id": r[2], "hostname": r[3],
            "node_ip": r[4], "service": r[5], "type": r[6], "message": r[7],
            "status": r[8], "occurrence_count": r[9] or 1,
            "acknowledged_by": r[10] or "", "acknowledged_at": r[11] or ""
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
            SELECT {time_expr} as t, node_id, MAX(hostname) as hostname,
                   ROUND(AVG(cpu),1) as cpu, ROUND(AVG(ram),1) as ram, ROUND(AVG(disk),1) as disk
            FROM node_metrics
            WHERE timestamp >= datetime('now', '{hours}')
            GROUP BY t, node_id
            ORDER BY t ASC, node_id ASC
        """
        cur = conn.execute(query)
        rows = cur.fetchall()
        report_data = []
        timestamps = {}
        for r in rows:
            t, n_id, hostname, cpu, ram, disk = r["t"], r["node_id"], r["hostname"], r["cpu"], r["ram"], r["disk"]
            display_name = _clean_node_name(n_id, hostname)
            if t not in timestamps: timestamps[t] = []
            timestamps[t].append({"node": n_id, "display_name": display_name, "cpu": cpu, "ram": ram, "disk": disk})
        for t in sorted(timestamps.keys()):
            nodes = timestamps[t]
            c_cpu = [n['cpu'] for n in nodes]
            c_ram = [n['ram'] for n in nodes]
            c_disk = [n['disk'] for n in nodes]
            fleet_cpu = round(sum(c_cpu)/len(c_cpu), 1) if c_cpu else 0
            fleet_ram = round(sum(c_ram)/len(c_ram), 1) if c_ram else 0
            fleet_disk = round(sum(c_disk)/len(c_disk), 1) if c_disk else 0
            report_data.append({"t": t, "scope": "FLEET", "display_name": "All Nodes (Average)", "type": "AVERAGE", "cpu": fleet_cpu, "ram": fleet_ram, "disk": fleet_disk})
            for n in nodes:
                report_data.append({"t": t, "scope": n['node'], "display_name": n['display_name'], "type": "RAW", "cpu": n['cpu'], "ram": n['ram'], "disk": n['disk']})
        conn.close()
        return report_data
    except Exception as e:
        return []

def get_license_data():
    try:
        conn = get_safe_conn()
        cur = conn.execute("SELECT * FROM license_vault LIMIT 1")
        row = cur.fetchone()
        conn.close()
        if row:
            keys = row.keys()
            return {
                "hw_key": _decode_val(row["hardware_key"]),
                "lic_key": _decode_val(row["license_key"]),
                "company": _decode_val(row["company"]),
                "expiry": _decode_val(row["expiry"]),
                "status": row["status"],
                "reg_date": _decode_val(row["reg_date"]) if "reg_date" in keys else "",
                "max_nodes": _decode_val(row["max_nodes"]) if "max_nodes" in keys else "1"
            }
        return None
    except Exception as e:
        print(f"Fetch License Error: {e}")
        return None

def save_license_data(hw_key, lic_key, company, reg_date, expiry, max_nodes="1", status="ACTIVE"):
    try:
        conn = get_safe_conn()
        conn.execute("DELETE FROM license_vault")
        conn.execute("""
            INSERT INTO license_vault
            (hardware_key, license_key, company, reg_date, expiry, max_nodes, status)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            _encode_val(str(hw_key or "")),
            _encode_val(str(lic_key or "")),
            _encode_val(str(company or "")),
            _encode_val(str(reg_date or "")),
            _encode_val(str(expiry or "")),
            _encode_val(str(max_nodes or "1")),
            status
        ))
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        print(f"CRITICAL ERROR SAVING LICENSE: {e}")
        return False
