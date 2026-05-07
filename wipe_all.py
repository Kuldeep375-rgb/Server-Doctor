from app.api.settings import get_db
try:
    conn = get_db()
    conn.execute("DROP TABLE IF EXISTS global_policies")
    conn.execute("DELETE FROM incident_audit_logs")
    conn.execute("DELETE FROM node_services")
    conn.commit()
    conn.close()
    print("🔥 TOTAL WIPE SUCCESSFUL. DB is now 100% Fresh.")
except Exception as e:
    print(f"Error: {e}")
