import sqlite3
from app.api.settings import get_db

def clean():
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        # 1. Pata lagao database mein kaun-kaun si tables hain
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
        tables = [row[0] for row in cursor.fetchall()]
        print(f"📊 Tables found in DB: {tables}")

        # 2. Jo jo tables milti jayein unhe saaf karte jao
        target_tables = ['incidents', 'incident_audit_logs', 'global_policies']
        
        for table in target_tables:
            if table in tables:
                cursor.execute(f"DELETE FROM {table}")
                print(f"✅ Table '{table}' cleared!")
            else:
                print(f"ℹ️ Table '{table}' not found, skipping.")

        conn.commit()
        conn.close()
        print("\n✨ Database slate is now clean! Dashboard fresh ho gaya hai.")
        
    except Exception as e:
        print(f"❌ Error: {e}")

if __name__ == "__main__":
    clean()
