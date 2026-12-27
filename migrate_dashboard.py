"""Run with the backend stopped, from the backend root on a backed-up database."""
from app.core.dashboard_store import migrate
import sqlite3,sys
from pathlib import Path

if __name__=='__main__':
    if len(sys.argv)!=2:
        raise SystemExit('Pass the exact SQLite database file as the only argument')
    db=Path(sys.argv[1]).resolve(strict=True)
    c=sqlite3.connect(db.as_uri()+'?mode=rw',uri=True)
    try:
        for table,columns in [('incident_logs','node_id hostname incident_type status suppressed timestamp service message'),('node_metrics','cpu ram disk timestamp')]:
            have={r[1] for r in c.execute('PRAGMA table_info('+table+')')}
            if not set(columns.split())<=have:
                raise SystemExit('Schema mismatch: '+table)
        if c.execute('pragma quick_check').fetchone()[0]!='ok':
            raise SystemExit('Database check failed')
        migrate(c)
        print('Projection installed. Coverage remains unverified.')
    finally:
        c.close()
