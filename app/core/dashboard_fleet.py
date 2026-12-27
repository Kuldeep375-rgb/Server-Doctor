"""Import in the receiver. Do not start a second copy of its fleet worker."""
from datetime import datetime
from app.core.dashboard_store import state
from app.core.dashboard_guard import metric

def sample(nodes):
    now=datetime.now()
    live=[n for n in nodes if state(n.get('last_heartbeat'),now.timestamp())=='online']
    result={'time':now.strftime('%H:%M:%S')}
    for label,k in [('cpu','cpu_usage'),('ram','ram_usage'),('disk','disk_usage')]:
        vals=[metric(n.get(k)) for n in live]
        usable=[v for v in vals if v is not None]
        result[label]=round(sum(usable)/len(usable),1) if usable else None
    return result
