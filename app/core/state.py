import collections

# ==========================================
# SERVER DOCTOR V3.4 - IN-MEMORY STATE ENGINE
# ==========================================
REALTIME_NODES = {}

# 🛡️ Enterprise Licensing & Security
LICENSE_LIMIT = 10
BANNED_NODES = set()  # Jo delete honge wo isme aayenge

# Stores the last 30 data points perfectly for live graphs. Infinite read speed.
LIVE_GRAPHS_CACHE = collections.defaultdict(lambda: collections.deque(maxlen=30))
FLEET_LIVE_CACHE = collections.deque(maxlen=30)
