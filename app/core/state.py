import collections

# ==========================================
# SERVER DOCTOR V3.4 - IN-MEMORY STATE ENGINE
# ==========================================
REALTIME_NODES = {}

# Phase 3 (licence honesty): the old LICENSE_LIMIT = 10 constant is gone.
# It was defined but never used — the real limit always came from
# license_vault.max_nodes, and now the operative cap comes from
# app/core/license.py (licensed limit while active/in grace, free tier of
# 5 nodes otherwise). Do not reintroduce a hardcoded limit here.
BANNED_NODES = set()  # Jo delete honge wo isme aayenge

# Stores the last 30 data points perfectly for live graphs. Infinite read speed.
LIVE_GRAPHS_CACHE = collections.defaultdict(lambda: collections.deque(maxlen=30))
FLEET_LIVE_CACHE = collections.deque(maxlen=30)
