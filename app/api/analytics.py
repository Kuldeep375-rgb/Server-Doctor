from fastapi import APIRouter, Depends
from app.core.auth import get_current_user
import sqlite3
import datetime
from app.core.db import DB_PATH

router = APIRouter(prefix="/api/v1/analytics", tags=["AIOps Analytics"])

def linear_regression(x_values, y_values):
    n = len(x_values)
    if n < 2: return 0, 0
    sum_x = sum(x_values)
    sum_y = sum(y_values)
    sum_xy = sum(x * y for x, y in zip(x_values, y_values))
    sum_xx = sum(x * x for x in x_values)

    denominator = (n * sum_xx) - (sum_x * sum_x)
    if denominator == 0: return 0, 0

    m = ((n * sum_xy) - (sum_x * sum_y)) / denominator
    b = (sum_y - (m * sum_x)) / n
    return m, b

@router.get("/predict")
async def get_prediction(timeframe: str = "7D", _auth: dict = Depends(get_current_user)):
    days = int(timeframe.replace("D", ""))
    conn = sqlite3.connect(DB_PATH)

    query = f"""
        SELECT strftime('%Y-%m-%d', timestamp) as day, ROUND(AVG(disk), 2), MAX(node_id)
        FROM node_metrics
        WHERE timestamp >= datetime('now', '-{days} days')
        GROUP BY day ORDER BY day ASC
    """
    cur = conn.execute(query)
    rows = cur.fetchall()
    conn.close()

    if len(rows) < 3:
        return {"status": "insufficient_data", "message": "Need at least 3 days of data to run AI model."}

    start_date = datetime.datetime.strptime(rows[0][0], "%Y-%m-%d")
    x_values = [(datetime.datetime.strptime(r[0], "%Y-%m-%d") - start_date).days for r in rows]
    y_values = [r[1] for r in rows]
    node_id = rows[-1][2]
    current_disk = y_values[-1]

    m, b = linear_regression(x_values, y_values)

    if m <= 0:
        return {"status": "stable", "current_disk": current_disk, "trend": "Stable or Decreasing", "message": "No overflow risk detected."}

    days_to_100 = (100 - b) / m
    hit_date = start_date + datetime.timedelta(days=days_to_100)
    days_left = (hit_date - datetime.datetime.now()).days
    confidence = "HIGH" if len(rows) >= 7 else "MEDIUM"

    return {
        "status": "risk_detected", "predicted_date": hit_date.strftime("%A, %b %d"),
        "days_left": round(days_left), "current_disk": current_disk,
        "growth_rate": round(m, 2), "node": node_id, "confidence": confidence,
        "past_data": [{"day": r[0], "disk": r[1]} for r in rows]
    }

@router.get("/fleet-risk")
async def get_fleet_risk(_auth: dict = Depends(get_current_user)):
    conn = sqlite3.connect(DB_PATH)
    nodes_cur = conn.execute("SELECT DISTINCT node_id FROM node_metrics")
    nodes = [n[0] for n in nodes_cur.fetchall()]
    risky_nodes = []

    for node_id in nodes:
        query = "SELECT disk FROM node_metrics WHERE node_id=? AND timestamp >= datetime('now', '-7 days')"
        data = [r[0] for r in conn.execute(query, (node_id,)).fetchall()]
        if len(data) < 10: continue

        start_avg = sum(data[:5]) / 5
        end_avg = sum(data[-5:]) / 5

        if end_avg > start_avg:
            growth_per_day = (end_avg - start_avg) / 7
            days_to_full = (100 - end_avg) / (growth_per_day if growth_per_day > 0 else 0.01)
            
            if days_to_full <= 14: # Increased scanning window to 14 days for early warning
                # 🟢 IDEA 1: Calculating exact Death Date
                hit_date = datetime.datetime.now() + datetime.timedelta(days=days_to_full)
                formatted_date = hit_date.strftime("%d-%b-%Y").upper() # e.g., 25-MAR-2026
                
                risky_nodes.append({
                    "node_id": node_id, 
                    "days_left": round(days_to_full), 
                    "current": round(end_avg, 1),
                    "death_date": formatted_date
                })

    conn.close()
    return {"high_risk_count": len(risky_nodes), "nodes": risky_nodes}

# 🟢 IDEA 2: RAM LEAK PREDICTOR API (100% Backend calculation)
@router.get("/ram-leaks")
async def get_ram_leaks(_auth: dict = Depends(get_current_user)):
    try:
        conn = sqlite3.connect(DB_PATH)
        nodes_cur = conn.execute("SELECT DISTINCT node_id FROM node_metrics")
        nodes = [n[0] for n in nodes_cur.fetchall()]
        leaking_nodes = []

        for node_id in nodes:
            # Get RAM metrics strictly for the last 24 hours
            query = "SELECT ram FROM node_metrics WHERE node_id=? AND timestamp >= datetime('now', '-1 day') ORDER BY timestamp ASC"
            data = [r[0] for r in conn.execute(query, (node_id,)).fetchall()]
            if len(data) < 10: continue

            # Compare first 20% of the day vs last 20% of the day to find linear growth
            chunk_size = max(1, len(data) // 5)
            start_avg = sum(data[:chunk_size]) / chunk_size
            end_avg = sum(data[-chunk_size:]) / chunk_size

            # If RAM grew by more than 3% in 24 hours, and ending > 50% (Indicating a persistent leak)
            if end_avg > start_avg and (end_avg - start_avg) > 3.0 and end_avg > 50.0:
                growth_per_hour = (end_avg - start_avg) / 24.0
                if growth_per_hour > 0:
                    hours_to_oom = (100.0 - end_avg) / growth_per_hour
                    if hours_to_oom < 72: # If it will crash within 3 days
                        crash_date = datetime.datetime.now() + datetime.timedelta(hours=hours_to_oom)
                        leaking_nodes.append({
                            "node_id": node_id,
                            "current_ram": round(end_avg, 1),
                            "hours_left": round(hours_to_oom),
                            "crash_date": crash_date.strftime("%d-%b %H:%M").upper()
                        })

        conn.close()
        return {"leak_count": len(leaking_nodes), "nodes": leaking_nodes}
    except Exception as e:
        print(f"RAM Leak API Error: {e}")
        return {"leak_count": 0, "nodes": []}
