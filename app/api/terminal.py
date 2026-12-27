from fastapi import APIRouter, Depends
import uuid
import time
import json
import asyncio
from app.core.state import REALTIME_NODES
from app.api.settings import get_async_db
from app.core.auth import require_permission

router = APIRouter(prefix="/api/v1/terminal", tags=["Command Center"])

BLACKLIST = ["rm -rf", "mkfs", "dd ", "shutdown -h", ":(){ :|:& };:", "wget", "curl -O"]

async def log_audit(target, command, status, actor="ROOT_ADMIN"):
    try:
        conn = await get_async_db()
        await conn.execute('''CREATE TABLE IF NOT EXISTS command_audit_logs
                        (timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                         admin TEXT, target TEXT, command TEXT, status TEXT)''')
        await conn.execute("INSERT INTO command_audit_logs (admin, target, command, status) VALUES (?, ?, ?, ?)",
                     (actor, target, command, status))
        await conn.commit()
        await conn.close()
    except Exception as e: pass

@router.get("/nodes")
async def get_active_nodes(_auth = Depends(require_permission("terminal"))):
    nodes = []
    for node_id, data in REALTIME_NODES.items():
        if data.get("is_online"):
            nodes.append({
                "id": node_id, "hostname": data.get("hostname", node_id), "ip": data.get("ip_address", "Unknown")
            })
    return nodes

async def send_cmd(t, command):
    t_node_id = t.get("id")
    hostname = t.get("hostname", "Unknown")
    ip = t.get("ip_address", "Unknown")
    cmd_id = str(uuid.uuid4())

    try:
        conn = await get_async_db()
        await conn.execute("CREATE TABLE IF NOT EXISTS command_queue (cmd_id TEXT PRIMARY KEY, node_id TEXT, action TEXT, payload TEXT, status TEXT, result TEXT, timestamp DATETIME DEFAULT CURRENT_TIMESTAMP)")
        # Roadmap Phase 0: a terminal command expires after 300 s like
        # every other dispatched command, so a command typed while a
        # node is offline cannot execute whenever the node returns.
        try:
            await conn.execute("ALTER TABLE command_queue ADD COLUMN expires_at INTEGER")
        except Exception:
            pass
        try:
            await conn.execute("ALTER TABLE command_queue ADD COLUMN sealed INTEGER NOT NULL DEFAULT 0")
        except Exception:
            pass
        # Security Round (2026-11-18): seal the command for the node
        # when it has a registered public key; otherwise dispatch
        # unsealed and label it so in the response.
        from app.core.sealing import seal_payload_for_node as _seal
        _payload_str, _sealed = _seal(t_node_id, {"command": command})
        await conn.execute("INSERT INTO command_queue (cmd_id, node_id, action, payload, status, expires_at, sealed) VALUES (?, ?, ?, ?, 'PENDING', ?, ?)",
                     (cmd_id, t_node_id, "execute", _payload_str, int(time.time()) + 300, _sealed))
        await conn.commit()

        start = time.time()
        success = False
        agent_output = "CONNECTION TIMEOUT: Agent did not pick up the command in 35 seconds. Check if it's online."

        while time.time() - start < 35:
            async with conn.execute("SELECT status, result FROM command_queue WHERE cmd_id=?", (cmd_id,)) as cursor:
                row = await cursor.fetchone()
                if row and row[0] == 'COMPLETED':
                    agent_output = row[1] if row[1] else "Command executed successfully (No output returned)."
                    success = True
                    break
            await asyncio.sleep(2) # 🟢 NON-BLOCKING WAIT!
        await conn.close()

        if len(agent_output) > 50000:
            agent_output = agent_output[:50000] + "\n\n... [OUTPUT TRUNCATED: FILE TOO LARGE TO DISPLAY] ..."
        # Security Round (2026-11-18): the caller is told honestly
        # whether the command travelled sealed or unsealed.
        return hostname, ip, agent_output, success, bool(_sealed)
    except Exception as e:
        return hostname, ip, f"Masterbrain Queue Error: {str(e)}", False, False

@router.post("/run")
async def execute_remote_command(payload: dict, _auth = Depends(require_permission("terminal"))):
    node_id = payload.get("node_id", "").strip()
    command = payload.get("command", "").strip()
    actor = _auth.get("username", "admin")

    if not command: return {"status": "error", "output": "System Error: Empty command received."}

    for bad_cmd in BLACKLIST:
        if bad_cmd in command:
            asyncio.create_task(log_audit(node_id, command, "BLOCKED (Blacklist)", actor))
            return {"status": "error", "output": f"🚨 SECURITY ALERT: Execution Denied.\nThe command contains prohibited destructive arguments ('{bad_cmd}')."}

    targets = []
    if node_id == "ALL":
        targets = [node for node in REALTIME_NODES.values() if node.get("is_online")]
    else:
        node = REALTIME_NODES.get(node_id)
        if node and node.get("is_online"): targets.append(node)

    if not targets:
        asyncio.create_task(log_audit(node_id, command, "FAILED (Node Offline)", actor))
        return {"status": "error", "output": "Target node(s) offline or not found."}

    asyncio.create_task(log_audit(node_id, command, "EXECUTED", actor))

    # 🟢 ASYNC GATHER: Runs commands for all targets simultaneously without blocking!
    results = await asyncio.gather(*[send_cmd(t, command) for t in targets])

    final_output = ""
    sealed_any = False
    sealed_all = True
    for hostname, ip, out, success, sealed in results:
        sealed_any = sealed_any or sealed
        sealed_all = sealed_all and sealed
        if node_id == "ALL":
            status_icon = "🟢" if success else "🔴"
            seal_label = "Sealed" if sealed else "Unsealed"
            final_output += f"\n=========================================\n{status_icon} TARGET: {hostname} ({ip}) [{seal_label}]\n=========================================\n{out.strip()}\n"
        else:
            final_output = out.strip()

    # Security Round (2026-11-18): sealed=true only when every target
    # got a sealed command; a mixed run is honestly "unsealed" for at
    # least one node, and the per-target labels above say which.
    return {"status": "success", "output": final_output.strip(),
            "sealed": bool(sealed_all) if results else False,
            "sealed_label": "Sealed" if (results and sealed_all) else "Unsealed"}
