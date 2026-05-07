import asyncio, time, requests, uuid, datetime, html
from sqlalchemy.future import select
from app.db.database import SessionLocal
from app.models.node import Node, RemediationPolicy, RemediationIncident
from app.models.settings import IntegrationSettings
from app.core.state import NODE_SERVICES

ALERT_COOLDOWN = {}

async def send_telegram_alert(session, message):
    try:
        tg = (await session.execute(select(IntegrationSettings).filter(IntegrationSettings.channel == "telegram"))).scalars().first()
        if tg and tg.is_active and tg.bot_token and tg.chat_id:
            res = requests.post(
                f"https://api.telegram.org/bot{tg.bot_token}/sendMessage",
                json={"chat_id": tg.chat_id, "text": message, "parse_mode": "HTML"}, # 🟢 CHANGED TO HTML (100% SAFE)
                timeout=5
            )
            # 🟢 NEW: Print error if Telegram rejects it, taaki hume pata chale
            if res.status_code != 200:
                print(f"⚠️ Telegram API Error: {res.text}")
    except Exception as e: print(f"Alert Failed: {e}")

def get_crash_logs(ip_address, service_name):
    try:
        res = requests.get(f"http://{ip_address}:5000/api/v1/services/logs?name={service_name}", timeout=5)
        if res.status_code == 200:
            logs = res.json().get("logs", "")
            if logs and "Error fetching" not in logs:
                lines = [l for l in logs.split('\n') if l.strip()]
                last_5 = "\n".join(lines[-5:])
                return html.escape(last_5) # 🟢 ESCAPES DANGEROUS CHARACTERS FOR TELEGRAM
    except: pass
    return "⚠️ Log streaming failed or service returned no logs."

async def remediation_engine():
    await asyncio.sleep(15)
    print("🛡️ [SERVER DOCTOR] Orchestrator & Maintenance Engine ARMED!")

    while True:
        try:
            async with SessionLocal() as session:
                policies = (await session.execute(select(RemediationPolicy).filter(RemediationPolicy.status == "ACTIVE"))).scalars().all()
                
                for policy in policies:
                    if hasattr(policy, 'maintenance_until') and policy.maintenance_until:
                        if policy.maintenance_until > datetime.datetime.utcnow():
                            continue

                    node_id = policy.node
                    service_name = policy.service
                    services = NODE_SERVICES.get(node_id, [])
                    svc_data = next((s for s in services if s.get("name") == service_name), None)
                    
                    if not svc_data: continue
                    node = (await session.execute(select(Node).filter(Node.id == node_id))).scalars().first()
                    if not node or not node.is_online: continue
                        
                    is_running = svc_data.get("status") in ['running', 'Up', 'RUNNING', 'active']
                    svc_cpu = float(svc_data.get("cpu", 0))

                    if not is_running and policy.retries != -1:
                        if policy.retries > 0:
                            print(f"🔧 [HEALER] {service_name} crashed on {node.hostname}. Recovering...")
                            if policy.fallback != "NONE":
                                log_snippet = get_crash_logs(node.ip_address, service_name)
                                # 🟢 FORMATTED WITH SAFE HTML TAGS
                                msg = f"🔄 <b>RECOVERY INITIATED</b>\n\n<b>Node:</b> <code>{node.hostname}</code>\n<b>Service:</b> <code>{service_name}</code>\n<b>Status:</b> 🔴 CRASHED\n<b>Action:</b> Auto-Restarting ({policy.retries} retries left).\n\n<b>Crash Logs:</b>\n<pre>{log_snippet}</pre>\n\n<i>Server Doctor Auto-Healer</i>"
                                await send_telegram_alert(session, msg)

                            try: requests.post(f"http://{node.ip_address}:5000/api/v1/services/exec", json={"name": service_name, "action": "start"}, timeout=5)
                            except: pass
                            policy.retries -= 1
                            session.add(RemediationIncident(id=str(uuid.uuid4()), node=node.hostname, service=service_name, trigger="Crash Detected", action_taken="Restart Attempted", status="EXECUTED"))
                            await session.commit()
                            await asyncio.sleep(30)
                            
                        elif policy.retries == 0 and policy.status != "HALTED":
                            policy.status = "HALTED"
                            session.add(RemediationIncident(id=str(uuid.uuid4()), node=node.hostname, service=service_name, trigger="Max Retries Reached", action_taken="Halted", status="FAILED"))
                            await session.commit()
                            if policy.fallback != "NONE":
                                log_snippet = get_crash_logs(node.ip_address, service_name)
                                msg = policy.custom_message or f"🚨 <b>CRITICAL ALERT - FINAL HALT</b> 🚨\n\n<b>Node:</b> <code>{node.hostname}</code>\n<b>Service:</b> <code>{service_name}</code>\n<b>Status:</b> 🔴 CRASHED\n<b>Action:</b> Auto-Restart FAILED.\n\n<b>Final Logs:</b>\n<pre>{log_snippet}</pre>\n\n<i>Server Doctor</i>"
                                await send_telegram_alert(session, msg)

                    elif is_running and getattr(policy, 'cpu_threshold', 0) > 0 and svc_cpu > policy.cpu_threshold:
                        cooldown_key = f"{node_id}_{service_name}_cpu"
                        if time.time() - ALERT_COOLDOWN.get(cooldown_key, 0) > 900:
                            ALERT_COOLDOWN[cooldown_key] = time.time()
                            if policy.fallback != "NONE":
                                await send_telegram_alert(session, f"⚠️ <b>HIGH LOAD WARNING</b> ⚠️\n\n<b>Node:</b> <code>{node.hostname}</code>\n<b>Service:</b> <code>{service_name}</code>\n<b>CPU Usage:</b> <code>{svc_cpu}%</code> (Threshold: {policy.cpu_threshold}%)\n\n<i>Server Doctor Watchdog</i>")

        except Exception as e: pass
        await asyncio.sleep(10)
