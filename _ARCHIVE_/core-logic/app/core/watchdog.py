import asyncio, datetime, requests
from sqlalchemy.future import select
from app.db.database import SessionLocal
from app.models.node import Node
from app.models.settings import IntegrationSettings

async def watchdog_engine():
    await asyncio.sleep(15) # Wait for backend to fully boot
    print("👁️ [WATCHDOG] Telegram Alert Engine Armed & Scanning...")
    
    while True:
        try:
            async with SessionLocal() as session:
                # 1. Fetch Telegram Config
                tg = (await session.execute(select(IntegrationSettings).filter(IntegrationSettings.channel == "telegram"))).scalars().first()
                
                # 2. Scan all nodes
                nodes = (await session.execute(select(Node))).scalars().all()
                now = datetime.datetime.utcnow()
                
                for node in nodes:
                    if not node.last_heartbeat: continue
                    
                    time_diff = (now - node.last_heartbeat).total_seconds()
                    
                    # 🚨 TRIGGER OFFLINE ALERT (Missing heartbeat > 3 mins)
                    if time_diff > 180 and node.is_online:
                        node.is_online = False
                        await session.commit()
                        print(f"🚨 [WATCHDOG] {node.hostname} went OFFLINE!")
                        
                        if tg and tg.is_active and tg.bot_token and tg.chat_id:
                            msg = f"🚨 *CRITICAL ALERT* 🚨\n\n*Node:* `{node.hostname}`\n*IP:* `{node.ip_address}`\n*Status:* 🔴 OFFLINE\n*Downtime Detected:* `{now.strftime('%Y-%m-%d %H:%M:%S')} UTC`\n\n_Sentinel Watchdog Engine_"
                            try: requests.post(f"https://api.telegram.org/bot{tg.bot_token}/sendMessage", json={"chat_id": tg.chat_id, "text": msg, "parse_mode": "Markdown"}, timeout=5)
                            except: pass
                            
                    # ✅ TRIGGER RECOVERY ALERT (Heartbeat restored)
                    elif time_diff <= 180 and not node.is_online:
                        node.is_online = True
                        await session.commit()
                        print(f"✅ [WATCHDOG] {node.hostname} is BACK ONLINE!")
                        
                        if tg and tg.is_active and tg.bot_token and tg.chat_id:
                            msg = f"✅ *SYSTEM RECOVERY* ✅\n\n*Node:* `{node.hostname}`\n*IP:* `{node.ip_address}`\n*Status:* 🟢 ONLINE\n*Time:* `{now.strftime('%Y-%m-%d %H:%M:%S')} UTC`\n\n_Sentinel Watchdog Engine_"
                            try: requests.post(f"https://api.telegram.org/bot{tg.bot_token}/sendMessage", json={"chat_id": tg.chat_id, "text": msg, "parse_mode": "Markdown"}, timeout=5)
                            except: pass
                            
        except Exception as e:
            print(f"⚠️ [WATCHDOG ERROR] {str(e)}")
        
        await asyncio.sleep(60) # Scan every 1 minute
