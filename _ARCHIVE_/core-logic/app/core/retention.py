import asyncio
import datetime
from sqlalchemy import delete
from app.db.database import SessionLocal
from app.models.node import Telemetry

async def auto_retention_engine():
    """
    Enterprise TTL (Time-To-Live) Engine.
    30 din purana time-series data auto-delete karta hai taaki DB fat na jaye.
    """
    while True:
        try:
            cutoff_date = datetime.datetime.utcnow() - datetime.timedelta(days=30)
            async with SessionLocal() as session:
                query = delete(Telemetry).where(Telemetry.timestamp < cutoff_date)
                result = await session.execute(query)
                await session.commit()
                if result.rowcount > 0:
                    print(f"🧹 [RETENTION ENGINE] Cleared {result.rowcount} old telemetry records. DB is optimized.")
        except Exception as e:
            print(f"⚠️ [RETENTION ERROR] {str(e)}")
        
        # Har 12 ghante (43200 seconds) mein ek baar safai karega
        await asyncio.sleep(43200)
