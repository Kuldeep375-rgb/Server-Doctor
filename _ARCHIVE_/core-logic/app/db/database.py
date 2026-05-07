import os
import asyncio
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession
from sqlalchemy.orm import sessionmaker, declarative_base
from sqlalchemy import event

# 🟢 FIX: Absolute Path - Ab data hamesha 'server-doctor_permanent.db' file mein save hoga
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "server-doctor_permanent.db")

# 🟢 ENTERPRISE UPGRADE: SQLite Nitro Flags (Timeout badhaya gaya hai for concurrency)
SQLALCHEMY_DATABASE_URL = f"sqlite+aiosqlite:///{DB_PATH}"

engine = create_async_engine(
    SQLALCHEMY_DATABASE_URL, 
    echo=False,
    connect_args={
        "check_same_thread": False,
        "timeout": 20
    }
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, class_=AsyncSession)
Base = declarative_base()

async def get_db():
    async with SessionLocal() as session:
        yield session

# 🟢 THE WAL ACTIVATOR: SQLite ko Enterprise level speed deta hai
@event.listens_for(engine.sync_engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL") # Allows concurrent read/writes
    cursor.execute("PRAGMA synchronous=NORMAL") # Faster writes
    cursor.execute("PRAGMA cache_size=-64000") # 64MB RAM Cache
    cursor.execute("PRAGMA temp_store=MEMORY") # Keep temp tables in RAM
    cursor.close()
