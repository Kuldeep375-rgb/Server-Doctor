from sqlalchemy import Column, String, Float, DateTime, Boolean, ForeignKey, Text
from app.db.database import Base
import datetime

class Node(Base):
    __tablename__ = "nodes"
    id = Column(String, primary_key=True, index=True)
    hostname = Column(String)
    ip_address = Column(String)
    os_type = Column(String)
    is_online = Column(Boolean, default=True)
    last_heartbeat = Column(DateTime, default=datetime.datetime.utcnow, index=True) # 🟢 INDEXED

class Telemetry(Base):
    __tablename__ = "telemetry"
    id = Column(String, primary_key=True, index=True)
    node_id = Column(String, ForeignKey("nodes.id"), index=True) # 🟢 INDEXED
    cpu_usage = Column(Float)

    # 🟢 NEW: Percentage ke sath asali GB store karne ke liye
    ram_usage = Column(Float)
    ram_total = Column(Float, default=0.0)
    ram_used = Column(Float, default=0.0)

    disk_usage = Column(Float)
    disk_total = Column(Float, default=0.0)
    disk_used = Column(Float, default=0.0)

    timestamp = Column(DateTime, default=datetime.datetime.utcnow, index=True) # 🟢 INDEXED FOR BLAZING FAST REPORTS

class RemediationPolicy(Base):
    __tablename__ = "remediation_policies"
    id = Column(String, primary_key=True, index=True)
    name = Column(String)
    node = Column(String, index=True) # 🟢 INDEXED
    service = Column(String)
    action = Column(String, default="Capture Logs & Restart")
    retries = Column(Float, default=3)
    fallback = Column(String, default="Alert Telegram")
    status = Column(String, default="ACTIVE")

class RemediationIncident(Base):
    __tablename__ = "remediation_incidents"
    id = Column(String, primary_key=True, index=True)
    node = Column(String, index=True) # 🟢 INDEXED
    service = Column(String)
    trigger = Column(String)
    action_taken = Column(String)
    status = Column(String)
    log_snippet = Column(Text)
    timestamp = Column(DateTime, default=datetime.datetime.utcnow, index=True) # 🟢 INDEXED
