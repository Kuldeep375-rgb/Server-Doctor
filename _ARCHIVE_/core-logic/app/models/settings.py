from sqlalchemy import Column, Integer, String, Boolean
from pydantic import BaseModel
from typing import Optional
from app.db.database import Base

class IntegrationSettings(Base):
    __tablename__ = "integration_settings"
    id = Column(Integer, primary_key=True, index=True)
    channel = Column(String, unique=True, index=True)
    webhook_url = Column(String, nullable=True)
    bot_token = Column(String, nullable=True)
    chat_id = Column(String, nullable=True)
    is_active = Column(Boolean, default=False)

class IntegrationSaveRequest(BaseModel):
    channel: str
    webhook_url: Optional[str] = None
    bot_token: Optional[str] = None
    chat_id: Optional[str] = None
    is_active: bool
