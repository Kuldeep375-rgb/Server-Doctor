from pydantic import BaseModel
from typing import Optional
from datetime import datetime

class NodeCreate(BaseModel):
    id: str
    hostname: str
    ip_address: str
    os_type: str

class NodeResponse(NodeCreate):
    is_online: bool
    last_heartbeat: datetime
    class Config:
        from_attributes = True
