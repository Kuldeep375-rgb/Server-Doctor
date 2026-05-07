from fastapi import APIRouter
from app.core.doctor_state import DOCTOR_MEMORY

router = APIRouter(prefix="/api/v1/nodes", tags=["Server Doctor - UI Provider"])

@router.get("")
async def get_all_nodes():
    # Frontend ko list format mein data chahiye hota hai
    return list(DOCTOR_MEMORY["active_agents"].values())
