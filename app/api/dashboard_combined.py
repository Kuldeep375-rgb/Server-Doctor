"""Keep the existing dashboard.py under the name dashboard_legacy.py before integration."""
from fastapi import APIRouter
from app.api.dashboard import router as live
from app.api.dashboard_legacy import router as legacy

router=APIRouter()
router.include_router(legacy)
router.include_router(live)
