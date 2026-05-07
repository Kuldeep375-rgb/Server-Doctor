from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.api import dashboard, receiver, installers, nodes, settings, watchdog, analytics, remediation, terminal, audit
from app.core.db import init_db

init_db()

app = FastAPI(title="Server Doctor - Core Engine")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)

# 🟢 THE REAL FIX: No more Double-Prefixes!
app.include_router(dashboard.router)
app.include_router(receiver.router)
app.include_router(installers.router, prefix="/api/v1/installers") # Sirf isko zaroorat thi!
app.include_router(nodes.router)
app.include_router(settings.router)
app.include_router(watchdog.router) 
app.include_router(analytics.router)
app.include_router(remediation.router)
app.include_router(terminal.router) 
app.include_router(audit.router)

@app.get("/api/health")
async def health_check():
    return {"status": "success"}
