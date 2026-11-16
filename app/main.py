import os
import requests
from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from app.api import dashboard, receiver, installers, nodes, settings, watchdog, analytics, remediation, terminal, audit, auth, users, enrollment
from app.core.db import init_db, get_license_data, save_license_data
from app.core.hardware_id import generate_hardware_key
from pydantic import BaseModel
from contextlib import asynccontextmanager

init_db()

@asynccontextmanager
async def lifespan(app: FastAPI):
    from app.api.receiver import load_node_state, ensure_flush_worker, flush_node_state_once
    await load_node_state()
    ensure_flush_worker()
    yield
    await flush_node_state_once()

app = FastAPI(title="Server Doctor - Core Engine", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"]
)

MOTHERSHIP_URL = os.getenv("SERVER_DOCTOR_MOTHERSHIP", "http://192.168.56.20:9000")

@app.middleware("http")
async def license_interceptor(request: Request, call_next):
    allowed_paths = [
        "/api/health",
        "/api/v1/agent",
        "/api/v1/license/status",
        "/api/v1/license/unlock",
        "/api/v1/license/sync",
        "/api/v1/auth/login",
        "/docs", "/openapi.json"
    ]

    if any(request.url.path.startswith(path) for path in allowed_paths):
        return await call_next(request)

    lic_data = get_license_data()
    if not lic_data or lic_data.get("status") != "ACTIVE":
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content={
                "error": "LICENSE_LOCKED",
                "message": "Software is locked or suspended. Please register."
            }
        )

    return await call_next(request)

@app.get("/api/v1/license/status")
async def check_license_status():
    hw_key = generate_hardware_key()
    lic_data = get_license_data()

    if not lic_data or lic_data.get("status") != "ACTIVE":
        return {
            "status": "LOCKED",
            "hw_key": hw_key,
            "message": "Registration required."
        }

    try:
        verify_endpoint = f"{MOTHERSHIP_URL}/api/verify"
        res = requests.post(verify_endpoint, json={
            "client_name": lic_data["company"],
            "hardware_key": hw_key,
            "short_key": lic_data["lic_key"]
        }, timeout=3)

        if res.status_code == 200:
            res_json = res.json()
            remote_status = res_json.get("status", "ACTIVE").upper()

            fresh_company = res_json.get("company") or lic_data.get("company", "")
            fresh_reg_date = res_json.get("registered_date") or res_json.get("reg_date") or res_json.get("created_at") or lic_data.get("reg_date", "-")
            fresh_expiry = res_json.get("expiry") or res_json.get("valid_upto") or res_json.get("valid_until") or lic_data.get("expiry", "-")
            fresh_max_nodes = str(res_json.get("max_nodes") or res_json.get("licenses") or res_json.get("no_of_licenses") or lic_data.get("max_nodes", "1"))

            if remote_status in ["SUSPENDED", "DEACTIVATED", "LOCKED", "REVOKED"]:
                save_license_data(
                    hw_key=hw_key,
                    lic_key=lic_data["lic_key"],
                    company=fresh_company,
                    reg_date=fresh_reg_date,
                    expiry=fresh_expiry,
                    max_nodes=fresh_max_nodes,
                    status="LOCKED"
                )
                return {"status": "LOCKED", "hw_key": hw_key, "message": "License Suspended by Portal."}
            else:
                save_license_data(
                    hw_key=hw_key,
                    lic_key=lic_data["lic_key"],
                    company=fresh_company,
                    reg_date=fresh_reg_date,
                    expiry=fresh_expiry,
                    max_nodes=fresh_max_nodes,
                    status="ACTIVE"
                )
                lic_data = {
                    "status": "ACTIVE",
                    "hw_key": hw_key,
                    "lic_key": lic_data["lic_key"],
                    "company": fresh_company,
                    "reg_date": fresh_reg_date,
                    "expiry": fresh_expiry,
                    "max_nodes": fresh_max_nodes
                }
    except Exception:
        pass

    return {
        "status": lic_data.get("status", "ACTIVE"),
        "hw_key": hw_key,
        "lic_key": lic_data.get("lic_key", ""),
        "company": lic_data.get("company", ""),
        "reg_date": lic_data.get("reg_date", "-"),
        "expiry": lic_data.get("expiry", "-"),
        "max_nodes": lic_data.get("max_nodes", "1")
    }

class LicenseUnlockPayload(BaseModel):
    client_name: str
    license_key: str

@app.post("/api/v1/license/unlock")
async def unlock_software(payload: LicenseUnlockPayload):
    hw_key = generate_hardware_key()
    verify_endpoint = f"{MOTHERSHIP_URL}/api/verify"

    try:
        response = requests.post(verify_endpoint, json={
            "client_name": payload.client_name.strip(),
            "hardware_key": hw_key,
            "short_key": payload.license_key.strip()
        }, timeout=10)

        if response.status_code == 200:
            data = response.json()
            remote_status = data.get("status", "ACTIVE").upper()

            if remote_status in ["SUSPENDED", "DEACTIVATED", "LOCKED"]:
                return JSONResponse(status_code=403, content={"status": "error", "message": "License is SUSPENDED!"})

            new_company = data.get("company") or payload.client_name.strip()
            r_date = data.get("registered_date") or data.get("reg_date") or data.get("created_at") or "-"
            c_expiry = data.get("expiry") or data.get("valid_upto") or data.get("valid_until") or "-"
            m_nodes = str(data.get("max_nodes") or data.get("licenses") or data.get("no_of_licenses") or "1")

            save_license_data(
                hw_key=hw_key,
                lic_key=payload.license_key.strip(),
                company=new_company,
                reg_date=r_date,
                expiry=c_expiry,
                max_nodes=m_nodes,
                status="ACTIVE"
            )
            return {"status": "success", "message": "License Verified & Unlocked!"}

        elif response.status_code == 403:
            return JSONResponse(status_code=403, content={"status": "error", "message": "Key Mismatch!"})
        else:
            return JSONResponse(status_code=400, content={"status": "error", "message": "Validation Failed."})

    except requests.exceptions.ConnectionError:
        return JSONResponse(status_code=503, content={"status": "error", "message": "Mothership Offline."})

app.include_router(dashboard.router)
app.include_router(receiver.router)
app.include_router(installers.router, prefix="/api/v1/installers")
app.include_router(nodes.router)
app.include_router(settings.router)
app.include_router(watchdog.router)
app.include_router(enrollment.router)
app.include_router(analytics.router)
app.include_router(remediation.router)
app.include_router(terminal.router)
app.include_router(audit.router)
app.include_router(auth.router)
app.include_router(users.router)

@app.get("/api/health")
async def health_check():
    return {"status": "success"}

@app.post("/api/v1/license/sync")
async def sync_license():
    lic_data = get_license_data()
    if not lic_data:
        return {"status": "LOCKED", "message": "No license found."}

    hw_key = lic_data["hw_key"]
    short_key = lic_data["lic_key"]
    old_company = lic_data["company"]
    verify_endpoint = f"{MOTHERSHIP_URL}/api/verify"

    try:
        response = requests.post(verify_endpoint, json={
            "client_name": old_company,
            "hardware_key": hw_key,
            "short_key": short_key
        }, timeout=8)

        if response.status_code == 200:
            data = response.json()
            remote_status = data.get("status", "ACTIVE").upper()

            new_company = data.get("company") or old_company
            r_date = data.get("registered_date") or data.get("reg_date") or data.get("created_at") or lic_data.get("reg_date", "-")
            c_expiry = data.get("expiry") or data.get("valid_upto") or data.get("valid_until") or lic_data.get("expiry", "-")
            m_nodes = str(data.get("max_nodes") or data.get("licenses") or data.get("no_of_licenses") or lic_data.get("max_nodes", "1"))

            if remote_status in ["DEACTIVATED", "REVOKED", "SUSPENDED", "LOCKED"]:
                save_license_data(hw_key, short_key, new_company, r_date, c_expiry, m_nodes, "LOCKED")
                return {"status": "LOCKED", "message": "License Revoked by Administrator."}
            else:
                save_license_data(hw_key, short_key, new_company, r_date, c_expiry, m_nodes, "ACTIVE")
                return {"status": "ACTIVE", "message": "License Updated & Saved Successfully."}
        else:
            return {"status": lic_data.get("status", "ACTIVE"), "message": "Sync skipped."}

    except requests.exceptions.ConnectionError:
        return {"status": lic_data.get("status", "ACTIVE"), "message": "Mothership unreachable."}
