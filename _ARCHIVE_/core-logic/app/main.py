from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse

# Naye fast routers import karo
from app.api import agent_receiver, ui_provider

app = FastAPI(title="Server Doctor - Ultra Fast Core")

app.add_middleware(
    CORSMiddleware, 
    allow_origins=["*"], 
    allow_credentials=True,
    allow_methods=["*"], 
    allow_headers=["*"], 
    expose_headers=["*"]
)

app.include_router(agent_receiver.router)
app.include_router(ui_provider.router)

@app.get("/")
@app.get("/api/health")
async def health_check():
    return {"status": "success", "message": "Server Doctor Engine is Running Smoothly."}

# 🟢 THE MISSING PIECE: UI Installation Command yahan se serve hogi
@app.get("/install.sh", response_class=PlainTextResponse)
async def serve_installer():
    script = """#!/bin/bash
echo "🚀 Installing Server Doctor Agent..."
sudo apt update -y -q && sudo apt install -y -q python3-pip
sudo pip3 install requests psutil --break-system-packages 2>/dev/null || sudo pip3 install requests psutil
sudo mkdir -p /opt/server-doctor

cat << 'PY_EOF' > /opt/server-doctor/agent.py
import requests, psutil, time, socket, os, sys, threading, json
from http.server import BaseHTTPRequestHandler, HTTPServer

MASTER_URL = "http://192.168.56.20:8001/api/v1/agent/heartbeat"
NODE_ID = "NODE-" + socket.gethostname()

class ActionHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            length = int(self.headers['Content-Length'])
            data = json.loads(self.rfile.read(length))
            action = data.get("action", "")
            
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"status":"success"}')
            
            if action in ["reboot", "restart"]: os.system("sudo reboot")
            elif action in ["poweroff", "shutdown"]: os.system("sudo poweroff")
            elif action == "terminate":
                os.system("sudo systemctl disable server-doctor-agent --now")
                os.system("sudo rm -f /etc/systemd/system/server-doctor-agent.service /opt/server-doctor/agent.py")
                os.system("sudo systemctl daemon-reload")
                os._exit(0)
        except: pass
    def log_message(self, format, *args): pass

# Reboot sunne ke liye Kaan (Listener)
threading.Thread(target=lambda: HTTPServer(('0.0.0.0', 5000), ActionHandler).serve_forever(), daemon=True).start()

# Data bhejne wala engine
while True:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80)); ip = s.getsockname()[0]; s.close()
        up = time.time() - psutil.boot_time()
        
        data = {
            "node_id": NODE_ID,
            "hostname": NODE_ID.replace("NODE-", ""),
            "ip_address": ip,
            "os_type": "Linux",
            "cpu_usage": psutil.cpu_percent(interval=1),
            "ram_usage": psutil.virtual_memory().percent,
            "disk_usage": psutil.disk_usage('/').percent,
            "uptime": f"{int(up//3600)}h {int((up%3600)//60)}m"
        }
        requests.post(MASTER_URL, json=data, timeout=5)
    except: pass
    time.sleep(5)
PY_EOF

cat << 'SYS_EOF' > /etc/systemd/system/server-doctor-agent.service
[Unit]
Description=Server Doctor Agent
After=network.target

[Service]
ExecStart=/usr/bin/python3 /opt/server-doctor/agent.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
SYS_EOF

sudo systemctl daemon-reload
sudo systemctl enable server-doctor-agent
sudo systemctl restart server-doctor-agent
echo "✅ BOOM! Agent is Online and Connected to Server Doctor."
"""
    return script
