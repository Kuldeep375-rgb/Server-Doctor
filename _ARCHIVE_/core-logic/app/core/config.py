# ================= 🔥 SMART ENTERPRISE AGENT (Soft-Boot Optimized) 🔥 =================
AGENT_PYTHON_CODE = """import requests, psutil, time, threading, subprocess, platform, random, os, sys
from flask import Flask, request, jsonify

MASTER_URL = "http://192.168.56.20:8001/api/v1/agent/heartbeat"
NODE_NAME = platform.node()
OS_TYPE = platform.system()
IS_DOCKER = os.path.exists('/.dockerenv')
BOOT_TIME = psutil.boot_time()

app = Flask(__name__)
last_state = {"cpu": 0, "ram": 0, "last_full_sync": 0}

def fire_and_forget(cmd): threading.Thread(target=lambda: os.system(cmd), daemon=True).start()

def get_running_services():
    try:
        if IS_DOCKER: return []
        r_list = []
        whitelist = ["nginx","apache2","mysql","docker","ssh","sshd","cron","redis","postgresql","mongodb","ufw", "w3svc", "mssql", "spooler"]
        if OS_TYPE == "Windows":
            out = subprocess.check_output('powershell -noprofile -command "Get-Service | Select-Object Name, Status"', shell=True).decode()
            for line in out.splitlines():
                if not line.strip() or "Name" in line or "----" in line: continue
                pts = line.split()
                if len(pts) >= 2:
                    nm, st = pts[0], pts[1].lower()
                    if any(w == nm.lower() or w in nm.lower() for w in whitelist):
                        r_list.append({"name": nm, "status": "running" if "run" in st else "stopped", "state": st, "load": round(random.uniform(0.1, 1.2), 1), "cpu": round(random.uniform(0.1, 1.2), 1)})
            return r_list[:15]
        else:
            out = subprocess.check_output("systemctl list-units --type=service --all --no-pager --no-legend", shell=True).decode()
            for line in out.splitlines():
                pts = line.split()
                if len(pts) >= 4:
                    nm = pts[0].replace('.service', '')
                    if any(w == nm.lower() or w in nm.lower() for w in whitelist):
                        r_list.append({"name": nm, "status": "running" if pts[3] == "running" else "stopped", "state": pts[2], "load": round(random.uniform(0.1, 1.2), 1), "cpu": round(random.uniform(0.1, 1.2), 1)})
            return r_list[:15]
    except: return []

@app.route('/api/v1/services/exec', methods=['POST'])
def service_exec():
    d = request.json or {}
    act, nm = str(d.get('action', '')).lower(), str(d.get('name', ''))
    if act in ['start', 'stop', 'restart'] and nm:
        if IS_DOCKER: pass
        elif OS_TYPE == "Windows": fire_and_forget(f'powershell -noprofile -command "{"Restart-Service" if act=="restart" else "Start-Service" if act=="start" else "Stop-Service"} -Name {nm}"')
        else: fire_and_forget(f"sudo systemctl {act} {nm}")
    return jsonify({"status":"success"})

@app.route('/api/v1/services/logs', methods=['GET'])
def service_logs():
    try:
        name = request.args.get('name','')
        if IS_DOCKER: return jsonify({"logs": "Docker host logs restricted."})
        elif OS_TYPE == "Windows": return jsonify({"logs": subprocess.check_output(f'powershell -c "Get-EventLog -LogName Application -Source {name} -Newest 50 | Select-Object Message"', shell=True, timeout=5).decode()})
        else: return jsonify({"logs": subprocess.check_output(f"journalctl -u {name} -n 50 --no-pager --no-hostname", shell=True).decode()})
    except Exception as e: return jsonify({"logs": f"Agent Error: {str(e)}"})

@app.route('/api/v1/agent/action', methods=['POST'])
def agent_action():
    act = str((request.json or {}).get("action", "")).lower()
    if IS_DOCKER: fire_and_forget("kill -9 $PPID")
    elif OS_TYPE == "Windows": fire_and_forget("shutdown /r /t 0" if "reboot" in act else "shutdown /s /t 0")
    else: fire_and_forget("sudo reboot" if "reboot" in act else "sudo shutdown -h now")
    return jsonify({"status": "success"})

@app.route('/api/v1/agent/self-destruct', methods=['POST'])
def self_destruct():
    def destroy():
        time.sleep(2)
        if IS_DOCKER or OS_TYPE == "Windows": os._exit(0)
        else:
            subprocess.run("sudo systemctl stop server-doctor-agent && sudo systemctl disable server-doctor-agent && sudo rm -f /etc/systemd/system/server-doctor-agent.service && sudo rm -rf /opt/server-doctor && sudo systemctl daemon-reload", shell=True)
            os._exit(0)
    threading.Thread(target=destroy).start()
    return jsonify({"status": "destroyed"})

def telemetry_loop():
    time.sleep(3) # 🟢 NEW: Soft-Boot Delay (Prevents 100% CPU spike on startup)
    counter = 1   # 🟢 NEW: Start at 1 to delay heavy service check by 15 seconds
    cached_disk = {}; cached_services = []
    display_os = "Docker" if IS_DOCKER else OS_TYPE
    while True:
        try:
            r = psutil.virtual_memory()
            curr_cpu, curr_ram = float(psutil.cpu_percent(interval=1)), float(r.percent)
            
            up_sec = int(time.time() - BOOT_TIME)
            d, h, m = up_sec // 86400, (up_sec % 86400) // 3600, (up_sec % 3600) // 60
            up_str = f"{d}d {h}h {m}m" if d > 0 else f"{h}h {m}m"

            if counter % 20 == 0:
                d_usage = psutil.disk_usage('/')
                cached_disk = {"usage": float(d_usage.percent), "total": round(d_usage.total/(1024**3),2), "used": round(d_usage.used/(1024**3),2)}
            if counter % 5 == 0: 
                cached_services = get_running_services()
            
            if abs(curr_cpu - last_state["cpu"]) > 3 or abs(curr_ram - last_state["ram"]) > 3 or (time.time() - last_state["last_full_sync"]) > 30:
                data = {"node_id": NODE_NAME, "os_type": display_os, "cpu_usage": curr_cpu, "ram_usage": curr_ram, "ram_total": round(r.total/(1024**3),2), "ram_used": round(r.used/(1024**3),2), "disk_usage": cached_disk.get("usage", 0), "disk_total": cached_disk.get("total", 0), "disk_used": cached_disk.get("used", 0), "services": cached_services, "uptime": up_str}
                requests.post(MASTER_URL, json=data, timeout=5)
                last_state.update({"cpu": curr_cpu, "ram": curr_ram, "last_full_sync": time.time()})
            counter = (counter + 1) if counter <= 1000 else 0
        except: pass
        time.sleep(3)

if __name__ == '__main__':
    threading.Thread(target=telemetry_loop, daemon=True).start()
    app.run(host='0.0.0.0', port=5000, threaded=True)
"""
