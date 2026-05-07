from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter(tags=["Smart Installers"])

def _get_master_url(request: Request):
    fwd_host = request.headers.get("x-forwarded-host")
    host_header = request.headers.get("host")
    host = fwd_host if fwd_host else (host_header if host_header else request.url.hostname)
    scheme = "https" if ("pinggy" in host or "ngrok" in host or "trycloudflare" in host) else request.url.scheme
    return f"{scheme}://{host}"

# =====================================================================
# 1. LINUX INSTALLER (Titanium Auto-Heal & Memory Sync)
# =====================================================================
@router.get("/install.sh", response_class=PlainTextResponse)
async def linux_installer(request: Request, token: str = "DEFAULT_SECURE_TOKEN"):
    master_url_base = _get_master_url(request)
    master_heartbeat = f"{master_url_base}/api/v1/agent/heartbeat"
    master_result_api = f"{master_url_base}/api/v1/agent/command_result"
    master_alert_api = f"{master_url_base}/api/v1/watchdog/alert"

    return f"""#!/bin/bash
set -e
MASTER_URL="{master_url_base}"
SECURE_TOKEN="{token}"

echo -e "\\n🚀 [1/6] Initiating Server Doctor V3.5 Enterprise Linux Deployment..."

sudo systemctl stop server-doctor-agent > /dev/null 2>&1 || true
sudo pkill -f "/opt/server-doctor/agent.py" > /dev/null 2>&1 || true

# 🟢 UNIVERSAL OS DETECTION
if [ -f /etc/os-release ]; then . /etc/os-release; OS=$ID; else exit 1; fi

echo "🔄 [2/6] Detecting Package Manager for $OS..."
if command -v apt-get >/dev/null; then
    sudo apt-get update -y -q > /dev/null || true
    sudo apt-get install -y -q python3-pip python3-venv > /dev/null
elif command -v dnf >/dev/null; then
    sudo dnf install -y -q epel-release > /dev/null || true
    sudo dnf install -y -q python3-pip > /dev/null
elif command -v yum >/dev/null; then
    sudo yum install -y -q epel-release > /dev/null || true
    sudo yum install -y -q python3-pip > /dev/null
else
    echo "⚠️ Unsupported Package Manager. Aborting."
    exit 1
fi

sudo mkdir -p /opt/server-doctor
cd /opt/server-doctor
if [ ! -d "venv" ]; then python3 -m venv venv; fi
source venv/bin/activate
pip install requests psutil urllib3 --quiet

cat << 'PY_EOF' > /opt/server-doctor/agent.py
import requests, psutil, time, socket, os, threading, json, subprocess, urllib3
from http.server import BaseHTTPRequestHandler, HTTPServer
urllib3.disable_warnings()

NODE_ID = "NODE-LINUX-" + socket.gethostname()
WATCHDOG_RULES = {{}}
WATCHLIST = ["ssh", "sshd", "mysql", "mariadb", "nginx", "apache2", "httpd", "php-fpm", "docker", "redis", "postgresql"]
_PROC_CACHE = {{}}
STATIC_BOOT_TIME = psutil.boot_time()
MASTER_ALERT_URL = "{master_alert_api}"

# 🟢 LIGHTWEIGHT UPGRADE: TCP Connection Pooling
# Reuses the same socket for all requests, reducing CPU & Network load significantly.
http_session = requests.Session()

def get_cpu_by_pid(svc_name, pid):
    if pid <= 0: return 0.0
    try:
        if svc_name not in _PROC_CACHE or _PROC_CACHE[svc_name].pid != pid:
            _PROC_CACHE[svc_name] = psutil.Process(pid)
            _PROC_CACHE[svc_name].cpu_percent(interval=None)
            return 0.0
        return round(_PROC_CACHE[svc_name].cpu_percent(interval=None), 1)
    except: pass
    return 0.0

def get_systemctl_info(svcs):
    if not svcs: return {{}}
    cmd = ["systemctl", "show", "-p", "Id,LoadState,ActiveState,MainPID"] + [f"{{s}}.service" for s in svcs]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout
        res = {{}}; curr = {{}}
        for line in out.splitlines():
            line = line.strip()
            if not line:
                if curr.get("Id"): res[curr["Id"].replace(".service", "")] = curr
                curr = {{}}
            elif "=" in line:
                k, v = line.split("=", 1)
                curr[k] = v
        if curr.get("Id"): res[curr["Id"].replace(".service", "")] = curr
        return res
    except: return {{}}

def watchdog_engine():
    while True:
        try:
            active_rules = {{s: r for s, r in WATCHDOG_RULES.items() if r.get("maintenance_until", 0) < time.time()}}
            if active_rules:
                info = get_systemctl_info(list(active_rules.keys()))
                for svc, rule in active_rules.items():
                    data = info.get(svc, {{}})
                    if data.get("LoadState") in ("not-found", "masked"): continue

                    state = data.get("ActiveState", "unknown")
                    pid = int(data.get("MainPID", "0"))

                    # 🔴 CRASH DETECTED
                    if state != "active" and rule.get("auto_start") and rule.get("retries", 0) > 0:
                        try: crash_logs = subprocess.run(f"sudo journalctl -u {{svc}} -n 10 --no-pager -q", shell=True, capture_output=True, text=True, timeout=2).stdout
                        except: crash_logs = "Logs unavailable."

                        subprocess.run(["sudo", "systemctl", "restart", svc], timeout=10)
                        rule["retries"] -= 1
                        rule["is_recovering"] = True

                        try:
                            http_session.post(MASTER_ALERT_URL, json={{
                                "node_id": NODE_ID, "service": svc, "type": "CRASH_RESTART",
                                "message": f"Service {{svc}} crashed. Auto-restarting. Retries left: {{rule['retries']}}",
                                "deep_logs": crash_logs,
                                "custom_message": rule.get("custom_message", ""),
                                "channel": rule.get("alert_channel", "TELEGRAM")
                            }}, timeout=3, verify=False)
                        except: pass

                    # 🟢 STABLE & LOAD MONITORING
                    elif state == "active":
                        if rule.get("is_recovering", False):
                            rule["is_recovering"] = False
                            try:
                                http_session.post(MASTER_ALERT_URL, json={{
                                    "node_id": NODE_ID, "service": svc, "type": "RECOVERY_SUCCESS",
                                    "message": f"Service {{svc}} has successfully recovered and is now running stably.",
                                    "custom_message": rule.get("custom_message", ""),
                                    "channel": rule.get("alert_channel", "TELEGRAM")
                                }}, timeout=3, verify=False)
                            except: pass

                        # Check CPU Threshold
                        thresh = rule.get("cpu_alert_threshold", 0)
                        if thresh > 0:
                            cpu = get_cpu_by_pid(svc, pid)
                            if cpu > thresh:
                                last_alert = rule.get("last_cpu_alert", 0)
                                if time.time() - last_alert > 1800:
                                    rule["last_cpu_alert"] = time.time()
                                    try:
                                        http_session.post(MASTER_ALERT_URL, json={{
                                            "node_id": NODE_ID, "service": svc, "type": "CPU_WARNING",
                                            "message": f"High Load Warning! {{svc}} is using {{cpu}}% CPU (Limit: {{thresh}}%).",
                                            "custom_message": rule.get("custom_message", ""),
                                            "channel": rule.get("alert_channel", "TELEGRAM")
                                        }}, timeout=3, verify=False)
                                    except: pass
        except: pass
        time.sleep(10)

threading.Thread(target=watchdog_engine, daemon=True).start()

class ActionHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            content_len = int(self.headers.get('Content-Length', 0))
            if content_len > 0:
                post_body = self.rfile.read(content_len)
                payload = json.loads(post_body)
                action = payload.get("action")

                if action == "set_rule":
                    svc = payload.get("service")
                    if svc not in WATCHLIST: WATCHLIST.append(svc)

                    WATCHDOG_RULES[svc] = {{
                        "auto_start": payload.get("auto_start", True),
                        "max_retries": payload.get("max_retries", 3),
                        "retries": payload.get("max_retries", 3),
                        "cpu_alert_threshold": payload.get("cpu_alert_threshold", 0),
                        "maintenance_until": payload.get("maintenance_until", 0),
                        "alert_channel": payload.get("alert_channel", "TELEGRAM"),
                        "custom_message": payload.get("custom_message", ""),
                        "is_recovering": False,
                        "last_cpu_alert": 0
                    }}
                elif action == "maintenance":
                    svc = payload.get("service")
                    hrs = payload.get("hours", 0)
                    if svc in WATCHDOG_RULES:
                        WATCHDOG_RULES[svc]["maintenance_until"] = time.time() + (hrs * 3600)
        except: pass
        self.send_response(200)
        self.end_headers()
    def log_message(self, format, *args): pass

threading.Thread(target=lambda: HTTPServer(('0.0.0.0', 5000), ActionHandler).serve_forever(), daemon=True).start()

while True:
    try:
        ram = psutil.virtual_memory()
        up_sec = int(time.time() - STATIC_BOOT_TIME)
        uptime_str = f"{{up_sec // 86400}}d {{(up_sec % 86400) // 3600}}h {{(up_sec % 3600) // 60}}m"

        data = {{
            "node_id": NODE_ID, "os_type": "Linux", "hostname": socket.gethostname(),
            "cpu_usage": psutil.cpu_percent(interval=None), "ram_usage": ram.percent,
            "disk_usage": psutil.disk_usage('/').percent,
            "uptime": uptime_str
        }}

        res = http_session.post("{master_heartbeat}", json=data, timeout=5, verify=False)
        if res.status_code == 200:
            resp = res.json()
            if resp.get("status") == "terminate":
                os.system("sudo rm -f /etc/systemd/system/server-doctor-agent.service /opt/server-doctor/agent.py && sudo systemctl daemon-reload && sudo systemctl disable server-doctor-agent --now")
                os._exit(0)

            for cmd in resp.get("commands", []):
                action = cmd.get("action")
                payload = cmd.get("payload", {{}})
                cmd_id = cmd.get("cmd_id")
                result_out = ""

                if action == "reboot":
                    subprocess.Popen("sleep 3 && sudo reboot", shell=True)
                    result_out = "Linux Server Rebooting..."
                elif action == "poweroff":
                    subprocess.Popen("sleep 3 && sudo poweroff", shell=True)
                    result_out = "Linux Server Powering Off..."
                elif action == "scan_services":
                    svcs = list(set(WATCHLIST + list(WATCHDOG_RULES.keys())))
                    info = get_systemctl_info(svcs)
                    found = []
                    for s in svcs:
                        d = info.get(s, {{}})
                        if d.get("LoadState") not in ("not-found", "masked"):
                            pid = int(d.get("MainPID", "0"))
                            rule = WATCHDOG_RULES.get(s, {{}})

                            found.append({{
                                "name": s, "status": d.get("ActiveState"), "cpu": get_cpu_by_pid(s, pid),
                                "auto_start": rule.get("auto_start", False),
                                "max_retries": rule.get("max_retries", -1),
                                "retries": rule.get("retries", 0),
                                "cpu_alert_threshold": rule.get("cpu_alert_threshold", 0),
                                "in_maintenance": rule.get("maintenance_until", 0) > time.time(),
                                "alert_channel": rule.get("alert_channel", "TELEGRAM"),
                                "custom_message": rule.get("custom_message", "")
                            }})
                    result_out = json.dumps(found)
                elif action == "service_action":
                    c = payload.get("command", "")
                    s = payload.get("service", "")
                    if c in ["start", "stop", "restart"]: subprocess.run(["sudo", "systemctl", c, s])
                    result_out = f"Service {{c}} triggered for {{s}}."
                elif action == "fetch_logs":
                    s = payload.get("service", "")
                    c = subprocess.run(f"sudo journalctl -u {{s}} -n 50 --no-pager -q", shell=True, capture_output=True, text=True, timeout=5)
                    result_out = c.stdout if c.stdout else "No logs found."

                if cmd_id:
                    http_session.post("{master_result_api}", json={{"cmd_id": cmd_id, "result": result_out}}, timeout=10, verify=False)
    except: pass
    time.sleep(4)
PY_EOF

echo "🚀 [6/6] Registering Systemd Service..."
sudo cat << 'SVC_EOF' > /etc/systemd/system/server-doctor-agent.service
[Unit]
Description=Server Doctor Agent
After=network.target
[Service]
ExecStart=/opt/server-doctor/venv/bin/python3 /opt/server-doctor/agent.py
Restart=always
User=root
CPUQuota=15%
MemoryMax=250M
MemorySwapMax=0
[Install]
WantedBy=multi-user.target
SVC_EOF

sudo systemctl daemon-reload; sudo systemctl enable server-doctor-agent; sudo systemctl restart server-doctor-agent
echo "✅ Linux Enterprise Agent Connected."
"""

# =====================================================================
# 2. WINDOWS INSTALLER (Smart Enterprise Agent)
# =====================================================================
@router.get("/install.ps1", response_class=PlainTextResponse)
async def windows_installer(request: Request, token: str = "DEFAULT_SECURE_TOKEN"):
    master_url_base = _get_master_url(request)
    master_heartbeat = f"{master_url_base}/api/v1/agent/heartbeat"
    master_result_api = f"{master_url_base}/api/v1/agent/command_result"
    master_alert_api = f"{master_url_base}/api/v1/watchdog/alert"

    return f"""<# Server Doctor V3.5 Enterprise Windows Agent Installer #>
$ErrorActionPreference = "SilentlyContinue"

# 🟢 LEGACY OS SUPPORT: Force TLS 1.2 for older Windows Servers (2012 R2, 2016)
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$MASTER_URL = "{master_url_base}"
$NODE_ID = "NODE-WIN-" + $env:COMPUTERNAME

$InstallDir = "C:\\ServerDoctor"
if (!(Test-Path $InstallDir)) {{ New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null }}

$ScriptPath = "$InstallDir\\agent.ps1"
$AgentLogic = @"
`$ErrorActionPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

`$MASTER_HB = '{master_heartbeat}'
`$MASTER_RES = '{master_result_api}'
`$MASTER_ALERT = '{master_alert_api}'
`$NODE_ID = '$NODE_ID'
`$WATCHLIST = @('Spooler', 'W3SVC', 'MSSQLSERVER', 'TermService')
`$WATCHDOG_RULES = @{{}}

# 🟢 HARDWARE CACHING: Prevent WMI CPU spikes by calculating static data only once
`$CompSys = Get-WmiObject Win32_OperatingSystem
`$TotalRam = `$CompSys.TotalVisibleMemorySize
`$Disk = Get-WmiObject Win32_LogicalDisk -Filter "DeviceID='C:'"
`$TotalDiskSize = `$Disk.Size

while (`$true) {{
    try {{
        foreach (`$svc in `$WATCHDOG_RULES.Keys) {{
            `$rule = `$WATCHDOG_RULES[`$svc]
            `$service = Get-Service -Name `$svc -ErrorAction SilentlyContinue
            if (`$service) {{
                if (`$service.Status -ne 'Running') {{
                    if (`$rule.auto_start -and `$rule.retries -gt 0 -and (-not `$rule.in_maintenance)) {{
                        `$crashLogs = Get-EventLog -LogName System -Newest 10 -Message "*`$svc*" -ErrorAction SilentlyContinue | Select-Object TimeGenerated, Message | Out-String
                        Start-Service -Name `$svc -ErrorAction SilentlyContinue
                        `$rule.retries -= 1
                        `$rule.is_recovering = `$true

                        `$alertPayload = @{{
                            node_id = `$NODE_ID; service = `$svc; type = "CRASH_RESTART";
                            message = "Service `$svc crashed. Auto-restarting. Retries left: $(`$rule.retries)";
                            deep_logs = `$crashLogs; custom_message = `$rule.custom_message; channel = `$rule.alert_channel
                        }} | ConvertTo-Json -Compress
                        Invoke-RestMethod -Uri `$MASTER_ALERT -Method Post -Body `$alertPayload -ContentType "application/json" -TimeoutSec 3
                    }}
                }} elseif (`$service.Status -eq 'Running') {{
                    if (`$rule.is_recovering) {{
                        `$rule.is_recovering = `$false
                        `$alertPayload = @{{
                            node_id = `$NODE_ID; service = `$svc; type = "RECOVERY_SUCCESS";
                            message = "Service `$svc has successfully recovered and is now running stably.";
                            custom_message = `$rule.custom_message; channel = `$rule.alert_channel
                        }} | ConvertTo-Json -Compress
                        Invoke-RestMethod -Uri `$MASTER_ALERT -Method Post -Body `$alertPayload -ContentType "application/json" -TimeoutSec 3
                    }}
                }}
            }}
        }}

        `$CpuLoad = (Get-WmiObject Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
        
        # Using cached hardware stats for zero-load operation
        `$CompSysLive = Get-WmiObject Win32_OperatingSystem
        `$RamUsage = [math]::Round(((`$TotalRam - `$CompSysLive.FreePhysicalMemory) / `$TotalRam) * 100, 1)
        
        `$DiskLive = Get-WmiObject Win32_LogicalDisk -Filter "DeviceID='C:'"
        `$DiskUsage = [math]::Round(((`$TotalDiskSize - `$DiskLive.FreeSpace) / `$TotalDiskSize) * 100, 1)

        `$BootTime = (Get-WmiObject Win32_OperatingSystem).LastBootUpTime
        `$UptimeDate = [Management.ManagementDateTimeConverter]::ToDateTime(`$BootTime)
        `$TimeSpan = (Get-Date) - `$UptimeDate
        `$UptimeStr = "$(`$TimeSpan.Days)d $(`$TimeSpan.Hours)h $(`$TimeSpan.Minutes)m"

        `$Payload = @{{
            node_id = `$NODE_ID; os_type = "Windows"; hostname = `$env:COMPUTERNAME;
            cpu_usage = `$CpuLoad; ram_usage = `$RamUsage; disk_usage = `$DiskUsage;
            uptime = `$UptimeStr
        }} | ConvertTo-Json -Compress

        `$Response = Invoke-RestMethod -Uri `$MASTER_HB -Method Post -Body `$Payload -ContentType "application/json" -TimeoutSec 5

        if (`$Response.status -eq 'terminate') {{
            Unregister-ScheduledTask -TaskName "ServerDoctorAgent" -Confirm:`$false
            Remove-Item -Path "`$InstallDir" -Recurse -Force
            exit
        }}

        if (`$Response.commands) {{
            foreach (`$cmd in `$Response.commands) {{
                `$action = `$cmd.action
                `$cmd_id = `$cmd.cmd_id
                `$result_out = ""

                if (`$action -eq "reboot") {{
                    `$result_out = "Windows Server Rebooting..."
                    Restart-Computer -Force
                }} elseif (`$action -eq "poweroff") {{
                    `$result_out = "Windows Server Shutting Down..."
                    Stop-Computer -Force
                }} elseif (`$action -eq "set_rule") {{
                    `$svc = `$cmd.payload.service
                    `$ch = if (`$cmd.payload.alert_channel) {{ `$cmd.payload.alert_channel }} else {{ "TELEGRAM" }}
                    `$msg = if (`$cmd.payload.custom_message) {{ `$cmd.payload.custom_message }} else {{ "" }}

                    `$WATCHDOG_RULES[`$svc] = @{{
                        auto_start = `$cmd.payload.auto_start
                        max_retries = `$cmd.payload.max_retries
                        retries = `$cmd.payload.max_retries
                        cpu_alert_threshold = `$cmd.payload.cpu_alert_threshold
                        in_maintenance = `$false
                        alert_channel = `$ch
                        custom_message = `$msg
                        is_recovering = `$false
                    }}
                    `$result_out = "Rule applied for `$svc"
                }} elseif (`$action -eq "scan_services") {{
                    `$Found = @()
                    foreach (`$svc in `$WATCHLIST) {{
                        `$service = Get-Service -Name `$svc -ErrorAction SilentlyContinue
                        if (`$service) {{
                            `$status = if (`$service.Status -eq 'Running') {{ 'active' }} else {{ 'inactive' }}
                            `$rule = `$WATCHDOG_RULES[`$svc]
                            if (-not `$rule) {{ `$rule = @{{ auto_start = `$false; max_retries = -1; retries = 0; cpu_alert_threshold = 0; alert_channel = "TELEGRAM"; custom_message = "" }} }}

                            `$Found += @{{
                                name = `$svc; status = `$status; cpu = 0;
                                auto_start = `$rule.auto_start; max_retries = `$rule.max_retries;
                                retries = `$rule.retries; cpu_alert_threshold = `$rule.cpu_alert_threshold;
                                in_maintenance = `$rule.in_maintenance;
                                alert_channel = `$rule.alert_channel; custom_message = `$rule.custom_message
                            }}
                        }}
                    }}
                    `$result_out = `$Found | ConvertTo-Json -Compress
                }} elseif (`$action -eq "service_action") {{
                    `$c = `$cmd.payload.command
                    `$s = `$cmd.payload.service
                    if (`$c -eq "start") {{ Start-Service -Name `$s }}
                    if (`$c -eq "stop") {{ Stop-Service -Name `$s }}
                    if (`$c -eq "restart") {{ Restart-Service -Name `$s }}
                    `$result_out = "Windows Executed `$c on `$s"
                }} elseif (`$action -eq "fetch_logs") {{
                    `$s = `$cmd.payload.service
                    `$logs = Get-EventLog -LogName System -Newest 50 -Message "*`$s*" -ErrorAction SilentlyContinue | Select-Object TimeGenerated, Message | Out-String
                    `$result_out = if (`$logs.Trim() -ne "") {{ `$logs }} else {{ "No Windows logs found for `$s" }}
                }}

                if (`$cmd_id) {{
                    Invoke-RestMethod -Uri `$MASTER_RES -Method Post -Body (@{{cmd_id=`$cmd_id; result=`$result_out}} | ConvertTo-Json -Compress) -ContentType "application/json" -TimeoutSec 10
                }}
            }}
        }}
    }} catch {{ }}
    Start-Sleep -Seconds 4
}}
"@

Set-Content -Path $ScriptPath -Value $AgentLogic -Force
$TaskName = "ServerDoctorAgent"
$Action = New-ScheduledTaskAction -Execute "PowerShell.exe" -Argument "-WindowStyle Hidden -ExecutionPolicy Bypass -File `"$ScriptPath`""
$Trigger = New-ScheduledTaskTrigger -AtStartup
$Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest

Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName
Write-Host "✅ Windows Enterprise Agent Connected." -ForegroundColor Green
"""
