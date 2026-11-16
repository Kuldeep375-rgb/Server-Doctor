#!/bin/bash
set -e
MASTER_URL="{{MASTER_URL_BASE}}"
SECURE_TOKEN="{{SECURE_TOKEN}}"

echo -e "\n🚀 [1/6] Initiating Server Doctor V1.0 Enterprise Linux Deployment..."

sudo systemctl stop server-doctor-agent > /dev/null 2>&1 || true
sudo pkill -f "/opt/server-doctor/agent.py" > /dev/null 2>&1 || true

if [ -f /etc/os-release ]; then . /etc/os-release; OS=$ID; else exit 1; fi

echo "🔄 [2/6] Detecting Package Manager for $OS..."
if command -v apt-get >/dev/null; then
    sudo apt-get update -y -q > /dev/null || true
    sudo apt-get install -y -q python3-pip python3-venv > /dev/null || true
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

# Pre-flight connectivity check to Master before modifying system
if command -v curl >/dev/null 2>&1; then
    if ! curl -ksSf --max-time 8 "${MASTER_URL}/api/health" > /dev/null 2>&1; then
        echo "❌ FAIL: Cannot reach Server Doctor Master at ${MASTER_URL}/api/health"
        exit 1
    fi
fi

sudo mkdir -p /opt/server-doctor
cd /opt/server-doctor
if [ ! -d "venv" ]; then python3 -m venv --system-site-packages venv 2>/dev/null || python3 -m venv venv; fi
source venv/bin/activate
# Skip pip install if psutil is already present in venv (offline-safe guard)
if ! /opt/server-doctor/venv/bin/python3 -c "import psutil" > /dev/null 2>&1; then
    pip install psutil==5.9.8 --quiet 2>/dev/null || echo "ℹ️ Offline mode: using native /proc telemetry fallback."
fi

cat << 'PY_EOF' > /opt/server-doctor/agent.py
import time, socket, os, threading, json, subprocess, platform
try:
    import psutil
    _HAS_PSUTIL = True
except ImportError:
    psutil = None
    _HAS_PSUTIL = False
import urllib.request, urllib.error, ssl
from http.server import BaseHTTPRequestHandler, HTTPServer
# urllib: stdlib, no warnings to disable

NODE_ID = "NODE-LINUX-" + socket.gethostname()
AGENT_TOKEN = "{{SECURE_TOKEN}}"
INSTALL_ID = "{{INSTALL_ID}}"
ENROLL_CODE = "{{ENROLL_CODE}}"
CONFIG_PATH = "/etc/server-doctor/config.json"
AGENT_SECRET = ""

def _log_error(msg):
    """Log agent errors to file. Replaces silent except:pass (P0 fix)."""
    try:
        _lp = "/opt/server-doctor/agent.log"
        if os.path.exists(_lp) and os.path.getsize(_lp) > 5242880: os.remove(_lp)
        with open(_lp, "a") as _lf:
            _lf.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] ERROR: {msg}\n")
    except: pass

def _http_post(url, payload, timeout=10):
    """stdlib replacement for requests.post(json=...). Returns (status_code, json_dict)."""
    try:
        _body = json.dumps(payload).encode()
        _req = urllib.request.Request(url, data=_body, headers={"Content-Type": "application/json"}, method="POST")
        _ctx = ssl._create_unverified_context() if not VERIFY_TLS else None
        with urllib.request.urlopen(_req, timeout=timeout, context=_ctx) as _r:
            _code = _r.status
            try: _data = json.loads(_r.read().decode())
            except: _data = {}
            return _code, _data
    except urllib.error.HTTPError as _e:
        try: _d = json.loads(_e.read().decode())
        except: _d = {}
        return _e.code, _d
    except Exception as _e:
        _log_error(f"http post failed: {_e}")
        return None, {}

def load_agent_identity():
    global NODE_ID, AGENT_SECRET
    try:
        if os.path.exists(CONFIG_PATH):
            with open(CONFIG_PATH, "r") as _f:
                _cfg = json.load(_f)
                if _cfg.get("node_id") and _cfg.get("secret"):
                    NODE_ID = _cfg["node_id"]
                    AGENT_SECRET = _cfg["secret"]
                    return
    except Exception as _e:
        _log_error(f"identity config read failed: {_e}")
    if ENROLL_CODE and ENROLL_CODE != "{{ENROLL_CODE}}":
        try:
            _code, _d = _http_post(
                "{{MASTER_URL_BASE}}/api/v1/enroll",
                {"code": ENROLL_CODE, "hostname": socket.gethostname(), "os_type": "Linux"},
                timeout=15)
            if _code == 200 and _d.get("status") == "success":
                NODE_ID = _d["node_id"]
                AGENT_SECRET = _d["secret"]
                try:
                    os.makedirs("/etc/server-doctor", exist_ok=True)
                    with open(CONFIG_PATH, "w") as _f:
                        json.dump({"node_id": NODE_ID, "secret": AGENT_SECRET}, _f)
                    os.chmod(CONFIG_PATH, 0o600)
                except Exception as _e:
                    _log_error(f"identity config write failed: {_e}")
                return
        except Exception as _e:
            _log_error(f"enrollment failed: {_e}")

# Singleton: prevent duplicate agent instances (Prometheus/Zabbix pattern)
import fcntl as _fcntlsingle, sys as _syssingle
try:
    _pidf = open("/tmp/server-doctor-agent.pid", "w")
    _fcntlsingle.flock(_pidf, _fcntlsingle.LOCK_EX | _fcntlsingle.LOCK_NB)
    _pidf.write(str(os.getpid())); _pidf.flush()
except Exception:
    _syssingle.exit(0)
# TLS certificate verification. Secure by default; ignored for HTTP URLs.
# Set to False only for self-signed certificates (not recommended).
# Defined BEFORE load_agent_identity() — enrollment uses it (Bug 2 fix).
VERIFY_TLS = True
load_agent_identity()
AGENT_VERSION = "{{AGENT_VERSION}}"
MASTER_ALERT_URL = "{{MASTER_ALERT_API}}"
MASTER_HEARTBEAT_URL = "{{MASTER_HEARTBEAT}}"
MASTER_RESULT_URL = "{{MASTER_RESULT_API}}"

WATCHDOG_RULES = {}
WATCHLIST = ["ssh", "mysql", "nginx", "apache2", "php-fpm", "docker", "redis", "postgresql"]
_PROC_CACHE = {}
def _get_boot_time():
    if _HAS_PSUTIL:
        return psutil.boot_time()
    try:
        with open("/proc/uptime") as _uf:
            return time.time() - float(_uf.read().split()[0])
    except Exception:
        return time.time()
STATIC_BOOT_TIME = _get_boot_time()
_LAST_CRIT_PUSH = 0
_FAST_POLL_UNTIL = 0

def get_os_version():
    try:
        with open("/etc/os-release") as _f:
            for _line in _f:
                if _line.startswith("PRETTY_NAME="): return _line.split("=", 1)[1].strip().strip('"')
    except: pass
    try: return platform.platform()
    except: pass
    return "unknown"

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
    if not svcs: return {}
    cmd = ["systemctl", "show", "-p", "Id,Description,LoadState,ActiveState,UnitFileState,MainPID"] + [f"{s}.service" for s in svcs]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout
        res = {}; curr = {}
        for line in out.splitlines():
            line = line.strip()
            if not line:
                if curr.get("Id"): res[curr["Id"].replace(".service", "")] = curr
                curr = {}
            elif "=" in line:
                k, v = line.split("=", 1)
                curr[k] = v
        if curr.get("Id"): res[curr["Id"].replace(".service", "")] = curr
        return res
    except: return {}

def watchdog_engine():
    while True:
        try:
            active_rules = {s: r for s, r in WATCHDOG_RULES.items() if r.get("maintenance_until", 0) < time.time()}
            if active_rules:
                info = get_systemctl_info(list(active_rules.keys()))
                for svc, rule in active_rules.items():
                    data = info.get(svc, {})
                    if data.get("LoadState") in ("not-found", "masked"): continue

                    state = data.get("ActiveState", "unknown")
                    pid = int(data.get("MainPID", "0"))

                    if state != "active" and rule.get("auto_start") and rule.get("retries", 0) == 0 and not rule.get("halted_sent"):
                        rule["halted_sent"] = True
                        try:
                            _df = f"/etc/systemd/system/{svc}.service.d/sd-watchdog.conf"
                            if os.path.exists(_df):
                                os.remove(_df)
                                subprocess.run(["sudo", "systemctl", "daemon-reload"], timeout=5, capture_output=True)
                        except Exception: pass
                        try:
                            _http_post(MASTER_ALERT_URL, {
                                "node_id": NODE_ID, "agent_token": AGENT_TOKEN, "service": svc, "type": "WATCHDOG_HALTED",
                                "message": f"Service {svc} failed after max retries. Auto-heal halted to prevent crash loop.",
                                "deep_logs": "Max retries exhausted.", "custom_message": rule.get("custom_message", ""), "channel": rule.get("alert_channel", "TELEGRAM")
                            }, timeout=3)
                        except Exception: pass
                    elif state != "active" and rule.get("auto_start") and rule.get("retries", 0) > 0:
                        try: crash_logs = subprocess.run(f"sudo journalctl -u {svc} -n 10 --no-pager -q", shell=True, capture_output=True, text=True, timeout=2).stdout
                        except: crash_logs = "Logs unavailable."

                        subprocess.run(["sudo", "systemctl", "restart", svc], timeout=10)
                        rule["retries"] -= 1
                        rule["is_recovering"] = True

                        try:
                            _http_post(MASTER_ALERT_URL, {
                                "node_id": NODE_ID, "agent_token": AGENT_TOKEN, "service": svc, "type": "CRASH_RESTART",
                                "message": f"Service {svc} crashed. Auto-restarting. Retries left: {rule['retries']}",
                                "deep_logs": crash_logs, "custom_message": rule.get("custom_message", ""), "channel": rule.get("alert_channel", "TELEGRAM")
                            }, timeout=3)
                        except: pass

                    elif state == "active":
                        if rule.get("is_recovering", False):
                            rule["is_recovering"] = False
                            try:
                                _http_post(MASTER_ALERT_URL, {
                                    "node_id": NODE_ID, "agent_token": AGENT_TOKEN, "service": svc, "type": "RECOVERY_SUCCESS",
                                    "message": f"Service {svc} has successfully recovered and is now running stably.",
                                    "custom_message": rule.get("custom_message", ""), "channel": rule.get("alert_channel", "TELEGRAM")
                                }, timeout=3)
                            except: pass

                        thresh = rule.get("cpu_alert_threshold", 0)
                        if thresh > 0:
                            cpu = get_cpu_by_pid(svc, pid)
                            if cpu > thresh:
                                last_alert = rule.get("last_cpu_alert", 0)
                                if time.time() - last_alert > 1800:
                                    rule["last_cpu_alert"] = time.time()
                                    try:
                                        _http_post(MASTER_ALERT_URL, {
                                            "node_id": NODE_ID, "agent_token": AGENT_TOKEN, "service": svc, "type": "CPU_WARNING",
                                            "message": f"High Load Warning! {svc} is using {cpu}% CPU (Limit: {thresh}%).",
                                            "custom_message": rule.get("custom_message", ""), "channel": rule.get("alert_channel", "TELEGRAM")
                                        }, timeout=3)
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
                # 🔐 AUTH: Backend must prove it knows a valid fleet token.
                # Agent accepts only if its own AGENT_TOKEN is in backend's valid list.
                # Rotation-safe: backend sends current + grace-period old tokens.
                _backend_tokens = payload.get("agent_tokens", [])
                if AGENT_TOKEN not in _backend_tokens:
                    self.send_response(403)
                    self.end_headers()
                    return
                action = payload.get("action")

                if action == "set_rule":
                    svc = payload.get("service")
                    if svc not in WATCHLIST: WATCHLIST.append(svc)
                    WATCHDOG_RULES[svc] = {
                        "auto_start": payload.get("auto_start", True), "max_retries": payload.get("max_retries", 3),
                        "retries": payload.get("max_retries", 3), "cpu_alert_threshold": payload.get("cpu_alert_threshold", 0),
                        "maintenance_until": payload.get("maintenance_until", 0), "alert_channel": payload.get("alert_channel", "TELEGRAM"),
                        "custom_message": payload.get("custom_message", ""), "is_recovering": False, "last_cpu_alert": 0
                    }
                elif action == "maintenance":
                    svc = payload.get("service")
                    hrs = payload.get("hours", 0)
                    if svc in WATCHDOG_RULES: WATCHDOG_RULES[svc]["maintenance_until"] = time.time() + (hrs * 3600)
        except: pass
        self.send_response(200)
        self.end_headers()
    def log_message(self, format, *args): pass

threading.Thread(target=lambda: HTTPServer(('0.0.0.0', 5000), ActionHandler).serve_forever(), daemon=True).start()

def _self_destruct():
    import subprocess
    try: subprocess.run(["systemctl", "set-property", "server-doctor-agent", "Restart=no"], timeout=10, capture_output=True)
    except: pass
    _killer = "systemctl disable server-doctor-agent 2>/dev/null; rm -f /etc/systemd/system/server-doctor-agent.service; systemctl daemon-reload 2>/dev/null; rm -rf /opt/server-doctor"
    try: subprocess.run(["systemd-run", "--unit=server-doctor-uninstall", "--service-type=oneshot", "--quiet", "/bin/bash", "-c", _killer], timeout=15, capture_output=True)
    except:
        try: os.system(_killer)
        except: pass
    os._exit(0)

while True:
    try:
        if _HAS_PSUTIL:
            _cpu_pct = psutil.cpu_percent(interval=None)
            _ram_pct = psutil.virtual_memory().percent
            _dsk_pct = psutil.disk_usage('/').percent
        else:
            _cpu_pct, _ram_pct, _dsk_pct = 0.0, 0.0, 0.0
            try:
                _la = os.getloadavg()[0]
                _nc = os.cpu_count() or 1
                _cpu_pct = round(min(100.0, (_la / _nc) * 100.0), 1)
            except Exception: pass
            try:
                _mi = {}
                with open("/proc/meminfo") as _mf:
                    for _ml in _mf:
                        _p = _ml.split(":")
                        if len(_p) == 2: _mi[_p[0].strip()] = int(_p[1].strip().split()[0])
                _mt = _mi.get("MemTotal", 1)
                _ma = _mi.get("MemAvailable", _mi.get("MemFree", 0))
                _ram_pct = round(((_mt - _ma) / _mt) * 100.0, 1)
            except Exception: pass
            try:
                _sv = os.statvfs("/")
                _dt = _sv.f_blocks * _sv.f_frsize
                _df = _sv.f_bavail * _sv.f_frsize
                if _dt > 0: _dsk_pct = round(((_dt - _df) / _dt) * 100.0, 1)
            except Exception: pass
        up_sec = int(time.time() - STATIC_BOOT_TIME)
        uptime_str = f"{up_sec // 86400}d {(up_sec % 86400) // 3600}h {(up_sec % 3600) // 60}m"

        data = {
            "node_id": NODE_ID, "os_type": "Linux", "hostname": socket.gethostname(), "os_version": get_os_version(),
            "cpu_usage": _cpu_pct, "ram_usage": _ram_pct, "disk_usage": _dsk_pct,
            "uptime": uptime_str, "agent_token": AGENT_TOKEN, "agent_version": AGENT_VERSION, "install_id": INSTALL_ID, "agent_secret": AGENT_SECRET
        }

        _hcode, resp = _http_post(MASTER_HEARTBEAT_URL, data, timeout=5)
        if _hcode == 200:
            if resp.get("status") == "terminate": _self_destruct()
            if resp.get("commands"):
                _FAST_POLL_UNTIL = time.time() + 45
            for cmd in resp.get("commands", []):
                action, payload, cmd_id = cmd.get("action"), cmd.get("payload", {}), cmd.get("cmd_id")
                result_out = ""
                if action == "reboot":
                    subprocess.Popen("sleep 3 && sudo reboot", shell=True)
                    result_out = "Linux Server Rebooting..."
                elif action == "poweroff":
                    subprocess.Popen("sleep 3 && sudo poweroff", shell=True)
                    result_out = "Linux Server Powering Off..."
                elif action == "uninstall":
                    try: _http_post(MASTER_RESULT_URL, {"cmd_id": cmd_id, "node_id": NODE_ID, "result": "Agent self-uninstall initiated.", "agent_token": AGENT_TOKEN, "agent_secret": AGENT_SECRET}, timeout=10)
                    except: pass
                    _self_destruct()
                elif action == "scan_services":
                    # Zero-load on-demand discovery: get active/failed/running service units in 1 call
                    dyn_svcs = set(WATCHLIST) | set(WATCHDOG_RULES.keys())
                    try:
                        lu = subprocess.run(
                            ["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager"],
                            capture_output=True, text=True, timeout=6
                        ).stdout
                        _skip_prefixes = (
                            "systemd-", "user@", "user-runtime-dir@", "getty@", "serial-getty@",
                            "kmod-static", "plymouth-", "dracut-", "initrd-", "lvm2-", "multipathd",
                            "console-setup", "keyboard-setup", "setvtrgb", "apparmor", "udev"
                        )
                        for _ln in lu.splitlines():
                            _parts = _ln.split()
                            if not _parts:
                                continue
                            _u = _parts[0]
                            if _u.endswith(".service"):
                                _sn = _u[:-8]
                                if _sn and not _sn.startswith(_skip_prefixes) and "@" not in _sn:
                                    dyn_svcs.add(_sn)
                    except Exception:
                        pass
                    svcs = sorted(list(dyn_svcs))
                    info = get_systemctl_info(svcs)
                    found = []
                    for s in svcs:
                        d = info.get(s, {})
                        if d.get("LoadState") not in ("not-found", "masked", None, ""):
                            pid = int(d.get("MainPID", "0") or 0)
                            rule = WATCHDOG_RULES.get(s, {})
                            found.append({
                                "name": s, "display_name": d.get("Description") or s, "start_type": (d.get("UnitFileState") or "auto").lower(), "status": d.get("ActiveState", "unknown"), "cpu": get_cpu_by_pid(s, pid),
                                "auto_start": rule.get("auto_start", False), "max_retries": rule.get("max_retries", -1),
                                "retries": rule.get("retries", 0), "cpu_alert_threshold": rule.get("cpu_alert_threshold", 0),
                                "in_maintenance": rule.get("maintenance_until", 0) > time.time(),
                                "alert_channel": rule.get("alert_channel", "TELEGRAM"), "custom_message": rule.get("custom_message", "")
                            })
                    result_out = json.dumps(found)
                elif action == "upgrade_agent":
                    try:
                        _base_u = MASTER_RESULT_URL.split("/api/v1/")[0]
                        _u_url = f"{_base_u}/api/v1/installers/install.sh?token={AGENT_TOKEN}&upgrade=1"
                        _chk = subprocess.run(["curl", "-ksSL", "--max-time", "10", "-o", "/tmp/sd_ota_install.sh", _u_url], capture_output=True, text=True)
                        if _chk.returncode == 0 and os.path.exists("/tmp/sd_ota_install.sh") and os.path.getsize("/tmp/sd_ota_install.sh") > 500:
                            with open("/tmp/sd_ota_install.sh", "r") as _f:
                                _raw_sh = _f.read()
                            _m1 = "cat << 'PY_EOF' > /opt/server-doctor/agent.py\n"
                            _m2 = "\nPY_EOF"
                            if _m1 in _raw_sh and _m2 in _raw_sh:
                                _py_code = _raw_sh.split(_m1, 1)[1].split(_m2, 1)[0] + "\n"
                                _new_py = "/opt/server-doctor/agent.py.new"
                                with open(_new_py, "w") as _nf:
                                    _nf.write(_py_code)
                                _v_py = "/opt/server-doctor/venv/bin/python3"
                                _pyc = subprocess.run([_v_py, "-m", "py_compile", _new_py], capture_output=True, text=True)
                                if _pyc.returncode == 0:
                                    os.replace(_new_py, "/opt/server-doctor/agent.py")
                                    threading.Thread(target=lambda: (time.sleep(2), os._exit(0)), daemon=True).start()
                                    result_out = "OK: Atomic in-place Linux Agent upgrade completed (restarting via systemd)."
                                else:
                                    try: os.remove(_new_py)
                                    except Exception: pass
                                    result_out = f"FAILED: New agent syntax check failed (aborted safely): {_pyc.stderr[:120]}"
                            else:
                                result_out = "FAILED: Downloaded OTA payload missing PY_EOF markers (agent kept running)."
                        else:
                            result_out = "FAILED: Could not download installer from Master (agent kept running)."
                    except Exception as _ue:
                        result_out = f"FAILED: OTA upgrade error: {_ue}"
                elif action == "set_rule":
                    svc = payload.get("service")
                    if svc:
                        if svc not in WATCHLIST: WATCHLIST.append(svc)
                        _max_r = int(payload.get("max_retries", 3))
                        WATCHDOG_RULES[svc] = {
                            "auto_start": bool(payload.get("auto_start", True)),
                            "max_retries": _max_r,
                            "retries": _max_r,
                            "cpu_alert_threshold": payload.get("cpu_alert_threshold", 0),
                            "maintenance_until": payload.get("maintenance_until", 0),
                            "alert_channel": payload.get("alert_channel", "TELEGRAM"),
                            "custom_message": payload.get("custom_message", ""),
                            "is_recovering": False,
                            "halted_sent": False,
                            "last_cpu_alert": 0
                        }
                        result_out = f"Policy synced for {svc}"
                elif action == "maintenance":
                    svc = payload.get("service")
                    hrs = payload.get("hours", 0)
                    if svc:
                        if svc not in WATCHDOG_RULES:
                            WATCHDOG_RULES[svc] = {
                                "auto_start": False, "max_retries": 3, "retries": 3, "cpu_alert_threshold": 0,
                                "maintenance_until": 0, "alert_channel": "NONE", "custom_message": "",
                                "is_recovering": False, "halted_sent": False, "last_cpu_alert": 0
                            }
                        WATCHDOG_RULES[svc]["maintenance_until"] = (time.time() + (hrs * 3600)) if hrs > 0 else 0
                    result_out = f"Maintenance updated for {svc}"
                elif action == "service_action":
                    c = payload.get("command", "")
                    s = payload.get("service", "")
                    if s in ("server-doctor-agent", "server-doctor-agent.service", "systemd-journald", "systemd-udevd"):
                        result_out = f"DENIED: Protected service {s}."
                    elif c in ["start", "stop", "restart"]:
                        try:
                            # Gentle native systemctl call — exact same as admin running systemctl
                            proc = subprocess.run(["sudo", "systemctl", c, s], capture_output=True, text=True, timeout=25)
                            time.sleep(1)
                            actual = subprocess.run(["systemctl", "is-active", s], capture_output=True, text=True, timeout=5).stdout.strip()
                            want_active = c in ("start", "restart")
                            if want_active and actual == "active":
                                if s in WATCHDOG_RULES:
                                    WATCHDOG_RULES[s]["retries"] = WATCHDOG_RULES[s]["max_retries"]
                                    WATCHDOG_RULES[s]["halted_sent"] = False
                                result_out = f"OK: {s} is running."
                            elif (not want_active) and actual in ("inactive", "failed", "deactivating"):
                                result_out = f"OK: {s} is stopped."
                            else:
                                err_tail = (proc.stderr or proc.stdout or "").strip()
                                result_out = f"FAILED: {s} is '{actual}' after {c}. {err_tail[-300:]}"
                        except Exception as _se:
                            result_out = f"FAILED: {_se}"
                    else:
                        result_out = f"FAILED: Unknown command '{c}'"
                elif action == "fetch_logs":
                    s = payload.get("service", "")
                    c = subprocess.run(["sudo", "journalctl", "-u", s, "-n", "40", "--no-pager", "-q"], capture_output=True, text=True, timeout=6)
                    result_out = c.stdout if (c.stdout and c.stdout.strip()) else f"No recent service logs in systemd journal for {s}."
                if cmd_id:
                    _http_post(MASTER_RESULT_URL, {"cmd_id": cmd_id, "node_id": NODE_ID, "result": result_out, "agent_token": AGENT_TOKEN, "agent_secret": AGENT_SECRET}, timeout=10)
    except Exception as e:
        try:
            _lp = "/opt/server-doctor/agent.log"
            if os.path.exists(_lp) and os.path.getsize(_lp) > 5242880: os.remove(_lp)
            with open(_lp, "a") as logf: logf.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] ERROR: {str(e)}\n")
        except: pass
    time.sleep(3 if time.time() < _FAST_POLL_UNTIL else 15)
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
echo "⏳ Verifying installation with Master..."
VERIFY_OK=0
for i in $(seq 1 10); do
    sleep 3
    if curl -ksSf --max-time 5 "${MASTER_URL}/api/v1/installers/verify/{{INSTALL_ID}}" 2>/dev/null | grep -q '"verified":true\|"verified": true'; then
        VERIFY_OK=1
        break
    fi
done
if [ "$VERIFY_OK" -eq 1 ]; then
    echo "✅ VERIFIED: Linux Enterprise Agent installed and heartbeating (backend-confirmed)."
else
    echo "⚠️ WARNING: Service started, but backend verification timed out (30s). Check /opt/server-doctor/agent.log."
fi
