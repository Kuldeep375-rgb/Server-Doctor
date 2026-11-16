<# Server Doctor V1.0 Enterprise Windows Agent Installer #>
$ErrorActionPreference = 'Stop';
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12;

$InstallDir = "C:\ServerDoctor";
if (!(Test-Path $InstallDir)) { New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null };$ScriptPath = "C:\ServerDoctor\agent.ps1";

$AgentLogic = @'
$ErrorActionPreference = 'SilentlyContinue';
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12;

$MASTER_HB = '{{MASTER_HEARTBEAT}}';
$MASTER_RES = '{{MASTER_RESULT}}';$MASTER_ALERT = '{{MASTER_ALERT_URL}}';
$AGENT_TOKEN = '{{SECURE_TOKEN}}';$AGENT_VERSION = '{{AGENT_VERSION}}';$INSTALL_ID = '{{INSTALL_ID}}';
$ENROLL_CODE = '{{ENROLL_CODE}}';
$CONFIG_PATH = 'C:\ServerDoctor\config.json';
$AGENT_SECRET = '';
$NODE_ID = "NODE-WIN-" + $env:COMPUTERNAME;
$LogFile = 'C:\ServerDoctor\agent.log';

function Write-AgentLog($msg) {
    try {
        if ((Test-Path $LogFile) -and ((Get-Item $LogFile).Length -gt 5242880)) { Remove-Item $LogFile -Force -ErrorAction SilentlyContinue; }
        $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss';
        Add-Content -Path $LogFile -Value "[$ts] $msg" -ErrorAction SilentlyContinue;
    } catch {}
}

function Load-AgentIdentity {
    try {
        if (Test-Path $CONFIG_PATH) {
            $cfg = Get-Content $CONFIG_PATH -Raw | ConvertFrom-Json;
            if ($cfg.node_id -and $cfg.secret) {
                $script:NODE_ID = $cfg.node_id;
                $script:AGENT_SECRET = $cfg.secret;
                return;
            }
        }
    } catch { Write-AgentLog "IDENTITY CONFIG READ ERROR: $_"; }
    if ($ENROLL_CODE -and $ENROLL_CODE -ne '{{ENROLL_CODE}}') {
        try {
            $body = @{code=$ENROLL_CODE; hostname=$env:COMPUTERNAME; os_type='Windows'} | ConvertTo-Json -Compress;
            $resp = Invoke-RestMethod -Uri "{{MASTER_URL_BASE}}/api/v1/enroll" -Method Post -Body $body -ContentType "application/json" -TimeoutSec 15;
            if ($resp.status -eq 'success') {
                $script:NODE_ID = $resp.node_id;
                $script:AGENT_SECRET = $resp.secret;
                try {
                    $cfgDir = Split-Path $CONFIG_PATH;
                    if (-not (Test-Path $cfgDir)) { New-Item -ItemType Directory -Path $cfgDir -Force | Out-Null; }
                    @{node_id=$script:NODE_ID; secret=$script:AGENT_SECRET} | ConvertTo-Json -Compress | Set-Content $CONFIG_PATH -Force;
                    try {
                        $acl = Get-Acl $CONFIG_PATH;
                        $acl.SetAccessRuleProtection($true, $false);
                        foreach ($u in @("SYSTEM", "BUILTIN\Administrators")) {
                            $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($u, "FullControl", "Allow");
                            $acl.AddAccessRule($rule);
                        }
                        Set-Acl $CONFIG_PATH $acl;
                    } catch { Write-AgentLog "CONFIG ACL ERROR: $_"; }
                } catch { Write-AgentLog "IDENTITY CONFIG WRITE ERROR: $_"; }
                return;
            }
        } catch { Write-AgentLog "ENROLLMENT ERROR: $_"; }
    }
}
# Singleton via PID file with exclusive lock (cross-user safe, race-proof).
# Liveness: PID alive AND Name='powershell.exe' AND CommandLine contains 'agent.ps1'
# (prevents OS PID-reuse false positive). Exclusive file lock kills ms-race.
$PidFile = 'C:\ServerDoctor\agent.pid'
try {
    $fs = [System.IO.File]::Open($PidFile, [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
    try {
        $fs.Position = 0
        $sr = New-Object System.IO.StreamReader($fs)
        $oldPidRaw = $sr.ReadToEnd().Trim()
        $sr.Close()
        $isDuplicate = $false; $oldPid = 0
        if ([int]::TryParse($oldPidRaw, [ref]$oldPid) -and $oldPid -gt 0 -and $oldPid -ne $PID) {
            $oldProc = Get-CimInstance Win32_Process -Filter "ProcessId=$oldPid" -ErrorAction SilentlyContinue
            if ($oldProc -and $oldProc.Name -eq 'powershell.exe' -and $oldProc.CommandLine -like "*agent.ps1*") { $isDuplicate = $true }
        }
        if ($isDuplicate) {
            $fs.Close()
            Write-AgentLog "Duplicate agent instance detected (PID $oldPid running), exiting."
            exit 0
        }
        $fs.SetLength(0); $fs.Position = 0
        $sw = New-Object System.IO.StreamWriter($fs)
        $sw.Write("$PID"); $sw.Flush(); $sw.Close()
    } finally { if ($fs) { $fs.Close() } }
} catch [System.IO.IOException] {
    Write-AgentLog "Duplicate agent instance detected (PID file locked), exiting."
    exit 0
} catch {
    Write-AgentLog "PID SINGLETON CHECK FAILED: $_. Running anyway."
}
Load-AgentIdentity;

Write-AgentLog "Agent started smoothly.";

try {
    $CompSys = Get-CimInstance Win32_OperatingSystem -Property TotalVisibleMemorySize;
    $TotalRam =$CompSys.TotalVisibleMemorySize;
} catch { $TotalRam = 1 }

$WATCHDOG_RULES = @{};
$FastPollUntil = [DateTime]::MinValue;
$WatchlistStatePath = 'C:\ServerDoctor\watchlist_state.json';
$StrikeCounts = @{};

function Save-WatchlistState {
    try {
        $snap = @{};
        foreach ($svc in @($WATCHDOG_RULES.Keys)) {
            $r = $WATCHDOG_RULES[$svc];
            $snap[$svc] = @{ retries = [int]$r.retries; gave_up = [bool]$r.gave_up };
        }
        $snap | ConvertTo-Json -Depth 3 -Compress | Set-Content -Path $WatchlistStatePath -Force -ErrorAction SilentlyContinue;
    } catch {}
}

function Load-WatchlistState {
    try {
        if (Test-Path $WatchlistStatePath) {
            $ws = Get-Content $WatchlistStatePath -Raw | ConvertFrom-Json;
            foreach ($svc in @($ws.PSObject.Properties.Name)) {
                if ($WATCHDOG_RULES.ContainsKey($svc)) {
                    $WATCHDOG_RULES[$svc].retries = [int]$ws.$svc.retries;
                    $WATCHDOG_RULES[$svc].gave_up = [bool]$ws.$svc.gave_up;
                }
            }
        }
    } catch {}
}

while ($true) {
    if (-not (Test-Path 'C:\ServerDoctor\agent.ps1')) {
        Unregister-ScheduledTask -TaskName "ServerDoctorAgent" -Confirm:$false -ErrorAction SilentlyContinue;
        exit 0;
    }
    try {
        foreach ($svc in @($WATCHDOG_RULES.Keys)) {
            $rule = $WATCHDOG_RULES[$svc];
            if ($rule.maintenance_until -gt 0 -and (Get-Date).ToUniversalTime().Subtract([datetime]'1970-01-01').TotalSeconds -lt $rule.maintenance_until) {
                continue;
            }
            if ($rule.in_maintenance) { continue };
            $service = Get-Service -Name $svc -ErrorAction SilentlyContinue;
            if ($service) {
                if ($service.Status -ne 'Running') {
                    if ($rule.auto_start -and $rule.retries -gt 0) {
                        Start-Service -Name $svc -ErrorAction SilentlyContinue;
                        $rule.retries -= 1;
                        $rule.is_recovering = $true;
                        $crashLogs = "Watchdog auto-start triggered for $svc (retries left: $($rule.retries))";
                        $alertPayload = @{
                            node_id = $NODE_ID; agent_token = $AGENT_TOKEN; service = $svc; type = "CRASH_RESTART";
                            message = "Service $svc stopped/crashed. Auto-restarting. Retries left: $($rule.retries)";
                            deep_logs = $crashLogs; custom_message = $rule.custom_message; channel = $rule.alert_channel
                        } | ConvertTo-Json -Compress;
                        Invoke-RestMethod -Uri $MASTER_ALERT -Method Post -Body $alertPayload -ContentType "application/json" -TimeoutSec 3;
                    } elseif ($rule.auto_start -and $rule.retries -le 0 -and (-not $rule.halted_sent)) {
                        $rule.halted_sent = $true;
                        $alertPayload = @{
                            node_id = $NODE_ID; agent_token = $AGENT_TOKEN; service = $svc; type = "WATCHDOG_HALTED";
                            message = "Service $svc failed after max retries. Auto-heal halted to prevent crash loop.";
                            deep_logs = "Max retries exhausted."; custom_message = $rule.custom_message; channel = $rule.alert_channel
                        } | ConvertTo-Json -Compress;
                        Invoke-RestMethod -Uri $MASTER_ALERT -Method Post -Body $alertPayload -ContentType "application/json" -TimeoutSec 3;
                    }
                } elseif ($service.Status -eq 'Running') {
                    if ($rule.is_recovering) {
                        $rule.is_recovering = $false;
                        $rule.retries = $rule.max_retries;
                        $rule.halted_sent = $false;
                        $alertPayload = @{
                            node_id = $NODE_ID; agent_token = $AGENT_TOKEN; service = $svc; type = "RECOVERY_SUCCESS";
                            message = "Service $svc has successfully recovered and is now running stably.";
                            custom_message = $rule.custom_message; channel = $rule.alert_channel
                        } | ConvertTo-Json -Compress;
                        Invoke-RestMethod -Uri $MASTER_ALERT -Method Post -Body $alertPayload -ContentType "application/json" -TimeoutSec 3;
                    }
                }
            }
        }
    } catch { Write-AgentLog "WATCHDOG ERROR: $_"; }

    $CpuLoad = 0; $RamUsage = 0; $DiskUsage = 0; $UptimeStr = "0d 0h 0m";

    try {
        $CpuLoad = (Get-CimInstance Win32_Processor -Property LoadPercentage | Measure-Object -Property LoadPercentage -Average).Average;
        if ($null -eq $CpuLoad) {$CpuLoad = 0 };
    } catch { Write-AgentLog "CPU SENSOR ERROR: $_"; }

    try {
        $CompSysLive = Get-CimInstance Win32_OperatingSystem -Property FreePhysicalMemory;
        $RamUsage = [math]::Round((($TotalRam - $CompSysLive.FreePhysicalMemory) /$TotalRam) * 100, 1);
    } catch { Write-AgentLog "RAM SENSOR ERROR: $_" }

    try {
        foreach ($d in ([System.IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady })) {
            if ($d.TotalSize -gt 0) {
                $u = [math]::Round((($d.TotalSize - $d.TotalFreeSpace) /$d.TotalSize) * 100, 1);
                if ($u -gt $DiskUsage) { $DiskUsage =$u };
            }
        }
    } catch { Write-AgentLog "DISK SENSOR ERROR: $_" }

    try {
        $os = Get-CimInstance Win32_OperatingSystem -Property LastBootUpTime;
        $TimeSpan = (Get-Date) - $os.LastBootUpTime;
        $UptimeStr = "$($TimeSpan.Days)d $($TimeSpan.Hours)h $($TimeSpan.Minutes)m";
    } catch {
        Write-AgentLog "UPTIME SENSOR ERROR: $_";
        $UptimeStr = "0d 0h 0m";
    }

    try {
        $Payload = @{
            node_id = $NODE_ID; os_type = "Windows"; hostname = $env:COMPUTERNAME;
            cpu_usage = $CpuLoad; ram_usage = $RamUsage; disk_usage =$DiskUsage;
            uptime = $UptimeStr; agent_token = $AGENT_TOKEN; agent_version =$AGENT_VERSION; install_id = $INSTALL_ID; agent_secret = $AGENT_SECRET
        } | ConvertTo-Json -Compress;

        $Response = Invoke-RestMethod -Uri $MASTER_HB -Method Post -Body $Payload -ContentType "application/json" -TimeoutSec 5;

        if ($Response.status -eq 'terminate') {
            Write-AgentLog "Terminate signal received. Exiting.";
            Unregister-ScheduledTask -TaskName "ServerDoctorAgent" -Confirm:$false -ErrorAction SilentlyContinue;
            Remove-Item -Path 'C:\ServerDoctor' -Recurse -Force -ErrorAction SilentlyContinue;
            exit;
        }

        if ($Response.commands) {
            $FastPollUntil = (Get-Date).AddSeconds(45);
            foreach ($cmd in $Response.commands) {
                $action =$cmd.action;
                $cmd_id =$cmd.cmd_id;
                $result_out = "";

                if ($action -eq "reboot") {
                    $result_out = "Windows Server Rebooting...";
                    Restart-Computer -Force;
                } elseif ($action -eq "poweroff") {
                    $result_out = "Windows Server Shutting Down...";
                    Stop-Computer -Force;
                } elseif ($action -eq "uninstall") {
                    Write-AgentLog "Uninstall command received. Self-destructing.";
                    try { Invoke-RestMethod -Uri $MASTER_RES -Method Post -Body (@{cmd_id=$cmd_id; node_id=$NODE_ID; result="Agent self-uninstall initiated."; agent_token=$AGENT_TOKEN; agent_secret=$AGENT_SECRET} | ConvertTo-Json -Compress) -ContentType "application/json" -TimeoutSec 10; } catch {}
                    
                    $cl = @(
                        'Start-Sleep -Seconds 3',
                        'Unregister-ScheduledTask -TaskName ''ServerDoctorAgent'' -Confirm:$false -ErrorAction SilentlyContinue',
                        "Remove-Item -Path 'C:\ServerDoctor' -Recurse -Force -ErrorAction SilentlyContinue"
                    );
                    $cp = "$env:TEMP\sd_uninstall.ps1";
                    Set-Content -Path $cp -Value ($cl -join [Environment]::NewLine) -Force;
                    Start-Process -FilePath "powershell.exe" -ArgumentList @("-WindowStyle","Hidden","-ExecutionPolicy","Bypass","-File",$cp) -WindowStyle Hidden;
                    exit;
                } elseif ($action -eq "upgrade_agent") {
                    try {
                        $baseU = ($MASTER_RES -replace "/api/v1/.*", "");
                        $uUrl = "$baseU/api/v1/installers/install.ps1?token=$AGENT_TOKEN&upgrade=1";
                        $otaFile = "$env:TEMP\sd_ota.ps1";
                        Invoke-WebRequest -Uri $uUrl -UseBasicParsing -TimeoutSec 10 -OutFile $otaFile -ErrorAction Stop;
                        if ((Test-Path $otaFile) -and ((Get-Item $otaFile).Length -gt 500)) {
                            $rawOta = Get-Content -Path $otaFile -Raw;
                            $hOpen = "@" + "'";
                            $hClose = "'" + "@";
                            $mStart = "$AgentLogic = " + $hOpen + [Environment]::NewLine;
                            if (-not $rawOta.Contains($mStart)) { $mStart = "$AgentLogic = " + $hOpen + "`n"; }
                            $mEnd = [Environment]::NewLine + $hClose;
                            if (-not $rawOta.Contains($mEnd)) { $mEnd = "`n" + $hClose; }
                            if ($rawOta.Contains($mStart) -and $rawOta.Contains($mEnd)) {
                                $p1 = $rawOta.Split(@($mStart), [System.StringSplitOptions]::None)[1];
                                $newAgentCode = $p1.Split(@($mEnd), [System.StringSplitOptions]::None)[0];
                                if (-not (Test-Path 'C:\ServerDoctor')) { New-Item -ItemType Directory -Force -Path 'C:\ServerDoctor' | Out-Null; }
                                Set-Content -Path 'C:\ServerDoctor\agent.ps1' -Value $newAgentCode -Force;
                                $result_out = "OK: Atomic in-place Windows Agent upgrade completed.";
                                try { Invoke-RestMethod -Uri $MASTER_RES -Method Post -Body (@{cmd_id=$cmd_id; node_id=$NODE_ID; result=$result_out; agent_token=$AGENT_TOKEN; agent_secret=$AGENT_SECRET} | ConvertTo-Json -Compress) -ContentType "application/json" -TimeoutSec 5; } catch {}
                                Remove-Item -Path 'C:\ServerDoctor\agent.pid' -Force -ErrorAction SilentlyContinue;
                                $relaunch = "Start-Sleep -Seconds 2; Start-ScheduledTask -TaskName 'ServerDoctorAgent' -ErrorAction SilentlyContinue; if (-not (Get-CimInstance Win32_Process -Filter `"Name='powershell.exe'`" | Where-Object { $_.CommandLine -like '*agent.ps1*' })) { Start-Process powershell.exe -ArgumentList '-WindowStyle Hidden -ExecutionPolicy Bypass -NoProfile -File C:\ServerDoctor\agent.ps1' -WindowStyle Hidden }";
                                Start-Process -FilePath "powershell.exe" -ArgumentList @("-WindowStyle","Hidden","-ExecutionPolicy","Bypass","-Command",$relaunch) -WindowStyle Hidden;
                                exit 0;
                            } else {
                                $result_out = "FAILED: OTA payload markers not found (agent kept running).";
                            }
                        } else {
                            $result_out = "FAILED: Downloaded OTA file invalid (agent kept running safely).";
                        }
                    } catch {
                        $result_out = "FAILED: OTA download failed, agent kept running: $_";
                    }
                } elseif ($action -eq "set_rule") {
                    $svc = [string]$cmd.payload.service;
                    $ch = if ($cmd.payload.alert_channel) { [string]$cmd.payload.alert_channel } else { "TELEGRAM" };
                    $msg = if ($cmd.payload.custom_message) { [string]$cmd.payload.custom_message } else { "" };
                    $maxR = [int]$cmd.payload.max_retries;

                    $WATCHDOG_RULES[$svc] = @{
                        auto_start = [bool]$cmd.payload.auto_start
                        max_retries = $maxR
                        retries = $maxR
                        cpu_alert_threshold = [int]$cmd.payload.cpu_alert_threshold
                        in_maintenance = $false
                        maintenance_until = [int]$cmd.payload.maintenance_until
                        alert_channel = $ch
                        custom_message = $msg
                        is_recovering = $false
                        halted_sent = $false
                    };
                    $result_out = "Policy synced for $svc";
                } elseif ($action -eq "maintenance") {
                    $svc = [string]$cmd.payload.service;
                    $hrs = [double]$cmd.payload.hours;
                    $untilEpoch = if ($hrs -gt 0) { [int]((Get-Date).ToUniversalTime().Subtract([datetime]'1970-01-01').TotalSeconds + ($hrs * 3600)) } else { 0 };
                    if (-not $WATCHDOG_RULES.ContainsKey($svc)) {
                        $WATCHDOG_RULES[$svc] = @{
                            auto_start = $false; max_retries = 3; retries = 3; cpu_alert_threshold = 0;
                            in_maintenance = ($hrs -gt 0); maintenance_until = $untilEpoch;
                            alert_channel = "NONE"; custom_message = ""; is_recovering = $false; halted_sent = $false
                        };
                    } else {
                        $WATCHDOG_RULES[$svc].in_maintenance = ($hrs -gt 0);
                        $WATCHDOG_RULES[$svc].maintenance_until = $untilEpoch;
                    }
                    $result_out = "Maintenance updated for $svc";
                } elseif ($action -eq "scan_services") {
                    $Found = New-Object System.Collections.Generic.List[object];
                    $AllSvc = Get-CimInstance Win32_Service -Property Name,DisplayName,State,StartMode -ErrorAction SilentlyContinue;
                    if (-not $AllSvc) {
                        $AllSvc = Get-WmiObject Win32_Service -Property Name,DisplayName,State,StartMode -ErrorAction SilentlyContinue;
                    }
                    if (-not $AllSvc) {
                        $AllSvc = Get-Service -ErrorAction SilentlyContinue | ForEach-Object {
                            [PSCustomObject]@{ Name = $_.Name; DisplayName = $_.DisplayName; State = [string]$_.Status; StartMode = "Auto" }
                        };
                    }
                    foreach ($service in $AllSvc) {
                        $svc = [string]$service.Name;
                        if (-not $svc -or ($svc -match '_[0-9a-fA-F]{5,}$')) { continue };
                        $status = if ($service.State -eq 'Running') { 'active' } else { 'inactive' };
                        $rule = $WATCHDOG_RULES[$svc];
                        $autoSt = if ($rule) { [bool]$rule.auto_start } else { $false };
                        $maxRet = if ($rule) { [int]$rule.max_retries } else { -1 };
                        $retLeft = if ($rule) { [int]$rule.retries } else { 0 };
                        $inMaint = if ($rule) { [bool]$rule.in_maintenance } else { $false };

                        $Found.Add(@{
                            name = $svc;
                            display_name = if ($service.DisplayName) { [string]$service.DisplayName } else { $svc };
                            status = $status;
                            start_type = if ($service.StartMode) { [string]$service.StartMode } else { "Auto" };
                            cpu = 0;
                            auto_start = $autoSt;
                            max_retries = $maxRet;
                            retries = $retLeft;
                            in_maintenance = $inMaint
                        });
                    }
                    $result_out = ConvertTo-Json -InputObject $Found.ToArray() -Compress -Depth 4;
                } elseif ($action -eq "service_action") {
                    $c = [string]$cmd.payload.command;
                    $s = [string]$cmd.payload.service;
                    $blockedList = @("ServerDoctorAgent", "RpcSs", "DcomLaunch", "LSM", "Winmgmt");
                    if ($blockedList -contains $s) {
                        $result_out = "DENIED: Protected system service $s";
                    } else {
                        try {
                            $errMsg = "";
                            try {
                                # Gentle native Windows SCM commands — exact same as services.msc
                                if ($c -eq "start") { Start-Service -Name $s -ErrorAction Stop };
                                if ($c -eq "stop") { Stop-Service -Name $s -ErrorAction Stop };
                                if ($c -eq "restart") { Restart-Service -Name $s -ErrorAction Stop };
                            } catch {
                                $errMsg = $_.Exception.Message;
                            }
                            Start-Sleep -Seconds 1;
                            $afterSvc = Get-Service -Name $s -ErrorAction SilentlyContinue;
                            $afterState = if ($afterSvc) { [string]$afterSvc.Status } else { "NotFound" };
                            if ($c -in @("start", "restart") -and $afterState -eq "Running") {
                                if ($WATCHDOG_RULES.ContainsKey($s)) {
                                    $WATCHDOG_RULES[$s].retries = $WATCHDOG_RULES[$s].max_retries;
                                    $WATCHDOG_RULES[$s].halted_sent = $false;
                                }
                                $result_out = "OK: $s is Running.";
                            } elseif ($c -eq "stop" -and $afterState -eq "Stopped") {
                                $result_out = "OK: $s is Stopped.";
                            } else {
                                $result_out = "FAILED: $s is '$afterState' after $c. $errMsg";
                            }
                        } catch {
                            $result_out = "FAILED: $_";
                        }
                    }
                } elseif ($action -eq "fetch_logs") {
                    $s = [string]$cmd.payload.service;
                    $outLines = New-Object System.Collections.Generic.List[string];
                    $ci = Get-CimInstance Win32_Service -Filter "Name='$s'" -ErrorAction SilentlyContinue;
                    if ($ci) {
                        $outLines.Add("Service : $($ci.Name) ($($ci.DisplayName))");
                        $outLines.Add("State   : $($ci.State) | StartMode: $($ci.StartMode) | PID: $($ci.ProcessId) | ExitCode: $($ci.ExitCode)");
                        $outLines.Add("------------------------------------------------------------");
                    }
                    try {
                        $scm = Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Service Control Manager'} -MaxEvents 150 -ErrorAction SilentlyContinue |
                            Where-Object { $_.Message -match [regex]::Escape($s) -or ($ci -and $ci.DisplayName -and $_.Message -match [regex]::Escape([string]$ci.DisplayName)) } |
                            Select-Object -First 25;
                        if ($scm) {
                            foreach ($ev in $scm) {
                                $t = $ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss');
                                $m = ($ev.Message -replace '[\r\n]+', ' ').Trim();
                                $outLines.Add("[$t] $m");
                            }
                        } else {
                            $outLines.Add("No recent stop/start/crash events for $s in Windows Service Control Manager.");
                        }
                    } catch {
                        $outLines.Add("Log query note: $_");
                    }
                    $result_out = ($outLines -join "`n");
                }

                                if ($cmd_id) {
                    Invoke-RestMethod -Uri $MASTER_RES -Method Post -Body (@{cmd_id=$cmd_id; node_id=$NODE_ID; result=$result_out; agent_token=$AGENT_TOKEN; agent_secret=$AGENT_SECRET} | ConvertTo-Json -Compress) -ContentType "application/json" -TimeoutSec 10;
                }
            }
        }
    } catch {
        Write-AgentLog "NETWORK/CORE ERROR: $_";
    }

    [System.GC]::Collect();
    [System.GC]::WaitForPendingFinalizers();
    $SleepSecs = if ((Get-Date) -lt $FastPollUntil) { 3 } elseif ($CpuLoad -gt 90) { 5 } else { 15 };
    Start-Sleep -Seconds $SleepSecs;
}
'@

Set-Content -Path $ScriptPath -Value $AgentLogic -Force;

$TaskName = "ServerDoctorAgent";
$Action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-WindowStyle Hidden -ExecutionPolicy Bypass -NoProfile -File `"$ScriptPath`"";
$Trigger = New-ScheduledTaskTrigger -AtStartup;
$Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest;

$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit 0 -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1);

Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -like "*agent.ps1*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue };
Remove-Item -Path 'C:\ServerDoctor\agent.pid' -Force -ErrorAction SilentlyContinue;
try {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue;
    Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Force -ErrorAction Stop | Out-Null;
    Start-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue;
} catch {
    & schtasks.exe /Create /TN "$TaskName" /TR "powershell.exe -WindowStyle Hidden -ExecutionPolicy Bypass -NoProfile -File `"$ScriptPath`"" /SC ONSTART /RU "SYSTEM" /RL HIGHEST /F 2>$null | Out-Null;
    & schtasks.exe /Run /TN "$TaskName" 2>$null | Out-Null;
}
Start-Sleep -Seconds 2;
if (-not (Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like "*agent.ps1*" })) {
    Start-Process -FilePath "powershell.exe" -ArgumentList "-WindowStyle Hidden -ExecutionPolicy Bypass -NoProfile -File `"$ScriptPath`"" -WindowStyle Hidden;
}
# Post-install verification: report success ONLY after files/task/process/heartbeat checks
Write-Host "Verifying installation..." -ForegroundColor Yellow;
$VerifyOK = $true;
if (!(Test-Path $ScriptPath)) { Write-Host "FAIL: agent.ps1 not found at $ScriptPath" -ForegroundColor Red; $VerifyOK = $false; }
$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue;
if (-not $task) { Write-Host "Note: Using direct background process runner for '$TaskName'" -ForegroundColor Cyan; }
$agentProc = $null;
for ($i=0; $i -lt 6 -and -not $agentProc; $i++) {
    Start-Sleep -Seconds 5;
    $agentProc = Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like "*agent.ps1*" };
}
if (-not $agentProc) { Write-Host "FAIL: agent process not running after 30s" -ForegroundColor Red; $VerifyOK = $false; }
# Backend-authoritative verification: poll until agent heartbeats with our install_id
# (replaces log-scraping - kills network-blip fake-success class)
$BackendOK = $false
if ($VerifyOK) {
    $PollBase = '{{MASTER_URL_BASE}}'; $PollID = '{{INSTALL_ID}}'
    for ($r=0; $r -lt 10 -and -not $BackendOK; $r++) {
        Start-Sleep -Seconds 3
        try {
            $vr = Invoke-RestMethod -Uri "$PollBase/api/v1/installers/verify/$PollID" -Method Get -TimeoutSec 5 -ErrorAction Stop
            if ($vr.verified) { $BackendOK = $true }
        } catch { }
    }
}
if ($VerifyOK -and $BackendOK) { Write-Host "VERIFIED: Windows Agent installed and heartbeating (backend-confirmed)." -ForegroundColor Green }
elseif ($VerifyOK) { Write-Host "WARNING: Local checks passed but backend verification timed out (30s). Check agent.log." -ForegroundColor Yellow }
else { Write-Host "INSTALL FAILED: see errors above." -ForegroundColor Red }
# (old log-based verification removed - backend poll is authoritative)
