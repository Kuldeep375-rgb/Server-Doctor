<# Server Doctor V1.0 Enterprise Windows Agent Installer #>
$ErrorActionPreference = 'Stop';
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12;

$InstallDir = "C:\ServerDoctor";
if (!(Test-Path $InstallDir)) { New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null };$ScriptPath = "C:\ServerDoctor\agent.ps1";

# Restrict the directory before writing the installer, identity or sealing key.
& icacls.exe $InstallDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Cannot secure agent directory' }
& icacls.exe "$InstallDir\*" /reset /T /Q | Out-Null
if ($LASTEXITCODE -ne 0 -and (Get-ChildItem -Force $InstallDir)) { throw 'Cannot secure existing agent files' }

$AgentLogic = @'
$ErrorActionPreference = 'SilentlyContinue';
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12;

$MASTER_HB = '{{MASTER_HEARTBEAT}}';
$MASTER_RES = '{{MASTER_RESULT}}';$MASTER_ALERT = '{{MASTER_ALERT_URL}}';
$MASTER_POLL = '{{MASTER_POLL}}';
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

# --- Phase 6: OTA checksum verification -------------------------
# The master stages a SHA-256 of the exact inner agent code (see
# app/core/agent_updates.py: placeholders blanked, LF endings).
# The agent canonicalises the downloaded code the same way before
# hashing: blank the values of the placeholder-derived assignments,
# blank the master base URL wherever it appears (enrol URLs), and
# normalise the enrolment-code comparison literal. A mismatch means
# the download is not the staged package.
function Get-OtaCanonicalCode($code) {
    $code = $code -replace "`r`n", "`n"
    $code = $code -replace "`r", "`n"
    foreach ($name in @('MASTER_HB', 'MASTER_RES', 'MASTER_ALERT', 'MASTER_POLL', 'AGENT_TOKEN', 'AGENT_VERSION', 'INSTALL_ID', 'ENROLL_CODE')) {
        $pat = '(?m)\$' + $name + "\s*=\s*'[^']*';"
        $code = [regex]::Replace($code, $pat, { param($m) return '$' + $name + " = '';" })
    }
    try {
        $base = ($MASTER_HB -replace '/api/v1/.*', '')
        if ($base) { $code = $code.Replace($base, '') }
    } catch {}
    $code = [regex]::Replace($code, '\$ENROLL_CODE\s+-ne\s+''[^'']*''', { param($m) return "`$ENROLL_CODE -ne ''" })
    return $code
}
function Get-OtaSha256($code) {
    $canon = Get-OtaCanonicalCode $code
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($canon)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $hash = $sha.ComputeHash($bytes)
    return -join ($hash | ForEach-Object { $_.ToString('x2') })
}

# --- Sealed commands (Security Round, 2026-11-18) -----------------------
# The agent generates a P-256 keypair ONCE at enrolment and sends only
# the public key to the master (the private key never leaves the node).
# The master seals command payloads for this node; this agent unseals
# them before executing. Why P-256 + AES-CBC + HMAC instead of X25519 +
# AES-GCM: .NET Framework PowerShell has no X25519 and no AesGcm
# (see SECURITY-ROUND-DESIGN-2026-11-18.md section 3). Keypair: openssl
# CLI when present (same PEM files as the Linux agent), else .NET
# ECDiffieHellman. Unseal: openssl CLI when the PEM exists, else pure
# .NET. One ECDH + one AES operation per sealed command; nothing per
# heartbeat. ANY unseal failure returns $null and the command is never
# executed.
$SEAL_KEY_DIR = 'C:\ServerDoctor\keys';
$SEAL_PRIV_PEM = 'C:\ServerDoctor\keys\agent_ec_priv.pem';
$SEAL_PUB_PEM = 'C:\ServerDoctor\keys\agent_ec_pub.pem';
$SEAL_DOTNET_JSON = 'C:\ServerDoctor\keys\agent_ec.json';

function Get-SealingPublicKey {
    try {
        if ((Test-Path $SEAL_PRIV_PEM) -and (Test-Path $SEAL_PUB_PEM)) {
            return (Get-Content $SEAL_PUB_PEM -Raw);
        }
        $openssl = Get-Command openssl -ErrorAction SilentlyContinue;
        if ($openssl) {
            if (-not (Test-Path $SEAL_KEY_DIR)) { New-Item -ItemType Directory -Force -Path $SEAL_KEY_DIR | Out-Null; }
            & $openssl.Source @('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', $SEAL_PRIV_PEM) | Out-Null;
            if (-not (Test-Path $SEAL_PRIV_PEM)) { return $null; }
            & $openssl.Source @('pkey', '-in', $SEAL_PRIV_PEM, '-pubout', '-out', $SEAL_PUB_PEM) | Out-Null;
            if (-not (Test-Path $SEAL_PUB_PEM)) { return $null; }
            return (Get-Content $SEAL_PUB_PEM -Raw);
        }
        if (Test-Path $SEAL_DOTNET_JSON) {
            $stored = Get-Content $SEAL_DOTNET_JSON -Raw | ConvertFrom-Json;
            return @{ format = 'raw'; x = $stored.x; y = $stored.y };
        }
        $ecdh = New-Object System.Security.Cryptography.ECDiffieHellmanCng;
        $ecdh.KeyDerivationFunction = [System.Security.Cryptography.ECDiffieHellmanKeyDerivationFunction]::Hash;
        $ecdh.HashAlgorithm = [System.Security.Cryptography.CngAlgorithm]::Sha256;
        $params = $ecdh.ExportParameters($true);
        if (-not (Test-Path $SEAL_KEY_DIR)) { New-Item -ItemType Directory -Force -Path $SEAL_KEY_DIR | Out-Null; }
        @{ x = [Convert]::ToBase64String($params.Q.X); y = [Convert]::ToBase64String($params.Q.Y); d = [Convert]::ToBase64String($params.D) } | ConvertTo-Json -Compress | Set-Content $SEAL_DOTNET_JSON -Force;
        return @{ format = 'raw'; x = [Convert]::ToBase64String($params.Q.X); y = [Convert]::ToBase64String($params.Q.Y) };
    } catch { Write-AgentLog "SEALING KEYPAIR SETUP FAILED: $_"; return $null; }
}

function Get-SealHkdf([byte[]]$SharedSecret) {
    $salt = New-Object byte[] 32;
    $hmac = New-Object System.Security.Cryptography.HMACSHA256;
    $hmac.Key = $salt;
    $prk = $hmac.ComputeHash($SharedSecret);
    $out = New-Object System.Collections.Generic.List[byte];
    $block = New-Object byte[] 0;
    $ctr = 1;
    $info = [System.Text.Encoding]::ASCII.GetBytes('server-doctor-sealed-v1');
    while ($out.Count -lt 64) {
        $hmac.Key = $prk;
        $msgList = New-Object System.Collections.Generic.List[byte];
        $msgList.AddRange($block);
        $msgList.AddRange($info);
        $msgList.Add([byte]$ctr);
        $block = $hmac.ComputeHash($msgList.ToArray());
        $out.AddRange($block);
        $ctr++;
    }
    return [byte[]]$out.ToArray()[0..63];
}

function Unseal-SealedCommand($Envelope) {
    try {
        if (-not $Envelope -or $Envelope.v -ne 1) { return $null; }
        if ($Envelope.alg -ne 'ECDH-P256-HKDF-SHA256-AES256-CBC-HMACSHA256') { return $null; }
        $ephRaw = [Convert]::FromBase64String([string]$Envelope.eph_pub);
        if ($ephRaw.Length -ne 65 -or $ephRaw[0] -ne 4) { return $null; }
        $iv = [Convert]::FromBase64String([string]$Envelope.iv);
        $ct = [Convert]::FromBase64String([string]$Envelope.ct);
        $tag = [Convert]::FromBase64String([string]$Envelope.tag);
        $shared = $null;
        $openssl = Get-Command openssl -ErrorAction SilentlyContinue;
        if ($openssl -and (Test-Path $SEAL_PRIV_PEM)) {
            $prefix = [byte[]]@(0x30,0x59,0x30,0x13,0x06,0x07,0x2A,0x86,0x48,0xCE,0x3D,0x02,0x01,0x06,0x08,0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x07,0x03,0x42,0x00);
            $der = $prefix + $ephRaw;
            $pem = "-----BEGIN PUBLIC KEY-----`n" + [Convert]::ToBase64String($der) + "`n-----END PUBLIC KEY-----`n";
            $tmpEph = Join-Path $env:TEMP ('sd-eph-' + [Guid]::NewGuid().ToString('N') + '.pem');
            $tmpShared = Join-Path $env:TEMP ('sd-shared-' + [Guid]::NewGuid().ToString('N') + '.bin');
            try {
                Set-Content -Path $tmpEph -Value $pem -Force;
                # -out to a file: capturing raw bytes from a native
                # command's stdout through PowerShell would corrupt
                # them, so the shared secret is read back as bytes.
                & $openssl.Source @('pkeyutl', '-derive', '-inkey', $SEAL_PRIV_PEM, '-peerkey', $tmpEph, '-out', $tmpShared) | Out-Null;
                if (Test-Path $tmpShared) { $shared = [System.IO.File]::ReadAllBytes($tmpShared); }
            } finally { Remove-Item $tmpEph -Force -ErrorAction SilentlyContinue; Remove-Item $tmpShared -Force -ErrorAction SilentlyContinue; }
            if (-not $shared) { return $null; }
        } elseif (Test-Path $SEAL_DOTNET_JSON) {
            $stored = Get-Content $SEAL_DOTNET_JSON -Raw | ConvertFrom-Json;
            $ecdh = New-Object System.Security.Cryptography.ECDiffieHellmanCng;
            $ecParams = New-Object System.Security.Cryptography.ECParameters;
            $ecParams.Curve = [System.Security.Cryptography.ECCurve]::NamedCurves.nistP256;
            $ecParams.Q = New-Object System.Security.Cryptography.ECPoint;
            $ecParams.Q.X = [Convert]::FromBase64String($stored.x);
            $ecParams.Q.Y = [Convert]::FromBase64String($stored.y);
            $ecParams.D = [Convert]::FromBase64String($stored.d);
            $ecdh.ImportParameters($ecParams);
            $ephParams = New-Object System.Security.Cryptography.ECParameters;
            $ephParams.Curve = [System.Security.Cryptography.ECCurve]::NamedCurves.nistP256;
            $ephParams.Q = New-Object System.Security.Cryptography.ECPoint;
            $ephParams.Q.X = $ephRaw[1..32];
            $ephParams.Q.Y = $ephRaw[33..64];
            $ephKey = New-Object System.Security.Cryptography.ECDiffieHellmanCng;
            $ephKey.ImportParameters($ephParams);
            $shared = $ecdh.DeriveKeyMaterial($ephKey.PublicKey);
        } else { return $null; }
        $keys = Get-SealHkdf $shared;
        $encKey = $keys[0..31]; $macKey = $keys[32..63];
        $hmac2 = New-Object System.Security.Cryptography.HMACSHA256;
        $hmac2.Key = $macKey;
        $expected = $hmac2.ComputeHash($iv + $ct);
        $match = ($expected.Length -eq $tag.Length);
        for ($i = 0; $i -lt [Math]::Min($expected.Length, $tag.Length); $i++) { if ($expected[$i] -ne $tag[$i]) { $match = $false; } }
        if (-not $match) { return $null; }
        if ($openssl -and (Test-Path $SEAL_PRIV_PEM)) {
            $encHex = -join ($encKey | ForEach-Object { $_.ToString('x2') });
            $ivHex = -join ($iv | ForEach-Object { $_.ToString('x2') });
            $tmpCt = Join-Path $env:TEMP ('sd-ct-' + [Guid]::NewGuid().ToString('N') + '.bin');
            $tmpPlain = Join-Path $env:TEMP ('sd-plain-' + [Guid]::NewGuid().ToString('N') + '.bin');
            try {
                [System.IO.File]::WriteAllBytes($tmpCt, $ct);
                # -out to a file again: the decrypted bytes are read
                # back as bytes, never through stdout capture.
                & $openssl.Source @('enc', '-d', '-aes-256-cbc', '-K', $encHex, '-iv', $ivHex, '-in', $tmpCt, '-out', $tmpPlain) | Out-Null;
                if (Test-Path $tmpPlain) { $plain = [System.IO.File]::ReadAllBytes($tmpPlain); }
            } finally { Remove-Item $tmpCt -Force -ErrorAction SilentlyContinue; Remove-Item $tmpPlain -Force -ErrorAction SilentlyContinue; }
            if (-not $plain) { return $null; }
            $plainText = [System.Text.Encoding]::UTF8.GetString($plain);
        } else {
            $aes = New-Object System.Security.Cryptography.AesCryptoServiceProvider;
            $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC;
            $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7;
            $aes.Key = $encKey; $aes.IV = $iv;
            $dec = $aes.CreateDecryptor();
            $plainBytes = $dec.TransformFinalBlock($ct, 0, $ct.Length);
            $plainText = [System.Text.Encoding]::UTF8.GetString($plainBytes);
        }
        $obj = $plainText | ConvertFrom-Json;
        return $obj;
    } catch { Write-AgentLog "SEALED COMMAND UNSEAL FAILED: $_"; return $null; }
}

function Register-SealingKey {
    try {
        if (-not $script:NODE_ID -or -not $script:AGENT_SECRET) { return; }
        $pub = Get-SealingPublicKey;
        if (-not $pub) { return; }
        $body = @{node_id=$script:NODE_ID; agent_secret=$script:AGENT_SECRET; agent_public_key=$pub} | ConvertTo-Json -Compress -Depth 5;
        $resp = Invoke-RestMethod -Uri "{{MASTER_URL_BASE}}/api/v1/enroll/public-key" -Method Post -Body $body -ContentType "application/json" -TimeoutSec 15;
        if ($resp.status -eq 'success') {
            try {
                $cfg = @{};
                if (Test-Path $CONFIG_PATH) { $cfg = Get-Content $CONFIG_PATH -Raw | ConvertFrom-Json; }
                $cfg | Add-Member -NotePropertyName 'sealing_key_registered' -NotePropertyValue $true -Force;
                $cfg | ConvertTo-Json -Compress | Set-Content $CONFIG_PATH -Force -ErrorAction Stop;
            } catch {}
        }
    } catch { Write-AgentLog "SEALING KEY REGISTRATION FAILED: $_"; }
}

function Load-AgentIdentity {
    try {
        if (Test-Path $CONFIG_PATH) {
            $cfg = Get-Content $CONFIG_PATH -Raw | ConvertFrom-Json;
            if ($cfg.node_id -and $cfg.secret) {
                $script:NODE_ID = $cfg.node_id;
                $script:AGENT_SECRET = $cfg.secret;
                # Security Round (2026-11-18): an already-enrolled
                # node registers its sealing key once, without
                # re-enrolling, so its commands can be sealed.
                if (-not $cfg.sealing_key_registered) { Register-SealingKey; }
                return;
            }
        }
    } catch { Write-AgentLog "IDENTITY CONFIG READ ERROR: $_"; }
    if ($ENROLL_CODE) {
        try {
            # Security Round (2026-11-18): generate the sealing
            # keypair on the node first; only the public key travels
            # in the enrol request. The private key never leaves.
            $sealPub = Get-SealingPublicKey;
            $enrollBody = @{code=$ENROLL_CODE; hostname=$env:COMPUTERNAME; os_type='Windows'};
            if ($sealPub) { $enrollBody['agent_public_key'] = $sealPub; }
            $body = $enrollBody | ConvertTo-Json -Compress -Depth 5;
            $resp = Invoke-RestMethod -Uri "{{MASTER_URL_BASE}}/api/v1/enroll" -Method Post -Body $body -ContentType "application/json" -TimeoutSec 15;
            if ($resp.status -eq 'success') {
                $script:NODE_ID = $resp.node_id;
                $script:AGENT_SECRET = $resp.secret;
                try {
                    $cfgDir = Split-Path $CONFIG_PATH;
                    if (-not (Test-Path $cfgDir)) { New-Item -ItemType Directory -Path $cfgDir -Force | Out-Null; }
                    @{node_id=$script:NODE_ID; secret=$script:AGENT_SECRET; sealing_key_registered=([bool]($sealPub -and $resp.sealed_commands))} | ConvertTo-Json -Compress | Set-Content $CONFIG_PATH -Force -ErrorAction Stop;
                } catch { Write-AgentLog "IDENTITY CONFIG WRITE ERROR"; exit 1 }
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
$PendingPushCmds = @();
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

# --- Roadmap Phase 1: rule authority, retry reset, manual-stop intent ---
# The master is the only authority for rules; the agent's copy is a
# cache that must survive an agent restart (the older
# Save/Load-WatchlistState pair above only kept retry counts, was
# never called anywhere, and never persisted the rules themselves —
# a restarted Windows agent forgot every rule until an admin
# re-saved one). The cache lives in C:\ServerDoctor\rules.json with
# SYSTEM + Administrators only, same ACL as config.json.
$script:RULES_VERSION = 0;
$RULES_PATH = 'C:\ServerDoctor\rules.json';
$script:LAST_SVC_STATUS = @{};
# Same stable period as the Linux agent and the master
# (watchdog_v2.py STABLE_PERIOD_SEC): 5 minutes of continuous
# "Running" after a recovery earns a fresh retry budget.
$STABLE_PERIOD_SEC = 300;

# Backoff-aware auto-heal (2026-11-18): the stored per-service
# schedule (backoff_json on the rule, master-owned, delivered in
# the heartbeat rules_sync snapshot and in set_rule payloads).
# The first restart of a failure episode is immediate; after
# attempt N the next attempt waits schedule[N-1] seconds
# (30/60/120/300 by default, last value repeats). Parsed once
# per rule sync, never per tick: the evaluator only compares
# next_retry_at against the clock, so the per-tick cost is one
# numeric compare — no new scans, no new network calls.
$DEFAULT_BACKOFF_SECONDS = @(30, 60, 120, 300);

function ConvertTo-BackoffSchedule {
    param($Raw)
    # Validate a stored backoff schedule into a list of seconds.
    # Accepts the stored JSON string ("[30,60,120,300]"), an
    # array, or anything else. Returns the default schedule on
    # any bad data — empty, unparseable, no positive numbers — so
    # a corrupt stored value can never break the evaluator. At
    # most 8 entries, each clamped to 1..3600 seconds.
    try {
        $parsed = $null;
        if ($Raw -is [string]) {
            if ($Raw.Trim() -eq '') { return @($DEFAULT_BACKOFF_SECONDS); }
            $parsed = $Raw | ConvertFrom-Json -ErrorAction Stop;
        } elseif ($Raw -is [System.Collections.IEnumerable]) {
            $parsed = @($Raw);
        } else {
            return @($DEFAULT_BACKOFF_SECONDS);
        }
        $out = @();
        foreach ($v in @($parsed)) {
            try {
                $n = [double]$v;
                if ($n -gt 0) { $out += [int][math]::Min([math]::Max($n, 1), 3600); }
            } catch {}
            if ($out.Count -ge 8) { break; }
        }
        if ($out.Count -gt 0) { return $out; }
    } catch {}
    return @($DEFAULT_BACKOFF_SECONDS);
}

function Get-BackoffDelaySeconds {
    param($Schedule, [int]$Attempt)
    # Wait after restart attempt N (1-based) from a schedule
    # list: attempt 1 waits schedule[0] (30 s), attempt 2
    # schedule[1] (60 s), attempt 3 schedule[2] (120 s), attempt
    # 4 and later the last value (300 s). Attempts below 1 count
    # as attempt 1. Nulls are dropped first, so a missing or
    # scalar schedule from an old disk cache falls back safely.
    $list = @($Schedule | Where-Object { $_ -ne $null });
    if ($list.Count -eq 0) { $list = @($DEFAULT_BACKOFF_SECONDS); }
    $idx = $Attempt - 1;
    if ($idx -lt 0) { $idx = 0; }
    if ($idx -ge $list.Count) { $idx = $list.Count - 1; }
    return [int]$list[$idx];
}

function Test-ServiceName {
    param([string]$Name)
    if (-not $Name) { return $false }
    if ($Name.Length -gt 64) { return $false }
    if ($Name.StartsWith('.') -or $Name.StartsWith('-')) { return $false }
    if ($Name -match '\.\.') { return $false }
    return ($Name -match '^[A-Za-z0-9_.@:-]+$')
}

function Save-WatchdogRules {
    try {
        $dir = Split-Path $RULES_PATH;
        if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null; }
        @{ version = [int]$script:RULES_VERSION; rules = $WATCHDOG_RULES } | ConvertTo-Json -Depth 5 -Compress | Set-Content $RULES_PATH -Force;
        try {
            $acl = Get-Acl $RULES_PATH;
            $acl.SetAccessRuleProtection($true, $false);
            foreach ($u in @('SYSTEM', 'BUILTIN\Administrators')) {
                $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($u, 'FullControl', 'Allow')));
            }
            Set-Acl $RULES_PATH $acl;
        } catch {}
    } catch { Write-AgentLog "RULES SAVE ERROR: $_"; }
}

function Load-WatchdogRules {
    try {
        if (-not (Test-Path $RULES_PATH)) { return; }
        $data = Get-Content $RULES_PATH -Raw | ConvertFrom-Json;
        if ($null -eq $data -or $null -eq $data.rules) { return; }
        foreach ($p in @($data.rules.PSObject.Properties)) {
            if ((Test-ServiceName -Name $p.Name) -and ($null -ne $p.Value)) {
                $WATCHDOG_RULES[$p.Name] = $p.Value;
            }
        }
        $script:RULES_VERSION = [int]$data.version;
    } catch { Write-AgentLog "RULES LOAD ERROR: $_"; }
}

function Test-RuleHalted {
    param($Rule, [double]$NowEpoch)
    try {
        $until = [double]($Rule.halted_until);
        return ([bool]$Rule.halted -and $until -gt $NowEpoch);
    } catch { return $false; }
}

function Test-RuleWantsHeal {
    param($Rule, [double]$NowEpoch)
    if (-not [bool]$Rule.auto_start) { return $false; }
    $desired = [string]$Rule.desired_state;
    if ($desired -and $desired -ne 'keep_running') { return $false; }
    try { if ([double]$Rule.maintenance_until -gt $NowEpoch) { return $false; } } catch {}
    if (Test-RuleHalted -Rule $Rule -NowEpoch $NowEpoch) { return $false; }
    return $true;
}

function Invoke-WatchdogEvaluate {
    param([string]$Svc, $Rule, [string]$State, [double]$NowEpoch)
    # One watchdog tick, as a pure decision — mirrors the Linux
    # agent's watchdog_evaluate() so both OSes share one rule:
    # "none" | "restart" | "halt" | "recover" | "reset_budget" |
    # "wait_backoff" (down, healing wanted, budget remains, but
    # the backoff wait for the next attempt has not elapsed yet).
    # The retry budget resets only after STABLE_PERIOD_SEC of
    # continuous "Running" following a recovery — not on the first
    # sight of Running (a flapping service that stays up for seconds
    # does not earn a fresh budget), and not never (a service that
    # stays up for five minutes after a crash is genuinely fixed).
    # A service an admin stopped (desired_state
    # intentionally_stopped) or one inside maintenance/a halt is
    # never restarted here, whatever auto_start says.
    if ($State -eq 'Running') {
        if ($Rule.is_recovering) {
            $stableSince = 0;
            try { $stableSince = [double]$Rule.stable_since; } catch {}
            if ($stableSince -gt 0) {
                if (($NowEpoch - $stableSince) -ge $STABLE_PERIOD_SEC) { return 'reset_budget'; }
                return 'none';
            }
            return 'recover';
        }
        return 'none';
    }
    if (-not (Test-RuleWantsHeal -Rule $Rule -NowEpoch $NowEpoch)) { return 'none'; }
    if ([int]$Rule.retries -le 0) {
        if ($Rule.halted_sent) { return 'none'; }
        return 'halt';
    }
    # Backoff wait (2026-11-18): one cheap numeric compare per
    # tick. A missing next_retry_at (old disk cache) means "no
    # wait" — the evaluator never fails on stored state. The
    # first restart of an episode is immediate; after attempt N
    # the next attempt waits backoff[N-1] seconds from the
    # stored per-service schedule (30/60/120/300 by default).
    $nextRetry = 0;
    try { $nextRetry = [double]$Rule.next_retry_at; } catch {}
    if ($nextRetry -gt $NowEpoch) { return 'wait_backoff'; }
    return 'restart';
}

function Get-BoundedServiceList {
    # Roadmap Phase 1 (2): the Windows discovery stall. The old code
    # called Get-CimInstance Win32_Service with no timeout at all, in
    # the foreground: on a host whose WMI service is slow or hung the
    # call blocks indefinitely, the agent stops heartbeating, the
    # scan command (TTL 90 s) expires, and the UI — which stops
    # polling after 60 s — reports "still scanning" forever while the
    # catalog stays empty. A CIM enumeration that cannot finish in 12
    # seconds is abandoned and Get-Service (fast, no WMI) is used
    # instead, exactly like the old fallback path did. Discovery is
    # therefore bounded at ~15 s worst case on any host.
    $job = $null;
    try {
        $job = Start-Job -ScriptBlock { Get-CimInstance Win32_Service -Property Name,DisplayName,State,StartMode -ErrorAction SilentlyContinue };
        $done = Wait-Job -Job $job -Timeout 12;
        if ($done) {
            $res = Receive-Job -Job $job -ErrorAction SilentlyContinue;
            if ($res) { return $res; }
        }
    } catch {}
    finally {
        if ($job) { try { Stop-Job -Job $job -ErrorAction SilentlyContinue; Remove-Job -Job $job -Force -ErrorAction SilentlyContinue; } catch {} }
    }
    return (Get-Service -ErrorAction SilentlyContinue | ForEach-Object {
        [PSCustomObject]@{ Name = $_.Name; DisplayName = $_.DisplayName; State = [string]$_.Status; StartMode = 'Auto' }
    });
}

function Get-BoundedCimService {
    param([string]$Name)
    # Same bound as discovery, for the one-service lookup in
    # fetch_logs: the old code interpolated the service name into a
    # WMI filter string ("Name='$s'") with no timeout — a hostile
    # name could break out of the filter, and a hung WMI call could
    # stall the agent. The name is allowlist-validated here as well
    # as by the caller, so the filter string can only ever contain a
    # safe service name; the Job bounds the call itself.
    if (-not (Test-ServiceName -Name $Name)) { return $null; }
    $job = $null;
    try {
        $job = Start-Job -ScriptBlock { param($n) Get-CimInstance Win32_Service -Filter "Name='$n'" -ErrorAction SilentlyContinue } -ArgumentList $Name;
        $done = Wait-Job -Job $job -Timeout 10;
        if ($done) { return (Receive-Job -Job $job -ErrorAction SilentlyContinue); }
    } catch {}
    finally {
        if ($job) { try { Stop-Job -Job $job -ErrorAction SilentlyContinue; Remove-Job -Job $job -Force -ErrorAction SilentlyContinue; } catch {} }
    }
    return $null;
}

function Apply-RulesSync {
    param($Sync)
    # Apply a heartbeat rules_sync payload as a full replacement of
    # the cached rules (Roadmap Phase 1, 1a). A service missing from
    # the snapshot is dropped (that is how a deleted rule stops being
    # enforced). Per-service runtime state is preserved when the rule
    # is unchanged, so a re-delivered snapshot — or a version bump
    # caused by ANOTHER service's rule changing — cannot silently
    # refund a spent retry budget or clear a halt; only a rule whose
    # own healing-relevant content changed starts at full budget.
    try {
        if ($null -eq $Sync -or $null -eq $Sync.rules) { return; }
        $ver = [int]$Sync.version;
        $newRules = @{};
        foreach ($r in @($Sync.rules)) {
            $svc = [string]$r.service_name;
            if (-not (Test-ServiceName -Name $svc)) { continue; }
            $maxR = 3;
            try { $maxR = [int]$r.retry_limit; } catch {}
            $rowVer = $ver;
            try { $rowVer = [int]$r.version; } catch {}
            $old = $null;
            if ($WATCHDOG_RULES.ContainsKey($svc)) { $old = $WATCHDOG_RULES[$svc]; }
            $oldVer = 0;
            if ($old) { try { $oldVer = [int]$old.version; } catch {} }
            # Refund only when THIS service's rule actually changed:
            # the version is per-node, so an unrelated service's rule
            # change bumps every row's version; refunding on the
            # version alone would silently re-arm every halted service
            # on the node.
            $newAuto = [bool]$r.auto_heal_on;
            $newDesired = if ($r.desired_state) { [string]$r.desired_state } else { 'keep_running' };
            $newMaint = 0;
            try { $newMaint = [int]$r.maintenance_until; } catch {}
            $changed = $true;
            if ($old) {
                $oldMax = $maxR;
                try { $oldMax = [int]$old.max_retries; } catch {}
                $oldMaint = 0;
                try { $oldMaint = [int]$old.maintenance_until; } catch {}
                $oldDesired = if ($old.desired_state) { [string]$old.desired_state } else { 'keep_running' };
                $changed = ($newAuto -ne [bool]$old.auto_start) -or ($maxR -ne $oldMax) -or ($newDesired -ne $oldDesired) -or ($newMaint -ne $oldMaint);
            }
            # Backoff schedule (2026-11-18): parsed from the stored
            # backoff_json on every sync, so a schedule edit
            # reaches the agent on the next heartbeat. A
            # schedule-only change is deliberately NOT part of
            # $changed above: it updates the schedule without
            # refunding the budget or clearing a pending wait.
            $backoffJson = if ($r.backoff_json) { [string]$r.backoff_json } else { '[30,60,120,300]' };
            $backoff = @(ConvertTo-BackoffSchedule -Raw $backoffJson);
            if ($old -and ($rowVer -le $oldVer -or -not $changed)) {
                $retries = [int]$old.retries;
                if ($retries -gt $maxR) { $retries = $maxR; }
                $isRec = [bool]$old.is_recovering;
                $haltedSent = [bool]$old.halted_sent;
                $stableSince = 0;
                try { $stableSince = [double]$old.stable_since; } catch {}
                $lastCpu = 0;
                try { $lastCpu = [double]$old.last_cpu_alert; } catch {}
                $backoffAttempt = 0; try { $backoffAttempt = [int]$old.backoff_attempt; } catch {}
                $nextRetryAt = 0; try { $nextRetryAt = [double]$old.next_retry_at; } catch {}
                $backoffLoggedAt = 0; try { $backoffLoggedAt = [double]$old.backoff_logged_at; } catch {}
            } else {
                $retries = $maxR; $isRec = $false; $haltedSent = $false; $stableSince = 0; $lastCpu = 0;
                $backoffAttempt = 0; $nextRetryAt = 0; $backoffLoggedAt = 0;
            }
            $newRules[$svc] = @{
                auto_start = $newAuto
                max_retries = $maxR
                retries = $retries
                cpu_alert_threshold = 0
                in_maintenance = $false
                maintenance_until = $newMaint
                alert_channel = if ($r.alert_channel) { [string]$r.alert_channel } else { 'TELEGRAM' }
                custom_message = if ($r.custom_message) { [string]$r.custom_message } else { '' }
                desired_state = $newDesired
                halted = [bool]$r.halted
                halted_until = [int]$r.halted_until
                is_recovering = $isRec
                halted_sent = $haltedSent
                stable_since = $stableSince
                last_cpu_alert = $lastCpu
                backoff_json = $backoffJson
                backoff = $backoff
                backoff_attempt = $backoffAttempt
                next_retry_at = $nextRetryAt
                backoff_logged_at = $backoffLoggedAt
                version = $rowVer
            };
        }
        $WATCHDOG_RULES.Clear();
        foreach ($k in @($newRules.Keys)) { $WATCHDOG_RULES[$k] = $newRules[$k]; }
        $script:RULES_VERSION = $ver;
        Save-WatchdogRules;
    } catch { Write-AgentLog "RULES SYNC ERROR: $_"; }
}

# --- Telephony Pack v1 (Roadmap Phase 3, roadmap section 8) -----------------
# Windows scope, stated honestly: Asterisk does not run on Windows,
# and FreeSWITCH does not speak AMI — its control channel is ESL
# (port 8021), a different protocol that is NOT implemented in v1.
# So on Windows the pack covers only what is genuinely feasible
# through the same interfaces: the FreeSWITCH service watchlist
# (same Service Manager rules as any other service), ESL-port
# reachability from this node, and the shared checks that need no
# PBX protocol (database, disk growth, certificate expiry — those
# come from the profile's services and the existing collectors, not
# from here). AMI checks, trunk state, channels, queues and the
# reload/restart ladder are Linux/Asterisk only in v1, and the
# master UI says so instead of showing invented values.
# Get-TelephonyPayload returns $null on a node without FreeSWITCH,
# so a non-telephony Windows node sends nothing extra at all.
function Get-TelephonyPayload {
    try {
        $svc = Get-Service -Name "freeswitch" -ErrorAction SilentlyContinue
        if ($null -eq $svc) { return $null }
    } catch { return $null }
    $eslReachable = $false
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $async = $client.BeginConnect("127.0.0.1", 8021, $null, $null)
        if ($async.AsyncWaitHandle.WaitOne(2000)) {
            $client.EndConnect($async)
            $eslReachable = $true
        }
        $client.Close()
    } catch { $eslReachable = $false }
    return @{
        platform = "windows"
        ami_reachable = $false
        ami_logged_in = $false
        freeswitch_service = "$($svc.Status)"
        esl_reachable = $eslReachable
        esl_port = 8021
        note = "Windows v1: FreeSWITCH service state and ESL-port reachability only. AMI checks, trunk state, channels, queues and the call-aware restart ladder are Linux/Asterisk only."
        db = $null
        recordings = $null
        certs = $null
        ts = [int][double]::Parse((Get-Date -UFormat %s))
    }
}


# --- Backup Manager Level 1 (Roadmap Phase 5 L1) -------------------------
# The Master sends the backup jobs for this node in the heartbeat
# response (``backup_jobs``) only when the job list changed. The agent
# caches the list in C:\ServerDoctor\backup_jobs.json and checks each
# target at most once a minute (60 s TTL, same pattern as the
# Telephony Pack), so a node with jobs pays one bounded scan a minute
# and a node with no jobs pays nothing at all: Get-BackupPayload
# returns $null without jobs, and the heartbeat carries no ``backups``
# field. Observation modes match the Linux agent exactly
# (newest_file / status_file); the Master decides RPO breach from the
# reported last-good time — the agent only reports what it observed.
$script:BACKUP_JOBS = @();
$script:BACKUP_JOBS_VERSION = 0;
$script:BACKUP_CACHE_AT = $null;
$script:BACKUP_CACHE = $null;
$BACKUP_JOBS_PATH = 'C:\ServerDoctor\backup_jobs.json';

function Load-BackupJobs {
    try {
        if (-not (Test-Path $BACKUP_JOBS_PATH)) { return }
        $data = Get-Content $BACKUP_JOBS_PATH -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        if ($null -ne $data.jobs) {
            $script:BACKUP_JOBS = @($data.jobs)
            $script:BACKUP_JOBS_VERSION = [int]$data.version
        }
    } catch { $script:BACKUP_JOBS = @(); $script:BACKUP_JOBS_VERSION = 0 }
}

function Save-BackupJobs {
    param($Payload)
    try {
        if ($null -eq $Payload -or $null -eq $Payload.jobs) { return }
        $jobs = @($Payload.jobs)
        foreach ($job in $jobs) {
            $target = [string]$job.target_path
            if (-not $target -or ($target -split '[\\/]' -contains '..')) { return }
            if ($target -in @('\', 'C:\', 'C:/')) { return }
            if ([string]$job.observation_mode -notin @('newest_file', 'status_file')) { return }
        }
        $version = 0
        try { $version = [int]$Payload.version } catch { $version = 0 }
        $same = ($jobs.Count -eq $script:BACKUP_JOBS.Count) -and ($version -eq $script:BACKUP_JOBS_VERSION)
        if ($same) {
            $old = ($script:BACKUP_JOBS | ConvertTo-Json -Compress -Depth 5)
            $new = ($jobs | ConvertTo-Json -Compress -Depth 5)
            if ($old -eq $new) { return }
        }
        $script:BACKUP_JOBS = $jobs
        $script:BACKUP_JOBS_VERSION = $version
        $script:BACKUP_CACHE = $null
        $script:BACKUP_CACHE_AT = $null
        $obj = @{ version = $version; jobs = $jobs } | ConvertTo-Json -Depth 5 -Compress
        [System.IO.File]::WriteAllText($BACKUP_JOBS_PATH, $obj)
    } catch { }
}

function Get-BackupNewest {
    param([string]$Path)
    # Returns @{ newest = [datetime] or $null; size = [long] }.
    # A file: its own time and size. A directory: children to depth 2,
    # at most 5000 files, so a huge recordings folder cannot stall the
    # heartbeat. Returns newest $null when the path holds no files.
    $out = @{ newest = $null; size = [long]0 }
    try {
        $item = Get-Item -LiteralPath $Path -ErrorAction Stop
        if ($item -is [System.IO.FileInfo]) {
            $out.newest = $item.LastWriteTime
            $out.size = [long]$item.Length
            return $out
        }
        if (-not ($item -is [System.IO.DirectoryInfo])) { return $out }
        $count = 0
        $files = Get-ChildItem -LiteralPath $Path -Recurse -Depth 2 -File -ErrorAction SilentlyContinue
        foreach ($f in $files) {
            $count++
            if ($count -gt 5000) { break }
            try {
                $out.size += [long]$f.Length
                if (($null -eq $out.newest) -or ($f.LastWriteTime -gt $out.newest)) { $out.newest = $f.LastWriteTime }
            } catch { }
        }
    } catch { }
    return $out
}

function Get-BackupStatusFile {
    param($Job)
    $statusPath = [string]$Job.status_file_path
    $success = [string]$Job.success_marker
    $failure = [string]$Job.failure_marker
    try {
        $item = Get-Item -LiteralPath $statusPath -ErrorAction Stop
        $size = [long]$item.Length
        $mtime = $item.LastWriteTime
    } catch {
        return @{ last_good_at = $null; size_bytes = 0; status = 'error'; error = "Status file not found: $statusPath" }
    }
    try {
        $lines = @(Get-Content -LiteralPath $statusPath -Tail 200 -ErrorAction Stop)
    } catch {
        return @{ last_good_at = $null; size_bytes = $size; status = 'error'; error = 'Status file unreadable.' }
    }
    $lastSuccess = -1; $lastFailure = -1
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($success -and ($lines[$i] -like "*$success*")) { $lastSuccess = $i }
        if ($failure -and ($lines[$i] -like "*$failure*")) { $lastFailure = $i }
    }
    $target = [string]$Job.target_path
    if ($target) {
        $found = Get-BackupNewest -Path $target
        if ($found.size -gt 0) { $size = $found.size }
    }
    if ($lastFailure -gt $lastSuccess) {
        return @{ last_good_at = $null; size_bytes = $size; status = 'fail'; error = 'Failure marker found in the status file.' }
    }
    if ($lastSuccess -ge 0) {
        $epoch = [int][double]::Parse((Get-Date $mtime -UFormat %s))
        return @{ last_good_at = $epoch; size_bytes = $size; status = 'ok'; error = '' }
    }
    return @{ last_good_at = $null; size_bytes = $size; status = 'unknown'; error = 'No success marker found in the status file.' }
}

function Get-BackupJobReport {
    param($Job)
    $jobId = $Job.job_id
    $mode = [string]$Job.observation_mode
    $target = [string]$Job.target_path
    $rpoHours = 24.0
    try { $rpoHours = [double]$Job.rpo_hours } catch { $rpoHours = 24.0 }
    if ($mode -eq 'status_file') {
        $r = Get-BackupStatusFile -Job $Job
        return @{ job_id = $jobId; last_good_at = $r.last_good_at; size_bytes = $r.size_bytes; status = $r.status; error = $r.error }
    }
    if (-not (Test-Path -LiteralPath $target)) {
        return @{ job_id = $jobId; last_good_at = $null; size_bytes = 0; status = 'error'; error = "Target not found: $target" }
    }
    $found = Get-BackupNewest -Path $target
    if ($null -eq $found.newest) {
        return @{ job_id = $jobId; last_good_at = $null; size_bytes = $found.size; status = 'unknown'; error = 'No backup files found under the target.' }
    }
    $ageHours = ((Get-Date) - $found.newest).TotalHours
    $status = 'ok'
    if ($ageHours -gt $rpoHours) { $status = 'stale' }
    $epoch = [int][double]::Parse((Get-Date $found.newest -UFormat %s))
    return @{ job_id = $jobId; last_good_at = $epoch; size_bytes = $found.size; status = $status; error = '' }
}

function Get-BackupPayload {
    # $null on a node with no backup jobs, so such a node sends
    # nothing extra at all. The check is cached for 60 s.
    if ($script:BACKUP_JOBS.Count -eq 0) { return $null }
    $now = Get-Date
    if (($null -ne $script:BACKUP_CACHE) -and ($null -ne $script:BACKUP_CACHE_AT) -and (($now - $script:BACKUP_CACHE_AT).TotalSeconds -lt 60)) {
        return $script:BACKUP_CACHE
    }
    $jobs = @()
    foreach ($job in $script:BACKUP_JOBS) {
        try { $jobs += (Get-BackupJobReport -Job $job) }
        catch { $jobs += @{ job_id = $job.job_id; last_good_at = $null; size_bytes = 0; status = 'error'; error = 'Backup check failed.' } }
    }
    $payload = @{ jobs = $jobs }
    $script:BACKUP_CACHE = $payload
    $script:BACKUP_CACHE_AT = $now
    return $payload
}

# --- SSL Manager (Phase A) helpers ---
# Design SSL-MANAGER-DESIGN.md section 5.3 / 8.5 / 9. Handlers run only on
# demand via the command loop below; nothing here runs on the heartbeat.
# The agent writes certificates only to Cert:\LocalMachine\My (and the
# WebHosting store for reads) via native cmdlets, never to disk paths.
function Test-SslHostname {
    param([string]$Hostname)
    if (-not $Hostname) { return $false }
    if ($Hostname.Length -gt 253) { return $false }
    if ($Hostname.StartsWith('.') -or $Hostname.EndsWith('.') -or $Hostname.StartsWith('-') -or $Hostname.EndsWith('-')) { return $false }
    if ($Hostname -match '\.\.') { return $false }
    return ($Hostname -match '^[A-Za-z0-9._-]+$')
}

function Get-SslDaysLeft {
    param([datetime]$NotAfter)
    return [math]::Floor(($NotAfter - (Get-Date)).TotalDays)
}

function Get-SslSha256Thumbprint {
    param($Cert)
    try {
        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        $hash = $sha256.ComputeHash($Cert.RawData)
        $sha256.Dispose()
        return (([System.BitConverter]::ToString($hash) -replace '-', ''))
    } catch { return '' }
}

function Format-SslOkResult {
    param([string]$Hostname, [string]$Thumbprint, [datetime]$NotAfter, [string]$Sha256Thumbprint = '')
    $days = Get-SslDaysLeft -NotAfter $NotAfter
    # NB-SSL-2: the master compares the SHA-256 fingerprint of the served
    # certificate, while $Cert.Thumbprint is the native SHA-1 thumbprint.
    # Report SHA-256 as the served fingerprint and keep the SHA-1 alongside
    # it, so the master can compare SHA-256 and fall back to SHA-1.
    $served = if ($Sha256Thumbprint) { $Sha256Thumbprint } else { $Thumbprint }
    $extra = if ($Sha256Thumbprint -and $Thumbprint -and ($Sha256Thumbprint -ne $Thumbprint)) { (' (sha1 {0})' -f $Thumbprint) } else { '' }
    return ("OK: {0} now serves {1}{2}, expires {3} ({4} days)." -f $Hostname, $served, $extra, $NotAfter.ToString('yyyy-MM-dd'), $days)
}

function Get-SslCertInfo {
    param($Cert, [string]$Store)
    $days = Get-SslDaysLeft -NotAfter $Cert.NotAfter
    # NB-SSL-4: include a hostname per discovered certificate (SAN DNS
    # names first, then the subject CN), so the master can upsert the row
    # instead of dropping it when the bound site is a URL or site name.
    $names = New-Object System.Collections.Generic.List[string]
    try {
        foreach ($entry in $Cert.Extensions) {
            if ($entry.Oid.Value -eq '2.5.29.17') {
                foreach ($m in ([regex]::Matches($entry.Format($true), 'DNS Name=([A-Za-z0-9._*-]+)'))) {
                    if (-not $names.Contains($m.Groups[1].Value)) { $names.Add($m.Groups[1].Value) }
                }
            }
        }
    } catch {}
    try {
        foreach ($d in $Cert.DnsNameList) {
            $s = [string]$d
            if ($s -and ($s -match '^[A-Za-z0-9._*-]+$') -and -not $names.Contains($s)) { $names.Add($s) }
        }
    } catch {}
    $hostname = ''
    if ($names.Count -gt 0) { $hostname = $names[0] }
    if (-not $hostname) {
        $cnMatch = [regex]::Match([string]$Cert.Subject, 'CN\s*=\s*([^,]+)')
        if ($cnMatch.Success) { $hostname = $cnMatch.Groups[1].Value.Trim() }
    }
    return @{
        thumbprint = [string]$Cert.Thumbprint
        sha256_thumbprint = (Get-SslSha256Thumbprint -Cert $Cert)
        hostname = $hostname
        hostnames = $names.ToArray()
        subject = [string]$Cert.Subject
        issuer = [string]$Cert.Issuer
        not_after = $Cert.NotAfter.ToString('yyyy-MM-dd HH:mm:ss')
        days_left = $days
        store = $Store
        bound_sites = @()
    }
}

function Get-SslServedCert {
    param([string]$Hostname, [int]$Port)
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $client.Connect('127.0.0.1', $Port)
        $stream = New-Object System.Net.Security.SslStream($client.GetStream(), $false, { param($s, $c, $ch, $e) return $true })
        $stream.AuthenticateAsClient($Hostname)
        $remote = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($stream.RemoteCertificate)
        $info = @{ thumbprint = [string]$remote.Thumbprint; not_after = $remote.NotAfter }
        $stream.Close(); $client.Close()
        return $info
    } catch { return $null }
}

function Get-SslNetshEntries {
    $entries = @()
    try {
        $raw = (& netsh.exe http show sslcert) -join "`n"
        $blocks = $raw -split "`n`n"
        foreach ($block in $blocks) {
            $hash = $null; $appid = $null; $hostPort = $null; $ipPort = $null
            foreach ($line in ($block -split "`n")) {
                $t = $line.Trim()
                if ($t -match '^Certificate Hash\s*:\s*(.+)$') { $hash = $Matches[1].Trim() }
                elseif ($t -match '^Application ID\s*:\s*(.+)$') { $appid = $Matches[1].Trim() }
                elseif ($t -match '^Hostname:port\s*:\s*(.+)$') { $hostPort = $Matches[1].Trim() }
                elseif ($t -match '^IP:port\s*:\s*(.+)$') { $ipPort = $Matches[1].Trim() }
            }
            if ($hash) {
                $key = $null; $host = ''; $port = 0
                if ($hostPort) { $key = ('hostnameport={0}' -f $hostPort); $parts = $hostPort -split ':'; $host = $parts[0]; $port = [int]$parts[1] }
                elseif ($ipPort) { $key = ('ipport={0}' -f $ipPort); $parts = $ipPort -split ':'; $host = ''; $port = [int]$parts[-1] }
                $entries += @{ key = $key; host = $host; port = $port; thumbprint = $hash; appid = $appid }
            }
        }
    } catch {}
    return $entries
}

function Get-SslBindingState {
    param([string]$TargetType, [string]$TargetSite, [string]$Hostname, [int]$Port)
    $state = @{ has_binding = $false; thumbprint = ''; appid = ''; sslflags = 0; key = '' }
    if ($TargetType -eq 'iis') {
        try {
            Import-Module WebAdministration -ErrorAction Stop
            $b = Get-WebBinding -Name $TargetSite -Protocol https -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($b) {
                $state.has_binding = $true
                if ($b.certificateHash) { $state.thumbprint = (($b.certificateHash | ForEach-Object { $_.ToString('X2') }) -join '') }
                if ($null -ne $b.sslFlags) { $state.sslflags = [int]$b.sslFlags }
            }
        } catch {}
    } else {
        foreach ($e in (Get-SslNetshEntries)) {
            if ($e.port -eq $Port -and (($e.host -eq $Hostname) -or ($e.host -eq ''))) {
                $state.has_binding = $true
                $state.thumbprint = [string]$e.thumbprint
                $state.appid = [string]$e.appid
                $state.key = [string]$e.key
                break
            }
        }
    }
    return $state
}

function Set-SslBinding {
    param([string]$Thumbprint, [string]$TargetType, [string]$TargetSite, [string]$Hostname, [int]$Port)
    $old = Get-SslBindingState -TargetType $TargetType -TargetSite $TargetSite -Hostname $Hostname -Port $Port
    try {
        if ($TargetType -eq 'iis') {
            Import-Module WebAdministration -ErrorAction Stop
            $binding = Get-WebBinding -Name $TargetSite -Protocol https -ErrorAction SilentlyContinue | Select-Object -First 1
            if (-not $binding) {
                New-WebBinding -Name $TargetSite -Protocol https -Port $Port -HostHeader $Hostname -SslFlags 1 -ErrorAction Stop | Out-Null
                $binding = Get-WebBinding -Name $TargetSite -Protocol https -ErrorAction SilentlyContinue | Select-Object -First 1
                if (-not $binding) { return @{ ok = $false; step = 'bind'; reason = 'IIS https binding could not be created for the site'; old = $old } }
            }
            $useSni = ($Hostname -ne '')
            try { $binding.sslFlags = if ($useSni) { 1 } else { 0 } } catch {}
            $binding.AddSslCertificate($Thumbprint, 'My')
        } else {
            $appid = $old.appid
            if (-not $appid) { $appid = ('{{{0}}}' -f [Guid]::NewGuid().ToString()) }
            if ($old.has_binding -and $old.key) {
                & netsh.exe http delete sslcert $old.key | Out-Null
            }
            $hostKey = ('hostnameport={0}:{1}' -f $Hostname, $Port)
            $addOut = (& netsh.exe http add sslcert $hostKey ("certhash={0}" -f $Thumbprint) ("appid={0}" -f $appid) certstorename=MY) -join "`n"
            if ($LASTEXITCODE -ne 0 -and $addOut -notmatch 'successfully') {
                $ipKey = ('ipport=0.0.0.0:{0}' -f $Port)
                $addOut = (& netsh.exe http add sslcert $ipKey ("certhash={0}" -f $Thumbprint) ("appid={0}" -f $appid) certstorename=MY) -join "`n"
                if ($LASTEXITCODE -ne 0 -and $addOut -notmatch 'successfully') {
                    throw "netsh http add sslcert failed"
                }
            }
        }
        return @{ ok = $true; old = $old }
    } catch {
        return @{ ok = $false; step = 'bind'; reason = [string]$_.Exception.Message; old = $old }
    }
}

function Restore-SslBinding {
    param($OldState, [string]$TargetType, [string]$TargetSite, [string]$Hostname, [int]$Port)
    try {
        if (-not $OldState) { return }
        if ($TargetType -eq 'iis') {
            Import-Module WebAdministration -ErrorAction SilentlyContinue
            if ($OldState.has_binding -and $OldState.thumbprint) {
                $binding = Get-WebBinding -Name $TargetSite -Protocol https -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($binding) {
                    try { $binding.sslFlags = [int]$OldState.sslflags } catch {}
                    $binding.AddSslCertificate($OldState.thumbprint, 'My')
                }
            } else {
                $binding = Get-WebBinding -Name $TargetSite -Protocol https -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($binding) { Remove-WebBinding -Name $TargetSite -Protocol https -Port $Port -HostHeader $Hostname -ErrorAction SilentlyContinue }
            }
        } else {
            $hostKey = ('hostnameport={0}:{1}' -f $Hostname, $Port)
            & netsh.exe http delete sslcert $hostKey | Out-Null
            & netsh.exe http delete sslcert ('ipport=0.0.0.0:{0}' -f $Port) | Out-Null
            if ($OldState.has_binding -and $OldState.thumbprint -and $OldState.key) {
                $appid = $OldState.appid
                if (-not $appid) { $appid = ('{{{0}}}' -f [Guid]::NewGuid().ToString()) }
                & netsh.exe http add sslcert $OldState.key ("certhash={0}" -f $OldState.thumbprint) ("appid={0}" -f $appid) certstorename=MY | Out-Null
            }
        }
    } catch {}
}

function Test-SslBindingMatches {
    param([string]$Thumbprint, [string]$Hostname, [int]$Port)
    $netshOk = $false
    foreach ($e in (Get-SslNetshEntries)) {
        if ($e.port -eq $Port -and $e.thumbprint -eq $Thumbprint) { $netshOk = $true }
    }
    $served = Get-SslServedCert -Hostname $Hostname -Port $Port
    if ($served) {
        return ($served.thumbprint -eq $Thumbprint)
    }
    return $netshOk
}

# Phase 7: OS patch scan (read-only, cached 6 h on disk) + install
# and runbook jobs. A fresh scan runs in a background job — a
# Windows Update search can take minutes — and writes the cache
# file; the next heartbeat picks it up. The scan never installs.
$script:PATCH_CACHE_PATH = 'C:\ServerDoctor\patch_cache.json'
$script:PATCH_CACHE_TTL_HOURS = 6
$script:PATCH_SCAN_JOB_NAME = 'ServerDoctorPatchScan'
function Invoke-PatchScan {
    $now = Get-Date
    $cached = $null
    try {
        if (Test-Path $script:PATCH_CACHE_PATH) {
            $cached = Get-Content $script:PATCH_CACHE_PATH -Raw -ErrorAction Stop | ConvertFrom-Json
            $scanned = [datetime]$cached.scanned_at
            if (($now - $scanned).TotalHours -lt $script:PATCH_CACHE_TTL_HOURS) {
                return @{ os_type='Windows'; manager='windows_update'; total_pending=[int]$cached.total_pending; security_pending=[int]$cached.security_pending; pending_names=@($cached.pending_names); scanned_at=[string]$cached.scanned_at; reboot_required=[bool]$cached.reboot_required }
            }
        }
    } catch {}
    try {
        $running = Get-Job -Name $script:PATCH_SCAN_JOB_NAME -ErrorAction SilentlyContinue | Where-Object { $_.State -eq 'Running' }
        if (-not $running) {
            Start-Job -Name $script:PATCH_SCAN_JOB_NAME -ScriptBlock {
                param($cachePath)
                $total = 0; $secTitles = @()
                try {
                    $session = New-Object -ComObject Microsoft.Update.Session
                    $searcher = $session.CreateUpdateSearcher()
                    $result = $searcher.Search("IsInstalled=0 and Type='Software'")
                    $total = $result.Updates.Count
                    foreach ($u in $result.Updates) {
                        $cats = @()
                        foreach ($c in $u.Categories) { $cats += [string]$c.Name }
                        if ($cats -match 'Security Updates') { $secTitles += [string]$u.Title }
                    }
                } catch { return }
                $reboot = $false
                try {
                    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $reboot = $true }
                    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $reboot = $true }
                    $pfr = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
                    if ($pfr -and $pfr.PendingFileRenameOperations) { $reboot = $true }
                } catch {}
                $scan = @{ os_type='Windows'; manager='windows_update'; total_pending=[int]$total; security_pending=[int]$secTitles.Count; pending_names=@($secTitles | Select-Object -First 50); scanned_at=(Get-Date).ToString('yyyy-MM-ddTHH:mm:ss'); reboot_required=[bool]$reboot }
                try { $scan | ConvertTo-Json -Compress | Set-Content $cachePath -Force } catch {}
            } -ArgumentList $script:PATCH_CACHE_PATH | Out-Null
        }
    } catch {}
    # A stale cache is better than nothing: the master keeps showing
    # the last scan (with its timestamp) until the fresh one lands.
    if ($cached) {
        return @{ os_type='Windows'; manager='windows_update'; total_pending=[int]$cached.total_pending; security_pending=[int]$cached.security_pending; pending_names=@($cached.pending_names); scanned_at=[string]$cached.scanned_at; reboot_required=[bool]$cached.reboot_required }
    }
    return $null
}

function Invoke-PatchInstallJob {
    # Approved patch install in a background job (it can take
    # minutes). The job posts its own result to the master.
    param($CmdId, $Payload)
    $mode = [string]$Payload.mode
    if (-not $mode) { $mode = 'security' }
    Start-Job -ScriptBlock {
        param($cmdId, $nodeId, $masterRes, $agentToken, $agentSecret, $mode)
        $resultOut = ""
        try {
            $session = New-Object -ComObject Microsoft.Update.Session
            $searcher = $session.CreateUpdateSearcher()
            $found = $searcher.Search("IsInstalled=0 and Type='Software'")
            $toInstall = New-Object -ComObject Microsoft.Update.UpdateColl
            foreach ($u in $found.Updates) {
                $cats = @()
                foreach ($c in $u.Categories) { $cats += [string]$c.Name }
                if ($mode -eq 'all' -or ($cats -match 'Security Updates')) { $toInstall.Add($u) | Out-Null }
            }
            if ($toInstall.Count -eq 0) {
                $resultOut = "OK: No updates to install (mode $mode). REBOOT_REQUIRED: no"
            } else {
                $installer = $session.CreateUpdateInstaller()
                $installer.Updates = $toInstall
                $res = $installer.Install()
                $reboot = [bool]$res.RebootRequired
                if ($res.ResultCode -eq 2) {
                    $resultOut = "OK: Installed $($toInstall.Count) update(s). REBOOT_REQUIRED: $(if ($reboot) { 'yes' } else { 'no' })"
                } else {
                    $resultOut = "FAILED: Windows Update install finished with result code $($res.ResultCode)."
                }
            }
        } catch {
            $resultOut = "FAILED: Patch install failed: $_"
        }
        try {
            $body = @{cmd_id=$cmdId; node_id=$nodeId; result=$resultOut; agent_token=$agentToken; agent_secret=$agentSecret} | ConvertTo-Json -Compress
            Invoke-RestMethod -Uri $masterRes -Method Post -Body $body -ContentType 'application/json' -TimeoutSec 10
        } catch {}
    } -ArgumentList $CmdId, $NODE_ID, $MASTER_RES, $AGENT_TOKEN, $AGENT_SECRET, $mode | Out-Null
}

function Invoke-RunbookJob {
    # Library script run in a background job. The script body is
    # written to a temp .ps1 file and executed; the file is deleted
    # after. The job posts the captured output itself.
    param($CmdId, $Payload)
    $bodyText = [string]$Payload.body
    Start-Job -ScriptBlock {
        param($cmdId, $nodeId, $masterRes, $agentToken, $agentSecret, $body)
        $tmp = Join-Path $env:TEMP ("sd-runbook-$cmdId.ps1")
        $resultOut = ""
        try {
            Set-Content -Path $tmp -Value $body -Force
            $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $tmp 2>&1 | Out-String
            $code = $LASTEXITCODE
            if ($out.Trim()) {
                $resultOut = $(if ($code -eq 0) { "OK: " } else { "FAILED: " }) + $out
            } else {
                $resultOut = if ($code -eq 0) { "OK: Script finished with no output." } else { "FAILED: Script failed with no output." }
            }
            if ($resultOut.Length -gt 50000) { $resultOut = $resultOut.Substring(0, 50000) + "`n... [OUTPUT TRUNCATED]" }
        } catch {
            $resultOut = "FAILED: Script run failed: $_"
        } finally {
            try { Remove-Item $tmp -Force -ErrorAction SilentlyContinue } catch {}
        }
        try {
            $b = @{cmd_id=$cmdId; node_id=$nodeId; result=$resultOut; agent_token=$agentToken; agent_secret=$agentSecret} | ConvertTo-Json -Compress
            Invoke-RestMethod -Uri $masterRes -Method Post -Body $b -ContentType 'application/json' -TimeoutSec 10
        } catch {}
    } -ArgumentList $CmdId, $NODE_ID, $MASTER_RES, $AGENT_TOKEN, $AGENT_SECRET, $bodyText | Out-Null
}

function Invoke-SslScan {
    param($Payload)
    try {
        $list = New-Object System.Collections.Generic.List[object]
        $netshEntries = Get-SslNetshEntries
        $iisMap = @{}
        try {
            Import-Module WebAdministration -ErrorAction Stop
            foreach ($b in (Get-WebBinding -Protocol https -ErrorAction SilentlyContinue)) {
                if ($b.certificateHash) {
                    $hash = (($b.certificateHash | ForEach-Object { $_.ToString('X2') }) -join '')
                    $siteName = [string]$b.ItemXPath
                    if ($siteName -match "@name='([^']+)'") { $siteName = $Matches[1] }
                    if (-not $iisMap.ContainsKey($hash)) { $iisMap[$hash] = New-Object System.Collections.Generic.List[string] }
                    $iisMap[$hash].Add($siteName)
                }
            }
        } catch {}
        foreach ($store in @('My', 'WebHosting')) {
            $path = ('Cert:\LocalMachine\{0}' -f $store)
            if (-not (Test-Path $path)) { continue }
            foreach ($cert in (Get-ChildItem -Path $path -ErrorAction SilentlyContinue)) {
                $info = Get-SslCertInfo -Cert $cert -Store $store
                $sites = New-Object System.Collections.Generic.List[string]
                foreach ($e in $netshEntries) {
                    if ($e.thumbprint -eq $cert.Thumbprint) {
                        if ($e.host) { $sites.Add(('https://{0}:{1}' -f $e.host, $e.port)) } else { $sites.Add(('https://*:{0}' -f $e.port)) }
                    }
                }
                if ($iisMap.ContainsKey($cert.Thumbprint)) { foreach ($s in $iisMap[$cert.Thumbprint]) { $sites.Add($s) } }
                $info.bound_sites = $sites.ToArray()
                # NB-SSL-4: if the cert itself carries no SAN/CN hostname,
                # fall back to the binding host (scheme and port stripped);
                # a wildcard or site-name binding never becomes the
                # hostname — the master then falls back to the subject CN.
                if (-not $info.hostname) {
                    foreach ($s in $sites) {
                        $h = ($s -replace '^https?://', '' -replace ':\d+$', '' -replace '/.*$', '').Trim()
                        if ($h -and $h -ne '*' -and (Test-SslHostname -Hostname $h)) { $info.hostname = $h; break }
                    }
                }
                $list.Add($info)
            }
        }
        return (ConvertTo-Json -InputObject $list.ToArray() -Compress -Depth 4)
    } catch {
        return ("FAILED: scan: {0}" -f [string]$_.Exception.Message)
    }
}

function Invoke-SslInstall {
    param($Payload)
    $tmpDir = $null
    $bindResult = $null
    try {
        $hostname = [string]$Payload.hostname
        $targetType = ([string]$Payload.target_type).ToLower()
        $format = ([string]$Payload.format).ToLower()
        if (-not $format) { $format = 'pfx' }
        $port = 443
        try { if ($Payload.port) { $port = [int]$Payload.port } } catch { return 'FAILED: validate: port is invalid' }
        if (-not (Test-SslHostname -Hostname $hostname)) { return 'FAILED: validate: hostname is invalid' }
        if ($targetType -notin @('iis', 'httpsys')) { return 'FAILED: validate: target_type must be iis or httpsys' }
        if ($format -notin @('pfx', 'pem')) { return 'FAILED: validate: format must be pfx or pem on Windows' }
        if ($port -lt 1 -or $port -gt 65535) { return 'FAILED: validate: port is out of range' }
        $targetSite = [string]$Payload.target_site
        if ($targetType -eq 'iis' -and -not $targetSite) { return 'FAILED: validate: target_site (IIS site name) is required' }
        $downloadUrl = [string]$Payload.download_url
        $baseUrl = ($MASTER_RES -replace '/api/v1/.*', '')
        if ($downloadUrl -and $downloadUrl.StartsWith('/')) {
            # Phase B: the ACME renewal worker has no request context, so
            # it sends a relative download path; resolve it against this
            # agent's own Master base URL (the same base the heartbeat uses).
            $downloadUrl = $baseUrl + $downloadUrl
        }
        if (-not $downloadUrl -or -not $downloadUrl.StartsWith('http')) { return 'FAILED: validate: download_url is missing or invalid' }
        if ($baseUrl.StartsWith('http') -and -not $downloadUrl.StartsWith($baseUrl)) { return 'FAILED: validate: download_url does not point at this Master' }
        $token = [string]$Payload.download_token
        if ($token -and $downloadUrl -notmatch 'token=') {
            $sep = if ($downloadUrl -match '\?') { '&' } else { '?' }
            $downloadUrl = $downloadUrl + $sep + 'token=' + [System.Uri]::EscapeDataString($token)
        }
        $tmpDir = Join-Path $env:TEMP ('sd_ssl_' + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
        $tmpPfx = Join-Path $tmpDir 'bundle.pfx'
        try {
            # NB-SSLB-3: the staged-bundle download is agent-authenticated
            # (node id + fleet token and/or per-agent secret, same as the
            # command-result posts). Without these headers the Master
            # answers 404 and the 404 JSON body then fails the SHA-256
            # check as a "checksum mismatch". The values are never logged.
            $dlHeaders = @{ 'x-node-id' = $NODE_ID }
            if ($AGENT_TOKEN) { $dlHeaders['x-agent-token'] = $AGENT_TOKEN }
            if ($AGENT_SECRET) { $dlHeaders['x-agent-secret'] = $AGENT_SECRET }
            Invoke-WebRequest -Uri $downloadUrl -UseBasicParsing -TimeoutSec 60 -Headers $dlHeaders -OutFile $tmpPfx -ErrorAction Stop
        } catch {
            return ("FAILED: download: {0}" -f [string]$_.Exception.Message)
        }
        if (-not (Test-Path $tmpPfx)) { return 'FAILED: download: file was not downloaded' }
        $wantHash = ([string]$Payload.sha256).ToLower()
        if ($wantHash) {
            $actualHash = (Get-FileHash -Path $tmpPfx -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower()
            if ($actualHash -ne $wantHash) { return 'FAILED: checksum mismatch' }
        }
        # Phase B: PEM input is converted on this node (OpenSSL, else
        # .NET), then installed exactly like a PFX upload. The conversion
        # password is generated here, used once for the import, and never
        # leaves this node. With use_agent_key the private key already
        # lives in the managed directory (written by ssl_csr); only the
        # issued chain comes in the bundle.
        $effectivePfxPassword = $null
        if ($format -eq 'pem') {
            $managedKey = $null
            if ($Payload.use_agent_key) {
                # NB-SSLB-1: the key from the latest CSR
                # (pending_privkey.pem) wins; privkey.pem is the fallback
                # for keys written before that fix.
                $managedDir = Get-SslManagedDir -Hostname $hostname
                $pendingKey = Join-Path $managedDir 'pending_privkey.pem'
                if (Test-Path $pendingKey) { $managedKey = $pendingKey }
                else { $managedKey = Join-Path $managedDir 'privkey.pem' }
                if (-not (Test-Path $managedKey)) { return ("FAILED: validate: agent key for {0} is missing; request a CSR first" -f $hostname) }
            }
            $pemPair = Get-SslPemPair -BundlePath $tmpPfx -WorkDir $tmpDir -KeyPath $managedKey
            if (-not $pemPair.ok) { return ("FAILED: validate: {0}" -f $pemPair.reason) }
            $convertedPfx = Join-Path $tmpDir 'converted.pfx'
            $generated = -join ((48..57 + 65..90 + 97..122) | Get-Random -Count 32 | ForEach-Object { [char]$_ })
            $conv = Convert-SslPemToPfx -CertPath $pemPair.cert -KeyPath $pemPair.key -PfxPath $convertedPfx -Password $generated
            if (-not $conv.ok) { return ("FAILED: convert: {0}" -f $conv.reason) }
            $tmpPfx = $convertedPfx
            $effectivePfxPassword = $generated
            $generated = $null
        }
        $pfxPassword = if ($effectivePfxPassword) { $effectivePfxPassword } else { $Payload.pfx_password }
        $securePass = if ($pfxPassword) { ConvertTo-SecureString -String ([string]$pfxPassword) -AsPlainText -Force } else { ConvertTo-SecureString -String '' -AsPlainText -Force }
        $pfxPassword = $null
        try {
            $cert = Import-PfxCertificate -FilePath $tmpPfx -CertStoreLocation 'Cert:\LocalMachine\My' -Password $securePass -ErrorAction Stop
        } catch {
            return ("FAILED: import: {0}" -f [string]$_.Exception.Message)
        }
        $securePass = $null
        $effectivePfxPassword = $null
        $thumbprint = [string]$cert.Thumbprint
        $sha256Thumbprint = Get-SslSha256Thumbprint -Cert $cert
        $notAfter = $cert.NotAfter
        $bindResult = Set-SslBinding -Thumbprint $thumbprint -TargetType $targetType -TargetSite $targetSite -Hostname $hostname -Port $port
        if (-not $bindResult.ok) {
            Restore-SslBinding -OldState $bindResult.old -TargetType $targetType -TargetSite $targetSite -Hostname $hostname -Port $port
            return ("FAILED: {0}: {1}" -f $bindResult.step, $bindResult.reason)
        }
        if (-not (Test-SslBindingMatches -Thumbprint $thumbprint -Hostname $hostname -Port $port)) {
            Restore-SslBinding -OldState $bindResult.old -TargetType $targetType -TargetSite $targetSite -Hostname $hostname -Port $port
            return 'FAILED: verify: served certificate does not match the installed certificate'
        }
        if ($Payload.use_agent_key) {
            # NB-SSLB-1: the pending key is now the live key (it was
            # imported into the store above); move it into place as
            # privkey.pem so the managed directory reflects the
            # installed pair. Best effort — the install already succeeded.
            try {
                $pendingKey = Join-Path (Get-SslManagedDir -Hostname $hostname) 'pending_privkey.pem'
                if (Test-Path $pendingKey) {
                    Move-Item -Path $pendingKey -Destination (Join-Path (Get-SslManagedDir -Hostname $hostname) 'privkey.pem') -Force -ErrorAction Stop
                }
            } catch {}
        }
        return (Format-SslOkResult -Hostname $hostname -Thumbprint $thumbprint -NotAfter $notAfter -Sha256Thumbprint $sha256Thumbprint)
    } catch {
        if ($bindResult -and $bindResult.old) {
            try {
                $hostname2 = [string]$Payload.hostname; $targetType2 = ([string]$Payload.target_type).ToLower()
                $targetSite2 = [string]$Payload.target_site; $port2 = 443
                try { if ($Payload.port) { $port2 = [int]$Payload.port } } catch {}
                Restore-SslBinding -OldState $bindResult.old -TargetType $targetType2 -TargetSite $targetSite2 -Hostname $hostname2 -Port $port2
            } catch {}
        }
        return ("FAILED: install: {0}" -f [string]$_.Exception.Message)
    } finally {
        if ($tmpDir -and (Test-Path $tmpDir)) { Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

function Invoke-SslSelfSigned {
    param($Payload)
    $thumbprint = ''
    $bindResult = $null
    try {
        $hostname = [string]$Payload.hostname
        $targetType = ([string]$Payload.target_type).ToLower()
        $port = 443
        $days = 365
        try {
            if ($Payload.port) { $port = [int]$Payload.port }
            if ($Payload.validity_days) { $days = [int]$Payload.validity_days }
        } catch { return 'FAILED: validate: port or validity_days is invalid' }
        if (-not (Test-SslHostname -Hostname $hostname)) { return 'FAILED: validate: hostname is invalid' }
        if ($targetType -notin @('iis', 'httpsys')) { return 'FAILED: validate: target_type must be iis or httpsys' }
        if ($port -lt 1 -or $port -gt 65535) { return 'FAILED: validate: port is out of range' }
        if ($days -lt 1 -or $days -gt 3650) { return 'FAILED: validate: validity_days must be between 1 and 3650' }
        $targetSite = [string]$Payload.target_site
        if ($targetType -eq 'iis' -and -not $targetSite) { return 'FAILED: validate: target_site (IIS site name) is required' }
        $notAfter = (Get-Date).AddDays($days)
        try {
            $cert = New-SelfSignedCertificate -DnsName $hostname -CertStoreLocation 'Cert:\LocalMachine\My' -NotAfter $notAfter -KeyLength 2048 -KeyUsage DigitalSignature,KeyEncipherment -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.1') -ErrorAction Stop
        } catch {
            return ("FAILED: generate: {0}" -f [string]$_.Exception.Message)
        }
        $thumbprint = [string]$cert.Thumbprint
        $sha256Thumbprint = Get-SslSha256Thumbprint -Cert $cert
        $bindResult = Set-SslBinding -Thumbprint $thumbprint -TargetType $targetType -TargetSite $targetSite -Hostname $hostname -Port $port
        if (-not $bindResult.ok) {
            Restore-SslBinding -OldState $bindResult.old -TargetType $targetType -TargetSite $targetSite -Hostname $hostname -Port $port
            Remove-Item -Path ('Cert:\LocalMachine\My\{0}' -f $thumbprint) -ErrorAction SilentlyContinue
            return ("FAILED: {0}: {1}" -f $bindResult.step, $bindResult.reason)
        }
        if (-not (Test-SslBindingMatches -Thumbprint $thumbprint -Hostname $hostname -Port $port)) {
            Restore-SslBinding -OldState $bindResult.old -TargetType $targetType -TargetSite $targetSite -Hostname $hostname -Port $port
            Remove-Item -Path ('Cert:\LocalMachine\My\{0}' -f $thumbprint) -ErrorAction SilentlyContinue
            return 'FAILED: verify: served certificate does not match the installed certificate'
        }
        return (Format-SslOkResult -Hostname $hostname -Thumbprint $thumbprint -NotAfter $cert.NotAfter -Sha256Thumbprint $sha256Thumbprint)
    } catch {
        if ($bindResult -and $bindResult.old) {
            try {
                $hostname2 = [string]$Payload.hostname; $targetType2 = ([string]$Payload.target_type).ToLower()
                $targetSite2 = [string]$Payload.target_site; $port2 = 443
                try { if ($Payload.port) { $port2 = [int]$Payload.port } } catch {}
                Restore-SslBinding -OldState $bindResult.old -TargetType $targetType2 -TargetSite $targetSite2 -Hostname $hostname2 -Port $port2
            } catch {}
        }
        return ("FAILED: selfsigned: {0}" -f [string]$_.Exception.Message)
    }
}

function Invoke-SslRemove {
    param($Payload)
    try {
        $hostname = [string]$Payload.hostname
        $targetType = ([string]$Payload.target_type).ToLower()
        if (-not $targetType) { $targetType = 'httpsys' }
        $port = 443
        try { if ($Payload.port) { $port = [int]$Payload.port } } catch { return 'FAILED: validate: port is invalid' }
        if (-not (Test-SslHostname -Hostname $hostname)) { return 'FAILED: validate: hostname is invalid' }
        if ($targetType -notin @('iis', 'httpsys')) { return 'FAILED: validate: target_type must be iis or httpsys' }
        $targetSite = [string]$Payload.target_site
        if ($targetType -eq 'iis' -and -not $targetSite) { return 'FAILED: validate: target_site (IIS site name) is required' }
        $thumbprint = [string]$Payload.thumbprint
        $state = Get-SslBindingState -TargetType $targetType -TargetSite $targetSite -Hostname $hostname -Port $port
        if (-not $thumbprint) { $thumbprint = $state.thumbprint }
        if (-not $state.has_binding -and -not $thumbprint) {
            return ("OK: {0} has no managed binding to remove." -f $hostname)
        }
        if ($state.has_binding) {
            try {
                if ($targetType -eq 'iis') {
                    Remove-WebBinding -Name $targetSite -Protocol https -Port $port -HostHeader $hostname -ErrorAction Stop
                } else {
                    $hostKey = ('hostnameport={0}:{1}' -f $hostname, $port)
                    & netsh.exe http delete sslcert $hostKey | Out-Null
                    if ($state.key -and $state.key.StartsWith('ipport=')) {
                        & netsh.exe http delete sslcert $state.key | Out-Null
                    }
                }
            } catch {
                return ("FAILED: unbind: {0}" -f [string]$_.Exception.Message)
            }
        }
        if ($thumbprint) {
            $stillBound = $false
            foreach ($e in (Get-SslNetshEntries)) {
                if ($e.thumbprint -eq $thumbprint) { $stillBound = $true }
            }
            if (-not $stillBound) {
                try {
                    Import-Module WebAdministration -ErrorAction SilentlyContinue
                    foreach ($b in (Get-WebBinding -Protocol https -ErrorAction SilentlyContinue)) {
                        if ($b.certificateHash) {
                            $hash = (($b.certificateHash | ForEach-Object { $_.ToString('X2') }) -join '')
                            if ($hash -eq $thumbprint) { $stillBound = $true }
                        }
                    }
                } catch {}
            }
            if (-not $stillBound) {
                Remove-Item -Path ('Cert:\LocalMachine\My\{0}' -f $thumbprint) -ErrorAction SilentlyContinue
            }
        }
        $served = Get-SslServedCert -Hostname $hostname -Port $port
        if ($served -and $thumbprint -and $served.thumbprint -eq $thumbprint) {
            return 'FAILED: verify: endpoint still serves the removed certificate'
        }
        return ("OK: {0} certificate removed." -f $hostname)
    } catch {
        return ("FAILED: remove: {0}" -f [string]$_.Exception.Message)
    }
}

# --- SSL Manager (Phase B) helpers ---
# Design SSL-MANAGER-DESIGN.md section 13. The private key is generated
# on this node and never leaves it; only the public CSR is returned.
# The challenge server is transient: one path, one token, auto-stops.
# Managed files live under C:\ServerDoctor\ssl\<hostname>\ (SYSTEM +
# Administrators only, best effort). PEM conversion uses OpenSSL when
# present, else the .NET certificate APIs (PowerShell 7); when neither
# is available the action fails honestly instead of pretending.

$script:SslChallengeJobs = @{}

function Get-SslManagedDir {
    param([string]$Hostname)
    $dir = Join-Path 'C:\ServerDoctor\ssl' $Hostname
    try {
        if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
        try {
            $acl = Get-Acl $dir
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($u in @('SYSTEM', 'BUILTIN\Administrators')) {
                $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($u, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
                $acl.AddAccessRule($rule)
            }
            Set-Acl $dir $acl
        } catch {}
    } catch {}
    return $dir
}

function Get-SslPemPair {
    param([string]$BundlePath, [string]$WorkDir, [string]$KeyPath)
    # Extract a PEM certificate (+ key, unless -KeyPath overrides it with
    # the managed key) from a downloaded bundle: zip via Expand-Archive,
    # raw PEM via regex split. Returns @{ok; cert; key; reason}.
    try {
        $certPath = $null
        $keyFound = $KeyPath
        $head = [System.IO.File]::ReadAllBytes($BundlePath) | Select-Object -First 2
        if ($head -and $head[0] -eq 0x50 -and $head[1] -eq 0x4B) {
            $extractDir = Join-Path $WorkDir 'pem'
            New-Item -ItemType Directory -Force -Path $extractDir | Out-Null
            Expand-Archive -Path $BundlePath -DestinationPath $extractDir -Force -ErrorAction Stop
            foreach ($f in (Get-ChildItem -Path $extractDir -Recurse -File -ErrorAction SilentlyContinue)) {
                $n = $f.Name.ToLower()
                if ($n -in @('fullchain.pem', 'cert.pem', 'certificate.pem', 'chain.pem')) { $certPath = $f.FullName }
                elseif (-not $KeyPath -and $n -in @('privkey.pem', 'key.pem', 'private.key')) { $keyFound = $f.FullName }
            }
        } else {
            $text = [System.IO.File]::ReadAllText($BundlePath)
            $certMatches = [regex]::Matches($text, '-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', 'Singleline')
            if ($certMatches.Count -eq 0) { return @{ ok = $false; reason = 'bundle missing certificate' } }
            $certPath = Join-Path $WorkDir 'cert.pem'
            $blocks = @()
            foreach ($m in $certMatches) { $blocks += $m.Value }
            [System.IO.File]::WriteAllText($certPath, (($blocks -join "`n") + "`n"))
            if (-not $KeyPath) {
                $keyMatch = [regex]::Match($text, '-----BEGIN (?:RSA PRIVATE KEY|EC PRIVATE KEY|PRIVATE KEY)-----.*?-----END (?:RSA PRIVATE KEY|EC PRIVATE KEY|PRIVATE KEY)-----', 'Singleline')
                if ($keyMatch.Success) {
                    $keyFound = Join-Path $WorkDir 'key.pem'
                    [System.IO.File]::WriteAllText($keyFound, ($keyMatch.Value + "`n"))
                }
            }
        }
        if (-not $certPath -or -not (Test-Path $certPath)) { return @{ ok = $false; reason = 'bundle missing certificate' } }
        if (-not $keyFound -or -not (Test-Path $keyFound)) { return @{ ok = $false; reason = 'bundle missing private key' } }
        return @{ ok = $true; cert = $certPath; key = $keyFound }
    } catch {
        return @{ ok = $false; reason = [string]$_.Exception.Message }
    }
}

function Convert-SslPemToPfx {
    param([string]$CertPath, [string]$KeyPath, [string]$PfxPath, [string]$Password)
    # Convert a PEM cert+key to PFX. OpenSSL first; else the .NET
    # CreateFromPemFile API (PowerShell 7 / .NET 5+). Returns
    # @{ok; reason}. The password is used once and cleared by callers.
    try {
        $openssl = Get-Command openssl -ErrorAction SilentlyContinue
        if ($openssl) {
            & $openssl.Source @('pkcs12', '-export', '-out', $PfxPath, '-inkey', $KeyPath, '-in', $CertPath, '-password', ('pass:' + $Password)) | Out-Null
            if ($LASTEXITCODE -eq 0 -and (Test-Path $PfxPath)) { return @{ ok = $true } }
            return @{ ok = $false; reason = 'openssl pkcs12 conversion failed' }
        }
        try {
            $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile($CertPath, $KeyPath)
        } catch {
            return @{ ok = $false; reason = 'PEM to PFX conversion needs OpenSSL or PowerShell 7 on this node' }
        }
        $secure = ConvertTo-SecureString -String $Password -AsPlainText -Force
        $pfxBytes = $cert.Export('Pfx', $secure)
        $secure = $null
        [System.IO.File]::WriteAllBytes($PfxPath, $pfxBytes)
        return @{ ok = $true }
    } catch {
        return @{ ok = $false; reason = [string]$_.Exception.Message }
    }
}

function Invoke-SslCsr {
    param($Payload)
    try {
        $hostname = [string]$Payload.hostname
        if (-not (Test-SslHostname -Hostname $hostname)) { return 'FAILED: validate: hostname is invalid' }
        $dir = Get-SslManagedDir -Hostname $hostname
        # NB-SSLB-1: the new key goes to pending_privkey.pem, NEVER to
        # privkey.pem. The live privkey.pem belongs to the certificate
        # currently serving traffic; overwriting it here would leave the
        # installed cert without its matching key and would make PEM->PFX
        # conversion of the installed pair fail. The pending key becomes
        # the live key only when the new certificate is installed.
        $keyPath = Join-Path $dir 'pending_privkey.pem'
        $csrPath = Join-Path $dir 'request.csr.pem'
        $openssl = Get-Command openssl -ErrorAction SilentlyContinue
        if ($openssl) {
            & $openssl.Source @('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', $keyPath, '-out', $csrPath, '-subj', ('/CN=' + $hostname), '-addext', ('subjectAltName=DNS:' + $hostname)) | Out-Null
            if ($LASTEXITCODE -ne 0) {
                & $openssl.Source @('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', $keyPath, '-out', $csrPath, '-subj', ('/CN=' + $hostname)) | Out-Null
            }
            if ($LASTEXITCODE -ne 0 -or -not (Test-Path $csrPath) -or -not (Test-Path $keyPath)) {
                return 'FAILED: generate: OpenSSL could not generate the CSR'
            }
        } else {
            # No OpenSSL: try the .NET CertificateRequest API (PowerShell 7).
            # On Windows PowerShell 5.1 (.NET Framework) the PKCS#8 key
            # export below is unavailable and this fails honestly.
            try {
                $rsa = [System.Security.Cryptography.RSA]::Create(2048)
                $req = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest(('CN=' + $hostname), $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
                $san = New-Object System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder
                $san.AddDnsName($hostname)
                $req.CertificateExtensions.Add($san.Build())
                $csrDer = $req.CreateSigningRequest()
                $csrPem = ("-----BEGIN CERTIFICATE REQUEST-----`n" + [Convert]::ToBase64String($csrDer, 'InsertLineBreaks') + "`n-----END CERTIFICATE REQUEST-----")
                $keyDer = $rsa.ExportPkcs8PrivateKey()
                $keyPem = ("-----BEGIN PRIVATE KEY-----`n" + [Convert]::ToBase64String($keyDer, 'InsertLineBreaks') + "`n-----END PRIVATE KEY-----")
                [System.IO.File]::WriteAllText($csrPath, ($csrPem + "`n"))
                [System.IO.File]::WriteAllText($keyPath, ($keyPem + "`n"))
            } catch {
                return 'FAILED: generate: CSR generation needs OpenSSL on this Windows node (install OpenSSL or use the manual upload flow)'
            }
        }
        try {
            $acl = Get-Acl $keyPath
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($u in @('SYSTEM', 'BUILTIN\Administrators')) {
                $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($u, 'FullControl', 'Allow')
                $acl.AddAccessRule($rule)
            }
            Set-Acl $keyPath $acl
        } catch {}
        $pem = [System.IO.File]::ReadAllText($csrPath)
        if ($pem -notmatch '-----BEGIN CERTIFICATE REQUEST-----') { return 'FAILED: generate: CSR file is not a valid CSR' }
        # The private key is NEVER included in the result: it stays in
        # the managed directory on this node.
        return ("OK: CSR for {0}:`n{1}" -f $hostname, $pem.Trim())
    } catch {
        return ("FAILED: csr: {0}" -f [string]$_.Exception.Message)
    }
}

function Invoke-SslAcmeChallenge {
    param($Payload)
    try {
        $hostname = [string]$Payload.hostname
        $token = [string]$Payload.token
        $keyAuth = [string]$Payload.key_authorization
        $port = 80
        try { if ($Payload.challenge_port) { $port = [int]$Payload.challenge_port } } catch { return 'FAILED: validate: challenge_port is invalid' }
        $duration = 300
        try { if ($Payload.duration_seconds) { $duration = [int]$Payload.duration_seconds } } catch { return 'FAILED: validate: duration_seconds is invalid' }
        if (-not (Test-SslHostname -Hostname $hostname)) { return 'FAILED: validate: hostname is invalid' }
        if (-not $token -or $token -notmatch '^[A-Za-z0-9_-]+$' -or $token.Length -gt 128) { return 'FAILED: validate: challenge token is invalid' }
        if (-not $keyAuth -or $keyAuth.Length -gt 512 -or $keyAuth -notmatch '\.') { return 'FAILED: validate: key authorization is invalid' }
        if ($port -lt 1 -or $port -gt 65535) { return 'FAILED: validate: challenge_port is out of range' }
        if ($duration -lt 30 -or $duration -gt 600) { return 'FAILED: validate: duration_seconds must be between 30 and 600' }
        if ($script:SslChallengeJobs.ContainsKey($token)) {
            $existing = $script:SslChallengeJobs[$token]
            if ($existing -and $existing.State -eq 'Running') {
                return ("OK: challenge server already running on port {0} for token {1}." -f $port, $token)
            }
        }
        $job = Start-Job -ScriptBlock {
            param($Token, $KeyAuth, $Port, $Duration)
            $listener = New-Object System.Net.HttpListener
            $listener.Prefixes.Add(('http://+:{0}/.well-known/acme-challenge/' -f $Port))
            $listener.Start()
            $deadline = (Get-Date).AddSeconds($Duration)
            try {
                while ((Get-Date) -lt $deadline) {
                    $async = $listener.BeginGetContext($null, $null)
                    if (-not $async.AsyncWaitHandle.WaitOne(1000)) { continue }
                    try { $ctx = $listener.EndGetContext($async) } catch { continue }
                    $resp = $ctx.Response
                    try {
                        if ($ctx.Request.Url.AbsolutePath -eq ('/.well-known/acme-challenge/' + $Token)) {
                            $bytes = [Text.Encoding]::ASCII.GetBytes($KeyAuth)
                            $resp.StatusCode = 200
                            $resp.ContentType = 'text/plain'
                            $resp.ContentLength64 = $bytes.Length
                            $resp.OutputStream.Write($bytes, 0, $bytes.Length)
                        } else {
                            $resp.StatusCode = 404
                            $resp.ContentLength64 = 0
                        }
                    } catch {}
                    try { $resp.OutputStream.Close() } catch {}
                }
            } finally {
                try { $listener.Stop() } catch {}
            }
        } -ArgumentList @($token, $keyAuth, $port, $duration)
        Start-Sleep -Seconds 1
        if ($job.State -eq 'Failed') {
            $err = ''
            try { $err = (($job.ChildJobs[0].JobStateInfo.Reason.Message) -join ' ') } catch {}
            try { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue } catch {}
            return ("FAILED: listen: could not start the challenge server on port {0}: {1}" -f $port, $err)
        }
        $script:SslChallengeJobs[$token] = $job
        return ("OK: challenge server running on port {0} for token {1} (up to {2} seconds)." -f $port, $token, $duration)
    } catch {
        return ("FAILED: challenge: {0}" -f [string]$_.Exception.Message)
    }
}

function Invoke-SslAcmeChallengeStop {
    param($Payload)
    try {
        $token = [string]$Payload.token
        if ($token) {
            if ($script:SslChallengeJobs.ContainsKey($token)) {
                $job = $script:SslChallengeJobs[$token]
                try { Stop-Job -Job $job -ErrorAction SilentlyContinue; Remove-Job -Job $job -Force -ErrorAction SilentlyContinue } catch {}
                $script:SslChallengeJobs.Remove($token)
                return ("OK: challenge server stopped for token {0}." -f $token)
            }
            return ("OK: no challenge server was running for token {0}." -f $token)
        }
        $stopped = 0
        foreach ($t in @($script:SslChallengeJobs.Keys)) {
            try { Stop-Job -Job $script:SslChallengeJobs[$t] -ErrorAction SilentlyContinue; Remove-Job -Job $script:SslChallengeJobs[$t] -Force -ErrorAction SilentlyContinue } catch {}
            $script:SslChallengeJobs.Remove($t)
            $stopped += 1
        }
        return ("OK: stopped {0} challenge server(s)." -f $stopped)
    } catch {
        return ("FAILED: challenge-stop: {0}" -f [string]$_.Exception.Message)
    }
}

function Invoke-SslPemToPfx {
    param($Payload)
    try {
        $hostname = [string]$Payload.hostname
        $password = [string]$Payload.pfx_password
        if (-not (Test-SslHostname -Hostname $hostname)) { return 'FAILED: validate: hostname is invalid' }
        if (-not $password -or $password.Length -gt 128) { return 'FAILED: validate: pfx_password is required (max 128 characters)' }
        $dir = Get-SslManagedDir -Hostname $hostname
        $certPath = Join-Path $dir 'fullchain.pem'
        $keyPath = Join-Path $dir 'privkey.pem'
        if (-not (Test-Path $certPath) -or -not (Test-Path $keyPath)) {
            return ("FAILED: validate: no managed PEM certificate and key for {0} on this node" -f $hostname)
        }
        $pfxPath = Join-Path $dir 'cert.pfx'
        $conv = Convert-SslPemToPfx -CertPath $certPath -KeyPath $keyPath -PfxPath $pfxPath -Password $password
        $password = $null
        if (-not $conv.ok) { return ("FAILED: convert: {0}" -f $conv.reason) }
        try {
            $acl = Get-Acl $pfxPath
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($u in @('SYSTEM', 'BUILTIN\Administrators')) {
                $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($u, 'FullControl', 'Allow')
                $acl.AddAccessRule($rule)
            }
            Set-Acl $pfxPath $acl
        } catch {}
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($certPath)
        $sha256 = Get-SslSha256Thumbprint -Cert $cert
        return ("OK: {0} PFX ready, thumbprint {1}, path {2}." -f $hostname, $sha256, $pfxPath)
    } catch {
        return ("FAILED: convert: {0}" -f [string]$_.Exception.Message)
    }
}

# --- Backup Manager Level 2 (Roadmap Phase 5 L2) -------------------------
# Orchestration, Windows mirror of the Linux agent: the Master-owned
# policy rides the L1 job list down the heartbeat. The agent wraps a
# proven engine — restic, borg, or a stdlib-equivalent native
# fallback (copy + SHA-256 manifest) when neither binary exists on
# the node — and reports run results, restore-test results and
# restore outcomes in the heartbeat.
#
# Safety rules (same as Linux, enforced here too):
# - Nothing runs without a policy that names a repository.
# - One backup run at a time per agent, in a background job
#   (Start-Job); the heartbeat loop never blocks on a backup.
#   Results come back as JSON files in the outbox directory and
#   are picked up by the main loop.
# - Low priority: the engine process runs BelowNormal.
# - The repository password is generated here, stored in a file
#   with an owner-only ACL, and NEVER sent to the Master.
# - A restore test restores the canary file into a fresh temp dir
#   only, hashes it, compares with the hash recorded at backup
#   time, and deletes the temp dir. It never writes over live data.
# - A wizard restore is refused before a byte is written when the
#   destination is the filesystem root, a system directory, or the
#   job's live source, or when the snapshot is larger than the
#   policy's max_restore_bytes.
# - Borg append-only is the only engine-enforced immutability:
#   restic has no append-only option for local repos in 0.16.4,
#   so a restic policy that asks for append-only records
#   enforced=False with the reason.
# - VSS is NOT built: the native engine copies files that are not
#   locked; a locked file fails that file with the reason recorded.
# - Honest limit: this Windows code mirrors the Linux code but was
#   not executed on a real Windows node on the builder VM (no
#   Windows node was available), exactly like every other Windows
#   agent path in this codebase.
$BACKUP_L2_STATE_PATH = 'C:\ServerDoctor\backup_l2_state.json';
$BACKUP_L2_REPO_PASS_PATH = 'C:\ServerDoctor\backup_repo.pass';
$BACKUP_L2_OUT_DIR = 'C:\ServerDoctor\backup_l2_out';
$script:BACKUP_L2_STATE = @{};
$script:BACKUP_L2_OUTBOX = @();
$script:BACKUP_L2_SENT = @();
$script:BACKUP_L2_LAST_DUE_CHECK = $null;
$script:BACKUP_L2_RUNNING = $false;
$script:BACKUP_L2_PENDING_RESTORES = @{};

function Load-BackupL2State {
    try {
        if (-not (Test-Path $BACKUP_L2_STATE_PATH)) { return }
        $data = Get-Content $BACKUP_L2_STATE_PATH -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        if ($null -ne $data.jobs) {
            $script:BACKUP_L2_STATE = @{}
            foreach ($p in $data.jobs.PSObject.Properties) { $script:BACKUP_L2_STATE[$p.Name] = $p.Value }
        }
        if ($null -ne $data.outbox) { $script:BACKUP_L2_OUTBOX = @($data.outbox) }
    } catch { $script:BACKUP_L2_STATE = @{}; $script:BACKUP_L2_OUTBOX = @() }
}

function Save-BackupL2State {
    try {
        $obj = @{ jobs = $script:BACKUP_L2_STATE; outbox = $script:BACKUP_L2_OUTBOX } | ConvertTo-Json -Depth 10 -Compress
        [System.IO.File]::WriteAllText($BACKUP_L2_STATE_PATH, $obj)
    } catch { }
}

function Get-BackupL2Engines {
    return @{ restic = [bool](Get-Command restic -ErrorAction SilentlyContinue); borg = [bool](Get-Command borg -ErrorAction SilentlyContinue) }
}

function Get-BackupL2ResolvedEngine {
    param($Requested, $Engines)
    $req = ([string]$Requested).ToLower()
    if (-not $Engines) { $Engines = Get-BackupL2Engines }
    if ($req -eq 'auto') {
        if ($Engines.restic) { return 'restic' }
        if ($Engines.borg) { return 'borg' }
        return 'native'
    }
    if ($req -eq 'native') { return 'native' }
    if ($req -in @('restic', 'borg')) {
        if ($Engines.$req) { return $req }
        return $null
    }
    return $null
}

function Get-BackupL2RepoPasswordPath {
    try {
        if (Test-Path $BACKUP_L2_REPO_PASS_PATH) {
            $pw = (Get-Content $BACKUP_L2_REPO_PASS_PATH -Raw -ErrorAction Stop).Trim()
            if ($pw) { return $BACKUP_L2_REPO_PASS_PATH }
        }
        $bytes = New-Object byte[] 24
        [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
        $pw = [Convert]::ToBase64String($bytes)
        [System.IO.File]::WriteAllText($BACKUP_L2_REPO_PASS_PATH, $pw)
        $acl = Get-Acl $BACKUP_L2_REPO_PASS_PATH
        $acl.SetAccessRuleProtection($true, $false)
        $acl.Access | ForEach-Object { $acl.RemoveAccessRule($_) | Out-Null }
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            [System.Security.Principal.WindowsIdentity]::GetCurrent().Name, 'FullControl', 'Allow')))
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            'NT AUTHORITY\SYSTEM', 'FullControl', 'Allow')))
        Set-Acl $BACKUP_L2_REPO_PASS_PATH $acl
        return $BACKUP_L2_REPO_PASS_PATH
    } catch { return $null }
}

function Test-BackupL2InWindow {
    param($Policy)
    $start = [string]$Policy.window_start
    $end = [string]$Policy.window_end
    if (-not $start -or -not $end) { return $true }
    try {
        $s = [int]($start -split ':')[0] * 60 + [int]($start -split ':')[1]
        $e = [int]($end -split ':')[0] * 60 + [int]($end -split ':')[1]
    } catch { return $true }
    $mins = (Get-Date).Hour * 60 + (Get-Date).Minute
    if ($s -le $e) { return ($mins -ge $s -and $mins -lt $e) }
    return ($mins -ge $s -or $mins -lt $e)
}

function Test-BackupL2IsDue {
    param($State, $Policy)
    $hours = 24.0
    try { $hours = [double]$Policy.schedule_hours } catch { $hours = 24.0 }
    $last = 0.0
    try { $last = [double]$State.last_run_at } catch { $last = 0.0 }
    if ($last -gt 0) {
        $nowEpoch = (Get-Date).ToUniversalTime().Subtract([datetime]'1970-01-01').TotalSeconds
        if ((($nowEpoch - $last) / 3600.0) -lt $hours) { return $false }
    }
    return (Test-BackupL2InWindow -Policy $Policy)
}

function Get-BackupL2Canary {
    param($Job, $Policy)
    # Returns @{ rel_path; sha256; size_bytes } or $null. The policy
    # may name a canary file; otherwise the smallest regular file of
    # at most 1 MiB found in a bounded scan of the source.
    $target = [string]$Job.target_path
    $named = [string]$Policy.canary_rel_path
    if ($named) {
        $path = Join-Path $target $named
        try {
            $item = Get-Item -LiteralPath $path -ErrorAction Stop
            if (($item -is [System.IO.FileInfo]) -and ($item.Length -le 1MB)) {
                $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower()
                return @{ rel_path = ($named -replace '\\', '/'); sha256 = $hash; size_bytes = [long]$item.Length }
            }
        } catch { }
        return $null
    }
    $best = $null
    try {
        $item = Get-Item -LiteralPath $target -ErrorAction Stop
        if ($item -is [System.IO.FileInfo]) {
            if ($item.Length -le 1MB) { $best = $item }
        } elseif ($item -is [System.IO.DirectoryInfo]) {
            $files = Get-ChildItem -LiteralPath $target -Recurse -Depth 3 -File -ErrorAction SilentlyContinue | Select-Object -First 5000
            foreach ($f in $files) {
                if (($f.Length -gt 0) -and ($f.Length -le 1MB) -and (($null -eq $best) -or ($f.Length -lt $best.Length))) { $best = $f }
            }
        }
    } catch { return $null }
    if ($null -eq $best) { return $null }
    try {
        $hash = (Get-FileHash -LiteralPath $best.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower()
        $rel = $best.FullName.Substring($target.Length).TrimStart('\', '/') -replace '\\', '/'
        return @{ rel_path = $rel; sha256 = $hash; size_bytes = [long]$best.Length }
    } catch { return $null }
}

# The background job scriptblock. It is self-contained (a Start-Job
# runs in its own process and cannot see this script's functions):
# it receives primitives only — mode, job JSON, policy JSON, the
# outbox directory and the repo password path — runs one engine
# operation, and writes exactly one report JSON file. The main loop
# picks the file up, posts any command result, and forwards the
# report in the next heartbeat.
$script:BACKUP_L2_JOB = {
    param($Mode, $JobJson, $PolicyJson, $OutDir, $PassPath, $PayloadJson)
    $job = $JobJson | ConvertFrom-Json
    $policy = $PolicyJson | ConvertFrom-Json
    $payload = $null
    if ($PayloadJson) { $payload = $PayloadJson | ConvertFrom-Json }
    $reportId = [guid]::NewGuid().ToString()
    $started = [int][double]::Parse((Get-Date -UFormat %s))
    $target = [string]$job.target_path
    $repo = [string]$policy.repo_path
    $engines = @{ restic = [bool](Get-Command restic -ErrorAction SilentlyContinue); borg = [bool](Get-Command borg -ErrorAction SilentlyContinue) }
    $req = ([string]$policy.engine).ToLower()
    if ($req -eq 'auto') { $engine = if ($engines.restic) { 'restic' } elseif ($engines.borg) { 'borg' } else { 'native' } }
    elseif ($req -eq 'native') { $engine = 'native' }
    elseif ($req -in @('restic', 'borg')) { $engine = if ($engines.$req) { $req } else { $null } }
    else { $engine = $null }
    function Write-L2Out { param($Obj) $Obj.report_id = $reportId; $Obj | ConvertTo-Json -Depth 10 -Compress | Set-Content -LiteralPath (Join-Path $OutDir ("$reportId.json")) -Force }
    function Invoke-L2Engine {
        param($Exe, $Args, $EnvVars, $TimeoutSec, $WorkDir)
        $outFile = Join-Path $env:TEMP ("sd-l2-out-$reportId.txt")
        $errFile = Join-Path $env:TEMP ("sd-l2-err-$reportId.txt")
        try {
            foreach ($k in @($EnvVars.Keys)) { Set-Item "env:$k" $EnvVars[$k] }
            $psi = @{ FilePath = $Exe; ArgumentList = $Args; WindowStyle = 'Hidden'; RedirectStandardOutput = $outFile; RedirectStandardError = $errFile; PassThru = $true }
            if ($WorkDir) { $psi.WorkingDirectory = $WorkDir }
            $proc = Start-Process @psi
            try { $proc.PriorityClass = 'BelowNormal' } catch { }
            if (-not $proc.WaitForExit($TimeoutSec * 1000)) { try { $proc.Kill() } catch { }; return @{ rc = -1; out = ''; err = "Engine timed out after $TimeoutSec seconds." } }
            $out = ''; $err = ''
            if (Test-Path $outFile) { $out = Get-Content $outFile -Raw -ErrorAction SilentlyContinue }
            if (Test-Path $errFile) { $err = Get-Content $errFile -Raw -ErrorAction SilentlyContinue }
            Remove-Item $outFile, $errFile -Force -ErrorAction SilentlyContinue
            return @{ rc = [int]$proc.ExitCode; out = [string]$out; err = [string]$err }
        } finally {
            foreach ($k in @($EnvVars.Keys)) { Remove-Item "env:$k" -ErrorAction SilentlyContinue }
        }
    }
    if ($null -eq $engine) {
        $fail = @{ kind = $Mode; job_id = $job.job_id; status = 'fail'; started_at = $started; finished_at = [int][double]::Parse((Get-Date -UFormat %s)); engine = ''; engine_requested = $req; error = "Requested backup engine '$req' is not installed on this node." }
        if ($Mode -eq 'restore') { $fail.status = 'failed'; $fail.result = "FAILED: Requested backup engine '$req' is not installed on this node."; $fail.restore_id = $payload.restore_id; $fail.cmd_id = $payload.cmd_id }
        Write-L2Out -Obj $fail
        return
    }
    if ($engine -eq 'restic') { $envVars = @{ RESTIC_PASSWORD_FILE = $PassPath } }
    elseif ($engine -eq 'borg') { $envVars = @{ BORG_PASSCOMMAND = "cmd /c type `"$PassPath`""; BORG_RELOCATED_REPO_ACCESS_IS_OK = 'yes'; BORG_REPO = $repo } }
    else { $envVars = @{} }
    if ($Mode -eq 'backup') {
        $appendNote = ''
        $appendEnforced = $false
        if ($engine -eq 'restic') {
            $probe = Invoke-L2Engine -Exe 'restic' -Args @('-r', $repo, 'snapshots', '--json') -EnvVars $envVars -TimeoutSec 60
            if ($probe.rc -ne 0) {
                $init = Invoke-L2Engine -Exe 'restic' -Args @('-r', $repo, 'init') -EnvVars $envVars -TimeoutSec 120
                if ($init.rc -ne 0) { Write-L2Out -Obj @{ kind = 'run'; job_id = $job.job_id; status = 'fail'; started_at = $started; finished_at = [int][double]::Parse((Get-Date -UFormat %s)); engine = 'restic'; engine_requested = $req; error = "Repository could not be initialised: $($init.err.Trim())" }; return }
            }
            if ([bool]$policy.append_only) { $appendNote = 'Append-only requested but not enforced: local restic repositories cannot enforce append-only in restic 0.16.4.' }
        } elseif ($engine -eq 'borg') {
            $probe = Invoke-L2Engine -Exe 'borg' -Args @('info', '--json') -EnvVars $envVars -TimeoutSec 60
            if ($probe.rc -ne 0) {
                $initArgs = @('init', '--encryption', 'repokey')
                if ([bool]$policy.append_only) { $initArgs += '--append-only' }
                $init = Invoke-L2Engine -Exe 'borg' -Args $initArgs -EnvVars $envVars -TimeoutSec 120
                if ($init.rc -ne 0) { Write-L2Out -Obj @{ kind = 'run'; job_id = $job.job_id; status = 'fail'; started_at = $started; finished_at = [int][double]::Parse((Get-Date -UFormat %s)); engine = 'borg'; engine_requested = $req; error = "Repository could not be initialised: $($init.err.Trim())" }; return }
            }
            $appendEnforced = [bool]$policy.append_only
            if ($appendEnforced) { $appendNote = 'Append-only enforced by the borg repository.' }
        } else {
            try { New-Item -ItemType Directory -Path $repo -Force -ErrorAction Stop | Out-Null } catch { Write-L2Out -Obj @{ kind = 'run'; job_id = $job.job_id; status = 'fail'; started_at = $started; finished_at = [int][double]::Parse((Get-Date -UFormat %s)); engine = 'native'; engine_requested = $req; error = "Native repository could not be created: $($_.Exception.Message)" }; return }
            if ([bool]$policy.append_only) { $appendNote = 'Append-only requested but not enforced: a plain directory is not immutable.' }
        }
        $canary = $null
        try {
            $named = [string]$policy.canary_rel_path
            $canaryPath = $null
            if ($named) { $canaryPath = Join-Path $target $named }
            else {
                $files = Get-ChildItem -LiteralPath $target -Recurse -Depth 3 -File -ErrorAction SilentlyContinue | Where-Object { $_.Length -gt 0 -and $_.Length -le 1MB } | Sort-Object Length | Select-Object -First 1
                if ($files) { $canaryPath = $files[0].FullName }
            }
            if ($canaryPath -and (Test-Path -LiteralPath $canaryPath)) {
                $h = (Get-FileHash -LiteralPath $canaryPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower()
                $rel = $canaryPath.Substring($target.Length).TrimStart('\', '/') -replace '\\', '/'
                $canary = @{ rel_path = $rel; sha256 = $h; size_bytes = [long](Get-Item -LiteralPath $canaryPath).Length }
            }
        } catch { $canary = $null }
        $snapshotId = ''; $sizeBytes = $null; $pruneError = ''
        if ($engine -eq 'restic') {
            $args = @('-r', $repo, 'backup', $target, '--tag', 'server-doctor', '--tag', "job-$($job.job_id)", '--json')
            if ([int]$policy.upload_kbps -gt 0) { $args += @('--limit-upload', "$([int]$policy.upload_kbps)") }
            if ([int]$policy.download_kbps -gt 0) { $args += @('--limit-download', "$([int]$policy.download_kbps)") }
            $run = Invoke-L2Engine -Exe 'restic' -Args $args -EnvVars $envVars -TimeoutSec 14400
            if ($run.rc -ne 0) { Write-L2Out -Obj @{ kind = 'run'; job_id = $job.job_id; status = 'fail'; started_at = $started; finished_at = [int][double]::Parse((Get-Date -UFormat %s)); engine = 'restic'; engine_requested = $req; error = (($run.err.Trim() + ' ' + $run.out.Trim()).Trim()); append_only_enforced = $appendEnforced; append_only_note = $appendNote }; return }
            try { $last = ($run.out.Trim() -split "`n")[-1] | ConvertFrom-Json; $snapshotId = [string]$last.snapshot_id; $sizeBytes = [int]$last.summary.total_bytes_processed } catch { }
            if (-not $snapshotId) { Write-L2Out -Obj @{ kind = 'run'; job_id = $job.job_id; status = 'fail'; started_at = $started; finished_at = [int][double]::Parse((Get-Date -UFormat %s)); engine = 'restic'; engine_requested = $req; error = 'restic backup reported success but no snapshot id.'; append_only_enforced = $appendEnforced; append_only_note = $appendNote }; return }
            $forget = @('-r', $repo, 'forget', '--prune')
            if ([int]$policy.keep_last -gt 0) { $forget += @('--keep-last', "$([int]$policy.keep_last)") }
            if ([int]$policy.keep_daily -gt 0) { $forget += @('--keep-daily', "$([int]$policy.keep_daily)") }
            if ([int]$policy.keep_weekly -gt 0) { $forget += @('--keep-weekly', "$([int]$policy.keep_weekly)") }
            if ([int]$policy.keep_monthly -gt 0) { $forget += @('--keep-monthly', "$([int]$policy.keep_monthly)") }
            if ($forget.Count -gt 4) { $pr = Invoke-L2Engine -Exe 'restic' -Args $forget -EnvVars $envVars -TimeoutSec 1800; if ($pr.rc -ne 0) { $pruneError = "Retention cleanup failed: $($pr.err.Trim())" } }
        } elseif ($engine -eq 'borg') {
            $stamp = Get-Date -Format 'yyyy-MM-ddTHH:mm:ss'
            $snapshotId = "job-$($job.job_id)-$stamp"
            $args = @('create', '--json', '--comment', "server-doctor job $($job.job_id)", "::$snapshotId", $target)
            if ([int]$policy.upload_kbps -gt 0) { $args = @('create', '--json', '--upload-ratelimit', "$([int]$policy.upload_kbps)", '--comment', "server-doctor job $($job.job_id)", "::$snapshotId", $target) }
            $run = Invoke-L2Engine -Exe 'borg' -Args $args -EnvVars $envVars -TimeoutSec 14400
            if ($run.rc -ne 0) { Write-L2Out -Obj @{ kind = 'run'; job_id = $job.job_id; status = 'fail'; started_at = $started; finished_at = [int][double]::Parse((Get-Date -UFormat %s)); engine = 'borg'; engine_requested = $req; error = (($run.err.Trim() + ' ' + $run.out.Trim()).Trim()); append_only_enforced = $appendEnforced; append_only_note = $appendNote }; return }
            try { $last = ($run.out.Trim() -split "`n")[-1] | ConvertFrom-Json; $sizeBytes = [int]$last.archive.stats.original_size } catch { }
            $prune = @('prune')
            if ([int]$policy.keep_last -gt 0) { $prune += @('--keep-last', "$([int]$policy.keep_last)") }
            if ([int]$policy.keep_daily -gt 0) { $prune += @('--keep-daily', "$([int]$policy.keep_daily)") }
            if ([int]$policy.keep_weekly -gt 0) { $prune += @('--keep-weekly', "$([int]$policy.keep_weekly)") }
            if ([int]$policy.keep_monthly -gt 0) { $prune += @('--keep-monthly', "$([int]$policy.keep_monthly)") }
            if ($prune.Count -gt 1) { $pr = Invoke-L2Engine -Exe 'borg' -Args $prune -EnvVars $envVars -TimeoutSec 1800; if ($pr.rc -ne 0) { $pruneError = "Retention cleanup failed: $($pr.err.Trim())" } }
        } else {
            $stamp = Get-Date -Format 'yyyyMMddTHHmmss'
            $snapshotId = "job-$($job.job_id)-$stamp"
            $dest = Join-Path $repo $snapshotId
            $total = [long]0; $count = 0; $manifestFiles = @{}
            try {
                New-Item -ItemType Directory -Path $dest -Force -ErrorAction Stop | Out-Null
                $srcFiles = Get-ChildItem -LiteralPath $target -Recurse -File -ErrorAction SilentlyContinue | Select-Object -First 5000
                foreach ($f in $srcFiles) {
                    $rel = $f.FullName.Substring($target.Length).TrimStart('\', '/') -replace '\\', '/'
                    $dst = Join-Path $dest ($rel -replace '/', '\')
                    New-Item -ItemType Directory -Path (Split-Path $dst -Parent) -Force -ErrorAction SilentlyContinue | Out-Null
                    Copy-Item -LiteralPath $f.FullName -Destination $dst -Force -ErrorAction Stop
                    $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower()
                    $manifestFiles[$rel] = @{ sha256 = $h; size_bytes = [long]$f.Length }
                    $total += [long]$f.Length; $count++
                }
                $manifestPath = Join-Path $repo 'manifest.json'
                $manifest = @{ snapshots = @{} }
                if (Test-Path $manifestPath) { try { $manifest = Get-Content $manifestPath -Raw | ConvertFrom-Json } catch { $manifest = @{ snapshots = @{} } } }
                if ($null -eq $manifest.snapshots) { $manifest | Add-Member -NotePropertyName snapshots -NotePropertyValue @{} -Force }
                $manifest.snapshots | Add-Member -NotePropertyName $snapshotId -NotePropertyValue @{ finished_at = [int][double]::Parse((Get-Date -UFormat %s)); size_bytes = $total; files = $count; manifest = $manifestFiles } -Force
                $manifest | ConvertTo-Json -Depth 10 -Compress | Set-Content -LiteralPath $manifestPath -Force
                $sizeBytes = $total
                $keep = 7; try { $keep = [int]$policy.keep_last } catch { $keep = 7 }
                $ids = @($manifest.snapshots.PSObject.Properties.Name | Sort-Object)
                if (($keep -gt 0) -and ($ids.Count -gt $keep)) {
                    foreach ($old in $ids[0..($ids.Count - $keep - 1)]) {
                        if ($old) { Remove-Item -LiteralPath (Join-Path $repo $old) -Recurse -Force -ErrorAction SilentlyContinue; $manifest.snapshots.PSObject.Properties.Remove($old) }
                    }
                    $manifest | ConvertTo-Json -Depth 10 -Compress | Set-Content -LiteralPath $manifestPath -Force
                }
            } catch {
                Write-L2Out -Obj @{ kind = 'run'; job_id = $job.job_id; status = 'fail'; started_at = $started; finished_at = [int][double]::Parse((Get-Date -UFormat %s)); engine = 'native'; engine_requested = $req; error = "Native backup failed: $($_.Exception.Message)"; append_only_enforced = $false; append_only_note = $appendNote }; return
            }
        }
        $finished = [int][double]::Parse((Get-Date -UFormat %s))
        Write-L2Out -Obj @{ kind = 'run'; job_id = $job.job_id; status = 'pass'; started_at = $started; finished_at = $finished; snapshot_at = $finished; engine = $engine; engine_requested = $req; snapshot_id = $snapshotId; size_bytes = $sizeBytes; duration_seconds = ($finished - $started); error = $pruneError; append_only_enforced = $appendEnforced; append_only_note = $appendNote; canary = $canary }
        return
    }
    if ($Mode -eq 'restore-test') {
        $canary = $payload.canary
        $snap = [string]$canary.snapshot_id; $rel = [string]$canary.rel_path; $expected = [string]$canary.sha256
        $base = @{ kind = 'restore-test'; job_id = $job.job_id; run_at = $started; snapshot_id = $snap; canary_rel_path = $rel; expected_hash = $expected }
        if (-not $rel -or -not $expected -or -not $snap) { $base.status = 'skipped'; $base.error = 'No snapshot with a recorded canary file yet.'; Write-L2Out -Obj $base; return }
        $tmpdir = Join-Path ([System.IO.Path]::GetTempPath()) ("sd-restore-test-" + [guid]::NewGuid().ToString())
        try {
            New-Item -ItemType Directory -Path $tmpdir -Force -ErrorAction Stop | Out-Null
            $stored = ($target.TrimEnd('\', '/') + '/' + $rel)
            if ($engine -eq 'restic') {
                $run = Invoke-L2Engine -Exe 'restic' -Args @('-r', $repo, 'restore', $snap, '--target', $tmpdir, '--include', $stored, '--verify') -EnvVars $envVars -TimeoutSec 1800
                if ($run.rc -ne 0) { $base.status = 'fail'; $base.error = (($run.err.Trim() + ' ' + $run.out.Trim()).Trim()); Write-L2Out -Obj $base; return }
            } elseif ($engine -eq 'borg') {
                $run = Invoke-L2Engine -Exe 'borg' -Args @('extract', "::$snap", $stored.TrimStart('/')) -EnvVars $envVars -TimeoutSec 1800 -WorkDir $tmpdir
                if ($run.rc -ne 0) { $base.status = 'fail'; $base.error = (($run.err.Trim() + ' ' + $run.out.Trim()).Trim()); Write-L2Out -Obj $base; return }
            } else {
                $manifestPath = Join-Path $repo 'manifest.json'
                $manifest = Get-Content $manifestPath -Raw -ErrorAction Stop | ConvertFrom-Json
                $entry = $manifest.snapshots.$snap.manifest.$rel
                if ($null -eq $entry) { $base.status = 'fail'; $base.error = 'Canary file not found in the native snapshot manifest.'; Write-L2Out -Obj $base; return }
                $src = Join-Path (Join-Path $repo $snap) ($rel -replace '/', '\')
                if (-not (Test-Path -LiteralPath $src)) { $base.status = 'fail'; $base.error = 'Canary file missing from the native snapshot.'; Write-L2Out -Obj $base; return }
                Copy-Item -LiteralPath $src -Destination (Join-Path $tmpdir (Split-Path $rel -Leaf)) -Force
            }
            $restored = Get-ChildItem -LiteralPath $tmpdir -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq (Split-Path $rel -Leaf) } | Select-Object -First 1
            if ($null -eq $restored) { $base.status = 'fail'; $base.error = 'Canary file was not restored into the temp directory.'; Write-L2Out -Obj $base; return }
            $actual = (Get-FileHash -LiteralPath $restored.FullName -Algorithm SHA256).Hash.ToLower()
            if ($actual -eq $expected) { $base.status = 'pass'; $base.actual_hash = 'match'; $base.error = '' }
            else { $base.status = 'fail'; $base.actual_hash = $actual; $base.error = 'Restored file hash does not match the hash recorded at backup time.' }
            $base.duration_seconds = ([int][double]::Parse((Get-Date -UFormat %s)) - $started)
            Write-L2Out -Obj $base; return
        } finally { Remove-Item -LiteralPath $tmpdir -Recurse -Force -ErrorAction SilentlyContinue }
    }
    if ($Mode -eq 'restore') {
        $snap = [string]$payload.snapshot_id; $dest = [string]$payload.destination
        $files = @($payload.files)
        $base = @{ kind = 'restore'; job_id = $job.job_id; restore_id = $payload.restore_id; cmd_id = $payload.cmd_id; snapshot_id = $snap }
        $destNorm = $dest.TrimEnd('\', '/').ToLower()
        $sysDirs = @('c:\windows', 'c:\program files', 'c:\program files (x86)', 'c:\programdata', 'c:\')
        $srcNorm = $target.TrimEnd('\', '/').ToLower()
        if ((-not $snap) -or (-not $dest) -or ($destNorm -in $sysDirs) -or ($destNorm -eq $srcNorm) -or $destNorm.StartsWith($srcNorm + '\')) {
            $base.status = 'refused'; $base.result = 'FAILED: Destination is not allowed (system directory, filesystem root, or the live source).'; Write-L2Out -Obj $base; return
        }
        foreach ($f in $files) {
            $fs = [string]$f
            if ((-not $fs) -or $fs.StartsWith('/') -or $fs.StartsWith('\') -or ($fs -split '[\\/]' -contains '..')) {
                $base.status = 'refused'; $base.result = "FAILED: File '$fs' must be a relative path without '..'."; Write-L2Out -Obj $base; return
            }
        }
        $maxRestore = 0; try { $maxRestore = [int]$payload.max_restore_bytes } catch { $maxRestore = 0 }
        $size = $null
        if ($engine -eq 'restic') {
            $st = Invoke-L2Engine -Exe 'restic' -Args @('-r', $repo, 'stats', $snap, '--json') -EnvVars $envVars -TimeoutSec 300
            if ($st.rc -eq 0) { try { $size = [long](($st.out | ConvertFrom-Json).total_size) } catch { $size = $null } }
        } elseif ($engine -eq 'borg') {
            $st = Invoke-L2Engine -Exe 'borg' -Args @('info', "::$snap", '--json') -EnvVars $envVars -TimeoutSec 300
            if ($st.rc -eq 0) { try { $size = [long](($st.out | ConvertFrom-Json).archives[0].stats.original_size) } catch { $size = $null } }
        } else {
            try { $m = Get-Content (Join-Path $repo 'manifest.json') -Raw | ConvertFrom-Json; $size = [long]$m.snapshots.$snap.size_bytes } catch { $size = $null }
        }
        if (($maxRestore -gt 0) -and ($null -ne $size) -and ($size -gt $maxRestore)) {
            $base.status = 'refused'; $base.result = "FAILED: Snapshot size $size bytes exceeds the maximum restore size of $maxRestore bytes."; Write-L2Out -Obj $base; return
        }
        try { New-Item -ItemType Directory -Path $dest -Force -ErrorAction Stop | Out-Null } catch { $base.status = 'failed'; $base.result = "FAILED: Destination could not be created: $($_.Exception.Message)"; Write-L2Out -Obj $base; return }
        if ($engine -eq 'restic') {
            $args = @('-r', $repo, 'restore', $snap, '--target', $dest, '--verify')
            foreach ($f in $files) { $args += @('--include', ($target.TrimEnd('\', '/') + '/' + [string]$f)) }
            $run = Invoke-L2Engine -Exe 'restic' -Args $args -EnvVars $envVars -TimeoutSec 7200
            if ($run.rc -ne 0) { $base.status = 'failed'; $base.result = "FAILED: $(($run.err.Trim() + ' ' + $run.out.Trim()).Trim())"; Write-L2Out -Obj $base; return }
        } elseif ($engine -eq 'borg') {
            $args = @('extract', "::$snap")
            foreach ($f in $files) { $args += (($target.TrimEnd('\', '/') + '/' + [string]$f).TrimStart('/')) }
            $run = Invoke-L2Engine -Exe 'borg' -Args $args -EnvVars $envVars -TimeoutSec 7200 -WorkDir $dest
            if ($run.rc -ne 0) { $base.status = 'failed'; $base.result = "FAILED: $(($run.err.Trim() + ' ' + $run.out.Trim()).Trim())"; Write-L2Out -Obj $base; return }
        } else {
            try {
                $m = Get-Content (Join-Path $repo 'manifest.json') -Raw | ConvertFrom-Json
                $entries = $m.snapshots.$snap.manifest
                $wanted = if ($files.Count -gt 0) { $files } else { @($entries.PSObject.Properties.Name) }
                foreach ($rel in $wanted) {
                    $src = Join-Path (Join-Path $repo $snap) ([string]$rel -replace '/', '\')
                    if (-not (Test-Path -LiteralPath $src)) { $base.status = 'failed'; $base.result = "FAILED: File '$rel' is not in the snapshot."; Write-L2Out -Obj $base; return }
                    $dst = Join-Path $dest ([string]$rel -replace '/', '\')
                    New-Item -ItemType Directory -Path (Split-Path $dst -Parent) -Force -ErrorAction SilentlyContinue | Out-Null
                    Copy-Item -LiteralPath $src -Destination $dst -Force -ErrorAction Stop
                }
            } catch { $base.status = 'failed'; $base.result = "FAILED: Native restore failed: $($_.Exception.Message)"; Write-L2Out -Obj $base; return }
        }
        $base.status = 'completed'; $base.result = "OK: Restored snapshot $snap to $dest."; Write-L2Out -Obj $base; return
    }
};

function Get-BackupL2Collect {
    # The L2 payload for the heartbeat, or $null. Picks up finished
    # background-job report files, forwards pending reports, and
    # keeps them in the outbox until the heartbeat succeeds (the
    # Master dedups by report_id, so a failed heartbeat re-sends
    # them safely).
    if ($script:BACKUP_JOBS.Count -eq 0) { return $null }
    try {
        if (-not (Test-Path $BACKUP_L2_OUT_DIR)) { New-Item -ItemType Directory -Path $BACKUP_L2_OUT_DIR -Force | Out-Null }
        foreach ($file in (Get-ChildItem -LiteralPath $BACKUP_L2_OUT_DIR -Filter '*.json' -ErrorAction SilentlyContinue)) {
            try {
                $rep = Get-Content $file.FullName -Raw -ErrorAction Stop | ConvertFrom-Json
                if ($rep.kind -eq 'run') {
                    $script:BACKUP_L2_OUTBOX += @{ runs = @($rep) }
                    $jid = [string]$rep.job_id
                    $state = $script:BACKUP_L2_STATE[$jid]
                    if ($null -eq $state) { $state = @{}; $script:BACKUP_L2_STATE[$jid] = $state }
                    $state.last_run_at = [double]$rep.finished_at
                    if ($rep.canary) { $state.canary = $rep.canary }
                    Save-BackupL2State
                } elseif ($rep.kind -eq 'restore-test') {
                    $script:BACKUP_L2_OUTBOX += @{ restore_tests = @($rep) }
                    $jid = [string]$rep.job_id
                    $state = $script:BACKUP_L2_STATE[$jid]
                    if ($null -eq $state) { $state = @{}; $script:BACKUP_L2_STATE[$jid] = $state }
                    $state.last_test_at = [double]$rep.run_at
                    Save-BackupL2State
                } elseif ($rep.kind -eq 'restore') {
                    $script:BACKUP_L2_OUTBOX += @{ restores = @($rep) }
                    $cmdId = [string]$rep.cmd_id
                    if ($cmdId) {
                        try {
                            $body = @{ cmd_id = $cmdId; node_id = $NODE_ID; result = [string]$rep.result; agent_token = $AGENT_TOKEN; agent_secret = $AGENT_SECRET } | ConvertTo-Json -Compress
                            Invoke-RestMethod -Uri $MASTER_RES -Method Post -Body $body -ContentType 'application/json' -TimeoutSec 10
                        } catch { }
                    }
                }
                Remove-Item -LiteralPath $file.FullName -Force -ErrorAction SilentlyContinue
            } catch { }
        }
    } catch { }
    $runs = @(); $tests = @(); $restores = @()
    foreach ($item in $script:BACKUP_L2_OUTBOX) {
        if ($item.runs) { $runs += @($item.runs) }
        if ($item.restore_tests) { $tests += @($item.restore_tests) }
        if ($item.restores) { $restores += @($item.restores) }
    }
    $script:BACKUP_L2_SENT = $script:BACKUP_L2_OUTBOX
    $payload = @{ engines = (Get-BackupL2Engines) }
    if ($runs.Count -gt 0) { $payload.runs = $runs }
    if ($tests.Count -gt 0) { $payload.restore_tests = $tests }
    if ($restores.Count -gt 0) { $payload.restores = $restores }
    return $payload
}

function Confirm-BackupL2Ack {
    # Drop the reports the Master just received (200 heartbeat).
    $sentIds = @()
    foreach ($item in $script:BACKUP_L2_SENT) {
        foreach ($key in @('runs', 'restore_tests', 'restores')) {
            foreach ($rep in @($item.$key)) { if ($rep.report_id) { $sentIds += [string]$rep.report_id } }
        }
    }
    $script:BACKUP_L2_OUTBOX = @($script:BACKUP_L2_OUTBOX | Where-Object {
        $keep = $true
        foreach ($key in @('runs', 'restore_tests', 'restores')) {
            foreach ($rep in @($_.$key)) { if (($rep.report_id) -and ($sentIds -contains [string]$rep.report_id)) { $keep = $false } }
        }
        $keep
    })
    $script:BACKUP_L2_SENT = @()
    Save-BackupL2State
}

function Invoke-BackupL2Tick {
    # Once a minute: start a due backup run (one at a time), and a
    # due restore test after a good run has landed (the test needs
    # a fresh snapshot + canary, so it is checked here too). The
    # running flag is refreshed from the real job list first: a
    # finished job frees the slot even when a backup is due again.
    try {
        Get-Job -State Completed -ErrorAction SilentlyContinue | Remove-Job -Force -ErrorAction SilentlyContinue
        $stillRunning = @(Get-Job -State Running -ErrorAction SilentlyContinue)
        if ($stillRunning.Count -eq 0) { $script:BACKUP_L2_RUNNING = $false }
    } catch { $script:BACKUP_L2_RUNNING = $false }
    if ($script:BACKUP_L2_RUNNING) { return }
    $now = Get-Date
    if (($null -ne $script:BACKUP_L2_LAST_DUE_CHECK) -and (($now - $script:BACKUP_L2_LAST_DUE_CHECK).TotalSeconds -lt 60)) { return }
    $script:BACKUP_L2_LAST_DUE_CHECK = $now
    if ($script:BACKUP_JOBS.Count -eq 0) { return }
    try { if (-not (Test-Path $BACKUP_L2_OUT_DIR)) { New-Item -ItemType Directory -Path $BACKUP_L2_OUT_DIR -Force | Out-Null } } catch { }
    $passPath = Get-BackupL2RepoPasswordPath
    if (-not $passPath) { return }
    foreach ($job in $script:BACKUP_JOBS) {
        try {
            $policy = $job.policy
            if ($null -eq $policy -or -not ([string]$policy.repo_path).Trim()) { continue }
            $state = $script:BACKUP_L2_STATE[[string]$job.job_id]
            if ($null -eq $state) { $state = @{} }
            if (-not (Test-BackupL2IsDue -State $state -Policy $policy)) { continue }
            $script:BACKUP_L2_RUNNING = $true
            Start-Job -ScriptBlock $script:BACKUP_L2_JOB -ArgumentList @('backup', ($job | ConvertTo-Json -Depth 10 -Compress), ($policy | ConvertTo-Json -Depth 10 -Compress), $BACKUP_L2_OUT_DIR, $passPath, $null) | Out-Null
            return
        } catch { continue }
    }
    # No backup due: a restore test whose interval elapsed and whose
    # canary is recorded runs the same way.
    foreach ($job in $script:BACKUP_JOBS) {
        try {
            $policy = $job.policy
            if ($null -eq $policy -or -not ([string]$policy.repo_path).Trim()) { continue }
            if (-not ([bool]$policy.restore_test_enabled)) { continue }
            $state = $script:BACKUP_L2_STATE[[string]$job.job_id]
            if ($null -eq $state -or $null -eq $state.canary) { continue }
            $lastTest = 0.0; try { $lastTest = [double]$state.last_test_at } catch { $lastTest = 0.0 }
            $interval = 168.0; try { $interval = [double]$policy.restore_test_hours } catch { $interval = 168.0 }
            $nowEpoch = (Get-Date).ToUniversalTime().Subtract([datetime]'1970-01-01').TotalSeconds
            if (($nowEpoch - $lastTest) -lt ($interval * 3600.0)) { continue }
            $script:BACKUP_L2_RUNNING = $true
            $payloadJson = (@{ canary = $state.canary } | ConvertTo-Json -Depth 10 -Compress)
            Start-Job -ScriptBlock $script:BACKUP_L2_JOB -ArgumentList @('restore-test', ($job | ConvertTo-Json -Depth 10 -Compress), ($policy | ConvertTo-Json -Depth 10 -Compress), $BACKUP_L2_OUT_DIR, $passPath, $payloadJson) | Out-Null
            return
        } catch { continue }
    }
}

# Roadmap Phase 5 L2: the persisted L2 state (last run / test
# times, canary hashes) is loaded the same way, so a restarted
# agent resumes its schedule instead of starting over.
Load-WatchdogRules;
Load-BackupJobs;
Load-BackupL2State;

while ($true) {
    if (-not (Test-Path 'C:\ServerDoctor\agent.ps1')) {
        Unregister-ScheduledTask -TaskName "ServerDoctorAgent" -Confirm:$false -ErrorAction SilentlyContinue;
        exit 0;
    }
    try {
        $iterStart = Get-Date;
        $nowEpoch = (Get-Date).ToUniversalTime().Subtract([datetime]'1970-01-01').TotalSeconds;
        foreach ($svc in @($WATCHDOG_RULES.Keys)) {
            $rule = $WATCHDOG_RULES[$svc];
            if (-not (Test-ServiceName -Name $svc)) { continue; }
            if ($rule.maintenance_until -gt 0 -and $nowEpoch -lt $rule.maintenance_until) {
                continue;
            }
            if ($rule.in_maintenance) { continue; };
            $service = Get-Service -Name $svc -ErrorAction SilentlyContinue;
            if ($service) {
                $script:LAST_SVC_STATUS[$svc] = [string]$service.Status;
                $svcState = if ($service.Status -eq 'Running') { 'Running' } else { 'Stopped' };
                $wdAction = Invoke-WatchdogEvaluate -Svc $svc -Rule $rule -State $svcState -NowEpoch $nowEpoch;
                if ($wdAction -eq 'restart') {
                    Start-Service -Name $svc -ErrorAction SilentlyContinue;
                    $rule.retries -= 1;
                    $rule.is_recovering = $true;
                    # A new crash restarts the stable clock: the five
                    # quiet minutes are counted from the next
                    # recovery, not from an earlier one.
                    $rule.stable_since = 0;
                    # Backoff-aware auto-heal (2026-11-18): this
                    # attempt starts the wait for the NEXT one
                    # (30 s after the 1st, 60 s after the 2nd,
                    # 120 s after the 3rd, 300 s after the 4th
                    # and later, from the stored per-service
                    # schedule). The evaluator enforces the wait,
                    # so a slow starter is not restarted on every
                    # 10 s tick and cannot burn its budget while
                    # it is still coming up. The cache save also
                    # persists retries / is_recovering, which this
                    # branch did not save before — an agent
                    # restart mid-episode no longer silently
                    # refunds the budget.
                    $rule.backoff_attempt = [int]$rule.backoff_attempt + 1;
                    $delay = Get-BackoffDelaySeconds -Schedule $rule.backoff -Attempt $rule.backoff_attempt;
                    $rule.next_retry_at = $nowEpoch + $delay;
                    $rule.backoff_logged_at = 0;
                    Save-WatchdogRules;
                    $crashLogs = "Watchdog auto-start triggered for $svc (retries left: $($rule.retries))";
                    $alertPayload = @{
                        node_id = $NODE_ID; agent_token = $AGENT_TOKEN; agent_secret = $AGENT_SECRET; service = $svc; type = "CRASH_RESTART";
                        message = "Service $svc stopped/crashed. Auto-restarting. Retries left: $($rule.retries)";
                        deep_logs = $crashLogs; custom_message = $rule.custom_message; channel = $rule.alert_channel
                    } | ConvertTo-Json -Compress;
                    Invoke-RestMethod -Uri $MASTER_ALERT -Method Post -Body $alertPayload -ContentType "application/json" -TimeoutSec 3;
                } elseif ($wdAction -eq 'wait_backoff') {
                    # The service is down but the backoff wait for
                    # the next attempt has not elapsed yet. One log
                    # line per scheduled attempt (not one per 10 s
                    # tick): the next attempt time is recorded on
                    # the rule and visible in the agent log and in
                    # the scan_services output.
                    if ($rule.backoff_logged_at -ne $rule.next_retry_at) {
                        $rule.backoff_logged_at = $rule.next_retry_at;
                        $waitSec = [int][math]::Max($rule.next_retry_at - $nowEpoch, 0);
                        Write-AgentLog ("Watchdog: {0} is down, next restart attempt in {1} seconds (backoff attempt {2} of {3})." -f $svc, $waitSec, ([int]$rule.backoff_attempt + 1), [int]$rule.max_retries);
                    }
                } elseif ($wdAction -eq 'halt') {
                    $rule.halted_sent = $true;
                    $alertPayload = @{
                        node_id = $NODE_ID; agent_token = $AGENT_TOKEN; agent_secret = $AGENT_SECRET; service = $svc; type = "WATCHDOG_HALTED";
                        message = "Service $svc failed after max retries. Auto-heal halted to prevent crash loop.";
                        deep_logs = "Max retries exhausted."; custom_message = $rule.custom_message; channel = $rule.alert_channel
                    } | ConvertTo-Json -Compress;
                    Invoke-RestMethod -Uri $MASTER_ALERT -Method Post -Body $alertPayload -ContentType "application/json" -TimeoutSec 3;
                } elseif ($wdAction -eq 'recover') {
                    # First sight of Running after a crash: report
                    # the recovery and start the stable clock. The
                    # retry budget resets only after
                    # STABLE_PERIOD_SEC of continuous uptime
                    # ("reset_budget" below), not here.
                    $rule.stable_since = $nowEpoch;
                    # A recovery starts a fresh episode: the next
                    # failure restarts immediately, so the backoff
                    # counter and pending wait are cleared here
                    # (and again on reset_budget).
                    $rule.backoff_attempt = 0;
                    $rule.next_retry_at = 0;
                    $rule.backoff_logged_at = 0;
                    $alertPayload = @{
                        node_id = $NODE_ID; agent_token = $AGENT_TOKEN; agent_secret = $AGENT_SECRET; service = $svc; type = "RECOVERY_SUCCESS";
                        message = "Service $svc has successfully recovered and is now running stably.";
                        custom_message = $rule.custom_message; channel = $rule.alert_channel
                    } | ConvertTo-Json -Compress;
                    Invoke-RestMethod -Uri $MASTER_ALERT -Method Post -Body $alertPayload -ContentType "application/json" -TimeoutSec 3;
                } elseif ($wdAction -eq 'reset_budget') {
                    # Roadmap Phase 1 (1b): five quiet minutes after
                    # a recovery — fresh retry budget. Before this
                    # change the Windows agent reset the budget on
                    # the FIRST sight of Running, so a flapping
                    # service earned a fresh budget every time it
                    # stayed up for a second; the Linux agent never
                    # reset it at all. Both now use the stable
                    # period. A halted service fixed by hand earns
                    # its budget back the same way.
                    $rule.retries = $rule.max_retries;
                    $rule.halted_sent = $false;
                    $rule.is_recovering = $false;
                    $rule.stable_since = 0;
                    $rule.backoff_attempt = 0;
                    $rule.next_retry_at = 0;
                    $rule.backoff_logged_at = 0;
                    Save-WatchdogRules;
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
        # Roadmap Phase 3: the Telephony Pack agent view on Windows
        # is FreeSWITCH service state + ESL-port reachability only
        # (see Get-TelephonyPayload). $null on a node without
        # FreeSWITCH, so non-telephony nodes send nothing extra.
        $TelephonyPayload = Get-TelephonyPayload
        # Roadmap Phase 5 L1: the Backup Manager agent view. $null on
        # a node with no backup jobs, so such a node sends nothing
        # extra at all (the Master ignores a null backups field).
        # On a configured node the check is cached for 60 s inside
        # Get-BackupPayload. The version tells the Master which job
        # list this agent already holds.
        $BackupPayload = Get-BackupPayload
        # Roadmap Phase 5 L2: the orchestration report (engines
        # present + pending run / restore-test / restore reports).
        # $null on a node with no backup jobs.
        $BackupL2Payload = Get-BackupL2Collect
        # Phase 7: the cached patch scan rides the heartbeat (a fresh
        # scan runs in a background job; see Invoke-PatchScan).
        $PatchPayload = Invoke-PatchScan
        $Payload = @{
            node_id = $NODE_ID; os_type = "Windows"; hostname = $env:COMPUTERNAME;
            cpu_usage = $CpuLoad; ram_usage = $RamUsage; disk_usage =$DiskUsage;
            uptime = $UptimeStr; agent_token = $AGENT_TOKEN; agent_version =$AGENT_VERSION; install_id = $INSTALL_ID; agent_secret = $AGENT_SECRET
            # Roadmap Phase 1 (1a): the agent reports its cached rule
            # version and the last known state of each watched service
            # on the heartbeat it already sends — no new request, no
            # new load. The master answers with a rules_sync payload
            # only when the versions differ.
            rules_version = [int]$script:RULES_VERSION; svc_snapshot = $script:LAST_SVC_STATUS
            telephony = $TelephonyPayload
            backups = $BackupPayload; backup_jobs_version = [int]$script:BACKUP_JOBS_VERSION
            backup_l2 = $BackupL2Payload
            patch = $PatchPayload
        } | ConvertTo-Json -Compress;


        $Response = Invoke-RestMethod -Uri $MASTER_HB -Method Post -Body $Payload -ContentType "application/json" -TimeoutSec 5;

        if ($Response.status -eq 'terminate') {
            Write-AgentLog "Terminate signal received. Exiting.";
            Unregister-ScheduledTask -TaskName "ServerDoctorAgent" -Confirm:$false -ErrorAction SilentlyContinue;
            Remove-Item -Path 'C:\ServerDoctor' -Recurse -Force -ErrorAction SilentlyContinue;
            exit;
        }

        # Roadmap Phase 1 (1a): the master is the only authority for
        # rules. A rules_sync payload replaces the whole cached rule
        # set (a missing service is a deleted rule).
        if ($Response.rules_sync) { Apply-RulesSync -Sync $Response.rules_sync; }

        # Roadmap Phase 5 L1: a job list from the Master replaces
        # the cached list (an empty list clears it). Only applied
        # when the Master sends one — unchanged job lists cost
        # nothing per heartbeat.
        if ($Response.backup_jobs) { Save-BackupJobs -Payload $Response.backup_jobs; }

        # Roadmap Phase 5 L2: the Master received the pending run /
        # test / restore reports — drop them from the outbox.
        Confirm-BackupL2Ack

        if ($Response.commands -or $PendingPushCmds) {
            $FastPollUntil = (Get-Date).AddSeconds(45);
            $allCmds = @();
            if ($PendingPushCmds) { $allCmds += $PendingPushCmds; }
            $PendingPushCmds = @();
            if ($Response.commands) { $allCmds += $Response.commands; }
            foreach ($cmd in $allCmds) {
                $action =$cmd.action;
                $cmd_id =$cmd.cmd_id;
                # Security Round (2026-11-18): a sealed command must
                # be unsealed before it is executed. ANY unseal
                # failure is reported as sealed_decrypt_failed and the
                # command is NEVER executed.
                if ($cmd.sealed) {
                    $unsealed = Unseal-SealedCommand $cmd.payload;
                    if (-not $unsealed) {
                        try { Invoke-RestMethod -Uri $MASTER_RES -Method Post -Body (@{cmd_id=$cmd_id; node_id=$NODE_ID; result="SEALED_COMMAND_REJECTED: sealed payload could not be decrypted or failed authentication. Command was not executed."; agent_token=<redacted>; agent_secret=<redacted>} | ConvertTo-Json -Compress) -ContentType "application/json" -TimeoutSec 10; } catch {}
                        continue;
                    }
                    $cmd.payload = $unsealed;
                }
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
                        if ($cmd.payload.record_id) {
                            $uUrl = "$baseU/api/v1/installers/agent/$($cmd.payload.record_id)/install.ps1?upgrade=1";
                        } else {
                            $uUrl = "$baseU/api/v1/installers/install.ps1?upgrade=1";
                        }
                        $otaFile = "$env:TEMP\sd_ota.ps1";
                        if (-not $NODE_ID -or -not $AGENT_SECRET) { throw 'Missing agent update credentials' }
                        $updateHeaders = @{ 'X-Node-Id' = $NODE_ID; 'X-Agent-Secret' = $AGENT_SECRET }
                        Invoke-WebRequest -Uri $uUrl -Headers $updateHeaders -MaximumRedirection 0 -UseBasicParsing -TimeoutSec 10 -OutFile $otaFile -ErrorAction Stop;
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
                                # Phase 6: checksum-verified download. The
                                # master stages a SHA-256 of the exact inner
                                # code (canonicalised — see Get-OtaSha256);
                                # a mismatch means this is not the staged
                                # package (corrupt download, or a template
                                # swapped mid-flight) and the running agent
                                # is kept. A command with no hash (queued
                                # before this build) proceeds as before.
                                # The trailing newline matches the master's
                                # extraction (inner code + one LF).
                                $expSha = [string]$cmd.payload.windows_sha256;
                                $shaOk = ($expSha) -and ((Get-OtaSha256 ($newAgentCode + "`n")) -eq $expSha); if (-not $expSha) { $result_out = "FAILED: No checksum in upgrade command; refused (fail-safe). Agent kept running."; }
                                if (-not $shaOk) {
                                    $result_out = "FAILED: Downloaded agent code checksum mismatch (expected $($expSha.Substring(0, [Math]::Min(16, $expSha.Length))), got $((Get-OtaSha256 ($newAgentCode + "`n")).Substring(0, 16))). Agent kept running on the current version.";
                                }
                                if (-not (Test-Path 'C:\ServerDoctor')) { New-Item -ItemType Directory -Force -Path 'C:\ServerDoctor' | Out-Null; }
                                if ($shaOk) {
                                    # Syntax check with the real PowerShell parser + backup/rollback
                                    $parseErrs = $null; $tokens = $null;
                                    [void][System.Management.Automation.Language.Parser]::ParseInput($newAgentCode, [ref]$tokens, [ref]$parseErrs);
                                    if ($parseErrs -and $parseErrs.Count -gt 0) {
                                        $shaOk = $false;
                                        $result_out = "FAILED: New agent syntax check failed (aborted safely): $($parseErrs[0].Message)";
                                    } else {
                                        try {
                                            if (Test-Path 'C:\ServerDoctor\agent.ps1') { Copy-Item 'C:\ServerDoctor\agent.ps1' 'C:\ServerDoctor\agent.ps1.bak' -Force; }
                                            Set-Content -Path 'C:\ServerDoctor\agent.ps1.new' -Value $newAgentCode -Force;
                                            Move-Item 'C:\ServerDoctor\agent.ps1.new' 'C:\ServerDoctor\agent.ps1' -Force;
                                            $result_out = "OK: Atomic in-place Windows Agent upgrade completed (previous version backed up to agent.ps1.bak).";
                                        } catch {
                                            if (Test-Path 'C:\ServerDoctor\agent.ps1.bak') { Copy-Item 'C:\ServerDoctor\agent.ps1.bak' 'C:\ServerDoctor\agent.ps1' -Force; }
                                            $shaOk = $false;
                                            $result_out = "FAILED: Windows upgrade write failed, rolled back to previous agent: $_";
                                        }
                                    }
                                }
                                try { Invoke-RestMethod -Uri $MASTER_RES -Method Post -Body (@{cmd_id=$cmd_id; node_id=$NODE_ID; result=$result_out; agent_token=$AGENT_TOKEN; agent_secret=$AGENT_SECRET} | ConvertTo-Json -Compress) -ContentType "application/json" -TimeoutSec 5; } catch {}
                                Remove-Item -Path 'C:\ServerDoctor\agent.pid' -Force -ErrorAction SilentlyContinue;
                                $relaunch = "Start-Sleep -Seconds 2; Start-ScheduledTask -TaskName 'ServerDoctorAgent' -ErrorAction SilentlyContinue; if (-not (Get-CimInstance Win32_Process -Filter `"Name='powershell.exe'`" | Where-Object { $_.CommandLine -like '*agent.ps1*' })) { Start-Process powershell.exe -ArgumentList '-WindowStyle Hidden -ExecutionPolicy Bypass -NoProfile -File C:\ServerDoctor\agent.ps1' -WindowStyle Hidden }";
                                if ($shaOk) { Start-Process -FilePath "powershell.exe" -ArgumentList @("-WindowStyle","Hidden","-ExecutionPolicy","Bypass","-Command",$relaunch) -WindowStyle Hidden; }
                                if ($shaOk) { exit 0; }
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
                    # Roadmap Phase 1 (1a/1d): the master is the only
                    # authority. A set_rule carries rule_version; a
                    # version older than the one already held for the
                    # service is stale and is ignored, never applied.
                    # A delete action removes the rule from the cache.
                    # An invalid service name is refused before
                    # anything is stored. Every accepted change is
                    # persisted to disk at once.
                    $svc = [string]$cmd.payload.service;
                    if (-not (Test-ServiceName -Name $svc)) {
                        $result_out = "DENIED: Invalid service name.";
                    } else {
                        $rv = 0;
                        try { $rv = [int]$cmd.payload.rule_version; } catch {}
                        if ($cmd.payload.rule_action -eq 'delete') {
                            $oldVer = 0;
                            if ($WATCHDOG_RULES.ContainsKey($svc)) { try { $oldVer = [int]$WATCHDOG_RULES[$svc].version; } catch {} }
                            if ($WATCHDOG_RULES.ContainsKey($svc) -and ($rv -eq 0 -or $rv -ge $oldVer)) {
                                $WATCHDOG_RULES.Remove($svc);
                                if ($rv -gt $script:RULES_VERSION) { $script:RULES_VERSION = $rv; }
                                Save-WatchdogRules;
                                $result_out = "Rule removed for $svc";
                            } elseif ($WATCHDOG_RULES.ContainsKey($svc)) {
                                $result_out = "Ignored stale rule delete for $svc (version $rv < $oldVer)";
                            } else {
                                $result_out = "No rule for $svc";
                            }
                        } else {
                            $ch = if ($cmd.payload.alert_channel) { [string]$cmd.payload.alert_channel } else { "TELEGRAM" };
                            $msg = if ($cmd.payload.custom_message) { [string]$cmd.payload.custom_message } else { "" };
                            $maxR = [int]$cmd.payload.max_retries;
                            $oldVer = 0;
                            $oldRule = $null;
                            if ($WATCHDOG_RULES.ContainsKey($svc)) { $oldRule = $WATCHDOG_RULES[$svc]; try { $oldVer = [int]$oldRule.version; } catch {} }
                            if ($rv -eq 0 -or $rv -ge $oldVer) {
                            # Backoff schedule (2026-11-18): the
                            # payload carries backoff_json when the
                            # master sends it; otherwise the stored
                            # schedule is kept, never reset to
                            # default by a set_rule that says
                            # nothing about backoff.
                            $bj = if ($cmd.payload.backoff_json) { [string]$cmd.payload.backoff_json } elseif ($oldRule) { [string]$oldRule.backoff_json } else { '[30,60,120,300]' };
                            $bo = @(ConvertTo-BackoffSchedule -Raw $bj);
                                if ($rv -gt $oldVer -or $null -eq $oldRule) {
                                    $retries = $maxR; $isRec = $false; $haltedSent = $false; $stableSince = 0; $lastCpu = 0;
                                    $backoffAttempt = 0; $nextRetryAt = 0; $backoffLoggedAt = 0;
                                } else {
                                    $retries = [int]$oldRule.retries;
                                    if ($retries -gt $maxR) { $retries = $maxR; }
                                    $isRec = [bool]$oldRule.is_recovering; $haltedSent = [bool]$oldRule.halted_sent;
                                    $stableSince = 0; try { $stableSince = [double]$oldRule.stable_since; } catch {}
                                    $lastCpu = 0; try { $lastCpu = [double]$oldRule.last_cpu_alert; } catch {}
                                    $backoffAttempt = 0; try { $backoffAttempt = [int]$oldRule.backoff_attempt; } catch {}
                                    $nextRetryAt = 0; try { $nextRetryAt = [double]$oldRule.next_retry_at; } catch {}
                                    $backoffLoggedAt = 0; try { $backoffLoggedAt = [double]$oldRule.backoff_logged_at; } catch {}
                                }
                                $desired = if ($cmd.payload.desired_state) { [string]$cmd.payload.desired_state } elseif ($oldRule) { [string]$oldRule.desired_state } else { 'keep_running' };
                                $haltedUntil = 0;
                                try { $haltedUntil = [int]$cmd.payload.halted_until; } catch {}
                                if ($haltedUntil -eq 0 -and $oldRule) { try { $haltedUntil = [int]$oldRule.halted_until; } catch {} }
                                $WATCHDOG_RULES[$svc] = @{
                                    auto_start = [bool]$cmd.payload.auto_start
                                    max_retries = $maxR
                                    retries = $retries
                                    cpu_alert_threshold = [int]$cmd.payload.cpu_alert_threshold
                                    in_maintenance = $false
                                    maintenance_until = [int]$cmd.payload.maintenance_until
                                    alert_channel = $ch
                                    custom_message = $msg
                                    desired_state = $desired
                                    halted = [bool]$cmd.payload.halted
                                    halted_until = $haltedUntil
                                    is_recovering = $isRec
                                    halted_sent = $haltedSent
                                    stable_since = $stableSince
                                    last_cpu_alert = $lastCpu
                                    backoff_json = $bj
                                    backoff = $bo
                                    backoff_attempt = $backoffAttempt
                                    next_retry_at = $nextRetryAt
                                    backoff_logged_at = $backoffLoggedAt
                                    version = $rv
                                };
                                if ($rv -gt $script:RULES_VERSION) { $script:RULES_VERSION = $rv; }
                                Save-WatchdogRules;
                                $result_out = "Policy synced for $svc";
                            } else {
                                $result_out = "Ignored stale rule for $svc (version $rv < $oldVer)";
                            }
                        }
                    }
                } elseif ($action -eq "maintenance") {
                    $svc = [string]$cmd.payload.service;
                    if (-not (Test-ServiceName -Name $svc)) {
                        $result_out = "DENIED: Invalid service name.";
                    } else {
                        $hrs = [double]$cmd.payload.hours;
                        $untilEpoch = if ($hrs -gt 0) { [int]((Get-Date).ToUniversalTime().Subtract([datetime]'1970-01-01').TotalSeconds + ($hrs * 3600)) } else { 0 };
                        if (-not $WATCHDOG_RULES.ContainsKey($svc)) {
                            $WATCHDOG_RULES[$svc] = @{
                                auto_start = $false; max_retries = 3; retries = 3; cpu_alert_threshold = 0;
                                in_maintenance = ($hrs -gt 0); maintenance_until = $untilEpoch;
                                alert_channel = "NONE"; custom_message = ""; is_recovering = $false; halted_sent = $false;
                                desired_state = 'keep_running'; halted = $false; halted_until = 0; stable_since = 0; last_cpu_alert = 0; version = 0
                                backoff_json = '[30,60,120,300]'; backoff = @($DEFAULT_BACKOFF_SECONDS)
                                backoff_attempt = 0; next_retry_at = 0; backoff_logged_at = 0
                            };
                        } else {
                            $WATCHDOG_RULES[$svc].in_maintenance = ($hrs -gt 0);
                            $WATCHDOG_RULES[$svc].maintenance_until = $untilEpoch;
                        }
                        try {
                            $mrv = [int]$cmd.payload.rule_version;
                            if ($mrv -gt $script:RULES_VERSION) { $script:RULES_VERSION = $mrv; }
                            if ($mrv -gt [int]$WATCHDOG_RULES[$svc].version) { $WATCHDOG_RULES[$svc].version = $mrv; }
                        } catch {}
                        Save-WatchdogRules;
                        $result_out = "Maintenance updated for $svc";
                    }
                } elseif ($action -eq "scan_services") {
                    # Roadmap Phase 1 (2): bounded discovery — see
                    # Get-BoundedServiceList. The old foreground
                    # Get-CimInstance call had no timeout and could
                    # stall the agent (and the scan) indefinitely.
                    $Found = New-Object System.Collections.Generic.List[object];
                    $AllSvc = Get-BoundedServiceList;
                    foreach ($service in $AllSvc) {
                        $svc = [string]$service.Name;
                        if (-not $svc -or ($svc -match '_[0-9a-fA-F]{5,}$')) { continue };
                        $status = if ($service.State -eq 'Running') { 'active' } else { 'inactive' };
                        $rule = $WATCHDOG_RULES[$svc];
                        $autoSt = if ($rule) { [bool]$rule.auto_start } else { $false };
                        $maxRet = if ($rule) { [int]$rule.max_retries } else { -1 };
                        $retLeft = if ($rule) { [int]$rule.retries } else { 0 };
                        $nextRetry = 0; if ($rule) { try { $nextRetry = [double]$rule.next_retry_at; } catch {} }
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
                            next_retry_at = $nextRetry;
                            in_maintenance = $inMaint
                        });
                    }
                    $result_out = ConvertTo-Json -InputObject $Found.ToArray() -Compress -Depth 4;
                } elseif ($action -eq "service_action") {
                    $c = [string]$cmd.payload.command;
                    $s = [string]$cmd.payload.service;
                    $blockedList = @("ServerDoctorAgent", "RpcSs", "DcomLaunch", "LSM", "Winmgmt");
                    # Roadmap Phase 1 (1d): an invalid service name
                    # never reaches Start/Stop/Restart-Service (the
                    # -Name parameter treats its value as a wildcard
                    # pattern, so an unvalidated name is doubly
                    # unsafe). Protected services stay denied.
                    if (-not (Test-ServiceName -Name $s)) {
                        $result_out = "DENIED: Invalid service name.";
                    } elseif ($blockedList -contains $s) {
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
                                    # Roadmap Phase 1 (1c): an explicit
                                    # admin start clears the manual-stop
                                    # intent — the service should run
                                    # again, and the watchdog may heal
                                    # it from now on.
                                    $WATCHDOG_RULES[$s].desired_state = 'keep_running';
                                    $WATCHDOG_RULES[$s].is_recovering = $false;
                                    $WATCHDOG_RULES[$s].stable_since = 0;
                                    # An explicit admin start also
                                    # clears any pending backoff wait.
                                    $WATCHDOG_RULES[$s].backoff_attempt = 0;
                                    $WATCHDOG_RULES[$s].next_retry_at = 0;
                                    $WATCHDOG_RULES[$s].backoff_logged_at = 0;
                                    Save-WatchdogRules;
                                }
                                $result_out = "OK: $s is Running.";
                            } elseif ($c -eq "stop" -and $afterState -eq "Stopped") {
                                if ($WATCHDOG_RULES.ContainsKey($s)) {
                                    # Roadmap Phase 1 (1c): a manual
                                    # stop is durable intent, not a
                                    # crash. The watchdog must not
                                    # restart this service until an
                                    # admin starts it again (or the
                                    # master sends a newer rule).
                                    $WATCHDOG_RULES[$s].desired_state = 'intentionally_stopped';
                                    $WATCHDOG_RULES[$s].is_recovering = $false;
                                    $WATCHDOG_RULES[$s].stable_since = 0;
                                    # A service stopped on purpose has
                                    # nothing to retry: clear any
                                    # pending backoff wait.
                                    $WATCHDOG_RULES[$s].backoff_attempt = 0;
                                    $WATCHDOG_RULES[$s].next_retry_at = 0;
                                    $WATCHDOG_RULES[$s].backoff_logged_at = 0;
                                    Save-WatchdogRules;
                                }
                                $result_out = "OK: $s is Stopped.";
                            } else {
                                $result_out = "FAILED: $s is '$afterState' after $c. $errMsg";
                            }
                        } catch {
                            $result_out = "FAILED: $_";
                        }
                    }
                } elseif ($action -eq "rotate_secret") {
                    # Roadmap Phase 0: fleet-token migration. The master
                    # issues a per-agent secret over the authenticated
                    # command channel; the agent stores it in config.json
                    # (SYSTEM + Administrators only, same as enrollment)
                    # and uses it from the next heartbeat on. The result
                    # below is posted with the NEW secret, which is how
                    # the master knows the migration completed.
                    $newSecret = [string]$cmd.payload.secret;
                    if ($newSecret) {
                        try {
                            $cfgDir = Split-Path $CONFIG_PATH;
                            if (-not (Test-Path $cfgDir)) { New-Item -ItemType Directory -Path $cfgDir -Force | Out-Null; }
                            @{node_id=$NODE_ID; secret=$newSecret} | ConvertTo-Json -Compress | Set-Content $CONFIG_PATH -Force -ErrorAction Stop;
                            try {
                                $acl = Get-Acl $CONFIG_PATH;
                                $acl.SetAccessRuleProtection($true, $false);
                                foreach ($u in @("SYSTEM", "BUILTIN\Administrators")) {
                                    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($u, "FullControl", "Allow");
                                    $acl.AddAccessRule($rule);
                                }
                                Set-Acl $CONFIG_PATH $acl;
                            } catch { Write-AgentLog "CONFIG ACL ERROR: $_"; }
                            $script:AGENT_SECRET = $newSecret;
                            $result_out = "OK: SECRET_STORED";
                        } catch {
                            $result_out = "FAILED: Could not store the new agent secret: $_";
                        }
                    } else {
                        $result_out = "FAILED: No secret in the rotate_secret command.";
                    }
                } elseif ($action -eq "fetch_logs") {
                    $s = [string]$cmd.payload.service;
                    # Roadmap Phase 1 (1d): an invalid name never
                    # reaches the WMI filter or Get-WinEvent matching
                    # below. The one-service CIM lookup is bounded
                    # (Get-BoundedCimService, 10 s) instead of the old
                    # unbounded foreground call with the name
                    # interpolated into the filter string.
                    if (-not (Test-ServiceName -Name $s)) {
                        $result_out = "DENIED: Invalid service name.";
                    } else {
                    $outLines = New-Object System.Collections.Generic.List[string];
                    $ci = Get-BoundedCimService -Name $s;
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
                } elseif ($action -eq "ssl_scan") {
                    $result_out = Invoke-SslScan -Payload $cmd.payload;
                } elseif ($action -eq "ssl_install") {
                    $result_out = Invoke-SslInstall -Payload $cmd.payload;
                } elseif ($action -eq "ssl_selfsigned") {
                    $result_out = Invoke-SslSelfSigned -Payload $cmd.payload;
                } elseif ($action -eq "ssl_remove") {
                    $result_out = Invoke-SslRemove -Payload $cmd.payload;
                } elseif ($action -eq "ssl_csr") {
                    $result_out = Invoke-SslCsr -Payload $cmd.payload;
                } elseif ($action -eq "ssl_acme_challenge") {
                    $result_out = Invoke-SslAcmeChallenge -Payload $cmd.payload;
                } elseif ($action -eq "ssl_acme_challenge_stop") {
                    $result_out = Invoke-SslAcmeChallengeStop -Payload $cmd.payload;
                } elseif ($action -eq "ssl_pem_to_pfx") {
                    $result_out = Invoke-SslPemToPfx -Payload $cmd.payload;
                } elseif ($action -eq "patch_install") {
                    # Phase 7: approved patch install in a background
                    # job (it can take minutes); the job posts its own
                    # result, so do not post a premature one here.
                    Invoke-PatchInstallJob -CmdId $cmd_id -Payload $cmd.payload
                    $result_out = ""
                    continue
                } elseif ($action -eq "runbook_run") {
                    # Phase 7: library script run in a background job;
                    # the job posts the captured output itself.
                    Invoke-RunbookJob -CmdId $cmd_id -Payload $cmd.payload
                    $result_out = ""
                    continue
                } elseif ($action -eq "backup_restore") {
                    # Roadmap Phase 5 L2: a wizard restore runs in a
                    # background job (it can take minutes) and its
                    # result file is picked up by Get-BackupL2Collect,
                    # which posts the command result itself. An
                    # unknown job is refused outright.
                    $bkJob = $null
                    foreach ($j in $script:BACKUP_JOBS) {
                        if ([string]$j.job_id -eq [string]$cmd.payload.job_id) { $bkJob = $j; break }
                    }
                    if ($null -eq $bkJob) {
                        $result_out = "FAILED: Unknown backup job for this node."
                    } else {
                        $passPath = Get-BackupL2RepoPasswordPath
                        $restorePayload = @{
                            restore_id = $cmd.payload.restore_id; cmd_id = $cmd_id
                            snapshot_id = $cmd.payload.snapshot_id; files = @($cmd.payload.files)
                            destination = $cmd.payload.destination
                            max_restore_bytes = $cmd.payload.max_restore_bytes
                        } | ConvertTo-Json -Depth 10 -Compress
                        Start-Job -ScriptBlock $script:BACKUP_L2_JOB -ArgumentList @(
                            'restore', ($bkJob | ConvertTo-Json -Depth 10 -Compress),
                            ($bkJob.policy | ConvertTo-Json -Depth 10 -Compress),
                            $BACKUP_L2_OUT_DIR, $passPath, $restorePayload) | Out-Null
                        $result_out = ""
                        # The result is posted by Get-BackupL2Collect
                        # when the job's report file appears, so do
                        # not post a premature result here.
                        continue
                    }
                }

                                if ($cmd_id) {
                    Invoke-RestMethod -Uri $MASTER_RES -Method Post -Body (@{cmd_id=$cmd_id; node_id=$NODE_ID; result=$result_out; agent_token=$AGENT_TOKEN; agent_secret=$AGENT_SECRET} | ConvertTo-Json -Compress) -ContentType "application/json" -TimeoutSec 10;
                }
            }
        }
        # Phase 6: push command channel (long-poll). After the
        # heartbeat, hold one request open to the master (up to
        # 12 s); the master answers at once when a command is
        # queued. Polled commands go to $PendingPushCmds and run
        # on the NEXT loop pass through the same handler as
        # heartbeat commands — no second execution path. A poll
        # error/timeout means "no commands": the heartbeat stays
        # the fallback. Telemetry never rides the poll.
        try {
            $pollBody = @{node_id=$NODE_ID; agent_token=$AGENT_TOKEN; agent_secret=$AGENT_SECRET; install_id=$INSTALL_ID; wait_sec=12} | ConvertTo-Json -Compress;
            $pollResp = Invoke-RestMethod -Uri $MASTER_POLL -Method Post -Body $pollBody -ContentType "application/json" -TimeoutSec 15 -ErrorAction Stop;
            if ($pollResp.status -eq 'terminate') {
                Write-AgentLog "Terminate signal received (poll). Exiting.";
                Unregister-ScheduledTask -TaskName "ServerDoctorAgent" -Confirm:$false -ErrorAction SilentlyContinue;
                exit 0;
            }
            if ($pollResp.commands) {
                $PendingPushCmds += $pollResp.commands;
                $FastPollUntil = (Get-Date).AddSeconds(45);
            }
        } catch {}
    } catch {
        Write-AgentLog "NETWORK/CORE ERROR: $_";
    }

    [System.GC]::Collect();
    [System.GC]::WaitForPendingFinalizers();
    # Roadmap Phase 5 L2: once a minute (time-gated inside), start
    # a due backup run or restore test in a background job.
    Invoke-BackupL2Tick
    $SleepSecs = if ((Get-Date) -lt $FastPollUntil) { 3 } elseif ($CpuLoad -gt 90) { 5 } else { [Math]::Max(3, 15 - [int]((Get-Date) - $iterStart).TotalSeconds) };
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
elseif ($VerifyOK) { Write-Host "WARNING: Local checks passed but backend verification timed out (30s). Check agent.log." -ForegroundColor Yellow; exit 1 }
else { Write-Host "INSTALL FAILED: see errors above." -ForegroundColor Red; exit 1 }
# (old log-based verification removed - backend poll is authoritative)
