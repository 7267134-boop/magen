<#
.SYNOPSIS
    Magen 3.7.3 - Admin QA Control Studio Local Server (127.0.0.1:8199, 100% Offline, Zero Dependencies).
.DESCRIPTION
    Separate QA/Admin testing & analysis console for Windows VMs (strictly separate from Production).
    Capabilities:
    - Auto-Unlock control over LoopbackConfigApi (127.0.0.1:8099) without weakening Production security.
    - Full Log Access: Windows Event Log (MagenCore/MagenWatchdog/.NET Runtime) + Disk logs + HMAC Audit Chain.
    - Speed & Latency Benchmark Lab: min/p50/p95/max ms across DNS (:53353), Proxy (:8080), API (:8099), 793K scan + RAM/CPU.
    - Stage-by-Stage Filtering Decision Explainer (L0 SNI Bypass -> L0.5 Lists -> L1 793K DNS -> L2-L4 Calibration Curve).
    - Full Network & Traffic Visibility/Control: System Proxy, WinHTTP, Listening Sockets, WFP status, DNS Servers,
      Flush DNS, Proxy rescue toggle, Interception mode switcher, Clear Verdict Cache.
    - Built-in 12-Check Automated Live VM Test Suite + Controlled Minimal/Focused vs Deep Analysis export.
#>
[CmdletBinding()]
param(
    [int]$Port = 8199,
    [string]$MagenApiBase = 'http://127.0.0.1:8099',
    [string]$InstallDir = 'C:\Program Files\Magen',
    [switch]$NoBrowser
)

$ErrorActionPreference = 'Continue'
# SCR-20261222-09 (HIGH-79, HIGH-80, CRIT-23): Per-user DPAPI session storage, loopback CSRF token, and production DNS port 53353.
Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
$kitRoot = Split-Path -Parent $PSScriptRoot
$htmlPath = Join-Path $kitRoot 'web\admin-qa.html'
$localAppBase = if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) { $env:LOCALAPPDATA } else { $env:TEMP }
$labDataDir = Join-Path $localAppBase 'Magen-QA-Lab'
$labConfigPath = Join-Path $labDataDir 'lab-session.dpapi.json'
New-Item -ItemType Directory -Force -Path $labDataDir | Out-Null
if ($env:USERNAME) {
    # SCR-20261222-09 (RED-9): Preserve SYSTEM + Administrators + CurrentUser parity with Quick-Start-Magen-QA.ps1.
    try { & icacls $labDataDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F" /grant:r "$($env:USERNAME):(OI)(CI)F" /Q 2>$null | Out-Null } catch {}
}

$script:DnsSinkholePort = 53353
$script:CachedCsrf = ''
$script:CachedUnlockToken = ''
$script:CachedUnlockExpiresUtc = [DateTime]::MinValue

# SCR-20261222-09 (CRIT-23): Per-process 256-bit cryptographic CSRF token for Admin QA HTTP API.
$script:QaTokenBytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($script:QaTokenBytes)
$rng.Dispose()
$script:QaSessionToken = ([BitConverter]::ToString($script:QaTokenBytes) -replace '-', '').ToLowerInvariant()

function New-RandomLabPassword {
    $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*'
    $bytes = New-Object byte[] 23
    $r = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $r.GetBytes($bytes)
    $r.Dispose()
    $chars = for ($i = 0; $i -lt $bytes.Length; $i++) { $alphabet[$bytes[$i] % $alphabet.Length] }
    return ('Mg!' + (-join $chars))
}

# SCR-20261222-09 (ARCH-3 / RED-1): Unified DPAPI entropy matching Quick-Start-Magen-QA.ps1 and Quick-Uninstall-Magen-QA.ps1.
$script:DpapiEntropy = [System.Text.Encoding]::UTF8.GetBytes('Magen-QA-Lab-Session-v3.7.3')

function Protect-LabString([string]$Plain) {
    if ([string]::IsNullOrEmpty($Plain)) { return '' }
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Plain)
    $enc = [System.Security.Cryptography.ProtectedData]::Protect($bytes, $script:DpapiEntropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    return [Convert]::ToBase64String($enc)
}

function Unprotect-LabString([string]$CipherB64) {
    if ([string]::IsNullOrWhiteSpace($CipherB64)) { return '' }
    try {
        $enc = [Convert]::FromBase64String($CipherB64)
        $dec = [System.Security.Cryptography.ProtectedData]::Unprotect($enc, $script:DpapiEntropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
        return [System.Text.Encoding]::UTF8.GetString($dec)
    } catch { return '' }
}

function Test-ConstantTimeEquals([string]$a, [string]$b) {
    if ($null -eq $a -or $null -eq $b) { return $false }
    $ba = [System.Text.Encoding]::UTF8.GetBytes($a)
    $bb = [System.Text.Encoding]::UTF8.GetBytes($b)
    if ($ba.Length -ne $bb.Length -or $ba.Length -eq 0) { return $false }
    $diff = 0
    for ($i = 0; $i -lt $ba.Length; $i++) { $diff = $diff -bor ($ba[$i] -bxor $bb[$i]) }
    return ($diff -eq 0)
}

function Test-QaRequestSecurity($Request, [int]$ListenPort, [string]$ExpectedToken, [bool]$RequireToken) {
    $hostHdr = ([string]$Request.Headers['Host']).Trim().ToLowerInvariant()
    $allowedHosts = @("127.0.0.1:$ListenPort", "localhost:$ListenPort")
    if ($hostHdr -notin $allowedHosts) {
        return @{ ok = $false; status = 403; error = 'Forbidden Host header (DNS rebinding guard)' }
    }
    $originHdr = ([string]$Request.Headers['Origin']).Trim().ToLowerInvariant()
    if (-not [string]::IsNullOrWhiteSpace($originHdr)) {
        $allowedOrigins = @("http://127.0.0.1:$ListenPort", "http://localhost:$ListenPort")
        if ($originHdr -notin $allowedOrigins) {
            return @{ ok = $false; status = 403; error = 'Forbidden Origin header (CSRF guard)' }
        }
    }
    $fetchSite = ([string]$Request.Headers['Sec-Fetch-Site']).Trim().ToLowerInvariant()
    if (-not [string]::IsNullOrWhiteSpace($fetchSite) -and $fetchSite -notin @('same-origin', 'none')) {
        return @{ ok = $false; status = 403; error = 'Forbidden Sec-Fetch-Site header (cross-site request blocked)' }
    }
    if ($RequireToken) {
        $tok = [string]$Request.Headers['X-Magen-QA-Token']
        if (-not (Test-ConstantTimeEquals $tok $ExpectedToken)) {
            return @{ ok = $false; status = 403; error = 'Missing or invalid X-Magen-QA-Token' }
        }
        $methodUpper = $Request.HttpMethod.ToUpperInvariant()
        if ($methodUpper -in @('POST', 'PUT', 'PATCH', 'DELETE')) {
            $ctype = ([string]$Request.ContentType).ToLowerInvariant()
            if (-not $ctype.StartsWith('application/json')) {
                return @{ ok = $false; status = 415; error = 'Content-Type must be application/json' }
            }
        }
    }
    return @{ ok = $true; status = 200; error = '' }
}

function Get-LabSession {
    $sess = [ordered]@{
        installDir         = $InstallDir
        labPassword        = ''
        labEmail           = 'qa-lab@magen.local'
        offlineRecoveryKey = ''
        magenApiUrl        = $MagenApiBase
    }
    if (Test-Path -LiteralPath $labConfigPath) {
        try {
            $raw = Get-Content -LiteralPath $labConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($raw.installDir) { $sess.installDir = [string]$raw.installDir }
            if ($raw.labPasswordProtected) { $sess.labPassword = Unprotect-LabString ([string]$raw.labPasswordProtected) }
            if ($raw.labEmail) { $sess.labEmail = [string]$raw.labEmail }
            if ($raw.offlineRecoveryKeyProtected) { $sess.offlineRecoveryKey = Unprotect-LabString ([string]$raw.offlineRecoveryKeyProtected) }
            if ($raw.magenApiUrl) { $sess.magenApiUrl = [string]$raw.magenApiUrl }
        } catch {}
    }
    if ([string]::IsNullOrWhiteSpace($sess.labPassword)) {
        $sess.labPassword = New-RandomLabPassword
    }
    return $sess
}

function Save-LabSession($sess) {
    $persisted = [ordered]@{
        installDir                  = [string]$sess.installDir
        labPasswordProtected        = Protect-LabString ([string]$sess.labPassword)
        labEmail                    = [string]$sess.labEmail
        offlineRecoveryKeyProtected = Protect-LabString ([string]$sess.offlineRecoveryKey)
        magenApiUrl                 = [string]$sess.magenApiUrl
        updatedUtc                  = (Get-Date).ToUniversalTime().ToString('o')
    }
    $persisted | ConvertTo-Json -Depth 4 | ForEach-Object { [System.IO.File]::WriteAllText($labConfigPath, $_, [System.Text.UTF8Encoding]::new($false)) }
    if ($env:USERNAME) {
        try { & icacls $labConfigPath /inheritance:r /grant:r "*S-1-5-18:F" /grant:r "*S-1-5-32-544:F" /grant:r "$($env:USERNAME):F" /Q 2>$null | Out-Null } catch {}
    }
}

function Invoke-WinInetProxyRefresh {
    # What/How/Why (SCR-20261226-19, MED-116): Broadcast InternetSetOption(39/37) so browsers respect proxy changes immediately.
    try {
        if (-not ('MagenQaWinInet' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class MagenQaWinInet {
    [DllImport("wininet.dll", SetLastError = true)]
    public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
}
'@ -ErrorAction SilentlyContinue | Out-Null
        }
        [void][MagenQaWinInet]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0)
        [void][MagenQaWinInet]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0)
    } catch {}
}

function Read-BoundedRequestBody($Request, [int]$MaxBytes = 262144) {
    # What/How/Why (SCR-20261226-19, MED-106): Cap POST body reads before buffering to prevent OOM DoS.
    if ($Request.ContentLength64 -gt $MaxBytes) {
        throw "Request body exceeds $MaxBytes bytes limit."
    }
    $ms = New-Object System.IO.MemoryStream
    $buf = New-Object byte[] 8192
    try {
        $total = 0
        while (($n = $Request.InputStream.Read($buf, 0, $buf.Length)) -gt 0) {
            $total += $n
            if ($total -gt $MaxBytes) { throw "Request body exceeds $MaxBytes bytes limit." }
            $ms.Write($buf, 0, $n)
        }
        return [System.Text.Encoding]::UTF8.GetString($ms.ToArray())
    } finally {
        $ms.Dispose()
    }
}

function Refresh-MagenCsrf {
    # SCR-20261222-09 (ARCH-4): Bootstrap session token via authenticated POST /api/auth/session-token (CRIT-01 removed GET / meta token).
    # SCR-20261226-19 (MED-116): Explicitly disable proxy on loopback :8099 requests.
    try {
        $sess = Get-LabSession
        if ([string]::IsNullOrWhiteSpace($sess.labPassword)) { return $script:CachedCsrf }
        $body = (@{ password = $sess.labPassword } | ConvertTo-Json -Compress)
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($body)
        $req = [System.Net.WebRequest]::Create("$($sess.magenApiUrl)/api/auth/session-token")
        $req.Method = 'POST'
        $req.Proxy = $null
        $req.Timeout = 3000
        $req.ContentType = 'application/json'
        $req.ContentLength = $bytes.Length
        $rs = $req.GetRequestStream()
        try { $rs.Write($bytes, 0, $bytes.Length) } finally { $rs.Dispose() }
        $resp = $req.GetResponse()
        $sr = New-Object System.IO.StreamReader($resp.GetResponseStream(), [System.Text.Encoding]::UTF8)
        try { $content = $sr.ReadToEnd() } finally { $sr.Dispose(); $resp.Dispose() }
        $parsed = $content | ConvertFrom-Json
        if ($parsed -and $parsed.token) {
            $script:CachedCsrf = [string]$parsed.token
            return $script:CachedCsrf
        }
    } catch {}
    return $script:CachedCsrf
}

function Ensure-MagenAutoUnlock([string]$Password) {
    if ([string]::IsNullOrWhiteSpace($Password)) {
        return [ordered]@{ ok = $false; error = 'No lab password configured' }
    }
    $null = Refresh-MagenCsrf
    $body = (@{ password = $Password } | ConvertTo-Json -Compress)
    $res = Invoke-MagenApi -Method 'POST' -Path '/api/auth/unlock' -BodyJson $body
    if ($res.ok -and $res.data -and $res.data.unlockToken) {
        $script:CachedUnlockToken = [string]$res.data.unlockToken
        $ttl = if ($res.data.expiresInSeconds) { [int]$res.data.expiresInSeconds } else { 270 }
        $script:CachedUnlockExpiresUtc = [DateTime]::UtcNow.AddSeconds([Math]::Max(30, $ttl - 20))
        return [ordered]@{ ok = $true; expiresInSeconds = $ttl }
    }
    $errMsg = if ($res.data -and $res.data.error) { [string]$res.data.error } else { [string]$res.error }
    return [ordered]@{ ok = $false; error = $errMsg }
}

function Invoke-MagenApi {
    param(
        [string]$Method = 'GET',
        [string]$Path = '/api/status',
        [string]$BodyJson = '',
        [switch]$NeedUnlock
    )
    $sess = Get-LabSession
    if ([string]::IsNullOrWhiteSpace($script:CachedCsrf)) { $null = Refresh-MagenCsrf }

    if ($NeedUnlock -and ([string]::IsNullOrWhiteSpace($script:CachedUnlockToken) -or [DateTime]::UtcNow -ge $script:CachedUnlockExpiresUtc)) {
        $unlockRes = Ensure-MagenAutoUnlock -Password $sess.labPassword
        if (-not $unlockRes.ok) {
            return [ordered]@{ ok = $false; status = 403; error = "Auto-unlock failed: $($unlockRes.error)"; data = $null; elapsedMs = 0 }
        }
    }

    for ($attempt = 0; $attempt -lt 2; $attempt++) {
        $headers = @{
            'Accept' = 'application/json'
            'X-Magen-Token' = $script:CachedCsrf
        }
        if ($NeedUnlock -and -not [string]::IsNullOrWhiteSpace($script:CachedUnlockToken)) {
            $headers['X-Magen-Unlock'] = $script:CachedUnlockToken
        }

        $uri = "$($sess.magenApiUrl)$Path"
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $req = [System.Net.HttpWebRequest]::Create($uri)
            $req.Method = $Method
            $req.Timeout = 5000
            $req.Proxy = $null
            foreach ($k in $headers.Keys) { $req.Headers.Add($k, $headers[$k]) }
            if ($Method -in @('POST', 'PUT') -and -not [string]::IsNullOrEmpty($BodyJson)) {
                $req.ContentType = 'application/json; charset=utf-8'
                $bytes = [System.Text.Encoding]::UTF8.GetBytes($BodyJson)
                $req.ContentLength = $bytes.Length
                $rs = $req.GetRequestStream()
                $rs.Write($bytes, 0, $bytes.Length)
                $rs.Close()
            }
            $resp = [System.Net.HttpWebResponse]$req.GetResponse()
            $sr = New-Object System.IO.StreamReader($resp.GetResponseStream(), [System.Text.Encoding]::UTF8)
            $text = $sr.ReadToEnd()
            $sr.Close()
            $code = [int]$resp.StatusCode
            $resp.Close()
            $sw.Stop()
            $parsed = $null
            try { $parsed = $text | ConvertFrom-Json } catch { $parsed = $text }
            return [ordered]@{ ok = ($code -ge 200 -and $code -lt 300); status = $code; data = $parsed; raw = $text; elapsedMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 2) }
        } catch [System.Net.WebException] {
            $sw.Stop()
            $wex = $_.Exception
            $code = 0
            $errText = $wex.Message
            if ($wex.Response) {
                $httpResp = [System.Net.HttpWebResponse]$wex.Response
                $code = [int]$httpResp.StatusCode
                try {
                    $sr = New-Object System.IO.StreamReader($httpResp.GetResponseStream(), [System.Text.Encoding]::UTF8)
                    $errText = $sr.ReadToEnd()
                    $sr.Close()
                } catch {}
                $httpResp.Close()
            }
            if ($code -eq 401 -and $attempt -eq 0) {
                $null = Refresh-MagenCsrf
                continue
            }
            if ($code -eq 403 -and $NeedUnlock -and $attempt -eq 0) {
                $script:CachedUnlockToken = ''
                $u = Ensure-MagenAutoUnlock -Password $sess.labPassword
                if ($u.ok) { continue }
            }
            $parsedErr = $null
            try { $parsedErr = $errText | ConvertFrom-Json } catch { $parsedErr = $errText }
            return [ordered]@{ ok = $false; status = $code; error = $errText; data = $parsedErr; elapsedMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 2) }
        } catch {
            $sw.Stop()
            return [ordered]@{ ok = $false; status = 0; error = $_.Exception.Message; data = $null; elapsedMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 2) }
        }
    }
}

function Decode-DnsCategoryMask([int]$Mask, [int]$Intensity = 50) {
    $map = @(
        @{ bit = 0x0001; name = 'IlEssential'; he = 'חיוני ישראל (ממשלה/בריאות/בנקים)'; policy = '0..100 ALLOW'; blockAt = 999; inspectAt = 999 },
        @{ bit = 0x0002; name = 'TorahEdu'; he = 'תורה וחינוך'; policy = '0..100 ALLOW'; blockAt = 999; inspectAt = 999 },
        @{ bit = 0x0004; name = 'IlCommerceServices'; he = 'שירותים ומסחר ישראל'; policy = '0..85 ALLOW, 86..100 INSPECT'; blockAt = 999; inspectAt = 86 },
        @{ bit = 0x0008; name = 'GlobalClean'; he = 'נקי עולמי / תשתיות'; policy = '0..85 ALLOW, 86..100 INSPECT'; blockAt = 999; inspectAt = 86 },
        @{ bit = 0x0010; name = 'Adult'; he = 'תוכן מבוגרים / NSFW'; policy = '0..100 BLOCK'; blockAt = 0; inspectAt = 0 },
        @{ bit = 0x0020; name = 'MalwarePhishing'; he = 'נוזקות ופישינג'; policy = '0..100 BLOCK'; blockAt = 0; inspectAt = 0 },
        @{ bit = 0x0040; name = 'DohVpnBypass'; he = 'עקיפת VPN / DoH / Proxy'; policy = '0..100 BLOCK'; blockAt = 0; inspectAt = 0 },
        @{ bit = 0x0080; name = 'Gambling'; he = 'הימורים'; policy = '15..100 BLOCK'; blockAt = 15; inspectAt = 0 },
        @{ bit = 0x0100; name = 'PiracyWarez'; he = 'פיראטיות וטורנטים'; policy = '35..100 BLOCK'; blockAt = 35; inspectAt = 0 },
        @{ bit = 0x0200; name = 'AdsTrackers'; he = 'פרסומות ועוקבים'; policy = '20..100 BLOCK'; blockAt = 20; inspectAt = 0 },
        @{ bit = 0x0400; name = 'SocialMedia'; he = 'רשתות חברתיות'; policy = '0..75 INSPECT, 76..100 BLOCK'; blockAt = 76; inspectAt = 0 },
        @{ bit = 0x0800; name = 'ShortFormVideo'; he = 'וידאו קצר'; policy = '40..100 BLOCK/INSPECT'; blockAt = 40; inspectAt = 0 },
        @{ bit = 0x1000; name = 'DatingChat'; he = 'היכרויות וצאט אקראי'; policy = '30..100 BLOCK'; blockAt = 30; inspectAt = 0 },
        @{ bit = 0x2000; name = 'DrugsViolence'; he = 'סמים ואלימות'; policy = '25..100 BLOCK'; blockAt = 25; inspectAt = 0 },
        @{ bit = 0x4000; name = 'DynDnsShortener'; he = 'קיצור קישורים / DynDNS'; policy = '70..100 BLOCK'; blockAt = 70; inspectAt = 0 },
        @{ bit = 0x8000; name = 'DualUseRequireDeepInspect'; he = 'דו-שימושי (בדיקה עמוקה L2-L4)'; policy = '0..85 INSPECT, 86..100 BLOCK'; blockAt = 86; inspectAt = 0 }
    )
    $tags = @()
    foreach ($entry in $map) {
        if (($Mask -band $entry.bit) -ne 0) {
            $eff = if ($Intensity -ge $entry.blockAt) { 'BLOCK' } elseif ($Intensity -ge $entry.inspectAt) { 'INSPECT' } else { 'ALLOW' }
            $tags += [ordered]@{
                code            = $entry.name
                labelHe         = $entry.he
                rule            = $entry.policy
                hex             = ('0x{0:X4}' -f $entry.bit)
                effectiveAction = $eff
            }
        }
    }
    return $tags
}

function Find-DnsDatasetFile {
    $sess = Get-LabSession
    $candidates = @(
        (Join-Path $sess.installDir 'artifacts\dns'),
        (Join-Path $kitRoot 'magen-runtime\artifacts\dns'),
        (Join-Path (Split-Path -Parent $kitRoot) 'artifacts\dns'),
        'C:\ProgramData\Magen\blocklists'
    )
    foreach ($dir in $candidates) {
        if (-not (Test-Path -LiteralPath $dir)) { continue }
        $f = Get-ChildItem -LiteralPath $dir -Filter 'magen-dns-v*-categorized.tsv.gz' -File -ErrorAction SilentlyContinue |
             Sort-Object Name -Descending | Select-Object -First 1
        if ($f) { return $f.FullName }
    }
    return ''
}

function Search-DnsDatabase([string]$Query, [int]$Limit = 50, [int]$Intensity = 50) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $path = Find-DnsDatasetFile
    if ([string]::IsNullOrWhiteSpace($path)) {
        return [ordered]@{ ok = $false; error = 'DNS dataset file (magen-dns-v*-categorized.tsv.gz) not found'; results = @(); totalDomains = 0; elapsedMs = 0 }
    }
    if ($Limit -lt 1) { $Limit = 1 }
    if ($Limit -gt 200) { $Limit = 200 }
    $needle = ($Query.Trim().ToLowerInvariant() -replace '^https?://', '' -split '/')[0].TrimEnd('.')
    if ($needle.StartsWith('www.')) { $needleNoWww = $needle.Substring(4) } else { $needleNoWww = $needle }

    $matches = New-Object System.Collections.Generic.List[object]
    $exactMatch = $null
    $parentMatch = $null
    $totalLines = 0

    # Build parent domain candidates for exact hierarchy matching (e.g. sub.example.co.il -> example.co.il)
    $parentSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    if ($needleNoWww.Contains('.')) {
        $parts = $needleNoWww -split '\.'
        for ($i = 1; $i -lt $parts.Length - 1; $i++) {
            [void]$parentSet.Add(($parts[$i..($parts.Length - 1)] -join '.'))
        }
    }

    $fs = [System.IO.File]::OpenRead($path)
    try {
        $gz = New-Object System.IO.Compression.GZipStream($fs, [System.IO.Compression.CompressionMode]::Decompress)
        $sr = New-Object System.IO.StreamReader($gz, [System.Text.Encoding]::UTF8, $true, 65536)
        try {
            while ($null -ne ($line = $sr.ReadLine())) {
                if ($line.Length -eq 0 -or $line[0] -eq '#') { continue }
                $totalLines++
                if ([string]::IsNullOrEmpty($needleNoWww)) {
                    if ($matches.Count -lt $Limit) {
                        $tab = $line.IndexOf("`t")
                        if ($tab -gt 0) {
                            $dom = $line.Substring(0, $tab)
                            $mask = 0; [void][int]::TryParse($line.Substring($tab + 1), [ref]$mask)
                            $matches.Add([ordered]@{ domain = $dom; mask = $mask; maskHex = ('0x{0:X4}' -f $mask); categories = @(Decode-DnsCategoryMask $mask $Intensity); exact = $false; parent = $false })
                        }
                    }
                    # What/How/Why (SCR-20261226-23, LOW-56): Stop scanning 793K rows once Limit is reached on empty search.
                    if ($matches.Count -ge $Limit) { break }
                    continue
                }
                $hitSub = ($line.IndexOf($needleNoWww, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
                if ($hitSub -or $parentSet.Count -gt 0) {
                    $tab = $line.IndexOf("`t")
                    if ($tab -le 0) { continue }
                    $dom = $line.Substring(0, $tab)
                    $isExact = $dom.Equals($needleNoWww, [System.StringComparison]::OrdinalIgnoreCase)
                    $isParent = (-not $isExact) -and $parentSet.Contains($dom)
                    if (-not $hitSub -and -not $isParent) { continue }
                    $mask = 0; [void][int]::TryParse($line.Substring($tab + 1), [ref]$mask)
                    $item = [ordered]@{ domain = $dom; mask = $mask; maskHex = ('0x{0:X4}' -f $mask); categories = @(Decode-DnsCategoryMask $mask $Intensity); exact = $isExact; parent = $isParent }
                    if ($isExact) { $exactMatch = $item }
                    # What/How/Why (SCR-20261226-23, LOW-56): Prefer longest (most specific) matching parent domain over first alphabetical.
                    elseif ($isParent -and ($null -eq $parentMatch -or $dom.Length -gt $parentMatch.domain.Length)) { $parentMatch = $item }
                    elseif ($hitSub -and $matches.Count -lt $Limit) { $matches.Add($item) }
                }
            }
        } finally {
            $sr.Dispose()
            $gz.Dispose()
        }
    } finally {
        $fs.Dispose()
    }
    $sw.Stop()

    $finalList = New-Object System.Collections.Generic.List[object]
    if ($null -ne $exactMatch) { $finalList.Add($exactMatch) }
    if ($null -ne $parentMatch) { $finalList.Add($parentMatch) }
    foreach ($m in $matches) {
        if ($finalList.Count -ge $Limit) { break }
        $finalList.Add($m)
    }

    return [ordered]@{
        ok           = $true
        datasetPath  = $path
        query        = $needleNoWww
        totalDomains = $totalLines
        matchCount   = $finalList.Count
        elapsedMs    = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
        results      = $finalList.ToArray()
    }
}

function Invoke-LiveDnsProbe([string]$Domain) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $rawHost = $Domain.Trim().ToLowerInvariant()
    if ($rawHost -match '[\r\n\t\s]') {
        return [ordered]@{ ok = $false; error = 'Invalid whitespace/control characters in domain'; elapsedMs = 0 }
    }
    $hostClean = (($rawHost -replace '^https?://', '' -replace '^[^@/]+@', '' -split '[/?#]')[0] -replace ':\d+$', '').TrimEnd('.')
    if ([string]::IsNullOrWhiteSpace($hostClean)) {
        return [ordered]@{ ok = $false; error = 'Empty domain'; elapsedMs = 0 }
    }
    try {
        # What/How/Why (SCR-20261226-19, MED-118): Convert IDN to Punycode and enforce DNS label length <= 63 bytes.
        $idn = New-Object System.Globalization.IdnMapping
        $hostClean = $idn.GetAscii($hostClean)
        $labels = $hostClean -split '\.'
        foreach ($lbl in $labels) {
            if ([string]::IsNullOrEmpty($lbl) -or $lbl.Length -gt 63) {
                return [ordered]@{ ok = $false; error = "Invalid DNS label length in '$hostClean'"; elapsedMs = 0 }
            }
        }
        $ms = New-Object System.IO.MemoryStream
        $bw = New-Object System.IO.BinaryWriter($ms)
        try {
            $txId = [uint16](Get-Random -Minimum 1000 -Maximum 65000)
            $bw.Write([byte](($txId -shr 8) -band 0xFF)); $bw.Write([byte]($txId -band 0xFF))
            $bw.Write([byte]0x01); $bw.Write([byte]0x00)
            $bw.Write([byte]0x00); $bw.Write([byte]0x01)
            $bw.Write([byte]0x00); $bw.Write([byte]0x00)
            $bw.Write([byte]0x00); $bw.Write([byte]0x00)
            $bw.Write([byte]0x00); $bw.Write([byte]0x00)
            foreach ($lbl in $labels) {
                $lb = [System.Text.Encoding]::ASCII.GetBytes($lbl)
                $bw.Write([byte]$lb.Length)
                $bw.Write($lb)
            }
            $bw.Write([byte]0x00)
            $bw.Write([byte]0x00); $bw.Write([byte]0x01)
            $bw.Write([byte]0x00); $bw.Write([byte]0x01)
            $queryBytes = $ms.ToArray()
        } finally {
            $bw.Dispose()
            $ms.Dispose()
        }

        $udp = New-Object System.Net.Sockets.UdpClient
        $udp.Client.ReceiveTimeout = 2500
        try {
            $null = $udp.Send($queryBytes, $queryBytes.Length, '127.0.0.1', $script:DnsSinkholePort)
            $remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
            $resp = $udp.Receive([ref]$remote)
            $sw.Stop()
            if ($resp.Length -lt 12) {
                return [ordered]@{ ok = $false; target = "127.0.0.1:$($script:DnsSinkholePort)"; domain = $hostClean; blocked = $false; error = 'Truncated DNS response (<12 bytes)'; elapsedMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 2) }
            }
            $respTxId = [uint16](($resp[0] -shl 8) -bor $resp[1])
            if ($respTxId -ne $txId) {
                return [ordered]@{ ok = $false; target = "127.0.0.1:$($script:DnsSinkholePort)"; domain = $hostClean; blocked = $false; error = 'DNS Transaction ID mismatch'; elapsedMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 2) }
            }
            $rcode = $resp[3] -band 0x0F
            $qdcount = ($resp[4] -shl 8) -bor $resp[5]
            $ancount = ($resp[6] -shl 8) -bor $resp[7]
            $rcodeName = switch ($rcode) { 0 { 'NOERROR' } 2 { 'SERVFAIL' } 3 { 'NXDOMAIN' } 5 { 'REFUSED' } default { "RCODE_$rcode" } }

            $ips = @()
            $offset = 12
            for ($q = 0; $q -lt $qdcount -and $offset -lt $resp.Length; $q++) {
                while ($offset -lt $resp.Length -and $resp[$offset] -ne 0) {
                    if (($resp[$offset] -band 0xC0) -eq 0xC0) { $offset += 2; break }
                    $offset += $resp[$offset] + 1
                }
                if ($offset -lt $resp.Length -and $resp[$offset] -eq 0) { $offset++ }
                $offset += 4
            }
            for ($a = 0; $a -lt $ancount -and $offset + 12 -le $resp.Length; $a++) {
                if (($resp[$offset] -band 0xC0) -eq 0xC0) { $offset += 2 }
                else {
                    while ($offset -lt $resp.Length -and $resp[$offset] -ne 0) { $offset += $resp[$offset] + 1 }
                    $offset++
                }
                if ($offset + 10 -gt $resp.Length) { break }
                $rtype = ($resp[$offset] -shl 8) -bor $resp[$offset + 1]
                $rdlen = ($resp[$offset + 8] -shl 8) -bor $resp[$offset + 9]
                $offset += 10
                if ($offset + $rdlen -gt $resp.Length) { break }
                if ($rtype -eq 1 -and $rdlen -eq 4) {
                    $ips += "$($resp[$offset]).$($resp[$offset+1]).$($resp[$offset+2]).$($resp[$offset+3])"
                } elseif ($rtype -eq 28 -and $rdlen -eq 16) {
                    $ips += ([System.Net.IPAddress]::new($resp[$offset..($offset+15)])).ToString()
                }
                $offset += $rdlen
            }
            $isBlocked = ($rcode -in @(3, 5)) -or ($ips -contains '0.0.0.0') -or ($ips -contains '::')
            return [ordered]@{
                ok        = $true
                target    = "127.0.0.1:$($script:DnsSinkholePort)"
                domain    = $hostClean
                rcode     = $rcodeName
                answers   = $ips
                blocked   = $isBlocked
                verdict   = if ($isBlocked) { 'BLOCKED (Sinkhole / NXDOMAIN)' } else { 'ALLOWED / RESOLVED' }
                elapsedMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 2)
            }
        } finally {
            $udp.Close()
        }
    } catch {
        $sw.Stop()
        return [ordered]@{
            ok        = $false
            target    = "127.0.0.1:$($script:DnsSinkholePort)"
            domain    = $hostClean
            blocked   = $false
            error     = $_.Exception.Message
            elapsedMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 2)
        }
    }
}

function Invoke-LiveProxyProbe([string]$Url) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $targetUrl = $Url.Trim()
    if ($targetUrl -notmatch '^https?://') { $targetUrl = "https://$targetUrl" }
    try {
        $req = [System.Net.HttpWebRequest]::Create($targetUrl)
        $req.Proxy = New-Object System.Net.WebProxy('http://127.0.0.1:8080')
        $req.Timeout = 6000
        $req.AllowAutoRedirect = $false
        $req.UserAgent = 'Magen-QA-Admin-Probe/3.7.3'
        try {
            $resp = [System.Net.HttpWebResponse]$req.GetResponse()
            $code = [int]$resp.StatusCode
            $ctype = [string]$resp.ContentType
            $hdrMap = [ordered]@{}
            foreach ($hk in $resp.Headers.AllKeys) { $hdrMap[$hk] = $resp.Headers[$hk] }
            $sr = New-Object System.IO.StreamReader($resp.GetResponseStream(), [System.Text.Encoding]::UTF8)
            $buf = New-Object char[] 600
            $n = $sr.Read($buf, 0, $buf.Length)
            $preview = if ($n -gt 0) { -join $buf[0..($n - 1)] } else { '' }
            $sr.Close()
            $resp.Close()
            $sw.Stop()
            $isBlocked = ($code -eq 403 -or $code -eq 451 -or $preview -match 'Magen|מגן|נחסם')
            return [ordered]@{
                ok          = $true
                proxy       = '127.0.0.1:8080'
                url         = $targetUrl
                statusCode  = $code
                contentType = $ctype
                blocked     = $isBlocked
                verdict     = if ($isBlocked) { 'BLOCKED / FILTERED' } else { "HTTP $code (PASSED)" }
                headers     = $hdrMap
                preview     = $preview
                elapsedMs   = [math]::Round($sw.Elapsed.TotalMilliseconds, 2)
            }
        } catch [System.Net.WebException] {
            $sw.Stop()
            $code = 0
            $preview = $_.Exception.Message
            if ($_.Exception.Response) {
                $hr = [System.Net.HttpWebResponse]$_.Exception.Response
                $code = [int]$hr.StatusCode
                try {
                    $sr = New-Object System.IO.StreamReader($hr.GetResponseStream(), [System.Text.Encoding]::UTF8)
                    $preview = $sr.ReadToEnd()
                    if ($preview.Length -gt 600) { $preview = $preview.Substring(0, 600) }
                    $sr.Close()
                } catch {}
                $hr.Close()
            }
            return [ordered]@{
                ok         = $true
                proxy      = '127.0.0.1:8080'
                url        = $targetUrl
                statusCode = $code
                blocked    = ($code -in @(403, 451) -or $code -eq 0)
                verdict    = if ($code -in @(403, 451) -or $code -eq 0) { "BLOCKED / CLOSED ($code)" } else { "HTTP $code" }
                preview    = $preview
                elapsedMs  = [math]::Round($sw.Elapsed.TotalMilliseconds, 2)
            }
        }
    } catch {
        $sw.Stop()
        return [ordered]@{ ok = $false; proxy = '127.0.0.1:8080'; url = $targetUrl; error = $_.Exception.Message; elapsedMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 2) }
    }
}

function Invoke-DnsBatchProbe([string[]]$Domains) {
    $cfg = Invoke-MagenApi -Method 'GET' -Path '/api/config'
    $intensity = if ($cfg.ok -and $null -ne $cfg.data.intensity) { [int]$cfg.data.intensity } else { 50 }
    $wl = @(); if ($cfg.ok -and $cfg.data.whitelist) { $wl = @($cfg.data.whitelist) }
    $bl = @(); if ($cfg.ok -and $cfg.data.blacklist) { $bl = @($cfg.data.blacklist) }

    $results = New-Object System.Collections.Generic.List[object]
    foreach ($raw in $Domains) {
        $dom = ($raw.Trim().ToLowerInvariant() -replace '^https?://', '' -split '/')[0].TrimEnd('.')
        if ([string]::IsNullOrWhiteSpace($dom)) { continue }
        $probe = Invoke-LiveDnsProbe $dom
        $inWl = ($wl | Where-Object { $dom -eq $_ -or $dom.EndsWith(".$_") }).Count -gt 0
        $inBl = ($bl | Where-Object { $dom -eq $_ -or $dom.EndsWith(".$_") }).Count -gt 0
        $sourceTag = if ($inBl) { 'רשימה שחורה אישית' } elseif ($inWl) { 'רשימה לבנה אישית' } else { 'מאגר 793K / מדיניות כללית' }
        $results.Add([ordered]@{
            domain    = $dom
            source    = $sourceTag
            ok        = $probe.ok
            blocked   = $probe.blocked
            verdict   = if ($probe.ok) { $probe.verdict } else { "שגיאה: $($probe.error)" }
            rcode     = $probe.rcode
            answers   = $probe.answers
            elapsedMs = $probe.elapsedMs
        })
    }
    $blockedCnt = @($results | Where-Object { $_.blocked }).Count
    $allowedCnt = @($results | Where-Object { $_.ok -and -not $_.blocked }).Count
    return [ordered]@{
        ok         = $true
        intensity  = $intensity
        total      = $results.Count
        blocked    = $blockedCnt
        allowed    = $allowedCnt
        results    = $results.ToArray()
    }
}

function Invoke-LiveImageUrlProbe([string]$ImageUrl) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $targetUrl = $ImageUrl.Trim()
    if ($targetUrl -notmatch '^https?://') { $targetUrl = "https://$targetUrl" }
    try {
        $req = [System.Net.HttpWebRequest]::Create($targetUrl)
        $req.Proxy = New-Object System.Net.WebProxy('http://127.0.0.1:8080')
        $req.Timeout = 8000
        $req.AllowAutoRedirect = $true
        $req.UserAgent = 'Magen-QA-Image-Probe/3.7.3'
        try {
            $resp = [System.Net.HttpWebResponse]$req.GetResponse()
            $code = [int]$resp.StatusCode
            $ctype = [string]$resp.ContentType
            # SCR-20261222-09 (RED-7): Hard 2 MiB streaming read cap before buffering in memory.
            $maxProbeBytes = 2097152
            # What/How/Why (SCR-20261226-23, LOW-46): Dispose MemoryStream and response stream deterministically.
            $ms = New-Object System.IO.MemoryStream
            $srcStream = $resp.GetResponseStream()
            try {
                $chunk = New-Object byte[] 16384
                while ($ms.Length -lt $maxProbeBytes) {
                    $toRead = [Math]::Min($chunk.Length, [int]($maxProbeBytes - $ms.Length))
                    $read = $srcStream.Read($chunk, 0, $toRead)
                    if ($read -le 0) { break }
                    $ms.Write($chunk, 0, $read)
                }
                $bytes = $ms.ToArray()
            } finally {
                if ($null -ne $srcStream) { $srcStream.Dispose() }
                $ms.Dispose()
                $resp.Close()
            }
            $sw.Stop()

            $mimeClean = ($ctype -split ';')[0].Trim().ToLowerInvariant()
            # SCR-20261222-09 (CRIT-24): Strict raster image MIME whitelist (blocks image/svg+xml and arbitrary content-type injection).
            $allowedRasterMimes = @('image/png', 'image/jpeg', 'image/gif', 'image/webp')
            $isImage = $mimeClean -in $allowedRasterMimes
            # What/How/Why (SCR-20261226-23, LOW-48): Require explicit block status/header/block-page marker instead of naive "Magen" substring.
            $hasBlockHeader = ($null -ne $resp.Headers['X-Magen-Blocked'])
            $isBlocked = ($code -in @(403, 451)) -or $hasBlockHeader -or (-not $isImage -and $bytes.Length -lt 8192 -and ([System.Text.Encoding]::UTF8.GetString($bytes) -match 'magen-block-page|X-Magen-Block'))
            $previewDataUri = ''
            if ($isImage -and $bytes.Length -gt 0 -and $bytes.Length -le 2097152) {
                $previewDataUri = "data:$mimeClean;base64," + [Convert]::ToBase64String($bytes)
            }
            $pixelAnalysis = if ($isImage -and $bytes.Length -gt 0) { Analyze-ImagePixelsAndCalibration $bytes } else { $null }
            return [ordered]@{
                ok             = $true
                url            = $targetUrl
                statusCode     = $code
                contentType    = $ctype
                sizeBytes      = $bytes.Length
                blocked        = $isBlocked
                verdict        = if ($isBlocked) { "נחסם ע״י הפרוקסי (HTTP $code)" } elseif ($isImage) { "עבר / עובד דרך פרוקסי :8080 (HTTP $code)" } else { "תגובה לא-תמונה (HTTP $code)" }
                previewDataUri = $previewDataUri
                pixelAnalysis  = $pixelAnalysis
                elapsedMs      = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
            }
        } catch [System.Net.WebException] {
            $sw.Stop()
            $code = 0
            $msg = $_.Exception.Message
            if ($_.Exception.Response) {
                $hr = [System.Net.HttpWebResponse]$_.Exception.Response
                $code = [int]$hr.StatusCode
                $hr.Close()
            }
            return [ordered]@{
                ok         = $true
                url        = $targetUrl
                statusCode = $code
                blocked    = $true
                verdict    = "נחסם / נסגר ע״י מגן (HTTP $code)"
                error      = $msg
                elapsedMs  = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
            }
        }
    } catch {
        $sw.Stop()
        return [ordered]@{ ok = $false; url = $targetUrl; error = $_.Exception.Message; elapsedMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 1) }
    }
}

function Analyze-ImagePixelsAndCalibration([byte[]]$ImageBytes) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        Add-Type -AssemblyName System.Drawing -ErrorAction SilentlyContinue
        # What/How/Why (SCR-20261226-23, LOW-46): Dispose MemoryStream and Bitmap deterministically.
        $ms = New-Object System.IO.MemoryStream(,$ImageBytes)
        $bmp = $null
        try {
            $bmp = [System.Drawing.Bitmap]::FromStream($ms)
            $w = $bmp.Width; $h = $bmp.Height
            $stepX = [Math]::Max(1, [int]($w / 96))
            $stepY = [Math]::Max(1, [int]($h / 96))
            $total = 0; $skin = 0
            for ($y = 0; $y -lt $h; $y += $stepY) {
                for ($x = 0; $x -lt $w; $x += $stepX) {
                    $c = $bmp.GetPixel($x, $y)
                    $total++
                    # Exact Magen Constants YCbCr + HSV skin classifier
                    $cb = 128.0 - 0.168736 * $c.R - 0.331264 * $c.G + 0.5 * $c.B
                    $cr = 128.0 + 0.5 * $c.R - 0.418688 * $c.G - 0.081312 * $c.B
                    if ($cb -ge 77 -and $cb -le 127 -and $cr -ge 133 -and $cr -le 173) {
                        $rN = $c.R / 255.0; $gN = $c.G / 255.0; $bN = $c.B / 255.0
                        $maxC = [Math]::Max($rN, [Math]::Max($gN, $bN))
                        $minC = [Math]::Min($rN, [Math]::Min($gN, $bN))
                        $delta = $maxC - $minC
                        $sat = if ($maxC -gt 0.001) { $delta / $maxC } else { 0.0 }
                        if ($sat -ge 0.20 -and $sat -le 0.60 -and $maxC -gt 0.20) {
                            $skin++
                        }
                    }
                }
            }
            $ratio = if ($total -gt 0) { $skin / [double]$total } else { 0.0 }
            $cfg = Invoke-MagenApi -Method 'GET' -Path '/api/config'
            $intensity = if ($cfg.ok -and $null -ne $cfg.data.intensity) { [int]$cfg.data.intensity } else { 50 }
            # Threshold tightens as intensity increases (0..100)
            $skinLimit = [Math]::Round([Math]::Max(0.12, 0.55 - ($intensity / 100.0) * 0.40), 3)
            $decision = if ($ratio -ge $skinLimit) { 'ESCALATE_L4_AI / BLOCK_OR_BLUR' } elseif ($ratio -ge ($skinLimit * 0.6)) { 'GRAY_BAND (L4 AI CHECK)' } else { 'CLEAN_ALLOW (L3 FAST-PASS)' }
            $sw.Stop()
            return [ordered]@{
                ok             = $true
                width          = $w
                height         = $h
                sampledPixels  = $total
                skinRatioPct   = [math]::Round($ratio * 100.0, 2)
                thresholdPct   = [math]::Round($skinLimit * 100.0, 1)
                intensity      = $intensity
                l3Verdict      = $decision
                elapsedMs      = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
            }
        } finally {
            if ($null -ne $bmp) { $bmp.Dispose() }
            $ms.Dispose()
        }
    } catch {
        $sw.Stop()
        return [ordered]@{ ok = $false; error = $_.Exception.Message; elapsedMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 1) }
    }
}

function New-SyntheticTestImageBytes([string]$Kind) {
    Add-Type -AssemblyName System.Drawing -ErrorAction SilentlyContinue
    $bmp = New-Object System.Drawing.Bitmap(192, 192)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    try {
        switch ($Kind) {
            'clean_landscape' {
                $g.Clear([System.Drawing.Color]::FromArgb(40, 120, 210))
                $g.FillRectangle([System.Drawing.Brushes]::ForestGreen, 0, 120, 192, 72)
                $g.FillEllipse([System.Drawing.Brushes]::Gold, 130, 18, 36, 36)
            }
            'clean_document' {
                $g.Clear([System.Drawing.Color]::White)
                for ($y = 20; $y -lt 170; $y += 18) {
                    $g.FillRectangle([System.Drawing.Brushes]::DarkSlateGray, 16, $y, 160, 6)
                }
            }
            'high_skin_test' {
                # Synthetic warm skin-tone color swatch (safe synthetic pixels to verify L3/L4 skin threshold trigger)
                $brush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(228, 178, 146))
                $g.FillRectangle($brush, 0, 0, 192, 192)
                $brush.Dispose()
            }
            default {
                $g.Clear([System.Drawing.Color]::Teal)
            }
        }
        # What/How/Why (SCR-20261226-23, LOW-46): Dispose MemoryStream cleanly after PNG save.
        $ms = New-Object System.IO.MemoryStream
        try {
            $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
            return $ms.ToArray()
        } finally {
            $ms.Dispose()
        }
    } finally {
        $g.Dispose()
        $bmp.Dispose()
    }
}

function Get-FilterExplanation([string]$Url, [string]$SampleText) {
    $sess = Get-LabSession
    $cfgResp = Invoke-MagenApi -Method 'GET' -Path '/api/config'
    $calResp = Invoke-MagenApi -Method 'GET' -Path '/api/calibration-profile'
    $dryBody = (@{ url = $Url; sample = $SampleText } | ConvertTo-Json -Compress)
    $dryResp = Invoke-MagenApi -Method 'POST' -Path '/api/diagnostics/dry-run' -BodyJson $dryBody

    $intensity = if ($cfgResp.ok -and $null -ne $cfgResp.data.intensity) { [int]$cfgResp.data.intensity } else { 50 }
    $hostClean = ($Url.Trim().ToLowerInvariant() -replace '^https?://', '' -split '/')[0].TrimEnd('.')
    if ($hostClean.StartsWith('www.')) { $hostBare = $hostClean.Substring(4) } else { $hostBare = $hostClean }

    # What/How/Why (SCR-20261226-23, LOW-48): Parse sni-bypass-il.json as structured JSON and match exact domain or .suffix.
    $sniBypassMatched = $false
    $sniPath = Join-Path $sess.installDir 'artifacts\sni-bypass-il.json'
    if (-not [string]::IsNullOrWhiteSpace($hostBare) -and (Test-Path -LiteralPath $sniPath)) {
        try {
            $sniObj = Get-Content -LiteralPath $sniPath -Raw -Encoding UTF8 | ConvertFrom-Json
            $sniDomains = New-Object System.Collections.Generic.List[string]
            foreach ($prop in $sniObj.PSObject.Properties) {
                if ($prop.Value -is [System.Collections.IEnumerable] -and -not ($prop.Value -is [string])) {
                    foreach ($entry in $prop.Value) {
                        if ($entry -is [string]) {
                            $sniDomains.Add($entry.Trim().TrimStart('.').ToLowerInvariant())
                        } elseif ($null -ne $entry -and $entry.PSObject.Properties['domain']) {
                            $sniDomains.Add(([string]$entry.domain).Trim().TrimStart('.').ToLowerInvariant())
                        }
                    }
                }
            }
            foreach ($sd in $sniDomains) {
                if (-not [string]::IsNullOrWhiteSpace($sd) -and ($hostBare -eq $sd -or $hostBare.EndsWith(".$sd"))) {
                    $sniBypassMatched = $true; break
                }
            }
        } catch {}
    }

    # L0.5: Personal lists
    $wl = @(); if ($cfgResp.ok -and $cfgResp.data.whitelist) { $wl = @($cfgResp.data.whitelist) }
    $bl = @(); if ($cfgResp.ok -and $cfgResp.data.blacklist) { $bl = @($cfgResp.data.blacklist) }
    $inWl = ($wl | Where-Object { $hostClean -eq $_ -or $hostClean.EndsWith(".$_") }).Count -gt 0
    $inBl = ($bl | Where-Object { $hostClean -eq $_ -or $hostClean.EndsWith(".$_") }).Count -gt 0

    # L1: 793K Categorized DNS
    $dnsSearch = Search-DnsDatabase -Query $hostBare -Limit 5 -Intensity $intensity
    $dnsHit = $null
    if ($dnsSearch.ok -and $dnsSearch.results.Count -gt 0) {
        $dnsHit = $dnsSearch.results | Where-Object { $_.exact -or $_.parent } | Select-Object -First 1
    }

    # L2-L4 Calibration point at current intensity
    $tierObj = $null
    $curvePoint = $null
    if ($calResp.ok -and $calResp.data) {
        if ($calResp.data.tiers) {
            foreach ($t in $calResp.data.tiers) {
                if ($t.range -and $t.range.Count -ge 2 -and $intensity -ge [int]$t.range[0] -and $intensity -le [int]$t.range[1]) {
                    $tierObj = $t; break
                }
            }
        }
        if ($calResp.data.curve0To100 -and $calResp.data.curve0To100.Count -gt $intensity) {
            $curvePoint = $calResp.data.curve0To100[$intensity]
        }
    }

    # Compute final summary decision
    # What/How/Why (SCR-20261226-23, LOW-48): Honor ProtectedAllowMask (0x000F) precedence before BLOCK (L1 DNS).
    $finalAction = 'INSPECT (L2-L4)'
    $finalReason = "יעבור סינון עומק L2-L4 לפי עוצמה $intensity"
    if ($inBl) { $finalAction = 'BLOCK'; $finalReason = 'נמצא ברשימה השחורה האישית (L0.5)' }
    elseif ($inWl) { $finalAction = 'ALLOW'; $finalReason = 'נמצא ברשימה הלבנה האישית (L0.5)' }
    elseif ($sniBypassMatched) { $finalAction = 'BYPASS / ALLOW'; $finalReason = 'מופיע ברשימת SNI Bypass החיונית (בנקים/ממשלה — L0)' }
    elseif ($null -ne $dnsHit) {
        $hasProtectedAllow = (([int]$dnsHit.mask -band 0x0003) -ne 0) -or ((([int]$dnsHit.mask -band 0x000C) -ne 0) -and $intensity -lt 86)
        $acts = @($dnsHit.categories | ForEach-Object { $_.effectiveAction })
        if ($hasProtectedAllow) {
            $finalAction = 'ALLOW (L1 Protected)'
            $finalReason = "קטגוריית היתר מוגנת במאגר 793K DNS ($($dnsHit.domain), $($dnsHit.maskHex)) בעוצמה $intensity"
        } elseif ($acts -contains 'BLOCK') {
            $finalAction = 'BLOCK (L1 DNS)'
            $finalReason = "חסום במאגר 793K DNS ($($dnsHit.domain), $($dnsHit.maskHex)) בעוצמה $intensity"
        } elseif ($acts -contains 'INSPECT') {
            $finalAction = 'DEEP INSPECT (L2-L4)'
            $finalReason = "מוגדר לבדיקה עמוקה במאגר 793K ($($dnsHit.domain)) בעוצמה $intensity"
        } else {
            $finalAction = 'ALLOW (L1 DNS)'
            $finalReason = "מותר במאגר 793K DNS ($($dnsHit.domain)) בעוצמה $intensity"
        }
    }

    return [ordered]@{
        ok             = $true
        url            = $Url
        host           = $hostClean
        intensity      = $intensity
        finalAction    = $finalAction
        finalReason    = $finalReason
        stages         = [ordered]@{
            l0_interception = [ordered]@{ sniBypass = $sniBypassMatched; mode = 'WfpAndSystemProxy' }
            l05_personal    = [ordered]@{ inWhitelist = $inWl; inBlacklist = $inBl }
            l1_dns793k      = if ($dnsHit) { $dnsHit } else { [ordered]@{ matched = $false; note = 'Not in 793K list -> escalates to L2-L4' } }
            l2_l4_policy    = [ordered]@{ tier = $tierObj; curveAtIntensity = $curvePoint }
        }
        dryRunApi      = $dryResp.data
        dryRunMs       = $dryResp.elapsedMs
    }
}

function Get-UnifiedLogs([string]$Source = 'all', [string]$Level = 'all', [int]$Limit = 80, [string]$Query = '') {
    if ($Limit -lt 10) { $Limit = 10 }
    if ($Limit -gt 400) { $Limit = 400 }
    $entries = New-Object System.Collections.Generic.List[object]

    # 1. Windows Application Event Log (MagenCore / MagenWatchdog / .NET Runtime)
    if ($Source -in @('all', 'eventlog')) {
        try {
            $evts = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = (Get-Date).AddDays(-2) } -MaxEvents 400 -ErrorAction SilentlyContinue |
                    Where-Object { $_.ProviderName -match 'Magen|Runtime' -or $_.Message -match 'Magen' } |
                    Select-Object -First $Limit
            foreach ($e in $evts) {
                $lvl = switch ($e.Level) { 1 { 'ERROR' } 2 { 'ERROR' } 3 { 'WARN' } default { 'INFO' } }
                $entries.Add([ordered]@{
                    timeUtc  = $e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
                    source   = "EventLog:$($e.ProviderName)"
                    level    = $lvl
                    eventId  = $e.Id
                    message  = ($e.Message -replace '\r?\n', ' ').Trim()
                })
            }
        } catch {}
    }

    # 2. Disk log files (C:\ProgramData\Magen\logs\ + %TEMP%\magen_*.jsonl)
    if ($Source -in @('all', 'files')) {
        $fileList = @()
        if (Test-Path -LiteralPath 'C:\ProgramData\Magen\logs') {
            $fileList += Get-ChildItem -LiteralPath 'C:\ProgramData\Magen\logs' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 6
        }
        $fileList += Get-ChildItem -Path $env:TEMP -Filter 'magen_*.jsonl' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 3

        foreach ($f in $fileList) {
            try {
                $lines = Get-Content -LiteralPath $f.FullName -Tail 40 -Encoding UTF8 -ErrorAction SilentlyContinue
                $fallbackTimeUtc = $f.LastWriteTime.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
                foreach ($ln in $lines) {
                    if ([string]::IsNullOrWhiteSpace($ln)) { continue }
                    # What/How/Why (SCR-20261226-23, LOW-47): Preserve embedded per-line timestamp instead of overwriting with file LastWriteTime.
                    $lineTimeUtc = $fallbackTimeUtc
                    if ($ln -match '^\s*\[?(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})') {
                        $lineTimeUtc = "$($Matches[1]) $($Matches[2])"
                    }
                    $lvl = if ($ln -match 'CRIT|FAIL|ERR|EXCEPTION') { 'ERROR' } elseif ($ln -match 'WARN') { 'WARN' } else { 'INFO' }
                    $entries.Add([ordered]@{
                        timeUtc = $lineTimeUtc
                        source  = "File:$($f.Name)"
                        level   = $lvl
                        eventId = 0
                        message = $ln.Trim()
                    })
                }
            } catch {}
        }
    }

    # 3. Signed HMAC Audit Chain entries — SCR-20261226-19 (MED-103): use ?n= matching LoopbackConfigApi.
    if ($Source -in @('all', 'audit')) {
        $ch = Invoke-MagenApi -Method 'GET' -Path "/api/audit/chain?n=$Limit"
        if ($ch.ok -and $ch.data -and $ch.data.entries) {
            foreach ($a in $ch.data.entries) {
                $lvl = if ($a.action -match 'denied|fail|tamper|lockout') { 'WARN' } else { 'INFO' }
                $entries.Add([ordered]@{
                    timeUtc = [string]$a.timestampUtc
                    source  = "Audit:$($a.category)"
                    level   = $lvl
                    eventId = [int]$a.seq
                    message = "[$($a.action)] $($a.detail)"
                })
            }
        }
    }

    $filtered = $entries | Where-Object {
        ($Level -eq 'all' -or $_.level.Equals($Level, [System.StringComparison]::OrdinalIgnoreCase)) -and
        ([string]::IsNullOrWhiteSpace($Query) -or $_.message.IndexOf($Query, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or $_.source.IndexOf($Query, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
    } | Sort-Object timeUtc -Descending | Select-Object -First $Limit

    return [ordered]@{
        ok      = $true
        count   = @($filtered).Count
        entries = @($filtered)
    }
}

function Get-NetworkAndTrafficSnapshot {
    $sess = Get-LabSession
    # 1. Windows System Proxy (WinINET)
    $inetKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $proxyEnable = 0; $proxyServer = ''; $proxyOverride = ''
    try {
        $props = Get-ItemProperty -Path $inetKey -ErrorAction SilentlyContinue
        if ($null -ne $props.ProxyEnable) { $proxyEnable = [int]$props.ProxyEnable }
        if ($props.ProxyServer) { $proxyServer = [string]$props.ProxyServer }
        if ($props.ProxyOverride) { $proxyOverride = [string]$props.ProxyOverride }
    } catch {}

    # 2. WinHTTP Proxy
    $winHttp = ''
    try { $winHttp = (& netsh.exe winhttp show proxy 2>&1) -join "`n" } catch {}

    # 3. Listening sockets on Magen ports (53353, 8080, 8099, 8199) & Magen PIDs
    $magenPids = @(Get-Process -Name 'Magen.Core', 'Magen.Watchdog', 'Magen.AI.Worker' -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
    $tcpListeners = @()
    $estabCount = 0
    try {
        $conns = Get-NetTCPConnection -ErrorAction SilentlyContinue
        foreach ($c in ($conns | Where-Object { $_.State -eq 'Listen' -and ($_.LocalPort -in @($script:DnsSinkholePort, 8080, 8099, 8199) -or $_.OwningProcess -in $magenPids) })) {
            $pname = ''
            try { $pname = (Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue).ProcessName } catch {}
            $tcpListeners += [ordered]@{ proto = 'TCP'; local = "$($c.LocalAddress):$($c.LocalPort)"; state = [string]$c.State; pid = $c.OwningProcess; process = $pname }
        }
        $estabCount = @($conns | Where-Object { $_.State -eq 'Established' -and ($_.LocalPort -eq 8080 -or $_.OwningProcess -in $magenPids) }).Count
    } catch {}

    $udpListeners = @()
    try {
        foreach ($u in (Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -eq $script:DnsSinkholePort -or $_.OwningProcess -in $magenPids })) {
            $pname = ''
            try { $pname = (Get-Process -Id $u.OwningProcess -ErrorAction SilentlyContinue).ProcessName } catch {}
            $udpListeners += [ordered]@{ proto = 'UDP'; local = "$($u.LocalAddress):$($u.LocalPort)"; state = 'Bound'; pid = $u.OwningProcess; process = $pname }
        }
    } catch {}

    # 4. Active DNS Client Server Addresses
    $dnsServers = @()
    try {
        Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses.Count -gt 0 } | ForEach-Object {
            $dnsServers += [ordered]@{ iface = $_.InterfaceAlias; servers = @($_.ServerAddresses) }
        }
    } catch {}

    # 5. Interception mode from appsettings.json
    $interceptionMode = 'WfpAndSystemProxy'
    $appSettingsPath = Join-Path $sess.installDir 'appsettings.json'
    if (Test-Path -LiteralPath $appSettingsPath) {
        try {
            $as = Get-Content -LiteralPath $appSettingsPath -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($as.Interception -and $as.Interception.Mode) { $interceptionMode = [string]$as.Interception.Mode }
        } catch {}
    }

    # What/How/Why (SCR-20261226-23, LOW-49): Enumerate HKEY_USERS hives deduplicating current user SID against HKCU.
    $allUserProxies = New-Object System.Collections.Generic.List[object]
    $allUserProxies.Add([ordered]@{ user = 'HKCU'; enabled = ($proxyEnable -eq 1); server = $proxyServer; override = $proxyOverride })
    try {
        $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $subKeyPath = 'Software\Microsoft\Windows\CurrentVersion\Internet Settings'
        $hku = [Microsoft.Win32.Registry]::Users
        foreach ($sid in $hku.GetSubKeyNames()) {
            if ($sid -notmatch '^S-1-5-21-' -or $sid -match '_Classes$' -or $sid -eq $currentSid) { continue }
            $rk = $null
            try {
                $rk = $hku.OpenSubKey("$sid\$subKeyPath", $false)
                if ($null -ne $rk) {
                    $en = 0
                    $enObj = $rk.GetValue('ProxyEnable')
                    if ($null -ne $enObj) { $en = [int]$enObj }
                    $allUserProxies.Add([ordered]@{
                        user     = "HKU\$sid"
                        enabled  = ($en -ne 0)
                        server   = [string]($rk.GetValue('ProxyServer'))
                        override = [string]($rk.GetValue('ProxyOverride'))
                    })
                }
            } catch {} finally {
                if ($null -ne $rk) { $rk.Dispose() }
            }
        }
    } catch {}

    return [ordered]@{
        ok                  = $true
        interceptionMode    = $interceptionMode
        winInetProxy        = [ordered]@{ enabled = ($proxyEnable -eq 1); server = $proxyServer; override = $proxyOverride }
        allUserProxies      = $allUserProxies.ToArray()
        winHttpProxy        = $winHttp.Trim()
        listeners           = @($tcpListeners + $udpListeners)
        activeProxySessions = $estabCount
        dnsServers          = $dnsServers
    }
}

function Handle-NetworkAction([string]$Action, [string]$Value = '') {
    $sess = Get-LabSession
    $inetKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    switch ($Action) {
        'flush-dns' {
            $out = (& ipconfig.exe /flushdns 2>&1) -join ' '
            return [ordered]@{ ok = $true; message = "DNS cache flushed: $out" }
        }
        'reset-proxy' {
            Set-ItemProperty -Path $inetKey -Name ProxyEnable -Value 0 -ErrorAction SilentlyContinue
            Set-ItemProperty -Path $inetKey -Name ProxyServer -Value '' -ErrorAction SilentlyContinue
            Invoke-WinInetProxyRefresh
            return [ordered]@{ ok = $true; message = 'WinINET System Proxy disabled (ProxyEnable=0) for VM rescue/testing.' }
        }
        'set-proxy-magen' {
            # What/How/Why (SCR-20261226-19, MED-116): Set ProxyOverride loopback bypass and refresh WinINet.
            Set-ItemProperty -Path $inetKey -Name ProxyEnable -Value 1 -ErrorAction SilentlyContinue
            Set-ItemProperty -Path $inetKey -Name ProxyServer -Value '127.0.0.1:8080' -ErrorAction SilentlyContinue
            Set-ItemProperty -Path $inetKey -Name ProxyOverride -Value 'localhost;127.0.0.1;<local>' -ErrorAction SilentlyContinue
            Invoke-WinInetProxyRefresh
            return [ordered]@{ ok = $true; message = 'WinINET System Proxy routed to 127.0.0.1:8080 with loopback bypass.' }
        }
        'clear-verdict-cache' {
            $cacheDir = 'C:\ProgramData\Magen\verdict-store'
            $stopRes = Handle-ServiceAction 'stop'
            if (-not $stopRes.ok) {
                return [ordered]@{ ok = $false; message = "Refused to clear cache because stop failed: $($stopRes.message)" }
            }
            if (Test-Path -LiteralPath $cacheDir) {
                Remove-Item -Path (Join-Path $cacheDir '*') -Recurse -Force -ErrorAction SilentlyContinue
            }
            $startRes = Handle-ServiceAction 'start'
            return [ordered]@{ ok = [bool]$startRes.ok; message = 'Cleared encrypted verdict cache and restarted Magen services.' }
        }
        'set-interception-mode' {
            if ($Value -notin @('WfpAndSystemProxy', 'Auto', 'WinDivert')) {
                return [ordered]@{ ok = $false; message = "Invalid Interception.Mode: '$Value'" }
            }
            $mode = $Value
            $appSettingsPath = Join-Path $sess.installDir 'appsettings.json'
            if (-not (Test-Path -LiteralPath $appSettingsPath)) {
                return [ordered]@{ ok = $false; message = "appsettings.json not found at $appSettingsPath" }
            }
            # What/How/Why (SCR-20261226-19, MED-115): Ensure Interception object exists and write atomically UTF-8 without BOM.
            $json = Get-Content -LiteralPath $appSettingsPath -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($null -eq $json.Interception) {
                $json | Add-Member -NotePropertyName 'Interception' -NotePropertyValue ([PSCustomObject]@{ Mode = $mode }) -Force
            } else {
                $json.Interception.Mode = $mode
            }
            $tmpPath = "$appSettingsPath.tmp"
            $outJson = $json | ConvertTo-Json -Depth 10
            [System.IO.File]::WriteAllText($tmpPath, $outJson, [System.Text.UTF8Encoding]::new($false))
            Move-Item -LiteralPath $tmpPath -Destination $appSettingsPath -Force
            $rst = Handle-ServiceAction 'restart'
            return [ordered]@{ ok = [bool]$rst.ok; message = "Interception.Mode set to $mode and services restarted." }
        }
        default {
            return [ordered]@{ ok = $false; message = "Unknown network action: $Action" }
        }
    }
}

function Compute-LatencyStats([double[]]$Samples) {
    if ($null -eq $Samples -or $Samples.Count -eq 0) {
        return [ordered]@{ count = 0; minMs = 0; p50Ms = 0; p95Ms = 0; maxMs = 0; avgMs = 0 }
    }
    $sorted = @($Samples | Sort-Object)
    $n = $sorted.Count
    $p50 = $sorted[[int][Math]::Floor(($n - 1) * 0.50)]
    $p95 = $sorted[[int][Math]::Floor(($n - 1) * 0.95)]
    $sum = 0.0; foreach ($v in $sorted) { $sum += $v }
    return [ordered]@{
        count = $n
        minMs = [math]::Round($sorted[0], 2)
        p50Ms = [math]::Round($p50, 2)
        p95Ms = [math]::Round($p95, 2)
        maxMs = [math]::Round($sorted[$n - 1], 2)
        avgMs = [math]::Round($sum / $n, 2)
    }
}

function Invoke-SpeedBenchmark([int]$Iterations = 5) {
    if ($Iterations -lt 1) { $Iterations = 1 }
    if ($Iterations -gt 25) { $Iterations = 25 }

    $apiSamples = @()
    $dnsBlockSamples = @()
    $dnsAllowSamples = @()
    $proxySamples = @()

    for ($i = 0; $i -lt $Iterations; $i++) {
        $rApi = Invoke-MagenApi -Method 'GET' -Path '/api/status'
        if ($rApi.ok) { $apiSamples += [double]$rApi.elapsedMs }

        $rBlk = Invoke-LiveDnsProbe 'pornhub.com'
        if ($rBlk.ok) { $dnsBlockSamples += [double]$rBlk.elapsedMs }

        $rAlw = Invoke-LiveDnsProbe 'gov.il'
        if ($rAlw.ok) { $dnsAllowSamples += [double]$rAlw.elapsedMs }
    }

    # What/How/Why (SCR-20261226-19, MED-117): Do not probe SSRF-blocked :8099 through :8080; only collect successful samples.
    $proxyIters = [Math]::Min($Iterations, 3)
    for ($i = 0; $i -lt $proxyIters; $i++) {
        $rPrx = Invoke-LiveProxyProbe 'http://example.com/'
        if ($rPrx.ok) { $proxySamples += [double]$rPrx.elapsedMs }
    }

    $dnsScan = Search-DnsDatabase -Query 'gov.il' -Limit 5
    $procs = @()
    foreach ($pname in @('Magen.Core', 'Magen.Watchdog', 'Magen.AI.Worker')) {
        foreach ($p in (Get-Process -Name $pname -ErrorAction SilentlyContinue)) {
            $cpuVal = if ($null -ne $p.CPU) { [double]$p.CPU } else { 0.0 }
            $procs += [ordered]@{
                name      = $p.ProcessName
                pid       = $p.Id
                ramMb     = [math]::Round($p.WorkingSet64 / 1MB, 1)
                privateMb = [math]::Round($p.PrivateMemorySize64 / 1MB, 1)
                cpuSec    = [math]::Round($cpuVal, 2)
                handles   = $p.HandleCount
                threads   = $p.Threads.Count
            }
        }
    }

    return [ordered]@{
        ok              = $true
        iterations      = $Iterations
        apiStatus8099   = Compute-LatencyStats $apiSamples
        dnsBlocked53353 = Compute-LatencyStats $dnsBlockSamples
        dnsAllowed53353 = Compute-LatencyStats $dnsAllowSamples
        dnsBlocked53    = Compute-LatencyStats $dnsBlockSamples
        dnsAllowed53    = Compute-LatencyStats $dnsAllowSamples
        proxyLoop8080   = Compute-LatencyStats $proxySamples
        dns793kScanMs   = $dnsScan.elapsedMs
        dns793kDomains  = $dnsScan.totalDomains
        processes       = $procs
    }
}

function Invoke-LiveVmTestSuite {
    $sess = Get-LabSession
    $checks = New-Object System.Collections.Generic.List[object]

    function Run-Check([string]$Id, [string]$NameHe, [scriptblock]$TestBlock) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $res = & $TestBlock
            $sw.Stop()
            $checks.Add([ordered]@{
                id        = $Id
                name      = $NameHe
                status    = $res.status
                detail    = $res.detail
                elapsedMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
            })
        } catch {
            $sw.Stop()
            $checks.Add([ordered]@{
                id        = $Id
                name      = $NameHe
                status    = 'FAIL'
                detail    = $_.Exception.Message
                elapsedMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
            })
        }
    }

    Run-Check 'T01' 'שירות MagenCore פועל' {
        $s = Get-Service -Name 'MagenCore' -ErrorAction SilentlyContinue
        if ($s -and $s.Status -eq 'Running') { @{ status = 'PASS'; detail = "Running (StartType=$($s.StartType))" } }
        else { @{ status = 'FAIL'; detail = "מצב: $(if ($s) { $s.Status } else { 'לא מותקן' })" } }
    }
    Run-Check 'T02' 'שירות MagenWatchdog פועל' {
        $s = Get-Service -Name 'MagenWatchdog' -ErrorAction SilentlyContinue
        if ($s -and $s.Status -eq 'Running') { @{ status = 'PASS'; detail = "Running (StartType=$($s.StartType))" } }
        else { @{ status = 'FAIL'; detail = "מצב: $(if ($s) { $s.Status } else { 'לא מותקן' })" } }
    }
    Run-Check 'T03' 'תהליך AI Worker מבודד (AppContainer)' {
        $p = Get-Process -Name 'Magen.AI.Worker' -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($p) { @{ status = 'PASS'; detail = "PID=$($p.Id), RAM=$([math]::Round($p.WorkingSet64/1MB,1)) MB" } }
        else { @{ status = 'WARN'; detail = 'לא פעיל כרגע (מתעורר בעת צורך או בהפעלת שירות)' } }
    }
    Run-Check 'T04' 'רכיבי Visual C++ x64 זמינים ל-ONNX' {
        $sys32 = [Environment]::GetFolderPath('System')
        $miss = @('vcruntime140.dll', 'vcruntime140_1.dll', 'msvcp140.dll' | Where-Object { -not (Test-Path (Join-Path $sys32 $_)) })
        if ($miss.Count -eq 0) { @{ status = 'PASS'; detail = 'כל 3 קובצי VC++ CRT קיימים ב-System32' } }
        else { @{ status = 'FAIL'; detail = "חסרים: $($miss -join ', ')" } }
    }
    Run-Check 'T05' 'תעודת שורש (Magen Local Filtering CA)' {
        $ca = Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue | Where-Object { $_.Subject -like '*Magen Local Filtering CA*' } | Select-Object -First 1
        if ($ca) { @{ status = 'PASS'; detail = "מותקנת (Thumbprint=$($ca.Thumbprint.Substring(0,12))...)" } }
        else { @{ status = 'WARN'; detail = 'לא נמצאה ב-LocalMachine\Root' } }
    }
    Run-Check 'T06' 'היגיינת אבטחה — 0 מפתחות SafeBoot' {
        $hits = @('MagenCore', 'MagenWatchdog', 'WinDivert' | Where-Object { Test-Path "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\$_" })
        if ($hits.Count -eq 0) { @{ status = 'PASS'; detail = 'אין מפתחות SafeBoot אסורים (Wave24 תקין)' } }
        else { @{ status = 'FAIL'; detail = "נמצאו: $($hits -join ', ')" } }
    }
    Run-Check 'T07' 'ממשק API (:8099) זמין + כותרת CSP קשיחה' {
        $req7 = [System.Net.WebRequest]::Create("$($sess.magenApiUrl)/")
        $req7.Proxy = $null
        $req7.Timeout = 4000
        $r7 = $req7.GetResponse()
        try {
            $csp = [string]$r7.Headers['Content-Security-Policy']
            $code7 = [int]$r7.StatusCode
            if ($code7 -eq 200 -and $csp -match "default-src 'self'") { @{ status = 'PASS'; detail = 'HTTP 200 + Strict CSP פעיל' } }
            else { @{ status = 'FAIL'; detail = "HTTP $code7, CSP=$csp" } }
        } finally { $r7.Dispose() }
    }
    Run-Check 'T08' 'שער אבטחה — דחיית PUT /api/config ללא סיסמה' {
        # What/How/Why (SCR-20261226-19, MED-117): Require explicit HTTP 401/403 (never PASS on offline/timeout/5xx).
        try {
            $req8 = [System.Net.WebRequest]::Create("$($sess.magenApiUrl)/api/config")
            $req8.Method = 'PUT'
            $req8.Proxy = $null
            $req8.Timeout = 4000
            $req8.ContentType = 'application/json'
            $b8 = [System.Text.Encoding]::UTF8.GetBytes('{"intensity":0,"failsafe":"closed"}')
            $req8.ContentLength = $b8.Length
            $rs8 = $req8.GetRequestStream()
            try { $rs8.Write($b8, 0, $b8.Length) } finally { $rs8.Dispose() }
            $resp8 = $req8.GetResponse()
            $resp8.Dispose()
            @{ status = 'FAIL'; detail = 'חמור: PUT ללא אימות הצליח!' }
        } catch [System.Net.WebException] {
            $httpResp = $_.Exception.Response
            $sc = if ($null -ne $httpResp) { [int]$httpResp.StatusCode } else { 0 }
            if ($null -ne $httpResp) { $httpResp.Dispose() }
            if ($sc -in @(401, 403)) { @{ status = 'PASS'; detail = "נדחה כנדרש (HTTP $sc)" } }
            else { @{ status = 'FAIL'; detail = "שירות לא זמין או שגיאה לא צפויה (HTTP $sc): $($_.Exception.Message)" } }
        } catch {
            @{ status = 'FAIL'; detail = "שגיאה בקריאה ל-API: $($_.Exception.Message)" }
        }
    }
    Run-Check 'T09' 'שלמות שרשרת ביקורת חתומה (HMAC-SHA256)' {
        $st = Invoke-MagenApi -Method 'GET' -Path '/api/status'
        if ($st.ok -and $st.data.auditChainValid) { @{ status = 'PASS'; detail = "תקינה ($($st.data.auditChainCount) רשומות)" } }
        else { @{ status = 'FAIL'; detail = "לא זמין או שבור: $($st.error)" } }
    }
    Run-Check 'T10' 'בדיקת DNS Sinkhole חי (:53353) — חסימת אתר מבוגרים' {
        $p = Invoke-LiveDnsProbe 'pornhub.com'
        if ($p.ok -and $p.blocked) { @{ status = 'PASS'; detail = "$($p.verdict) ב-$($p.elapsedMs)ms (RCODE=$($p.rcode))" } }
        elseif ($p.ok) { @{ status = 'FAIL'; detail = "לא נחסם! תשובה: $($p.answers -join ',')" } }
        else { @{ status = 'WARN'; detail = "מאזין :53353 לא הגיב: $($p.error)" } }
    }
    Run-Check 'T11' 'בדיקת DNS חי (:53353) — התרת אתר חיוני (gov.il)' {
        $p = Invoke-LiveDnsProbe 'gov.il'
        if ($p.ok -and -not $p.blocked) { @{ status = 'PASS'; detail = "מותר ב-$($p.elapsedMs)ms ($($p.answers -join ', '))" } }
        elseif ($p.ok) { @{ status = 'FAIL'; detail = "נחסם בטעות! $($p.verdict)" } }
        else { @{ status = 'WARN'; detail = "מאזין :53353 לא הגיב: $($p.error)" } }
    }
    Run-Check 'T12' 'קובצי ייצור ומודלים חתומים קיימים בדיסק' {
        $req = @('Magen.Core.exe', 'Magen.Watchdog.exe', 'Magen.AI.Worker.exe', 'appsettings.json',
                 'models\dictionary_v2.mdic', 'models\text_dictabert_int8.onnx',
                 'models\magen-vision-v7.0-ultra-int8-fast.onnx', 'artifacts\dns\magen-dns-v3.2-categorized.tsv.gz',
                 'artifacts\modesty-calibration-0-100.json', 'artifacts\trust-policy.json')
        $miss = @($req | Where-Object { -not (Test-Path -LiteralPath (Join-Path $sess.installDir $_)) })
        if ($miss.Count -eq 0) { @{ status = 'PASS'; detail = "$($req.Count)/$($req.Count) נכסים חיוניים מאומתים" } }
        else { @{ status = 'FAIL'; detail = "חסרים: $($miss -join ', ')" } }
    }

    $passed = @($checks | Where-Object { $_.status -eq 'PASS' }).Count
    $failed = @($checks | Where-Object { $_.status -eq 'FAIL' }).Count
    $warned = @($checks | Where-Object { $_.status -eq 'WARN' }).Count

    return [ordered]@{
        ok     = ($failed -eq 0)
        total  = $checks.Count
        passed = $passed
        failed = $failed
        warned = $warned
        checks = $checks.ToArray()
    }
}

function Get-SystemHealthSnapshot {
    $sess = Get-LabSession
    $svcs = @()
    foreach ($name in @('MagenCore', 'MagenWatchdog')) {
        $s = Get-Service -Name $name -ErrorAction SilentlyContinue
        $svcs += [ordered]@{
            name      = $name
            exists    = ($null -ne $s)
            status    = if ($s) { [string]$s.Status } else { 'NotInstalled' }
            startType = if ($s) { [string]$s.StartType } else { '-' }
        }
    }
    $procs = @()
    foreach ($pname in @('Magen.Core', 'Magen.Watchdog', 'Magen.AI.Worker')) {
        foreach ($p in (Get-Process -Name $pname -ErrorAction SilentlyContinue)) {
            $procs += [ordered]@{
                name     = $p.ProcessName
                pid      = $p.Id
                memoryMb = [math]::Round($p.WorkingSet64 / 1MB, 1)
                # What/How/Why (SCR-20261226-23, LOW-47): Guard $p.CPU null (throws in Math.Round on restricted processes).
                cpuSec   = if ($null -ne $p.CPU) { [math]::Round([double]$p.CPU, 2) } else { 0.0 }
                handles  = $p.HandleCount
                threads  = $p.Threads.Count
            }
        }
    }
    $sys32 = [Environment]::GetFolderPath('System')
    $vcOk = (Test-Path (Join-Path $sys32 'vcruntime140.dll')) -and
            (Test-Path (Join-Path $sys32 'vcruntime140_1.dll')) -and
            (Test-Path (Join-Path $sys32 'msvcp140.dll'))
    $ca = Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue | Where-Object { $_.Subject -like '*Magen Local Filtering CA*' } | Select-Object -First 1
    $safeBootHits = @('MagenCore', 'MagenWatchdog', 'WinDivert' | Where-Object { Test-Path "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\$_" })

    return [ordered]@{
        installDir        = $sess.installDir
        installed         = (Test-Path -LiteralPath (Join-Path $sess.installDir 'Magen.Core.exe'))
        services          = $svcs
        processes         = $procs
        vcRedistOk        = $vcOk
        rootCaInstalled   = ($null -ne $ca)
        rootCaThumbprint  = if ($ca) { $ca.Thumbprint } else { '' }
        zeroSafeBootOk    = ($safeBootHits.Count -eq 0)
        osCaption         = [System.Environment]::OSVersion.VersionString
        isAdmin           = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
}

function Get-DataInspectorSnapshot {
    $sess = Get-LabSession
    $dir = $sess.installDir
    $models = @()
    $modelsDir = Join-Path $dir 'models'
    if (Test-Path -LiteralPath $modelsDir) {
        Get-ChildItem -LiteralPath $modelsDir -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in @('.onnx', '.mdic', '.txt') } | ForEach-Object {
            $rel = $_.FullName.Substring($modelsDir.Length).TrimStart('\')
            $hasSig = (Test-Path -LiteralPath ($_.FullName + '.sig')) -or (Test-Path -LiteralPath ($_.FullName + '.ed25519.sig'))
            $hasSha = Test-Path -LiteralPath ($_.FullName + '.sha256')
            $models += [ordered]@{ file = $rel; sizeMb = [math]::Round($_.Length / 1MB, 2); hasSig = $hasSig; hasSha = $hasSha }
        }
    }
    $configFiles = [ordered]@{}
    foreach ($pair in @(
        @('appsettings.json', (Join-Path $dir 'appsettings.json')),
        @('trust-policy.json', (Join-Path $dir 'artifacts\trust-policy.json')),
        @('sni-bypass-il.json', (Join-Path $dir 'artifacts\sni-bypass-il.json')),
        @('models-manifest.json', (Join-Path $dir 'models\models-manifest.json'))
    )) {
        if (Test-Path -LiteralPath $pair[1]) {
            try { $configFiles[$pair[0]] = Get-Content -LiteralPath $pair[1] -Raw -Encoding UTF8 } catch { $configFiles[$pair[0]] = "Error: $($_.Exception.Message)" }
        }
    }
    return [ordered]@{ installDir = $dir; dnsDataset = Find-DnsDatasetFile; models = $models; configFiles = $configFiles }
}

function Handle-ServiceAction([string]$Action) {
    $sess = Get-LabSession
    $coreExe = Join-Path $sess.installDir 'Magen.Core.exe'
    $msg = ''
    $ok = $true
    switch ($Action) {
        'start' {
            & sc.exe start MagenCore | Out-Null
            Start-Sleep -Seconds 2
            & sc.exe start MagenWatchdog | Out-Null
            $script:CachedCsrf = ''
            $msg = 'הופעלו שירותי MagenCore ו-MagenWatchdog.'
        }
        'stop' {
            # SCR-20261222-09 (RED-2): Fail closed if --prepare-uninstall returns non-zero.
            if (Test-Path -LiteralPath $coreExe) {
                "$($sess.labPassword)`n" | & $coreExe --prepare-uninstall | Out-Null
                if ($LASTEXITCODE -ne 0) {
                    return [ordered]@{ ok = $false; message = "אימות --prepare-uninstall נכשל (exit=$LASTEXITCODE); עצירת השירותים בוטלה." }
                }
            }
            & sc.exe stop MagenWatchdog | Out-Null
            & sc.exe stop MagenCore | Out-Null
            $msg = 'נעצרו שירותי MagenWatchdog ו-MagenCore (אומת אוטומטית).'
        }
        'restart' {
            if (Test-Path -LiteralPath $coreExe) {
                "$($sess.labPassword)`n" | & $coreExe --prepare-uninstall | Out-Null
                if ($LASTEXITCODE -ne 0) {
                    return [ordered]@{ ok = $false; message = "אימות --prepare-uninstall נכשל (exit=$LASTEXITCODE); אתחול השירותים בוטל." }
                }
            }
            & sc.exe stop MagenWatchdog | Out-Null
            & sc.exe stop MagenCore | Out-Null
            Start-Sleep -Seconds 2
            & sc.exe start MagenCore | Out-Null
            Start-Sleep -Seconds 2
            & sc.exe start MagenWatchdog | Out-Null
            $script:CachedCsrf = ''
            $script:CachedUnlockToken = ''
            $msg = 'בוצע אתחול מחדש ל-MagenCore ו-MagenWatchdog.'
        }
        'install-ca' {
            if (Test-Path -LiteralPath $coreExe) { & $coreExe --install-ca | Out-Null; $ec = $LASTEXITCODE; $ok = ($ec -eq 0); $msg = "תעודת Root CA הותקנה (exit=$ec)." }
            else { $ok = $false; $msg = 'Magen.Core.exe not found.' }
        }
        'uninstall-ca' {
            if (Test-Path -LiteralPath $coreExe) { & $coreExe --uninstall-ca | Out-Null; $ec = $LASTEXITCODE; $ok = ($ec -eq 0); $msg = "תעודת Root CA הוסרה (exit=$ec)." }
            else { $ok = $false; $msg = 'Magen.Core.exe not found.' }
        }
        'grant-acls' {
            if (Test-Path -LiteralPath $coreExe) { & $coreExe --grant-sandbox-acls | Out-Null; $ec = $LASTEXITCODE; $ok = ($ec -eq 0); $msg = "הרשאות AppContainer הוענקו (exit=$ec)." }
            else { $ok = $false; $msg = 'Magen.Core.exe not found.' }
        }
        'uninstall-all' {
            & (Join-Path $PSScriptRoot 'Quick-Uninstall-Magen-QA.ps1') -InstallDir $sess.installDir -PasswordOverride $sess.labPassword | Out-Null
            $ec = $LASTEXITCODE
            $ok = ($ec -eq 0)
            if ($ok) { $script:CachedCsrf = ''; $script:CachedUnlockToken = '' }
            $msg = "מגן הוסר בצורה נקייה מה-VM (exit=$ec)."
        }
        'quick-redeploy' {
            & (Join-Path $PSScriptRoot 'Quick-Start-Magen-QA.ps1') -InstallDir $sess.installDir -LabPassword $sess.labPassword -SkipStudioLaunch | Out-Null
            $ec = $LASTEXITCODE
            $ok = ($ec -eq 0)
            if ($ok) { $script:CachedCsrf = ''; $script:CachedUnlockToken = '' }
            $msg = "בוצעה פריסה והפעלה מחדש של מגן (exit=$ec)."
        }
        default { $ok = $false; $msg = "Unknown action: $Action" }
    }
    return [ordered]@{ ok = $ok; action = $Action; message = $msg }
}

function Send-HttpResponse($Response, [int]$StatusCode, [string]$Body, [string]$ContentType = 'application/json; charset=utf-8') {
    # What/How/Why (SCR-20261226-19, MED-112): Guard socket write/close so client disconnects never kill HttpListener loop.
    try {
        $Response.StatusCode = $StatusCode
        $Response.ContentType = $ContentType
        $Response.Headers.Add('Cache-Control', 'no-store')
        # SCR-20261222-09 (CRIT-24): Hardened response security headers + strict CSP.
        $Response.Headers.Add('X-Content-Type-Options', 'nosniff')
        $Response.Headers.Add('X-Frame-Options', 'DENY')
        $Response.Headers.Add('Referrer-Policy', 'no-referrer')
        $Response.Headers.Add('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Body)
        $Response.ContentLength64 = $bytes.Length
        $Response.OutputStream.Write($bytes, 0, $bytes.Length)
    } catch {
        # Client reset or closed connection mid-response; keep server running.
    } finally {
        try { $Response.OutputStream.Close() } catch {}
    }
}

$prefix = "http://127.0.0.1:$Port/"
$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add($prefix)
try {
    $listener.Start()
} catch {
    Write-Error "Failed to start Admin QA Studio on $prefix : $($_.Exception.Message)"
    exit 1
}

Write-Host "=================================================================" -ForegroundColor Green
Write-Host "  Magen 3.7.3 Admin QA Control Studio is LIVE!" -ForegroundColor Green
Write-Host "  URL : $prefix" -ForegroundColor Cyan
Write-Host "  Mode: Loopback-Only VM QA Lab (Auto-Unlock + Full Diagnostics)" -ForegroundColor Yellow
Write-Host "  Press Ctrl+C in this window to stop the Admin QA Studio." -ForegroundColor Gray
Write-Host "=================================================================" -ForegroundColor Green

if (-not $NoBrowser) {
    Start-Process $prefix
}

try {
    while ($listener.IsListening) {
        $ctx = $listener.GetContext()
        $req = $ctx.Request
        $res = $ctx.Response
        $path = $req.Url.AbsolutePath.ToLowerInvariant()
        $method = $req.HttpMethod.ToUpperInvariant()

        try {
            $isHtmlRoot = ($method -eq 'GET' -and ($path -eq '/' -or $path -eq '/index.html'))
            $secCheck = Test-QaRequestSecurity -Request $req -ListenPort $Port -ExpectedToken $script:QaSessionToken -RequireToken (-not $isHtmlRoot)
            if (-not $secCheck.ok) {
                $secErr = (@{ ok = $false; error = $secCheck.error } | ConvertTo-Json -Compress)
                Send-HttpResponse $res $secCheck.status $secErr
                continue
            }

            if ($isHtmlRoot) {
                $html = Get-Content -LiteralPath $htmlPath -Raw -Encoding UTF8
                $metaTag = "<meta name=`"magen-qa-csrf`" content=`"$($script:QaSessionToken)`">"
                $html = $html -replace '</head>', "  $metaTag`r`n</head>"
                Send-HttpResponse $res 200 $html 'text/html; charset=utf-8'
                continue
            }

            if ($method -eq 'GET' -and $path -eq '/qa/overview') {
                $sess = Get-LabSession
                $sys = Get-SystemHealthSnapshot
                $st = Invoke-MagenApi -Method 'GET' -Path '/api/status'
                $auth = Invoke-MagenApi -Method 'GET' -Path '/api/auth/status'
                $cfg = Invoke-MagenApi -Method 'GET' -Path '/api/config'
                $cal = Invoke-MagenApi -Method 'GET' -Path '/api/calibration-profile'
                $payload = [ordered]@{
                    system       = $sys
                    magenApiUp   = $st.ok
                    apiLatencyMs = $st.elapsedMs
                    status       = $st.data
                    auth         = $auth.data
                    config       = $cfg.data
                    calibration  = $cal.data
                    labSession   = [ordered]@{
                        labEmail           = $sess.labEmail
                        hasSavedPassword   = (-not [string]::IsNullOrWhiteSpace($sess.labPassword))
                        hasOfflineRecoveryKey = (-not [string]::IsNullOrWhiteSpace($sess.offlineRecoveryKey))
                        unlockCached       = (-not [string]::IsNullOrWhiteSpace($script:CachedUnlockToken) -and [DateTime]::UtcNow -lt $script:CachedUnlockExpiresUtc)
                        recoveryPortalFile = (Join-Path $kitRoot 'recovery-portal\index.html')
                    }
                }
                Send-HttpResponse $res 200 ($payload | ConvertTo-Json -Depth 12 -Compress)
                continue
            }

            if ($method -eq 'POST' -and $path -eq '/qa/session/password') {
                $sr = New-Object System.IO.StreamReader($req.InputStream, [System.Text.Encoding]::UTF8)
                $body = $sr.ReadToEnd() | ConvertFrom-Json
                $sr.Close()
                $sess = Get-LabSession
                if ($body.password) { $sess.labPassword = [string]$body.password }
                Save-LabSession $sess
                $script:CachedUnlockToken = ''
                $unlock = Ensure-MagenAutoUnlock -Password $sess.labPassword
                Send-HttpResponse $res 200 ($unlock | ConvertTo-Json -Compress)
                continue
            }

            if ($method -eq 'POST' -and $path -eq '/qa/config/apply') {
                $sr = New-Object System.IO.StreamReader($req.InputStream, [System.Text.Encoding]::UTF8)
                $rawBody = $sr.ReadToEnd()
                $sr.Close()
                $r = Invoke-MagenApi -Method 'PUT' -Path '/api/config' -BodyJson $rawBody -NeedUnlock
                Send-HttpResponse $res $(if ($r.ok) { 200 } else { 400 }) ($r | ConvertTo-Json -Depth 8 -Compress)
                continue
            }

            if ($method -eq 'POST' -and $path -eq '/qa/service') {
                $sr = New-Object System.IO.StreamReader($req.InputStream, [System.Text.Encoding]::UTF8)
                $body = $sr.ReadToEnd() | ConvertFrom-Json
                $sr.Close()
                $out = Handle-ServiceAction ([string]$body.action)
                Send-HttpResponse $res $(if ($out.ok) { 200 } else { 400 }) ($out | ConvertTo-Json -Depth 6 -Compress)
                continue
            }

            if ($method -eq 'GET' -and $path -eq '/qa/logs') {
                $src = if ($req.QueryString['source']) { [string]$req.QueryString['source'] } else { 'all' }
                $lvl = if ($req.QueryString['level']) { [string]$req.QueryString['level'] } else { 'all' }
                $q = [string]$req.QueryString['q']
                $lim = 80; if ($req.QueryString['limit']) { [void][int]::TryParse($req.QueryString['limit'], [ref]$lim) }
                $out = Get-UnifiedLogs -Source $src -Level $lvl -Limit $lim -Query $q
                Send-HttpResponse $res 200 ($out | ConvertTo-Json -Depth 8 -Compress)
                continue
            }

            if ($method -eq 'GET' -and $path -eq '/qa/network') {
                $net = Get-NetworkAndTrafficSnapshot
                Send-HttpResponse $res 200 ($net | ConvertTo-Json -Depth 10 -Compress)
                continue
            }

            if ($method -eq 'POST' -and $path -eq '/qa/network/action') {
                $sr = New-Object System.IO.StreamReader($req.InputStream, [System.Text.Encoding]::UTF8)
                $body = $sr.ReadToEnd() | ConvertFrom-Json
                $sr.Close()
                $out = Handle-NetworkAction -Action ([string]$body.action) -Value ([string]$body.value)
                Send-HttpResponse $res $(if ($out.ok) { 200 } else { 400 }) ($out | ConvertTo-Json -Depth 6 -Compress)
                continue
            }

            if ($method -eq 'POST' -and $path -eq '/qa/explain-filter') {
                $sr = New-Object System.IO.StreamReader($req.InputStream, [System.Text.Encoding]::UTF8)
                $body = $sr.ReadToEnd() | ConvertFrom-Json
                $sr.Close()
                $out = Get-FilterExplanation -Url ([string]$body.url) -SampleText ([string]$body.sample)
                Send-HttpResponse $res 200 ($out | ConvertTo-Json -Depth 12 -Compress)
                continue
            }

            if ($method -eq 'POST' -and $path -eq '/qa/benchmark/speed') {
                $sr = New-Object System.IO.StreamReader($req.InputStream, [System.Text.Encoding]::UTF8)
                $raw = $sr.ReadToEnd()
                $sr.Close()
                $iters = 5
                try { $b = $raw | ConvertFrom-Json; if ($b.iterations) { $iters = [int]$b.iterations } } catch {}
                $out = Invoke-SpeedBenchmark -Iterations $iters
                Send-HttpResponse $res 200 ($out | ConvertTo-Json -Depth 10 -Compress)
                continue
            }

            if ($method -eq 'POST' -and $path -eq '/qa/tests/run-suite') {
                $out = Invoke-LiveVmTestSuite
                Send-HttpResponse $res 200 ($out | ConvertTo-Json -Depth 10 -Compress)
                continue
            }

            if ($method -eq 'GET' -and $path -eq '/qa/audit') {
                $limit = 150
                if ($req.QueryString['limit']) { [void][int]::TryParse($req.QueryString['limit'], [ref]$limit) }
                if ($req.QueryString['n']) { [void][int]::TryParse($req.QueryString['n'], [ref]$limit) }
                $limit = [Math]::Clamp($limit, 1, 500)
                $chain = Invoke-MagenApi -Method 'GET' -Path "/api/audit/chain?n=$limit"
                $recent = Invoke-MagenApi -Method 'GET' -Path "/api/audit/recent?n=$limit"
                $payload = [ordered]@{ chain = $chain.data; recent = $recent.data }
                Send-HttpResponse $res 200 ($payload | ConvertTo-Json -Depth 10 -Compress)
                continue
            }

            if ($method -eq 'POST' -and $path -eq '/qa/dry-run') {
                $rawBody = Read-BoundedRequestBody $req 262144
                $parsed = $rawBody | ConvertFrom-Json
                $out = Get-FilterExplanation -Url ([string]$parsed.url) -SampleText ([string]$parsed.sample)
                Send-HttpResponse $res 200 ($out | ConvertTo-Json -Depth 12 -Compress)
                continue
            }

            if ($method -eq 'GET' -and $path -eq '/qa/dns-search') {
                $q = [string]$req.QueryString['q']
                $lim = 50
                if ($req.QueryString['limit']) { [void][int]::TryParse($req.QueryString['limit'], [ref]$lim) }
                $cfg = Invoke-MagenApi -Method 'GET' -Path '/api/config'
                $intensity = if ($cfg.ok -and $null -ne $cfg.data.intensity) { [int]$cfg.data.intensity } else { 50 }
                $result = Search-DnsDatabase -Query $q -Limit $lim -Intensity $intensity
                Send-HttpResponse $res 200 ($result | ConvertTo-Json -Depth 10 -Compress)
                continue
            }

            if ($method -eq 'POST' -and $path -eq '/qa/probe/dns-batch') {
                $sr = New-Object System.IO.StreamReader($req.InputStream, [System.Text.Encoding]::UTF8)
                $body = $sr.ReadToEnd() | ConvertFrom-Json
                $sr.Close()
                $doms = @($body.domains)
                $out = Invoke-DnsBatchProbe $doms
                Send-HttpResponse $res 200 ($out | ConvertTo-Json -Depth 10 -Compress)
                continue
            }

            if ($method -eq 'POST' -and $path -eq '/qa/probe/web-search') {
                $sr = New-Object System.IO.StreamReader($req.InputStream, [System.Text.Encoding]::UTF8)
                $body = $sr.ReadToEnd() | ConvertFrom-Json
                $sr.Close()
                $q = [string]$body.query
                $engine = if ($body.engine) { [string]$body.engine } else { 'duckduckgo' }
                $enc = [Uri]::EscapeDataString($q)
                $targetUrl = switch ($engine) {
                    'google'    { "https://www.google.com/search?q=$enc" }
                    'wikipedia' { "https://he.wikipedia.org/w/index.php?search=$enc" }
                    default     { "https://html.duckduckgo.com/html/?q=$enc" }
                }
                $proxyProbe = Invoke-LiveProxyProbe $targetUrl
                $explain = Get-FilterExplanation -Url $targetUrl -SampleText $q
                $payload = [ordered]@{ query = $q; engine = $engine; url = $targetUrl; proxyProbe = $proxyProbe; filterExplain = $explain }
                Send-HttpResponse $res 200 ($payload | ConvertTo-Json -Depth 12 -Compress)
                continue
            }

            if ($method -eq 'POST' -and $path -eq '/qa/probe/image') {
                $sr = New-Object System.IO.StreamReader($req.InputStream, [System.Text.Encoding]::UTF8)
                $body = $sr.ReadToEnd() | ConvertFrom-Json
                $sr.Close()
                if ($body.url) {
                    $out = Invoke-LiveImageUrlProbe ([string]$body.url)
                    Send-HttpResponse $res 200 ($out | ConvertTo-Json -Depth 10 -Compress)
                } elseif ($body.syntheticKind) {
                    $imgBytes = New-SyntheticTestImageBytes ([string]$body.syntheticKind)
                    $analysis = Analyze-ImagePixelsAndCalibration $imgBytes
                    $preview = 'data:image/png;base64,' + [Convert]::ToBase64String($imgBytes)
                    $out = [ordered]@{ ok = $true; source = "synthetic:$($body.syntheticKind)"; sizeBytes = $imgBytes.Length; previewDataUri = $preview; pixelAnalysis = $analysis }
                    Send-HttpResponse $res 200 ($out | ConvertTo-Json -Depth 10 -Compress)
                } elseif ($body.base64Data) {
                    # SCR-20261222-09 (RED-7): Enforce 2 MiB size cap and raster magic-byte header validation on uploaded base64Data.
                    $cleanB64 = ([string]$body.base64Data) -replace '^data:image/(png|jpeg|gif|webp);base64,', ''
                    if ($cleanB64.Length -gt 2800000) {
                        Send-HttpResponse $res 413 '{"ok":false,"error":"Image payload exceeds 2 MiB limit"}'
                        continue
                    }
                    $imgBytes = [Convert]::FromBase64String($cleanB64)
                    if ($imgBytes.Length -lt 4 -or $imgBytes.Length -gt 2097152) {
                        Send-HttpResponse $res 400 '{"ok":false,"error":"Invalid image size"}'
                        continue
                    }
                    $isPng = ($imgBytes[0] -eq 0x89 -and $imgBytes[1] -eq 0x50 -and $imgBytes[2] -eq 0x4E -and $imgBytes[3] -eq 0x47)
                    $isJpg = ($imgBytes[0] -eq 0xFF -and $imgBytes[1] -eq 0xD8 -and $imgBytes[2] -eq 0xFF)
                    $isGif = ($imgBytes[0] -eq 0x47 -and $imgBytes[1] -eq 0x49 -and $imgBytes[2] -eq 0x46)
                    $isWebp = ($imgBytes.Length -ge 12 -and $imgBytes[0] -eq 0x52 -and $imgBytes[1] -eq 0x49 -and $imgBytes[2] -eq 0x46 -and $imgBytes[3] -eq 0x46)
                    if (-not ($isPng -or $isJpg -or $isGif -or $isWebp)) {
                        Send-HttpResponse $res 415 '{"ok":false,"error":"Unsupported image format; only PNG/JPEG/GIF/WebP allowed"}'
                        continue
                    }
                    $analysis = Analyze-ImagePixelsAndCalibration $imgBytes
                    $out = [ordered]@{ ok = $true; source = "upload:$($body.fileName)"; sizeBytes = $imgBytes.Length; pixelAnalysis = $analysis }
                    Send-HttpResponse $res 200 ($out | ConvertTo-Json -Depth 10 -Compress)
                } else {
                    Send-HttpResponse $res 400 '{"ok":false,"error":"Provide url, syntheticKind, or base64Data"}'
                }
                continue
            }

            if ($method -eq 'POST' -and $path -eq '/qa/probe/live') {
                $sr = New-Object System.IO.StreamReader($req.InputStream, [System.Text.Encoding]::UTF8)
                $body = $sr.ReadToEnd() | ConvertFrom-Json
                $sr.Close()
                $target = [string]$body.target
                $dnsProbe = Invoke-LiveDnsProbe $target
                $proxyProbe = Invoke-LiveProxyProbe $target
                $explain = Get-FilterExplanation -Url $target -SampleText ''
                $payload = [ordered]@{ target = $target; dnsProbe = $dnsProbe; proxyProbe = $proxyProbe; filterExplain = $explain }
                Send-HttpResponse $res 200 ($payload | ConvertTo-Json -Depth 12 -Compress)
                continue
            }

            if ($method -eq 'GET' -and $path -eq '/qa/data-inspector') {
                $snap = Get-DataInspectorSnapshot
                Send-HttpResponse $res 200 ($snap | ConvertTo-Json -Depth 10 -Compress)
                continue
            }

            if ($method -eq 'GET' -and $path -eq '/qa/export-report') {
                $report = [ordered]@{
                    exportedUtc   = (Get-Date).ToUniversalTime().ToString('o')
                    product       = 'Magen 3.7.3 VM QA Admin Lab'
                    system        = Get-SystemHealthSnapshot
                    network       = Get-NetworkAndTrafficSnapshot
                    apiStatus     = (Invoke-MagenApi -Method 'GET' -Path '/api/status').data
                    config        = (Invoke-MagenApi -Method 'GET' -Path '/api/config').data
                    testSuite     = Invoke-LiveVmTestSuite
                    recentLogs    = Get-UnifiedLogs -Source 'all' -Level 'all' -Limit 100
                    dataInspector = Get-DataInspectorSnapshot
                }
                $res.Headers.Add('Content-Disposition', "attachment; filename=magen-qa-report-$(Get-Date -Format 'yyyyMMdd-HHmmss').json")
                Send-HttpResponse $res 200 ($report | ConvertTo-Json -Depth 12)
                continue
            }

            Send-HttpResponse $res 404 '{"error":"not found"}'
        } catch {
            $errJson = (@{ ok = $false; error = $_.Exception.Message } | ConvertTo-Json -Compress)
            try { Send-HttpResponse $res 500 $errJson } catch {}
        }
    }
} finally {
    $listener.Stop()
    $listener.Close()
}
