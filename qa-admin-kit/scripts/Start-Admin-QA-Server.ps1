<#
.SYNOPSIS
    Magen 3.7.3 - Admin QA Control Studio Local Server (127.0.0.1:8199, 100% Offline, Zero Dependencies).
.DESCRIPTION
    Separate QA/Admin testing console for Windows VMs.
    - Never weakens Production MagenCore security: authenticates legitimately via CSRF + /api/auth/unlock
      using the VM Lab password stored in C:\ProgramData\Magen-QA-Lab\lab-session.json so testers get
      1-click control (intensity tiers, whitelist/blacklist, services, uninstall) with zero repeated prompts.
    - Provides live 793K DNS database search with exact 16-bit DnsCategory decoding,
      live DNS (:53) & Proxy (:8080) traffic probes, Dry-Run scenario runner, signed audit explorer,
      system/model data inspector, and 1-click JSON QA report export.
#>
[CmdletBinding()]
param(
    [int]$Port = 8199,
    [string]$MagenApiBase = 'http://127.0.0.1:8099',
    [string]$InstallDir = 'C:\Program Files\Magen',
    [switch]$NoBrowser
)

$ErrorActionPreference = 'Continue'
$kitRoot = Split-Path -Parent $PSScriptRoot
$htmlPath = Join-Path $kitRoot 'web\admin-qa.html'
$labDataDir = 'C:\ProgramData\Magen-QA-Lab'
$labConfigPath = Join-Path $labDataDir 'lab-session.json'
New-Item -ItemType Directory -Force -Path $labDataDir | Out-Null

# In-memory session state
$script:CachedCsrf = ''
$script:CachedUnlockToken = ''
$script:CachedUnlockExpiresUtc = [DateTime]::MinValue
$script:DnsIndexLines = $null
$script:DnsIndexPath = ''

function Get-LabSession {
    $sess = [ordered]@{
        installDir         = $InstallDir
        labPassword        = 'MagenLab!2026'
        labEmail           = 'qa-lab@magen.local'
        offlineRecoveryKey = ''
        magenApiUrl        = $MagenApiBase
    }
    if (Test-Path -LiteralPath $labConfigPath) {
        try {
            $raw = Get-Content -LiteralPath $labConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($raw.installDir) { $sess.installDir = [string]$raw.installDir }
            if ($raw.labPassword) { $sess.labPassword = [string]$raw.labPassword }
            if ($raw.labEmail) { $sess.labEmail = [string]$raw.labEmail }
            if ($raw.offlineRecoveryKey) { $sess.offlineRecoveryKey = [string]$raw.offlineRecoveryKey }
            if ($raw.magenApiUrl) { $sess.magenApiUrl = [string]$raw.magenApiUrl }
        } catch {}
    }
    return $sess
}

function Save-LabSession($sess) {
    $sess.updatedUtc = (Get-Date).ToUniversalTime().ToString('o')
    $sess | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $labConfigPath -Encoding UTF8
}

function Refresh-MagenCsrf {
    try {
        $sess = Get-LabSession
        $resp = Invoke-WebRequest -Uri "$($sess.magenApiUrl)/" -UseBasicParsing -TimeoutSec 3
        if ($resp.Content -match 'name="magen-csrf"\s+content="([^"]+)"') {
            $script:CachedCsrf = $Matches[1]
            return $script:CachedCsrf
        }
    } catch {}
    return $script:CachedCsrf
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
            return [ordered]@{ ok = $false; status = 403; error = "Auto-unlock failed: $($unlockRes.error)"; data = $null }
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
            $parsed = $null
            try { $parsed = $text | ConvertFrom-Json } catch { $parsed = $text }
            return [ordered]@{ ok = ($code -ge 200 -and $code -lt 300); status = $code; data = $parsed; raw = $text }
        } catch [System.Net.WebException] {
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
            return [ordered]@{ ok = $false; status = $code; error = $errText; data = $parsedErr }
        } catch {
            return [ordered]@{ ok = $false; status = 0; error = $_.Exception.Message; data = $null }
        }
    }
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

function Decode-DnsCategoryMask([int]$Mask) {
    $map = @(
        @{ bit = 0x0001; name = 'IlEssential'; he = 'חיוני ישראל (ממשלה/בריאות/בנקים)'; policy = '0..100 ALLOW' },
        @{ bit = 0x0002; name = 'TorahEdu'; he = 'תורה וחינוך'; policy = '0..100 ALLOW' },
        @{ bit = 0x0004; name = 'IlCommerceServices'; he = 'שירותים ומסחר ישראל'; policy = '0..85 ALLOW, 86..100 INSPECT' },
        @{ bit = 0x0008; name = 'GlobalClean'; he = 'נקי עולמי / תשתיות'; policy = '0..85 ALLOW, 86..100 INSPECT' },
        @{ bit = 0x0010; name = 'Adult'; he = 'תוכן מבוגרים / NSFW'; policy = '0..100 BLOCK' },
        @{ bit = 0x0020; name = 'MalwarePhishing'; he = 'נוזקות ופישינג'; policy = '0..100 BLOCK' },
        @{ bit = 0x0040; name = 'DohVpnBypass'; he = 'עקיפת VPN / DoH / Proxy'; policy = '0..100 BLOCK' },
        @{ bit = 0x0080; name = 'Gambling'; he = 'הימורים'; policy = '15..100 BLOCK' },
        @{ bit = 0x0100; name = 'PiracyWarez'; he = 'פיראטיות וטורנטים'; policy = '35..100 BLOCK' },
        @{ bit = 0x0200; name = 'AdsTrackers'; he = 'פרסומות ועוקבים'; policy = '20..100 BLOCK' },
        @{ bit = 0x0400; name = 'SocialMedia'; he = 'רשתות חברתיות'; policy = '0..75 INSPECT, 76..100 BLOCK' },
        @{ bit = 0x0800; name = 'ShortFormVideo'; he = 'וידאו קצר'; policy = '40..100 BLOCK/INSPECT' },
        @{ bit = 0x1000; name = 'DatingChat'; he = 'היכרויות וצאט אקראי'; policy = '30..100 BLOCK' },
        @{ bit = 0x2000; name = 'DrugsViolence'; he = 'סמים ואלימות'; policy = '25..100 BLOCK' },
        @{ bit = 0x4000; name = 'DynDnsShortener'; he = 'קיצור קישורים / DynDNS'; policy = '70..100 BLOCK' },
        @{ bit = 0x8000; name = 'DualUseRequireDeepInspect'; he = 'דו-שימושי (בדיקה עמוקה L2-L4)'; policy = '0..85 INSPECT, 86..100 BLOCK' }
    )
    $tags = @()
    foreach ($entry in $map) {
        if (($Mask -band $entry.bit) -ne 0) {
            $tags += [ordered]@{ code = $entry.name; labelHe = $entry.he; rule = $entry.policy; hex = ('0x{0:X4}' -f $entry.bit) }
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

function Search-DnsDatabase([string]$Query, [int]$Limit = 50) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $path = Find-DnsDatasetFile
    if ([string]::IsNullOrWhiteSpace($path)) {
        return [ordered]@{ ok = $false; error = 'DNS dataset file (magen-dns-v*-categorized.tsv.gz) not found'; results = @(); totalScanned = 0 }
    }
    if ($Limit -lt 1) { $Limit = 1 }
    if ($Limit -gt 200) { $Limit = 200 }
    $needle = $Query.Trim().ToLowerInvariant()
    $needle = $needle -replace '^https?://', ''
    $needle = ($needle -split '/')[0]

    $matches = New-Object System.Collections.Generic.List[object]
    $exactMatch = $null
    $totalLines = 0

    $fs = [System.IO.File]::OpenRead($path)
    try {
        $gz = New-Object System.IO.Compression.GZipStream($fs, [System.IO.Compression.CompressionMode]::Decompress)
        $sr = New-Object System.IO.StreamReader($gz, [System.Text.Encoding]::UTF8, $true, 65536)
        try {
            while ($null -ne ($line = $sr.ReadLine())) {
                if ($line.Length -eq 0 -or $line[0] -eq '#') { continue }
                $totalLines++
                if ([string]::IsNullOrEmpty($needle)) {
                    if ($matches.Count -lt $Limit) {
                        $tab = $line.IndexOf("`t")
                        if ($tab -gt 0) {
                            $dom = $line.Substring(0, $tab)
                            $mask = 0
                            [void][int]::TryParse($line.Substring($tab + 1), [ref]$mask)
                            $matches.Add([ordered]@{ domain = $dom; mask = $mask; maskHex = ('0x{0:X4}' -f $mask); categories = @(Decode-DnsCategoryMask $mask); exact = $false })
                        }
                    }
                    continue
                }
                if ($line.IndexOf($needle, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                    $tab = $line.IndexOf("`t")
                    if ($tab -gt 0) {
                        $dom = $line.Substring(0, $tab)
                        $mask = 0
                        [void][int]::TryParse($line.Substring($tab + 1), [ref]$mask)
                        $isExact = $dom.Equals($needle, [System.StringComparison]::OrdinalIgnoreCase)
                        $item = [ordered]@{ domain = $dom; mask = $mask; maskHex = ('0x{0:X4}' -f $mask); categories = @(Decode-DnsCategoryMask $mask); exact = $isExact }
                        if ($isExact) {
                            $exactMatch = $item
                        } elseif ($matches.Count -lt $Limit) {
                            $matches.Add($item)
                        }
                    }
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
    foreach ($m in $matches) {
        if ($finalList.Count -ge $Limit) { break }
        $finalList.Add($m)
    }

    return [ordered]@{
        ok           = $true
        datasetPath  = $path
        query        = $needle
        totalDomains = $totalLines
        matchCount   = $finalList.Count
        elapsedMs    = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
        results      = $finalList.ToArray()
    }
}

function Invoke-LiveDnsProbe([string]$Domain) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $hostClean = ($Domain.Trim().ToLowerInvariant() -replace '^https?://', '' -split '/')[0].TrimEnd('.')
    if ([string]::IsNullOrWhiteSpace($hostClean)) {
        return [ordered]@{ ok = $false; error = 'Empty domain' }
    }
    try {
        # Construct minimal RFC 1035 DNS A query packet
        $ms = New-Object System.IO.MemoryStream
        $bw = New-Object System.IO.BinaryWriter($ms)
        $txId = [uint16](Get-Random -Minimum 1000 -Maximum 65000)
        $bw.Write([byte](($txId -shr 8) -band 0xFF)); $bw.Write([byte]($txId -band 0xFF))
        $bw.Write([byte]0x01); $bw.Write([byte]0x00) # RD=1
        $bw.Write([byte]0x00); $bw.Write([byte]0x01) # QDCOUNT=1
        $bw.Write([byte]0x00); $bw.Write([byte]0x00) # ANCOUNT=0
        $bw.Write([byte]0x00); $bw.Write([byte]0x00) # NSCOUNT=0
        $bw.Write([byte]0x00); $bw.Write([byte]0x00) # ARCOUNT=0
        foreach ($lbl in ($hostClean -split '\.')) {
            $lb = [System.Text.Encoding]::ASCII.GetBytes($lbl)
            $bw.Write([byte]$lb.Length)
            $bw.Write($lb)
        }
        $bw.Write([byte]0x00) # root label
        $bw.Write([byte]0x00); $bw.Write([byte]0x01) # QTYPE=A
        $bw.Write([byte]0x00); $bw.Write([byte]0x01) # QCLASS=IN
        $queryBytes = $ms.ToArray()

        $udp = New-Object System.Net.Sockets.UdpClient
        $udp.Client.ReceiveTimeout = 2500
        try {
            $null = $udp.Send($queryBytes, $queryBytes.Length, '127.0.0.1', 53)
            $remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
            $resp = $udp.Receive([ref]$remote)
            $sw.Stop()
            $rcode = $resp[3] -band 0x0F
            $ancount = ($resp[6] -shl 8) -bor $resp[7]
            $rcodeName = switch ($rcode) { 0 { 'NOERROR' } 2 { 'SERVFAIL' } 3 { 'NXDOMAIN' } 5 { 'REFUSED' } default { "RCODE_$rcode" } }

            # Parse A record IPv4 addresses if present
            $ips = @()
            $offset = $queryBytes.Length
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
                if ($rtype -eq 1 -and $rdlen -eq 4 -and $offset + 4 -le $resp.Length) {
                    $ips += "$($resp[$offset]).$($resp[$offset+1]).$($resp[$offset+2]).$($resp[$offset+3])"
                }
                $offset += $rdlen
            }
            $isBlocked = ($rcode -eq 3) -or ($ips -contains '0.0.0.0') -or ($ips -contains '127.0.0.1')
            return [ordered]@{
                ok        = $true
                target    = '127.0.0.1:53'
                domain    = $hostClean
                rcode     = $rcodeName
                answers   = $ips
                verdict   = if ($isBlocked) { 'BLOCKED (Sinkhole / NXDOMAIN)' } else { 'ALLOWED / RESOLVED' }
                elapsedMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
            }
        } finally {
            $udp.Close()
        }
    } catch {
        $sw.Stop()
        return [ordered]@{
            ok        = $false
            target    = '127.0.0.1:53'
            domain    = $hostClean
            error     = $_.Exception.Message
            elapsedMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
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
            $sr = New-Object System.IO.StreamReader($resp.GetResponseStream(), [System.Text.Encoding]::UTF8)
            $buf = New-Object char[] 600
            $n = $sr.Read($buf, 0, $buf.Length)
            $preview = if ($n -gt 0) { -join $buf[0..($n - 1)] } else { '' }
            $sr.Close()
            $resp.Close()
            $sw.Stop()
            return [ordered]@{
                ok          = $true
                proxy       = '127.0.0.1:8080'
                url         = $targetUrl
                statusCode  = $code
                contentType = $ctype
                verdict     = if ($code -eq 403 -or $code -eq 451 -or $preview -match 'Magen|מגן|נחסם') { 'BLOCKED / FILTERED' } else { "HTTP $code (PASSED)" }
                preview     = $preview
                elapsedMs   = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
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
                verdict    = if ($code -in @(403, 451) -or $code -eq 0) { "BLOCKED / CLOSED ($code)" } else { "HTTP $code" }
                preview    = $preview
                elapsedMs  = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
            }
        }
    } catch {
        $sw.Stop()
        return [ordered]@{ ok = $false; proxy = '127.0.0.1:8080'; url = $targetUrl; error = $_.Exception.Message; elapsedMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 1) }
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
        $ps = Get-Process -Name $pname -ErrorAction SilentlyContinue
        foreach ($p in $ps) {
            $procs += [ordered]@{
                name     = $p.ProcessName
                pid      = $p.Id
                memoryMb = [math]::Round($p.WorkingSet64 / 1MB, 1)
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
            $models += [ordered]@{
                file   = $rel
                sizeMb = [math]::Round($_.Length / 1MB, 2)
                hasSig = $hasSig
                hasSha = $hasSha
            }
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
    $logs = @()
    $logDir = 'C:\ProgramData\Magen\logs'
    if (Test-Path -LiteralPath $logDir) {
        Get-ChildItem -LiteralPath $logDir -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 5 | ForEach-Object {
            $tail = ''
            try { $tail = (Get-Content -LiteralPath $_.FullName -Tail 40 -Encoding UTF8) -join "`n" } catch {}
            $logs += [ordered]@{ name = $_.Name; modified = $_.LastWriteTime.ToString('s'); sizeKb = [math]::Round($_.Length / 1KB, 1); tail = $tail }
        }
    }
    return [ordered]@{
        installDir  = $dir
        dnsDataset  = Find-DnsDatasetFile
        models      = $models
        configFiles = $configFiles
        logs        = $logs
    }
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
            $msg = 'Started MagenCore & MagenWatchdog.'
        }
        'stop' {
            if (Test-Path -LiteralPath $coreExe) {
                "$($sess.labPassword)`n" | & $coreExe --prepare-uninstall | Out-Null
            }
            & sc.exe stop MagenWatchdog | Out-Null
            & sc.exe stop MagenCore | Out-Null
            $msg = 'Authorized & stopped MagenWatchdog and MagenCore.'
        }
        'restart' {
            if (Test-Path -LiteralPath $coreExe) {
                "$($sess.labPassword)`n" | & $coreExe --prepare-uninstall | Out-Null
            }
            & sc.exe stop MagenWatchdog | Out-Null
            & sc.exe stop MagenCore | Out-Null
            Start-Sleep -Seconds 2
            & sc.exe start MagenCore | Out-Null
            Start-Sleep -Seconds 2
            & sc.exe start MagenWatchdog | Out-Null
            $script:CachedCsrf = ''
            $script:CachedUnlockToken = ''
            $msg = 'Restarted MagenCore & MagenWatchdog.'
        }
        'install-ca' {
            if (Test-Path -LiteralPath $coreExe) { & $coreExe --install-ca | Out-Null; $msg = "Installed Root CA (exit=$LASTEXITCODE)." }
            else { $ok = $false; $msg = 'Magen.Core.exe not found.' }
        }
        'uninstall-ca' {
            if (Test-Path -LiteralPath $coreExe) { & $coreExe --uninstall-ca | Out-Null; $msg = "Removed Root CA (exit=$LASTEXITCODE)." }
            else { $ok = $false; $msg = 'Magen.Core.exe not found.' }
        }
        'grant-acls' {
            if (Test-Path -LiteralPath $coreExe) { & $coreExe --grant-sandbox-acls | Out-Null; $msg = "Granted AppContainer ACLs (exit=$LASTEXITCODE)." }
            else { $ok = $false; $msg = 'Magen.Core.exe not found.' }
        }
        'uninstall-all' {
            & (Join-Path $PSScriptRoot 'Quick-Uninstall-Magen-QA.ps1') -InstallDir $sess.installDir -PasswordOverride $sess.labPassword | Out-Null
            $script:CachedCsrf = ''
            $script:CachedUnlockToken = ''
            $msg = 'Cleanly uninstalled Magen from VM.'
        }
        'quick-redeploy' {
            & (Join-Path $PSScriptRoot 'Quick-Start-Magen-QA.ps1') -InstallDir $sess.installDir -LabPassword $sess.labPassword -SkipStudioLaunch | Out-Null
            $script:CachedCsrf = ''
            $script:CachedUnlockToken = ''
            $msg = 'Redeployed & started Magen QA Lab.'
        }
        default {
            $ok = $false
            $msg = "Unknown action: $Action"
        }
    }
    return [ordered]@{ ok = $ok; action = $Action; message = $msg }
}

function Send-HttpResponse($Response, [int]$StatusCode, [string]$Body, [string]$ContentType = 'application/json; charset=utf-8') {
    $Response.StatusCode = $StatusCode
    $Response.ContentType = $ContentType
    $Response.Headers.Add('Cache-Control', 'no-store')
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Body)
    $Response.ContentLength64 = $bytes.Length
    $Response.OutputStream.Write($bytes, 0, $bytes.Length)
    $Response.OutputStream.Close()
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
Write-Host "  Mode: Loopback-Only VM QA Lab (Auto-Unlock Enabled)" -ForegroundColor Yellow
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
            if ($method -eq 'GET' -and ($path -eq '/' -or $path -eq '/index.html')) {
                $html = Get-Content -LiteralPath $htmlPath -Raw -Encoding UTF8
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
                    status       = $st.data
                    auth         = $auth.data
                    config       = $cfg.data
                    calibration  = $cal.data
                    labSession   = [ordered]@{
                        labEmail           = $sess.labEmail
                        hasSavedPassword   = (-not [string]::IsNullOrWhiteSpace($sess.labPassword))
                        offlineRecoveryKey = $sess.offlineRecoveryKey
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

            if ($method -eq 'GET' -and $path -eq '/qa/audit') {
                $limit = 150
                if ($req.QueryString['limit']) { [void][int]::TryParse($req.QueryString['limit'], [ref]$limit) }
                $chain = Invoke-MagenApi -Method 'GET' -Path "/api/audit/chain?limit=$limit"
                $recent = Invoke-MagenApi -Method 'GET' -Path "/api/audit/recent?limit=$limit"
                $payload = [ordered]@{ chain = $chain.data; recent = $recent.data }
                Send-HttpResponse $res 200 ($payload | ConvertTo-Json -Depth 10 -Compress)
                continue
            }

            if ($method -eq 'POST' -and $path -eq '/qa/dry-run') {
                $sr = New-Object System.IO.StreamReader($req.InputStream, [System.Text.Encoding]::UTF8)
                $rawBody = $sr.ReadToEnd()
                $sr.Close()
                $parsed = $rawBody | ConvertFrom-Json
                $dry = Invoke-MagenApi -Method 'POST' -Path '/api/diagnostics/dry-run' -BodyJson $rawBody
                $dnsInfo = $null
                if ($parsed.url) {
                    $dnsInfo = Search-DnsDatabase -Query ([string]$parsed.url) -Limit 5
                }
                $payload = [ordered]@{ ok = $dry.ok; dryRun = $dry.data; dnsLookup = $dnsInfo }
                Send-HttpResponse $res 200 ($payload | ConvertTo-Json -Depth 10 -Compress)
                continue
            }

            if ($method -eq 'GET' -and $path -eq '/qa/dns-search') {
                $q = [string]$req.QueryString['q']
                $lim = 50
                if ($req.QueryString['limit']) { [void][int]::TryParse($req.QueryString['limit'], [ref]$lim) }
                $result = Search-DnsDatabase -Query $q -Limit $lim
                Send-HttpResponse $res 200 ($result | ConvertTo-Json -Depth 10 -Compress)
                continue
            }

            if ($method -eq 'POST' -and $path -eq '/qa/probe/live') {
                $sr = New-Object System.IO.StreamReader($req.InputStream, [System.Text.Encoding]::UTF8)
                $body = $sr.ReadToEnd() | ConvertFrom-Json
                $sr.Close()
                $target = [string]$body.target
                $dnsProbe = Invoke-LiveDnsProbe $target
                $proxyProbe = Invoke-LiveProxyProbe $target
                $dnsDb = Search-DnsDatabase -Query $target -Limit 3
                $payload = [ordered]@{ target = $target; dnsProbe = $dnsProbe; proxyProbe = $proxyProbe; dnsDb = $dnsDb }
                Send-HttpResponse $res 200 ($payload | ConvertTo-Json -Depth 10 -Compress)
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
                    apiStatus     = (Invoke-MagenApi -Method 'GET' -Path '/api/status').data
                    config        = (Invoke-MagenApi -Method 'GET' -Path '/api/config').data
                    auditChain    = (Invoke-MagenApi -Method 'GET' -Path '/api/audit/chain?limit=100').data
                    auditRecent   = (Invoke-MagenApi -Method 'GET' -Path '/api/audit/recent?limit=100').data
                    dataInspector = Get-DataInspectorSnapshot
                }
                $res.Headers.Add('Content-Disposition', "attachment; filename=magen-qa-report-$(Get-Date -Format 'yyyyMMdd-HHmmss').json")
                Send-HttpResponse $res 200 ($report | ConvertTo-Json -Depth 12)
                continue
            }

            Send-HttpResponse $res 404 '{"error":"not found"}'
        } catch {
            $errJson = (@{ ok = $false; error = $_.Exception.Message } | ConvertTo-Json -Compress)
            Send-HttpResponse $res 500 $errJson
        }
    }
} finally {
    $listener.Stop()
    $listener.Close()
}
