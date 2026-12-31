<#
.SYNOPSIS
AWS Account Mapper - Local Browser Launcher (Windows PowerShell 5.1 & PowerShell 7+)

Starts a loopback-only (127.0.0.1) HTTP server on a random free port using
System.Net.Sockets.TcpListener (no administrator rights or HTTP URL ACL needed)
and opens aws-account-mapper.html in your default browser.

Security:
- Loopback only (127.0.0.1), random free port, random per-session token.
- Strict Host header check (DNS rebinding protection) and Origin check (no CORS).
- Fixed read-only API endpoints backed by collector/AwsCollectorCore.psm1.
- Credentials live in memory only, passed to child aws CLI process env, never
  logged or written to disk, and cleared immediately after use and on exit.
#>
[CmdletBinding()]
param(
    [switch]$NoBrowser,
    [int]$IdleTimeoutSeconds = 1800,
    [string]$EndpointUrl = "",
    [string]$ReadyFile = ""
)

Set-StrictMode -Version Latest
if ($PSVersionTable.PSVersion.Major -lt 6) {
    # Windows PowerShell 5.1 serializes some arrays as {"value":[...],"Count":n}; drop that legacy type data.
    Remove-TypeData -TypeName System.Array -ErrorAction SilentlyContinue
}
$ErrorActionPreference = "Stop"

$scriptRoot = $PSScriptRoot
$coreModulePath = Join-Path (Join-Path $scriptRoot "collector") "AwsCollectorCore.psm1"
$htmlPath = Join-Path $scriptRoot "aws-account-mapper.html"

if (-not (Test-Path -LiteralPath $coreModulePath)) {
    throw "Missing collector core module: $coreModulePath"
}
if (-not (Test-Path -LiteralPath $htmlPath)) {
    throw "Missing HTML application file: $htmlPath"
}

Import-Module $coreModulePath -Force

# Cryptographically random 32-byte session token (64 hex chars)
$tokenBytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try {
    $rng.GetBytes($tokenBytes)
} finally {
    $rng.Dispose()
}
$sessionToken = ([System.BitConverter]::ToString($tokenBytes) -replace "-", "").ToLowerInvariant()
[Array]::Clear($tokenBytes, 0, $tokenBytes.Length)

function Test-ConstantTimeEquals {
    param([string]$A, [string]$B)
    if ($null -eq $A -or $null -eq $B) { return $false }
    if ($A.Length -ne $B.Length) { return $false }
    $diff = 0
    for ($i = 0; $i -lt $A.Length; $i++) {
        $diff = $diff -bor ([int][char]$A[$i] -bxor [int][char]$B[$i])
    }
    return ($diff -eq 0)
}

function Get-AwsCliVersionSafe {
    $exe = Get-AwsCliExecutable
    if ([string]::IsNullOrWhiteSpace($exe)) { return $null }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = "--version"
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    try {
        [void]$proc.Start()
        $out = $proc.StandardOutput.ReadToEnd()
        $err = $proc.StandardError.ReadToEnd()
        $proc.WaitForExit()
        $ver = ($out + " " + $err).Trim()
        if ($ver.Length -gt 120) { $ver = $ver.Substring(0, 120) }
        return $ver
    } finally {
        $proc.Dispose()
    }
}

function Read-HttpRequest {
    param([System.Net.Sockets.NetworkStream]$Stream)
    $Stream.ReadTimeout = 3000
    $buf = New-Object byte[] 65536
    $ms = New-Object System.IO.MemoryStream
    $headerEnd = -1
    $maxHeaderBytes = 65536
    $maxBodyBytes = 1048576

    while ($headerEnd -lt 0) {
        $read = $Stream.Read($buf, 0, $buf.Length)
        if ($read -le 0) { return $null }
        $ms.Write($buf, 0, $read)
        if ($ms.Length -gt $maxHeaderBytes) { return $null }
        $arr = $ms.ToArray()
        for ($i = 0; $i -le ($arr.Length - 4); $i++) {
            if ($arr[$i] -eq 13 -and $arr[$i+1] -eq 10 -and $arr[$i+2] -eq 13 -and $arr[$i+3] -eq 10) {
                $headerEnd = $i
                break
            }
        }
    }

    $allBytes = $ms.ToArray()
    $headerText = [System.Text.Encoding]::ASCII.GetString($allBytes, 0, $headerEnd)
    $lines = $headerText -split "
"
    if ($lines.Count -lt 1) { return $null }
    $reqParts = $lines[0] -split " "
    if ($reqParts.Count -lt 2) { return $null }
    $method = $reqParts[0].ToUpperInvariant()
    $rawTarget = $reqParts[1]

    $headers = @{}
    for ($i = 1; $i -lt $lines.Count; $i++) {
        $idx = $lines[$i].IndexOf(":")
        if ($idx -gt 0) {
            $hk = $lines[$i].Substring(0, $idx).Trim().ToLowerInvariant()
            $hv = $lines[$i].Substring($idx + 1).Trim()
            $headers[$hk] = $hv
        }
    }

    $contentLength = 0
    if ($headers.ContainsKey("content-length")) {
        [void][int]::TryParse($headers["content-length"], [ref]$contentLength)
    }
    if ($contentLength -lt 0 -or $contentLength -gt $maxBodyBytes) { return $null }

    $bodyStart = $headerEnd + 4
    $bodyHave = $allBytes.Length - $bodyStart
    while ($bodyHave -lt $contentLength) {
        $need = [Math]::Min($buf.Length, $contentLength - $bodyHave)
        $read = $Stream.Read($buf, 0, $need)
        if ($read -le 0) { break }
        $ms.Write($buf, 0, $read)
        $bodyHave += $read
    }

    $finalBytes = $ms.ToArray()
    $bodyText = ""
    if ($contentLength -gt 0 -and ($finalBytes.Length -ge ($bodyStart + $contentLength))) {
        $bodyText = [System.Text.Encoding]::UTF8.GetString($finalBytes, $bodyStart, $contentLength)
    }

    $path = $rawTarget
    $query = @{}
    $qIdx = $rawTarget.IndexOf("?")
    if ($qIdx -ge 0) {
        $path = $rawTarget.Substring(0, $qIdx)
        $qs = $rawTarget.Substring($qIdx + 1)
        foreach ($pair in ($qs -split "&")) {
            if ([string]::IsNullOrEmpty($pair)) { continue }
            $eq = $pair.IndexOf("=")
            if ($eq -ge 0) {
                $qk = [System.Uri]::UnescapeDataString($pair.Substring(0, $eq))
                $qv = [System.Uri]::UnescapeDataString($pair.Substring($eq + 1))
                $query[$qk] = $qv
            }
        }
    }

    return [ordered]@{
        method  = $method
        path    = $path
        query   = $query
        headers = $headers
        body    = $bodyText
    }
}

function Write-HttpResponse {
    param(
        [System.Net.Sockets.NetworkStream]$Stream,
        [int]$StatusCode,
        [string]$StatusText,
        [string]$ContentType,
        [string]$Body
    )
    $bodyBytes = [System.Text.Encoding]::UTF8.GetBytes($Body)
    $csp = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    $hdr = @(
        "HTTP/1.1 $StatusCode $StatusText",
        "Content-Type: $ContentType",
        "Content-Length: $($bodyBytes.Length)",
        "Cache-Control: no-store",
        "Pragma: no-cache",
        "X-Content-Type-Options: nosniff",
        "X-Frame-Options: DENY",
        "Referrer-Policy: no-referrer",
        "Content-Security-Policy: $csp",
        "Connection: close",
        "",
        ""
    ) -join ([string][char]13 + [string][char]10)
    $hdrBytes = [System.Text.Encoding]::ASCII.GetBytes($hdr)
    $Stream.Write($hdrBytes, 0, $hdrBytes.Length)
    if ($bodyBytes.Length -gt 0) {
        $Stream.Write($bodyBytes, 0, $bodyBytes.Length)
    }
    $Stream.Flush()
}

function Send-JsonResponse {
    param([System.Net.Sockets.NetworkStream]$Stream, [int]$Code, [string]$Text, $Obj)
    $json = $Obj | ConvertTo-Json -Depth 30 -Compress
    Write-HttpResponse -Stream $Stream -StatusCode $Code -StatusText $Text -ContentType "application/json; charset=utf-8" -Body $json
}

function Resolve-RequestCredentials {
    param($ReqObj)
    $authMode = if (($null -ne $ReqObj.PSObject.Properties["authMode"])) { [string]$ReqObj.authMode } else { "portal" }
    $profile = ""
    $creds = $null
    $warnings = @()

    if ($authMode -eq "profile") {
        if (($null -ne $ReqObj.PSObject.Properties["profile"])) {
            $profile = [string]$ReqObj.profile
        }
    } else {
        $rawBlock = if (($null -ne $ReqObj.PSObject.Properties["credentialBlock"])) { [string]$ReqObj.credentialBlock } else { "" }
        if (-not [string]::IsNullOrWhiteSpace($rawBlock)) {
            $parsed = ConvertFrom-AwsPortalCredentialBlock -RawText $rawBlock
            $warnings = $parsed.warnings
            if ($parsed.hasAccessKey -and $parsed.hasSecret) {
                $creds = @{
                    accessKeyId     = $parsed.accessKeyId
                    secretAccessKey = $parsed.secretAccessKey
                    sessionToken    = $parsed.sessionToken
                }
            }
        } else {
            $ak = if (($null -ne $ReqObj.PSObject.Properties["accessKeyId"])) { ([string]$ReqObj.accessKeyId).Trim() } else { "" }
            $sk = if (($null -ne $ReqObj.PSObject.Properties["secretAccessKey"])) { ([string]$ReqObj.secretAccessKey).Trim() } else { "" }
            $st = if (($null -ne $ReqObj.PSObject.Properties["sessionToken"])) { ([string]$ReqObj.sessionToken).Trim() } else { "" }
            if (-not [string]::IsNullOrWhiteSpace($ak) -and -not [string]::IsNullOrWhiteSpace($sk)) {
                $creds = @{
                    accessKeyId     = $ak
                    secretAccessKey = $sk
                    sessionToken    = $st
                }
            }
        }
    }

    return [ordered]@{
        authMode = $authMode
        profile  = $profile
        creds    = $creds
        warnings = @($warnings | Where-Object { $null -ne $_ })
    }
}

function Clear-CredHashtable {
    param([hashtable]$H)
    if ($null -eq $H) { return }
    foreach ($k in @($H.Keys)) { $H[$k] = "" }
    $H.Clear()
}

# Bind loopback-only random free port via TcpListener (no admin / URL ACL required on Windows)
$listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
$listener.Start()
$port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
$baseUrl = "http://127.0.0.1:$port/"
$launchUrl = "http://127.0.0.1:$port/?token=$sessionToken"

$allowedHosts = @("127.0.0.1:$port", "localhost:$port")
$allowedOrigins = @("http://127.0.0.1:$port", "http://localhost:$port")

$awsVersion = Get-AwsCliVersionSafe
$rawHtml = [System.IO.File]::ReadAllText($htmlPath, [System.Text.Encoding]::UTF8)
# In launcher mode ONLY, allow connect-src 'self' in the served copy so the page can call 127.0.0.1:<port>/api/*
$servedHtml = $rawHtml.Replace("connect-src 'none'", "connect-src 'self'")

# Synchronized background collection state
$jobState = [hashtable]::Synchronized(@{
    status   = "idle"
    percent  = 0
    logs     = (New-Object System.Collections.ArrayList)
    error    = ""
    bundle   = $null
})
$activePs = $null
$activeAsync = $null

Write-Host ""
Write-Host "AWS Account Mapper is running at $baseUrl"
Write-Host "Close this window (or press Ctrl+C) to stop."
Write-Host ""

if (-not [string]::IsNullOrWhiteSpace($ReadyFile)) {
    $readyInfo = [ordered]@{
        url   = $launchUrl
        base  = $baseUrl
        port  = $port
        token = $sessionToken
    } | ConvertTo-Json -Compress
    $utf8NoBom = New-Object System.Text.UTF8Encoding -ArgumentList $false
    [System.IO.File]::WriteAllText($ReadyFile, $readyInfo, $utf8NoBom)
}

if (-not $NoBrowser) {
    try {
        Start-Process $launchUrl | Out-Null
    } catch {
        Write-Host "Open this URL in your browser: $launchUrl"
    }
}

$lastActivity = [DateTime]::UtcNow
$shutdownRequested = $false
$waiting = New-Object System.Collections.ArrayList

try {
    while (-not $shutdownRequested) {
        # Check idle timeout (do not time out while a collection is actively running)
        if ($jobState.status -ne "running") {
            $idleSec = ([DateTime]::UtcNow - $lastActivity).TotalSeconds
            if ($idleSec -ge $IdleTimeoutSeconds) {
                Write-Host "[*] Idle timeout reached ($IdleTimeoutSeconds s). Shutting down."
                break
            }
        }

        # Reap completed background collection runspace
        if ($null -ne $activePs -and $null -ne $activeAsync -and $activeAsync.IsCompleted) {
            try {
                [void]$activePs.EndInvoke($activeAsync)
            } catch {
                if ($jobState.status -eq "running") {
                    $jobState.status = "error"
                    $jobState.error = $_.Exception.Message
                }
            } finally {
                $activePs.Dispose()
                $activePs = $null
                $activeAsync = $null
            }
        }

        # Accept every pending connection, then serve only sockets that already have data.
        # Browsers open idle "preconnect" sockets; blocking on one of those stalled the page for ~10 s each.
        while ($listener.Pending()) { [void]$waiting.Add(@{ c = $listener.AcceptTcpClient(); t = [DateTime]::UtcNow }) }
        $client = $null
        foreach ($w in @($waiting)) {
            $ready = $false; $closed = $false
            try {
                if ($w.c.Client.Poll(0, [System.Net.Sockets.SelectMode]::SelectRead)) {
                    if ($w.c.Available -gt 0) { $ready = $true } else { $closed = $true }
                }
            } catch { $closed = $true }
            if ($ready) { $client = $w.c; $waiting.Remove($w); break }
            if ($closed -or ([DateTime]::UtcNow - $w.t).TotalSeconds -gt 15) {
                try { $w.c.Close() } catch {}
                $waiting.Remove($w)
            }
        }
        if ($null -eq $client) {
            Start-Sleep -Milliseconds 15
            continue
        }
        try {
            $stream = $client.GetStream()
            $req = Read-HttpRequest -Stream $stream
            if ($null -eq $req) { continue }

            $lastActivity = [DateTime]::UtcNow

            # 1. Strict Host header check (DNS rebinding defense)
            $hostHdr = if ($req.headers.ContainsKey("host")) { $req.headers["host"].ToLowerInvariant() } else { "" }
            if ($allowedHosts -notcontains $hostHdr) {
                Send-JsonResponse -Stream $stream -Code 403 -Text "Forbidden" -Obj @{ ok = $false; error = "Invalid Host header." }
                continue
            }

            # 2. Strict Origin header check (no cross-origin requests, no CORS)
            if ($req.headers.ContainsKey("origin")) {
                $originHdr = $req.headers["origin"].ToLowerInvariant()
                if ($allowedOrigins -notcontains $originHdr) {
                    Send-JsonResponse -Stream $stream -Code 403 -Text "Forbidden" -Obj @{ ok = $false; error = "Cross-origin requests are not allowed." }
                    continue
                }
            }

            # 3. Route + token enforcement
            if ($req.method -eq "GET" -and $req.path -eq "/") {
                $qTok = if ($req.query.ContainsKey("token")) { [string]$req.query["token"] } else { "" }
                if (-not (Test-ConstantTimeEquals -A $qTok -B $sessionToken)) {
                    Send-JsonResponse -Stream $stream -Code 403 -Text "Forbidden" -Obj @{ ok = $false; error = "Missing or invalid session token." }
                    continue
                }
                Write-HttpResponse -Stream $stream -StatusCode 200 -StatusText "OK" -ContentType "text/html; charset=utf-8" -Body $servedHtml
                continue
            }

            # All /api/* endpoints require X-Session-Token header (never cookies)
            $hdrTok = if ($req.headers.ContainsKey("x-session-token")) { [string]$req.headers["x-session-token"] } else { "" }
            if (-not (Test-ConstantTimeEquals -A $hdrTok -B $sessionToken)) {
                Send-JsonResponse -Stream $stream -Code 403 -Text "Forbidden" -Obj @{ ok = $false; error = "Missing or invalid X-Session-Token header." }
                continue
            }

            if ($req.method -eq "GET" -and $req.path -eq "/api/status") {
                $profiles = @(Get-AwsCliProfiles)
                Send-JsonResponse -Stream $stream -Code 200 -StatusText "OK" -Obj ([ordered]@{
                    ok               = $true
                    serverMode       = $true
                    version          = "0.3.4-beta"
                    awsCliAvailable  = (-not [string]::IsNullOrWhiteSpace($awsVersion))
                    awsCliVersion    = $awsVersion
                    profiles         = @($profiles | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
                    partitionDefault = "aws-us-gov"
                })
                continue
            }

            if ($req.method -eq "GET" -and $req.path -eq "/api/collect/progress") {
                $logsCopy = @()
                [System.Threading.Monitor]::Enter($jobState.logs.SyncRoot)
                try { $logsCopy = @($jobState.logs) } finally { [System.Threading.Monitor]::Exit($jobState.logs.SyncRoot) }
                Send-JsonResponse -Stream $stream -Code 200 -StatusText "OK" -Obj ([ordered]@{
                    ok       = $true
                    status   = $jobState.status
                    percent  = $jobState.percent
                    logs     = @($logsCopy | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
                    error    = $jobState.error
                    hasResult = ($null -ne $jobState.bundle)
                })
                continue
            }

            if ($req.method -eq "GET" -and $req.path -eq "/api/collect/result") {
                if ($null -eq $jobState.bundle) {
                    Send-JsonResponse -Stream $stream -Code 404 -StatusText "Not Found" -Obj @{ ok = $false; error = "No collected bundle available yet." }
                } else {
                    Send-JsonResponse -Stream $stream -Code 200 -StatusText "OK" -Obj ([ordered]@{
                        ok     = $true
                        bundle = $jobState.bundle
                    })
                }
                continue
            }

            # Action endpoints: POST + application/json required
            if ($req.path -in @("/api/test-connection", "/api/collect/start", "/api/shutdown")) {
                if ($req.method -ne "POST") {
                    Send-JsonResponse -Stream $stream -Code 405 -StatusText "Method Not Allowed" -Obj @{ ok = $false; error = "POST required." }
                    continue
                }
                $ct = if ($req.headers.ContainsKey("content-type")) { $req.headers["content-type"].ToLowerInvariant() } else { "" }
                if ($ct -notlike "*application/json*") {
                    Send-JsonResponse -Stream $stream -Code 415 -StatusText "Unsupported Media Type" -Obj @{ ok = $false; error = "Content-Type: application/json required." }
                    continue
                }

                if ($req.path -eq "/api/shutdown") {
                    $shutdownRequested = $true
                    Send-JsonResponse -Stream $stream -Code 200 -StatusText "OK" -Obj @{ ok = $true; message = "Shutting down." }
                    continue
                }

                $bodyObj = $null
                try {
                    if (-not [string]::IsNullOrWhiteSpace($req.body)) {
                        $bodyObj = $req.body | ConvertFrom-Json
                    } else {
                        $bodyObj = [pscustomobject]@{}
                    }
                } catch {
                    Send-JsonResponse -Stream $stream -Code 400 -StatusText "Bad Request" -Obj @{ ok = $false; error = "Invalid JSON body." }
                    continue
                }

                $partition = if (($null -ne $bodyObj.PSObject.Properties["partition"]) -and $bodyObj.partition -in @("aws-us-gov", "aws")) { [string]$bodyObj.partition } else { "aws-us-gov" }
                $auth = Resolve-RequestCredentials -ReqObj $bodyObj

                if ($req.path -eq "/api/test-connection") {
                    try {
                        if ($auth.authMode -ne "profile" -and $null -eq $auth.creds) {
                            Send-JsonResponse -Stream $stream -Code 400 -StatusText "Bad Request" -Obj ([ordered]@{
                                ok       = $false
                                error    = "Could not parse Access Key ID and Secret Access Key."
                                warnings = @($auth.warnings | Where-Object { $null -ne $_ })
                            })
                            continue
                        }
                        $tRes = Test-AwsMapperConnection -Partition $partition -Profile $auth.profile -Credentials $auth.creds -EndpointUrl $EndpointUrl
                        $tRes["warnings"] = @($auth.warnings | Where-Object { $null -ne $_ })
                        Send-JsonResponse -Stream $stream -Code 200 -StatusText "OK" -Obj $tRes
                    } finally {
                        Clear-CredHashtable -H $auth.creds
                    }
                    continue
                }

                if ($req.path -eq "/api/collect/start") {
                    if ($jobState.status -eq "running") {
                        Clear-CredHashtable -H $auth.creds
                        Send-JsonResponse -Stream $stream -Code 409 -StatusText "Conflict" -Obj @{ ok = $false; error = "A collection is already running." }
                        continue
                    }
                    if ($auth.authMode -ne "profile" -and $null -eq $auth.creds) {
                        Send-JsonResponse -Stream $stream -Code 400 -StatusText "Bad Request" -Obj ([ordered]@{
                            ok       = $false
                            error    = "Could not parse Access Key ID and Secret Access Key."
                            warnings = @($auth.warnings | Where-Object { $null -ne $_ })
                        })
                        continue
                    }

                    $regions = @()
                    if (($null -ne $bodyObj.PSObject.Properties["regions"]) -and $null -ne $bodyObj.regions) {
                        foreach ($rg in $bodyObj.regions) {
                            $rgs = ([string]$rg).Trim()
                            if ($rgs -match '^[a-z0-9-]+$') { $regions += $rgs }
                        }
                    }
                    $allRegions = (($null -ne $bodyObj.PSObject.Properties["allRegions"])) -and [bool]$bodyObj.allRegions
                    # Everything is collected unless the caller explicitly turns it off.
                    $incSg = ($null -eq $bodyObj.PSObject.Properties["includeSecurityGroups"]) -or [bool]$bodyObj.includeSecurityGroups
                    $incInst = ($null -eq $bodyObj.PSObject.Properties["includeInstances"]) -or [bool]$bodyObj.includeInstances
                    $incRes = ($null -eq $bodyObj.PSObject.Properties["includeResolver"]) -or [bool]$bodyObj.includeResolver
                    if ($allRegions) { $regions = @() }

                    $jobState.status = "running"
                    $jobState.percent = 1
                    $jobState.error = ""
                    $jobState.bundle = $null
                    $jobState.logs.Clear()
                    [void]$jobState.logs.Add("Starting read-only collection ($partition)...")

                    $ps = [powershell]::Create()
                    [void]$ps.AddScript({
                        param($ModPath, $State, $Part, $Prof, $Creds, $Regs, $AllRegs, $SG, $Inst, $Resv, $EpUrl)
                        try {
                            Import-Module $ModPath -Force
                            $onProg = {
                                param($msg, $pct)
                                $State.percent = $pct
                                [System.Threading.Monitor]::Enter($State.logs.SyncRoot)
                                try { [void]$State.logs.Add($msg) } finally { [System.Threading.Monitor]::Exit($State.logs.SyncRoot) }
                            }
                            $b = Invoke-AwsAccountCollection -Partition $Part -Profile $Prof -Credentials $Creds -Regions $Regs -AllRegions:$AllRegs -IncludeSecurityGroups:$SG -IncludeInstances:$Inst -IncludeResolver:$Resv -EndpointUrl $EpUrl -OnProgress $onProg
                            $State.bundle = $b
                            $State.percent = 100
                            $State.status = "done"
                        } catch {
                            $State.error = $_.Exception.Message
                            $State.status = "error"
                            [System.Threading.Monitor]::Enter($State.logs.SyncRoot)
                            try { [void]$State.logs.Add("ERROR: " + $_.Exception.Message) } finally { [System.Threading.Monitor]::Exit($State.logs.SyncRoot) }
                        } finally {
                            if ($null -ne $Creds) {
                                foreach ($k in @($Creds.Keys)) { $Creds[$k] = "" }
                                $Creds.Clear()
                            }
                        }
                    }).AddArgument($coreModulePath).AddArgument($jobState).AddArgument($partition).AddArgument($auth.profile).AddArgument($auth.creds).AddArgument($regions).AddArgument($allRegions).AddArgument($incSg).AddArgument($incInst).AddArgument($incRes).AddArgument($EndpointUrl)

                    $activePs = $ps
                    $activeAsync = $ps.BeginInvoke()
                    Send-JsonResponse -Stream $stream -Code 200 -StatusText "OK" -Obj @{ ok = $true; status = "running" }
                    continue
                }
            }

            Send-JsonResponse -Stream $stream -Code 404 -StatusText "Not Found" -Obj @{ ok = $false; error = "Not found." }
        } catch {
            # Ignore client disconnect / malformed socket errors cleanly
        } finally {
            $client.Close()
        }
    }
} finally {
    if ($null -ne $activePs) {
        try { $activePs.Stop() } catch {}
        try { $activePs.Dispose() } catch {}
    }
    $jobState.bundle = $null
    $jobState.logs.Clear()
    $sessionToken = ""
    foreach ($w in @($waiting)) { try { $w.c.Close() } catch {} }
    $listener.Stop()
    Write-Host "[*] AWS Account Mapper stopped."
}
