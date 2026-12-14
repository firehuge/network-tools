<#
.SYNOPSIS
  Matt's Master IT Tool (MMIT) Windows installer (Windows Server 2019/2022/2025, Windows 10/11). Public Beta.
.DESCRIPTION
  Copies MMIT into -InstallDir, builds a Python virtual environment, and registers a Scheduled Task that starts the web app
  at boot as the built-in low-privilege NT AUTHORITY\LocalService account (never as an administrator or SYSTEM).
  The app listens on http://<Bind>:<Port>. Put IIS / a TLS reverse proxy in front for production.
  Nothing scans, discovers or patches on startup: every schedule in MMIT is OFF until an admin turns it on.
.EXAMPLE
  # Install (run in an elevated PowerShell from the extracted release folder)
  powershell -ExecutionPolicy Bypass -File install\server\install-windows.ps1 -AcceptLicense
.EXAMPLE
  # Side-by-side test on a custom port and folder
  powershell -ExecutionPolicy Bypass -File install\server\install-windows.ps1 -AcceptLicense -Port 18080 -InstallDir C:\mmit-test -TaskName "MMIT Test"
.EXAMPLE
  # Uninstall (keeps a copy of data\ unless -PurgeData)
  powershell -ExecutionPolicy Bypass -File install\server\install-windows.ps1 -Uninstall -InstallDir C:\mmit-test -TaskName "MMIT Test" -PurgeData
#>
[CmdletBinding()]
param(
  [switch]$AcceptLicense,
  [string]$Bind = "127.0.0.1",
  [string]$InstallDir = "C:\MMIT",
  [switch]$OpenFirewall,
  [ValidateRange(1024, 65535)][int]$Port = 8080,
  [switch]$PurgeData,
  [string]$PythonExe = "",
  [string]$TaskName = "MMIT Web",
  [switch]$Uninstall
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw "Run this installer from an elevated (Run as administrator) PowerShell." }
if ($TaskName -eq "MMIT Agent") { throw "TaskName 'MMIT Agent' belongs to the MMIT agent; pick another name." }
$InstallDir = [IO.Path]::GetFullPath($InstallDir.TrimEnd('\'))
if ($InstallDir.Length -lt 4 -or $InstallDir -match '^[A-Za-z]:\\(Windows|Program Files|Users)?$') { throw "Refusing unsafe InstallDir: $InstallDir" }
$RuleName = "MMIT web $Port ($TaskName)"
$Stamp = Get-Date -Format "yyyyMMdd-HHmmss"

function Stop-MmitTask {
  $t = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
  if ($t) { Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue; Start-Sleep 2 }
  # stop only python processes running from this InstallDir
  Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='uvicorn.exe'" | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($InstallDir, [StringComparison]::OrdinalIgnoreCase) } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}

if ($Uninstall) {
  Write-Host "Uninstalling MMIT task '$TaskName' from $InstallDir"
  Stop-MmitTask
  Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
  Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  if ((Test-Path "$InstallDir\data") -and -not $PurgeData) { Move-Item "$InstallDir\data" "$InstallDir.data-$Stamp"; Write-Host "Data kept at $InstallDir.data-$Stamp" }
  if (Test-Path $InstallDir) { Remove-Item $InstallDir -Recurse -Force }
  Write-Host "MMIT '$TaskName' uninstalled."
  return
}

# ---- legal notice (Apache-2.0 sections 7-8) ----
$Src = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Get-Content (Join-Path $Src "install\LEGAL_NOTICE.txt") | Write-Host
if (-not $AcceptLicense -and $env:MMIT_ACCEPT_LICENSE -notmatch '^(yes|y|1|true|accept)$') {
  $a = Read-Host "Type YES to accept the notice above"
  if ($a -ne "YES") { throw "Install cancelled: the legal notice was not accepted." }
}

# ---- Python 3.10+ ----
if (-not $PythonExe) {
  $cands = @((Get-Command py -ErrorAction SilentlyContinue | ForEach-Object { & $_.Source -3 -c "import sys;print(sys.executable)" 2>$null }),
             (Get-Command python -ErrorAction SilentlyContinue | ForEach-Object Source)) | Where-Object { $_ -and $_ -notmatch 'WindowsApps' }
  $PythonExe = $cands | Select-Object -First 1
}
if (-not $PythonExe) { throw "Python 3.10+ not found. Install it from https://www.python.org/downloads/windows/ (All users) or pass -PythonExe." }
$pv = & $PythonExe -c "import sys;print('%d.%d' % sys.version_info[:2])"
if ([version]$pv -lt [version]"3.10") { throw "Python $pv found; MMIT needs 3.10 or newer." }
Write-Host "MMIT install: dir=$InstallDir task=$TaskName port=$Port bind=$Bind python=$PythonExe ($pv)"

# ---- code (data\ never touched on upgrade) ----
Stop-MmitTask
New-Item -ItemType Directory -Force -Path "$InstallDir\data", "$InstallDir\logs" | Out-Null
foreach ($d in "app", "agent", "ansible", "install", "docs") {
  if (Test-Path "$Src\$d") { if (Test-Path "$InstallDir\$d") { Remove-Item "$InstallDir\$d" -Recurse -Force }; Copy-Item "$Src\$d" "$InstallDir\$d" -Recurse -Force }
}
foreach ($f in "LICENSE", "NOTICE", "THIRD_PARTY_LICENSES", "SECURITY.md", "VERSION", "README.md") { if (Test-Path "$Src\$f") { Copy-Item "$Src\$f" $InstallDir -Force } }
Get-ChildItem $InstallDir -Recurse -Directory -Filter "__pycache__" | Remove-Item -Recurse -Force
(Get-Date).ToUniversalTime().ToString("yyyy-MM-dd") | Set-Content "$InstallDir\data\BUILD_DATE" -Encoding ascii
@("accepted_at=$((Get-Date).ToUniversalTime().ToString('s'))Z", "notice_version=2026-11-09-apache-2.0", "accepted_by=$env:USERNAME", "method=windows-installer") | Set-Content "$InstallDir\data\license_accepted.txt" -Encoding ascii

# ---- virtual environment ----
if (-not (Test-Path "$InstallDir\.venv\Scripts\python.exe")) { & $PythonExe -m venv "$InstallDir\.venv"; if ($LASTEXITCODE) { throw "venv creation failed" } }
& "$InstallDir\.venv\Scripts\python.exe" -m pip install -q --disable-pip-version-check --upgrade pip
& "$InstallDir\.venv\Scripts\python.exe" -m pip install -q --disable-pip-version-check -r "$InstallDir\install\requirements.txt" ldap3
if ($LASTEXITCODE) { throw "pip install failed" }

# ---- launcher ----
$run = @"
@echo off
rem Matt's Master IT Tool (MMIT) launcher - started by the '$TaskName' scheduled task as NT AUTHORITY\LocalService
cd /d "$InstallDir"
set ITOPS_DB=$InstallDir\data\itops.db
set PYTHONUNBUFFERED=1
"$InstallDir\.venv\Scripts\python.exe" -m uvicorn app.main:app --host $Bind --port $Port --no-server-header --proxy-headers --forwarded-allow-ips=127.0.0.1 >> "$InstallDir\logs\mmit.log" 2>&1
"@
Set-Content "$InstallDir\run-mmit.cmd" $run -Encoding ascii

# ---- permissions: LocalService reads code, writes only data\ and logs\ ----
icacls $InstallDir /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-19:(OI)(CI)RX" | Out-Null
icacls "$InstallDir\data" /grant:r "*S-1-5-19:(OI)(CI)M" | Out-Null
icacls "$InstallDir\logs" /grant:r "*S-1-5-19:(OI)(CI)M" | Out-Null

# ---- scheduled task (at startup, restart on failure) ----
$act = New-ScheduledTaskAction -Execute "cmd.exe" -Argument "/c ""$InstallDir\run-mmit.cmd""" -WorkingDirectory $InstallDir
$trg = New-ScheduledTaskTrigger -AtStartup
$pri = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\LOCALSERVICE" -LogonType ServiceAccount -RunLevel Limited
$set = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $TaskName -Action $act -Trigger $trg -Principal $pri -Settings $set -Description "Matt's Master IT Tool (MMIT) web app on port $Port" -Force | Out-Null
if ($OpenFirewall) { New-NetFirewallRule -DisplayName $RuleName -Direction Inbound -Protocol TCP -LocalPort $Port -Action Allow | Out-Null }
Start-ScheduledTask -TaskName $TaskName

$code = 0
for ($i = 0; $i -lt 60; $i++) {
  try { $code = (Invoke-WebRequest -UseBasicParsing "http://127.0.0.1:$Port/login" -TimeoutSec 5).StatusCode } catch { $code = 0 }
  if ($code -eq 200) { break }; Start-Sleep 2
}
Write-Host "Health: http://127.0.0.1:$Port/login -> HTTP $code; task $TaskName $((Get-ScheduledTask -TaskName $TaskName).State)"
Write-Host "Matt's Master IT Tool is running at http://$($Bind):$Port/  Open it and complete /setup/first-admin to create the platform admin."
if ($code -ne 200) { Write-Host "Not healthy yet: see $InstallDir\logs\mmit.log"; exit 1 }
