<#
.SYNOPSIS
  Auto-Certificate-Renewal installer for Windows Server 2019+ / Windows 10+.
.DESCRIPTION
  Installs the code to -Prefix (default C:\Program Files\ACR), a Python venv, data to -Data (default C:\ProgramData\ACR,
  ACL: SYSTEM, Administrators and LOCAL SERVICE only), settings to <Data>\acr.env, and a scheduled task "Auto-Certificate-Renewal"
  that runs the web UI/API/scheduler as NT AUTHORITY\LOCAL SERVICE (low privilege) at startup. Re-running it upgrades and keeps data.
  Needs Python 3.11+ already installed (python.org installer, "for all users"). pip installs the pinned requirements from
  PyPI (or your index); nothing else is downloaded. git is not needed (the build stamp comes from BUILD_INFO).
.EXAMPLE
  .\deploy\windows\install.ps1                       # system install (elevated)
  .\deploy\windows\install.ps1 -Prefix $env:TEMP\acr-it -Data $env:TEMP\acr-it\data -NoService -Port 18443   # throwaway test
  .\deploy\windows\install.ps1 -Uninstall [-Purge]      # task, process, firewall rule, code; -Purge also data. msiexec /x runs this.
#>
[CmdletBinding()]
param([string]$Prefix = "$env:ProgramFiles\ACR", [string]$Data = "$env:ProgramData\ACR", [int]$Port = 8443, [string]$Bind = "0.0.0.0",
      [string]$Python = "", [switch]$NoService, [switch]$Uninstall, [switch]$Purge)
$ErrorActionPreference = 'Stop'
$Src = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Task = 'Auto-Certificate-Renewal'
$RegKey = 'HKLM:\SOFTWARE\Auto-Certificate-Renewal'   # where a service install records -Prefix/-Data for -Uninstall (and the MSI)
function Say($m) { Write-Host "acr-install: $m" }

if ($Uninstall) {
  $reg = Get-ItemProperty $RegKey -ErrorAction SilentlyContinue
  if ($reg) {
    if (-not $PSBoundParameters.ContainsKey('Prefix') -and $reg.Prefix) { $Prefix = $reg.Prefix }
    if (-not $PSBoundParameters.ContainsKey('Data') -and $reg.Data) { $Data = $reg.Data }
  }
  foreach ($p in @($Prefix, $Data)) {   # never recurse-delete a drive root or a system folder
    $full = [IO.Path]::GetFullPath($p).TrimEnd('\')
    if ($full.Length -le 3 -or $full -in @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, $env:SystemDrive)) { throw "refusing to remove $full" }
  }
  if (Get-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue) { Stop-ScheduledTask $Task -ErrorAction SilentlyContinue; Unregister-ScheduledTask $Task -Confirm:$false }
  # the web server runs as a child python.exe of the task; make sure nothing still holds files under $Prefix
  Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue |
    Where-Object { ($_.ExecutablePath -and $_.ExecutablePath.StartsWith("$Prefix\", [StringComparison]::OrdinalIgnoreCase)) -or ($_.CommandLine -and $_.CommandLine -match '-m app\.main') } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
  Start-Sleep -Seconds 2
  Get-NetFirewallRule -DisplayName 'ACR HTTPS' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
  Remove-Item -Recurse -Force $Prefix -ErrorAction SilentlyContinue
  if ($reg -and $reg.Prefix -eq $Prefix) { Remove-Item $RegKey -Recurse -Force -ErrorAction SilentlyContinue }
  if ($Purge) { Remove-Item -Recurse -Force $Data -ErrorAction SilentlyContinue; Say 'removed code and data' } else { Say "removed code; kept $Data (use -Purge)" }
  return
}
if (-not $NoService) {
  $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  if (-not $admin) { throw 'run elevated (or use -NoService with your own -Prefix/-Data for a test)' }
}
# Python 3.11+
$cands = @()
if ($Python) { $cands += $Python }
$cands += @('py -3.13', 'py -3.12', 'py -3.11', 'python')
$py = $null
foreach ($c in $cands) {
  # -Python may be a path with spaces (C:\Program Files\Python312\python.exe): only split launcher forms like 'py -3.12'
  if (Test-Path -LiteralPath $c -PathType Leaf) { $exe = $c; $arg = @() } else { $exe, $rest = $c.Split(' ', 2); $arg = @($rest | Where-Object { $_ }) }
  try { $v = & $exe @arg -c 'import sys;print(sys.version_info>=(3,11))' 2>$null; if ($v -eq 'True') { $py = (& $exe @arg -c 'import sys;print(sys.executable)'); break } } catch {}
}
if (-not $py) { throw 'Python 3.11+ not found. Install it from python.org (for all users) and re-run, or pass -Python <path>.' }
Say "python: $py"

New-Item -ItemType Directory -Force -Path $Prefix, $Data, "$Data\tls" | Out-Null
if (-not $NoService) {
  # data: SYSTEM + Administrators full control only, no inheritance
  icacls $Data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-19:(OI)(CI)M' | Out-Null
}
if (-not $NoService) {
  # Upgrade: stop the running web server first. Stop-ScheduledTask leaves the python children running, and a still-running
  # old server keeps serving the old code (live find in the update test). Only the server is stopped (`-m app.main`), never
  # `-m app.cli`, so `acr update` can call this script without killing itself.
  if (Get-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue) { Stop-ScheduledTask $Task -ErrorAction SilentlyContinue }
  Get-CimInstance Win32_Process -Filter "Name='python.exe' or Name='powershell.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -and $_.CommandLine -match '-m app\.main|acr\.ps1.{0,6} web' -and $_.ProcessId -ne $PID } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
  Start-Sleep -Seconds 2
}
if (Test-Path "$Prefix\app") { Remove-Item -Recurse -Force "$Prefix\app" }
Copy-Item -Recurse "$Src\app" "$Prefix\app"
Copy-Item "$Src\requirements.txt" "$Prefix\"
if (-not (Test-Path "$Prefix\venv\Scripts\python.exe")) { & $py -m venv "$Prefix\venv" }
& "$Prefix\venv\Scripts\python.exe" -m pip install -q --upgrade pip | Out-Null
& "$Prefix\venv\Scripts\python.exe" -m pip install -q -r "$Prefix\requirements.txt"
if ($LASTEXITCODE -ne 0) { throw 'pip install failed' }
# Build stamp: BUILD_INFO (shipped in the MSI/DEB/RPM/source tarball), else git (source checkout). git is optional:
# a missing git.exe must not abort the install (it did in 0.3.0-beta.7: CommandNotFoundException under -ErrorAction Stop).
$build = $null; $sha = $null
if (Test-Path "$Src\BUILD_INFO") {
  foreach ($l in Get-Content "$Src\BUILD_INFO") { if ($l -match '^ACR_BUILD_DATE=(.+)$') { $build = $Matches[1].Trim() } elseif ($l -match '^ACR_GIT_SHA=(.+)$') { $sha = $Matches[1].Trim() } }
}
if ((-not $build -or -not $sha) -and (Get-Command git -ErrorAction SilentlyContinue)) {
  if (-not $build) { $build = (git -C $Src log -1 --format=%cs 2>$null) }
  if (-not $sha) { $sha = (git -C $Src rev-parse --short HEAD 2>$null) }
}
if (-not $build) { $build = (Get-Date -Format yyyy-MM-dd) }
if (-not $sha) { $sha = 'unknown' }

$envf = "$Data\acr.env"
if (-not (Test-Path $envf)) {
  $lines = Get-Content "$Src\.env.example" | ForEach-Object {
    if ($_ -like 'ACR_PUBLISH=*') { "ACR_BIND=$Bind"; "ACR_PORT=$Port" }
    elseif ($_ -like '# ACR_TLS_CERT=*') { "ACR_TLS_CERT=$Data\tls\fullchain.pem" }
    elseif ($_ -like '# ACR_TLS_KEY=*') { "ACR_TLS_KEY=$Data\tls\key.pem" }
    elseif ($_ -like 'ACR_SECURE_COOKIES=*') { 'ACR_SECURE_COOKIES=true' }
    else { $_ } }
  ($lines + "ACR_DATA_DIR=$Data") | Set-Content -Encoding ascii $envf
  Say "wrote $envf (dry-run only until you change ACR_DRY_RUN_ONLY)"
}
"ACR_BUILD_DATE=$build`nACR_GIT_SHA=$sha" | Set-Content -Encoding ascii "$Data\build.env"
if (-not (Test-Path "$Data\tls\key.pem")) {
  $gen = @'
import datetime, os, socket, sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
d = sys.argv[1]; k = ec.generate_private_key(ec.SECP384R1()); h = socket.getfqdn()
n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, h)]); now = datetime.datetime.now(datetime.timezone.utc)
c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(x509.random_serial_number())
     .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=397))
     .add_extension(x509.SubjectAlternativeName([x509.DNSName(h), x509.DNSName("localhost")]), False).sign(k, hashes.SHA384()))
open(os.path.join(d, "key.pem"), "wb").write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
open(os.path.join(d, "fullchain.pem"), "wb").write(c.public_bytes(serialization.Encoding.PEM))
'@
  $gf = Join-Path $Prefix 'gen-tls.py'; Set-Content -Encoding ascii $gf $gen
  & "$Prefix\venv\Scripts\python.exe" $gf "$Data\tls"; Remove-Item $gf
  Say "generated a self-signed web certificate in $Data\tls"
}
# launcher: loads acr.env + build.env, then runs the CLI or the web server
$launcher = @"
param([Parameter(ValueFromRemainingArguments=`$true)]`$Args2)
foreach (`$f in '$Data\acr.env','$Data\build.env') { Get-Content `$f | Where-Object { `$_ -match '^[A-Z_][A-Z0-9_]*=' } | ForEach-Object { `$k,`$v = `$_.Split('=',2); [Environment]::SetEnvironmentVariable(`$k,`$v,'Process') } }
Set-Location '$Prefix'
if (`$Args2.Count -gt 0 -and `$Args2[0] -eq 'web') { & '$Prefix\venv\Scripts\python.exe' -m app.main } else { & '$Prefix\venv\Scripts\python.exe' -m app.cli @Args2 }
exit `$LASTEXITCODE
"@
Set-Content -Encoding ascii "$Prefix\acr.ps1" $launcher
"@powershell -NoProfile -ExecutionPolicy Bypass -File `"%~dp0acr.ps1`" %*" | Set-Content -Encoding ascii "$Prefix\acr.cmd"

if (-not $NoService) {
  $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$Prefix\acr.ps1`" web" -WorkingDirectory $Prefix
  $trg = New-ScheduledTaskTrigger -AtStartup
  $set = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable
  $pri = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\LOCAL SERVICE' -LogonType ServiceAccount -RunLevel Limited
  New-Item $RegKey -Force | Out-Null
  Set-ItemProperty $RegKey -Name Prefix -Value $Prefix; Set-ItemProperty $RegKey -Name Data -Value $Data
  Register-ScheduledTask -TaskName $Task -Action $act -Trigger $trg -Settings $set -Principal $pri -Force | Out-Null
  Start-ScheduledTask $Task
  if (-not (Get-NetFirewallRule -DisplayName 'ACR HTTPS' -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName 'ACR HTTPS' -Direction Inbound -Protocol TCP -LocalPort $Port -Action Allow -Profile Domain,Private | Out-Null }
  Say "scheduled task '$Task' registered and started; https://$([Net.Dns]::GetHostEntry('').HostName):$Port"
  Say "first login: user admin, password in $Data\initial_admin_password (Administrators only)"
}
Say "installed $sha ($build) to $Prefix; data $Data"
