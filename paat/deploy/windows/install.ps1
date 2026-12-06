<#
.SYNOPSIS
  PAAT (Policy Automation and Analysis Tool) installer for Windows Server 2019+ / Windows 10+.
.DESCRIPTION
  Run it from the tree the PAAT MSI lays down (C:\Program Files\PAAT Setup) or from a source checkout.
  Copies the code to -Prefix (default C:\Program Files\PAAT\app) with a Python venv, keeps config and data in -Data
  (default C:\ProgramData\PAAT; ACL: SYSTEM, Administrators full, LOCAL SERVICE modify), writes <Data>\etc\paat.env,
  a session key, the first admin user, a self-signed HTTPS certificate, and a scheduled task "PAAT" that runs the
  web GUI (uvicorn) as NT AUTHORITY\LOCAL SERVICE at startup. Re-running it upgrades the code and keeps data.
  Needs Python 3.10+ installed for all users (python.org installer). Python packages come from PyPI, or from the
  bundled wheels\ folder of an offline MSI (-Wheelhouse). PAAT checks for updates only when an admin clicks Check for updates (docs/user-manual/updating.md).
.EXAMPLE
  .\deploy\windows\install.ps1                                  # system install (elevated), https://<host>:8443
  .\deploy\windows\install.ps1 -AdminPasswordFile C:\secure\pw.txt   # first admin password from a file
  .\deploy\windows\install.ps1 -Uninstall [-Purge]              # remove task, firewall rule, code [and data]
#>
[CmdletBinding()]
param([string]$Prefix = "$env:ProgramFiles\PAAT", [string]$Data = "$env:ProgramData\PAAT", [int]$Port = 8443,
      [string]$Bind = "0.0.0.0", [string]$Python = "", [string]$Admin = "admin", [string]$AdminPasswordFile = "",
      [string]$Wheelhouse = "", [switch]$NoTls, [switch]$NoService, [switch]$NoFirewall, [switch]$Uninstall, [switch]$Purge)
$ErrorActionPreference = 'Stop'
$Src = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Task = 'PAAT'
$FwRule = 'PAAT web GUI'
$RegKey = 'HKLM:\SOFTWARE\PAAT'   # a service install records -Prefix/-Data here for -Uninstall (and msiexec /x)
function Say($m) { Write-Host "paat-install: $m" }
# Native commands: Windows PowerShell turns their stderr (pip/setuptools warnings) into errors when output is redirected or
# remoted, which would stop the script under 'Stop'. Run them with 'Continue' and judge them by the exit code only.
function Invoke-Native([string]$What, [scriptblock]$Block, [switch]$AllowFail) {
  $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
  $errs = New-Object System.Collections.Generic.List[string]; $global:LASTEXITCODE = 0
  try {
    $out = @(& $Block 2>&1 | ForEach-Object { if ($_ -is [System.Management.Automation.ErrorRecord]) { $errs.Add("$_") } else { "$_" } })
    $code = $LASTEXITCODE
  } catch { $errs.Add("$_"); $out = @(); $code = 1 } finally { $ErrorActionPreference = $old }
  if ($code -ne 0 -and -not $AllowFail) { @($out) + @($errs) | Select-Object -Last 30 | ForEach-Object { Write-Host "  $_" }; throw "$What failed (exit $code)" }
  if ($code -ne 0) { return $null }
  return $out   # stdout only; stderr (warnings) is dropped when the command succeeded
}

function Stop-PaatProcesses {
  # Only processes started from this install (venv python, uvicorn child, launcher); other tools are left alone.
  $needle = $Prefix.TrimEnd('\') + '\'
  Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
    ($_.CommandLine -and $_.CommandLine.IndexOf($needle, [StringComparison]::OrdinalIgnoreCase) -ge 0) -or
    ($_.ExecutablePath -and $_.ExecutablePath.StartsWith($needle, [StringComparison]::OrdinalIgnoreCase))
  } | Where-Object { $_.ProcessId -ne $PID } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($Uninstall) {
  if (-not $isAdmin) { throw 'run elevated' }
  $reg = Get-ItemProperty $RegKey -ErrorAction SilentlyContinue
  if ($reg) {
    if (-not $PSBoundParameters.ContainsKey('Prefix') -and $reg.Prefix) { $Prefix = $reg.Prefix }
    if (-not $PSBoundParameters.ContainsKey('Data') -and $reg.Data) { $Data = $reg.Data }
  }
  foreach ($p in @($Prefix, $Data)) {   # never recurse-delete a drive root or a system folder
    $full = [IO.Path]::GetFullPath($p).TrimEnd('\')
    if ($full.Length -le 3 -or $full -in @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, $env:SystemDrive, $env:USERPROFILE)) { throw "refusing to remove $full" }
  }
  if (Get-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue; Unregister-ScheduledTask -TaskName $Task -Confirm:$false }
  Stop-PaatProcesses; Start-Sleep -Seconds 2
  Get-NetFirewallRule -DisplayName $FwRule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  Remove-Item -Recurse -Force $Prefix -ErrorAction SilentlyContinue
  if (Test-Path $Prefix) { Say "WARNING: could not remove all of $Prefix (files in use?)" }
  if ($reg) { Remove-Item $RegKey -Recurse -Force -ErrorAction SilentlyContinue }
  if ($Purge) { Remove-Item -Recurse -Force $Data -ErrorAction SilentlyContinue; Say "removed task, firewall rule, code and data" }
  else { Say "removed task, firewall rule and code; kept $Data (use -Purge to delete it)" }
  Say "if you ran this by hand, also remove the package: Settings > Apps > PAAT (msiexec /x runs this step itself)"
  return
}
if (-not $NoService -and -not $isAdmin) { throw 'run elevated (or use -NoService with your own -Prefix/-Data for a test)' }

# Python 3.10+ (the service runs as LOCAL SERVICE, so it must be an all-users install)
$cands = @(); if ($Python) { $cands += ,@($Python) }   # a full path may contain spaces
foreach ($pv in '-3.13', '-3.12', '-3.11', '-3.10') { $cands += ,@('py', $pv) }
$cands += ,@('python')
$py = $null
foreach ($c in $cands) {
  $exe = $c[0]; $pa = @($c | Select-Object -Skip 1)
  $v = Invoke-Native 'python probe' { & $exe @pa -c 'import sys;print(sys.version_info>=(3,10));print(sys.executable)' } -AllowFail
  if ($v -and $v[0] -eq 'True') { $py = $v[1]; break }
}
if (-not $py) { throw 'Python 3.10+ not found. Install it from python.org (for all users) and re-run, or pass -Python <path to python.exe>.' }
Say "python: $py"
if (-not $NoService -and $py -like "$env:SystemDrive\Users\*") { Say "WARNING: $py is a per-user install; LOCAL SERVICE may not be able to run it. Install Python for all users." }

$App = Join-Path $Prefix 'app'; $Venv = Join-Path $Prefix 'venv'; $Etc = Join-Path $Data 'etc'
New-Item -ItemType Directory -Force -Path $Prefix, $Data, $Etc, "$Etc\customers", "$Data\data", "$Data\backups", "$Data\tls", "$Data\logs" | Out-Null
if (-not $NoService) {
  icacls $Data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-19:(OI)(CI)M' | Out-Null
}
if (-not $NoService -and (Get-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue)) {
  Stop-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue; Stop-PaatProcesses; Start-Sleep -Seconds 2 }

# code: a fresh copy each run (upgrade), without the bundled wheels
if ((Resolve-Path $Src).Path.TrimEnd('\') -ne $App.TrimEnd('\')) {
  if (Test-Path $App) { Remove-Item -Recurse -Force $App }
  New-Item -ItemType Directory -Force -Path $App | Out-Null
  Get-ChildItem -Force $Src | Where-Object { $_.Name -notin @('wheels', '.git', 'venv', '.venv') } | Copy-Item -Destination $App -Recurse -Force
}
if (-not $Wheelhouse -and (Test-Path (Join-Path $Src 'wheels'))) { $Wheelhouse = Join-Path $Src 'wheels' }
if ((Test-Path "$Venv\Scripts\python.exe") -and -not (Invoke-Native 'venv check' { & "$Venv\Scripts\python.exe" -c 'print(1)' } -AllowFail)) { Remove-Item -Recurse -Force $Venv }
if (-not (Test-Path "$Venv\Scripts\python.exe")) { Invoke-Native 'venv creation' { & $py -m venv $Venv } | Out-Null; Say "created venv $Venv" }
$pipArgs = @('-m', 'pip', 'install', '-q', '--disable-pip-version-check')
if ($Wheelhouse) { $pipArgs += @('--no-index', '--find-links', $Wheelhouse); Say "offline install from $Wheelhouse" }
Say 'installing Python packages (this can take a minute)'
Invoke-Native 'pip upgrade' { & "$Venv\Scripts\python.exe" @pipArgs --upgrade pip 'setuptools>=68' wheel } | Out-Null
Invoke-Native 'pip install' { & "$Venv\Scripts\python.exe" @pipArgs -e "$App[web,offsite]" } | Out-Null
$ver = (Invoke-Native 'version check' { & "$Venv\Scripts\python.exe" -c 'import panlab;print(panlab.__version__, panlab.__build_date__)' }) | Select-Object -Last 1
Say "PAAT $ver installed in $App"

# settings (kept on upgrade)
$envf = Join-Path $Etc 'paat.env'
if (-not (Test-Path $envf)) {
  @("# PAAT settings (read by $Prefix\paat.ps1). PAAT_* and PANLAB_* names both work.",
    "PAAT_ETC_DIR=$Etc", "PAAT_DATA_DIR=$Data\data", "PAAT_BACKUPS_DIR=$Data\backups", "PAAT_CUSTOMERS_DIR=$Etc\customers",
    "PAAT_USERS_FILE=$Etc\users.yaml", "PAAT_SESSION_KEY_FILE=$Etc\session.key",
    "PAAT_BIND=$Bind", "PAAT_PORT=$Port",
    "# Live OS upgrades stay off until an admin sets this to 1:", "# PAAT_UPGRADE_EXECUTE=1") | Set-Content -Encoding ascii $envf
  if (-not $NoTls) { Add-Content -Encoding ascii $envf @("PAAT_TLS_CERT=$Data\tls\fullchain.pem", "PAAT_TLS_KEY=$Data\tls\key.pem") }
  Say "wrote $envf"
}
$node = Get-Command node.exe -ErrorAction SilentlyContinue
if ($node -and -not (Select-String -Path $envf -Pattern '^PAAT_NODE=' -Quiet)) { Add-Content -Encoding ascii $envf "PAAT_NODE=$($node.Source)" }
if (-not $node) { Say 'note: Node.js 18+ not found; flow tracing shows an error until it is installed (set PAAT_NODE in paat.env)' }
$keyf = Join-Path $Etc 'session.key'
if (-not (Test-Path $keyf) -or (Get-Item $keyf).Length -lt 32) {
  $b = New-Object byte[] 48; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
  [IO.File]::WriteAllText($keyf, [Convert]::ToBase64String($b)); Say 'created session key'
}
if ((Test-Path "$App\customers\example-pano\profile.yaml") -and -not (Get-ChildItem "$Etc\customers" -ErrorAction SilentlyContinue)) {
  # synthetic example so a new install can be tried right away (delete it when you add a real customer)
  New-Item -ItemType Directory -Force -Path "$Etc\customers\example-pano" | Out-Null
  $fix = ($App + '\tests\fixtures\').Replace('\', '/')
  (Get-Content "$App\customers\example-pano\profile.yaml") | ForEach-Object {
    $_.Replace('offline_config: ../../tests/fixtures/', "offline_config: $fix").Replace('env_file: ~/panlab/', ("env_file: " + ($Etc + '\').Replace('\', '/'))) } |
    Set-Content -Encoding ascii "$Etc\customers\example-pano\profile.yaml"
  Say 'added the synthetic example customer (example-pano)'
}

# launcher: loads paat.env, then runs the CLI or the web server
$launcher = @"
# PAAT launcher (written by install.ps1). paat.cmd web = web GUI; anything else = the paat CLI.
param([Parameter(ValueFromRemainingArguments=`$true)]`$Rest)
Get-Content '$envf' | Where-Object { `$_ -match '^[A-Z_][A-Z0-9_]*=' } | ForEach-Object { `$k,`$v = `$_.Split('=',2); [Environment]::SetEnvironmentVariable(`$k,`$v,'Process') }
Set-Location '$App'
`$py = '$Venv\Scripts\python.exe'
if (`$Rest.Count -gt 0 -and `$Rest[0] -eq 'web') {
  `$a = @('-m','uvicorn','panlab.web.app:app','--host',`$env:PAAT_BIND,'--port',`$env:PAAT_PORT,'--timeout-keep-alive','5')
  if (`$env:PAAT_TLS_CERT -and (Test-Path `$env:PAAT_TLS_CERT)) { `$a += @('--ssl-certfile',`$env:PAAT_TLS_CERT,'--ssl-keyfile',`$env:PAAT_TLS_KEY) }
  `$p = Start-Process -FilePath `$py -ArgumentList `$a -NoNewWindow -Wait -PassThru -RedirectStandardOutput '$Data\logs\paat-web.out.log' -RedirectStandardError '$Data\logs\paat-web.log'
  exit `$p.ExitCode
}
& `$py -m panlab @Rest
exit `$LASTEXITCODE
"@
Set-Content -Encoding ascii "$Prefix\paat.ps1" $launcher
"@powershell -NoProfile -ExecutionPolicy Bypass -File `"%~dp0paat.ps1`" %*" | Set-Content -Encoding ascii "$Prefix\paat.cmd"
Copy-Item -Force (Join-Path $Src 'BUILD_INFO') $Prefix -ErrorAction SilentlyContinue

# first admin (only when no users exist yet); the password is never printed or put on a command line
Get-Content $envf | Where-Object { $_ -match '^[A-Z_][A-Z0-9_]*=' } | ForEach-Object { $k, $v = $_.Split('=', 2); [Environment]::SetEnvironmentVariable($k, $v, 'Process') }
$vpy = "$Venv\Scripts\python.exe"
$have = (Invoke-Native 'user count' { & $vpy -c 'from panlab.web import auth; print(len(auth.load_users()))' } -AllowFail) | Select-Object -Last 1
if (-not $have) { $have = '0' }
if ($have.Trim() -eq '0') {
  if ($AdminPasswordFile) {
    Invoke-Native 'creating the first admin (password must be at least 12 characters)' { Get-Content $AdminPasswordFile -TotalCount 1 | & $vpy -m panlab users add $Admin --role admin --password-stdin } | Out-Null
    Say "admin user '$Admin' created with the password from $AdminPasswordFile"
  } else {
    $pwf = Join-Path $Etc 'INITIAL_ADMIN_PASSWORD'
    if (Test-Path $pwf) { Remove-Item -Force $pwf }
    Invoke-Native 'creating the first admin' { & $vpy -m panlab users add $Admin --role admin --password-file $pwf } | Out-Null
    if (-not $NoService) { icacls $pwf /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null }
    Say "admin user '$Admin' created; password in $pwf (Administrators only; change it after first login)"
  }
}

if (-not $NoTls -and -not (Test-Path "$Data\tls\key.pem")) {
  $gen = @'
import datetime, os, socket, sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
d = sys.argv[1]; k = ec.generate_private_key(ec.SECP384R1()); h = socket.getfqdn()
n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, h), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PAAT self-signed")])
now = datetime.datetime.now(datetime.timezone.utc)
c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(x509.random_serial_number())
     .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=397))
     .add_extension(x509.SubjectAlternativeName([x509.DNSName(h), x509.DNSName("localhost")]), False).sign(k, hashes.SHA384()))
open(os.path.join(d, "key.pem"), "wb").write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
open(os.path.join(d, "fullchain.pem"), "wb").write(c.public_bytes(serialization.Encoding.PEM))
'@
  $gf = Join-Path $Prefix 'gen-tls.py'; Set-Content -Encoding ascii $gf $gen
  try { Invoke-Native 'self-signed certificate generation' { & "$Venv\Scripts\python.exe" $gf "$Data\tls" } | Out-Null } finally { Remove-Item $gf -ErrorAction SilentlyContinue }
  Say "generated a self-signed web certificate in $Data\tls (replace fullchain.pem/key.pem with your own any time)"
}

if (-not $NoService) {
  $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$Prefix\paat.ps1`" web" -WorkingDirectory $App
  $trg = New-ScheduledTaskTrigger -AtStartup
  $set = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable
  $pri = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\LOCAL SERVICE' -LogonType ServiceAccount -RunLevel Limited
  New-Item -Path $RegKey -Force | Out-Null
  Set-ItemProperty -Path $RegKey -Name Prefix -Value $Prefix; Set-ItemProperty -Path $RegKey -Name Data -Value $Data
  Set-ItemProperty -Path $RegKey -Name Port -Value $Port; Set-ItemProperty -Path $RegKey -Name Version -Value "$ver"
  Register-ScheduledTask -TaskName $Task -Action $act -Trigger $trg -Settings $set -Principal $pri -Force | Out-Null
  Start-ScheduledTask -TaskName $Task
  if (-not $NoFirewall -and -not (Get-NetFirewallRule -DisplayName $FwRule -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName $FwRule -Direction Inbound -Protocol TCP -LocalPort $Port -Action Allow -Profile Domain,Private | Out-Null }
  $scheme = if ($NoTls) { 'http' } else { 'https' }
  $ok = $false
  for ($i = 0; $i -lt 30 -and -not $ok; $i++) {
    Start-Sleep -Seconds 2
    $r = Invoke-Native 'health check' { & "$Venv\Scripts\python.exe" -c "import ssl,urllib.request;print(urllib.request.urlopen('${scheme}://127.0.0.1:$Port/healthz',context=ssl._create_unverified_context(),timeout=3).read().decode())" } -AllowFail
    $ok = ($r -and ($r | Select-Object -Last 1) -eq 'ok')
  }
  if ($ok) { Say "scheduled task '$Task' running; open ${scheme}://$([Net.Dns]::GetHostEntry('').HostName):$Port" }
  else { Say "WARNING: the web GUI did not answer on port $Port yet; see $Data\logs\paat-web.log" }
}
Say "done. CLI: `"$Prefix\paat.cmd`" --help   Uninstall: Settings > Apps > PAAT, or msiexec /x <msi> /qn [PURGE=1 also deletes data]"
