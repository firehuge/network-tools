# Matt's Master IT Tool (MMIT) Windows agent installer - run in an elevated PowerShell. Idempotent: re-run to upgrade.
# $env:MMIT_SERVER / $env:MMIT_TOKEN / $env:MMIT_INSECURE=1 / $env:MMIT_CA_SHA256 are set by the one-liner from the Add Agent wizard.
# Offline bundle: run this script next to mmit-agent.ps1 (and ca.pem); nothing is downloaded.
# Why a scheduled task and not a Windows service: a service needs a compiled binary (or a third-party wrapper such as NSSM/WinSW);
# MMIT ships zero binaries on Windows. The SYSTEM task runs the agent every minute and survives reboots; the trade-off is no
# Services.msc entry and up to 1 minute between runs (the installer starts the first run immediately).
$ErrorActionPreference = "Stop"; $S = $env:MMIT_SERVER; $D = "$env:ProgramData\MMITAgent"; $ins = ($env:MMIT_INSECURE -eq "1")
if (-not $S) { throw "Set `$env:MMIT_SERVER" }
# -Insecure (self-signed lab cert): a compiled policy, because a scriptblock callback fails with 'no Runspace' under remoting/RMM/scheduled runs
if ($ins) { Add-Type 'using System.Net; using System.Security.Cryptography.X509Certificates; public class MmitTrustAll : ICertificatePolicy { public bool CheckValidationResult(ServicePoint s, X509Certificate c, WebRequest r, int p) { return true; } }' -ErrorAction SilentlyContinue; [System.Net.ServicePointManager]::CertificatePolicy = New-Object MmitTrustAll }
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13 } catch { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 }
# Pinned TLS (0.37): trust only the MMIT certificate whose SHA-256 was in the install command. Compiled C# delegate (a scriptblock
# callback fails with 'no Runspace' under scheduled/remoting runs). Accepts the pinned self-signed leaf, or a chain that ends in the
# pinned CA; expiry is still checked; host name is not (the pin proves the server, and agents often use an IP).
function Use-MmitPin([string]$CaFile) {
  if (-not ("MmitPin" -as [type])) { Add-Type -TypeDefinition @"
using System; using System.Net; using System.Net.Security; using System.Security.Cryptography; using System.Security.Cryptography.X509Certificates;
public static class MmitPin {
  public static X509Certificate2 Anchor; public static string Pin;
  static string H(byte[] b) { using (var s = SHA256.Create()) { return BitConverter.ToString(s.ComputeHash(b)).Replace("-", ""); } }
  public static void Install(string pemPath) {
    string t = System.IO.File.ReadAllText(pemPath); int a = t.IndexOf("-----BEGIN CERTIFICATE-----"), z = t.IndexOf("-----END CERTIFICATE-----");
    if (a < 0 || z < 0) throw new Exception("ca.pem has no certificate");
    string b64 = t.Substring(a + 27, z - a - 27).Replace("\r", "").Replace("\n", "").Trim();
    Anchor = new X509Certificate2(Convert.FromBase64String(b64)); Pin = H(Anchor.RawData);
    ServicePointManager.ServerCertificateValidationCallback = new RemoteCertificateValidationCallback(Check); }
  public static bool Check(object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) {
    if (c == null) return false; var leaf = new X509Certificate2(c);
    if (DateTime.Now > leaf.NotAfter || DateTime.Now < leaf.NotBefore) return false;
    if (H(leaf.RawData) == Pin) return true;
    var x = new X509Chain(); x.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck; x.ChainPolicy.ExtraStore.Add(Anchor);
    x.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
    if (!x.Build(leaf)) return false;
    var root = x.ChainElements[x.ChainElements.Count - 1].Certificate; return H(root.RawData) == Pin; }
}
"@ }
  [MmitPin]::Install($CaFile)
}
function Get-PemSha256([string]$Path) {
  $t = Get-Content $Path -Raw; $m = [regex]::Match($t, '-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----')
  if (-not $m.Success) { return "" }
  $der = [Convert]::FromBase64String(($m.Groups[1].Value -replace '\s', ''))
  return ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($der)) -replace '-', '').ToLower()
}
New-Item -ItemType Directory -Force $D | Out-Null
$B = if ($PSScriptRoot -and (Test-Path (Join-Path $PSScriptRoot "mmit-agent.ps1"))) { $PSScriptRoot } else { "" }
$pin = ("$env:MMIT_CA_SHA256" -replace '[\s:]', '').ToLower(); $caArg = ""
function Fail($m) { Write-Host "MMIT agent NOT installed: $m" -ForegroundColor Red; Write-Host "Nothing was scheduled. Fix the cause and re-run the command from MMIT > Monitoring > Add Agent."; exit 1 }
if ($pin) {
  if ($pin -notmatch '^[0-9a-f]{64}$') { Fail "MMIT_CA_SHA256 must be 64 hex characters" }
  $tmp = Join-Path $env:TEMP "mmit-ca.pem"
  try {
    if ($env:MMIT_CA_FILE) { Copy-Item $env:MMIT_CA_FILE $tmp -Force } elseif ($B -and (Test-Path "$B\ca.pem")) { Copy-Item "$B\ca.pem" $tmp -Force }
    else {
      # The CA is not trusted yet, so fetch it unverified and then check its SHA-256 pin below. Compiled policy (not a scriptblock) so it works under WinRM/RMM.
      Add-Type 'using System.Net; using System.Security.Cryptography.X509Certificates; public class MmitTrustAll : ICertificatePolicy { public bool CheckValidationResult(ServicePoint s, X509Certificate c, WebRequest r, int p) { return true; } }' -ErrorAction SilentlyContinue
      $oldPol = [System.Net.ServicePointManager]::CertificatePolicy; [System.Net.ServicePointManager]::CertificatePolicy = New-Object MmitTrustAll
      try { Invoke-WebRequest -UseBasicParsing "$S/agent/download/ca.pem" -OutFile $tmp } finally { [System.Net.ServicePointManager]::CertificatePolicy = $oldPol }
    }
  } catch { Fail "could not get $S/agent/download/ca.pem ($($_.Exception.Message))" }
  $got = Get-PemSha256 $tmp
  if ($got -ne $pin) { Remove-Item $tmp -Force -ErrorAction SilentlyContinue; Fail "certificate SHA-256 $got does not match MMIT_CA_SHA256 $pin (possible interception, or MMIT's certificate changed)" }
  Copy-Item $tmp "$D\ca.pem" -Force; Remove-Item $tmp -Force
  icacls $D /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null
  Use-MmitPin "$D\ca.pem"; $caArg = "-CaFile `"$D\ca.pem`""; $ins = $false
}
# migrate legacy ITOps agent
if (Get-ScheduledTask -TaskName "ITOps One Agent" -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName "ITOps One Agent" -Confirm:$false }
if ((Test-Path "$env:ProgramData\ITOpsAgent\agent.key") -and -not (Test-Path "$D\agent.key")) { Copy-Item "$env:ProgramData\ITOpsAgent\agent.key" "$D\agent.key" }
try { if ($B) { Copy-Item "$B\mmit-agent.ps1" "$D\mmit-agent.ps1" -Force } else { Invoke-WebRequest -UseBasicParsing "$S/agent/download/windows-agent" -OutFile "$D\mmit-agent.ps1" } }
catch { Fail "could not download the agent from $S ($($_.Exception.Message)). Check the Server URL, DNS, outbound 443 and the TLS option." }
$flag = if ($caArg) { $caArg } elseif ($ins) { "-Insecure" } else { "" }
# Opt-in (off by default): $env:MMIT_ENABLE_PATCHING=1 lets MMIT run admin-approved Windows Update installs through this agent.
if ($env:MMIT_ENABLE_PATCHING -eq "1") { Set-Content -Path "$D\patching-enabled" -Value "1" }
if ((Test-Path "$D\agent.key") -and -not (Get-Item "$D\agent.key").Length) { Remove-Item "$D\agent.key" -Force }   # an empty key from a failed enrollment is not an enrollment
if (-not (Test-Path "$D\agent.key")) {
  if (-not $env:MMIT_TOKEN) { Fail "set `$env:MMIT_TOKEN (enrollment token from Add Agent)" }
  $eargs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "$D\mmit-agent.ps1", "-Server", $S, "-Enroll", $env:MMIT_TOKEN)
  if ($caArg) { $eargs += @("-CaFile", "$D\ca.pem") } elseif ($ins) { $eargs += "-Insecure" }
  # Windows PowerShell 5.1 turns a native command's stderr into a terminating error under "Stop" (the diagnostics below would never run), so relax it for this one call.
  $eap = $ErrorActionPreference; $ErrorActionPreference = "Continue"
  $out = & powershell @eargs 2>&1; $ErrorActionPreference = $eap
  $out | ForEach-Object { Write-Host $_ }
  if (-not (Test-Path "$D\agent.key")) {
    $why = ($out | Out-String)
    if ($why -match '401') { Fail "MMIT rejected the enrollment token (used, expired, revoked or mistyped). Generate a new command." }
    elseif ($why -match '403|platform mismatch') { Fail "MMIT refused the enrollment (platform mismatch or appliance). See the message above." }
    elseif ($why -match '429') { Fail "too many failed enrollments from this host; wait 10 minutes." }
    elseif ($why -match 'trust|SSL|TLS|certificate') { Fail "TLS: the server certificate was not trusted. Self-signed? Use 'Trust MMIT''s certificate' in Add Agent." }
    else { Fail "enrollment failed (see the message above). Check the Server URL, DNS and outbound 443." }
  }
}
$a = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$D\mmit-agent.ps1`" -Server $S $flag"
$t = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName "MMIT Agent" -Action $a -Trigger $t -User "SYSTEM" -RunLevel Highest -Force | Out-Null
if (-not (Get-ScheduledTask -TaskName "MMIT Agent" -ErrorAction SilentlyContinue)) { Fail "the scheduled task 'MMIT Agent' was not created" }
Start-ScheduledTask -TaskName "MMIT Agent" -ErrorAction SilentlyContinue   # first check-in now, not in a minute
Write-Output "MMIT agent installed: scheduled task 'MMIT Agent' (SYSTEM, every 1 min$(if ($caArg) { ', pinned TLS' }))."
