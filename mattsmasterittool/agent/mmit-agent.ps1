# Matt's Master IT Tool agent for Windows - pure PowerShell 5.1+, no Python. Runs once per invocation (scheduled task every minute).
param([string]$Server, [string]$KeyFile = "$env:ProgramData\MMITAgent\agent.key", [string]$Enroll = "", [switch]$Insecure, [string]$CaFile = "")
$Version = "2.5.0"
$Caps = @("agent_update", "telemetry", "service_restart", "script_runner")   # 2.4.0: click-only self-update; 2.5.0: telemetry suite + approval-gated service restart
# -Insecure (self-signed lab cert): a compiled policy, because a scriptblock callback fails with 'no Runspace' under remoting/RMM/scheduled runs
if ($Insecure) { Add-Type 'using System.Net; using System.Security.Cryptography.X509Certificates; public class MmitTrustAll : ICertificatePolicy { public bool CheckValidationResult(ServicePoint s, X509Certificate c, WebRequest r, int p) { return true; } }' -ErrorAction SilentlyContinue; [System.Net.ServicePointManager]::CertificatePolicy = New-Object MmitTrustAll }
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
if ($CaFile) { Use-MmitPin $CaFile }
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13 } catch { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 }
function Ident {
  $os = Get-CimInstance Win32_OperatingSystem; $bios = Get-CimInstance Win32_BIOS
  $ip = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254*' } | Select-Object -First 1).IPAddress
  @{ hostname = $env:COMPUTERNAME; ip = $ip; os = "$($os.Caption) $($os.Version)"; platform = "windows"; version = $Version; caps = $Caps; serial = $bios.SerialNumber; vendor = (Get-CimInstance Win32_ComputerSystem).Manufacturer }
}
function Post($path, $body, $key) {
  $h = @{}; if ($key) { $h["X-Agent-Token"] = $key }
  Invoke-RestMethod -UseBasicParsing -Method Post -Uri ($Server.TrimEnd('/') + $path) -Headers $h -ContentType "application/json; charset=utf-8" -Body ([Text.Encoding]::UTF8.GetBytes(($body | ConvertTo-Json -Compress -Depth 6)))
}
function SaveKey($k) { New-Item -ItemType Directory -Force (Split-Path $KeyFile) | Out-Null; Set-Content -Path $KeyFile -Value $k -NoNewline
  icacls (Split-Path $KeyFile) /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null }
$key = if (Test-Path $KeyFile) { (Get-Content $KeyFile -Raw).Trim() } else { "" }
if (-not $key) {
  if (-not $Enroll) { throw "No agent key: run with -Enroll <token>" }
  $b = Ident; $b.token = $Enroll; $r = $null
  $eap0 = $ErrorActionPreference
  try { $ErrorActionPreference = "Stop"; $r = Post "/api/agent/enroll" $b $null; $ErrorActionPreference = $eap0 } catch { $ErrorActionPreference = $eap0; $d = if ($_.ErrorDetails -and $_.ErrorDetails.Message) { " " + $_.ErrorDetails.Message } else { "" }; Write-Output "Enrollment failed: $($_.Exception.Message)$d"; exit 1 }
  if (-not $r -or -not $r.agent_key) { Write-Output "Enrollment failed: MMIT returned no agent key"; exit 1 }   # never leave an empty agent.key behind
  $key = $r.agent_key; SaveKey $key; Write-Output "Enrolled as asset $($r.asset_id)"
}
$os = Get-CimInstance Win32_OperatingSystem
$cpu = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
$mem = [math]::Round(100 * (1 - $os.FreePhysicalMemory / $os.TotalVisibleMemorySize), 1)
$c = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"; $disk = [math]::Round(100 * (1 - $c.FreeSpace / $c.Size), 1)
$up = (Get-Date) - $os.LastBootUpTime
# Watched services: defaults + the list MMIT returned last time (operator-added names). Only installed services are reported.
$WatchFile = Join-Path (Split-Path $KeyFile) "watch-services.txt"
$watch = @("CertSvc", "cloudflared", "DNS", "NTDS", "W3SVC", "WinRM")
if (Test-Path $WatchFile) { $watch += @(Get-Content $WatchFile | Where-Object { $_ -match '^[A-Za-z0-9_.$ -]{1,80}$' }) }
$svcs = @(); foreach ($n in ($watch | Sort-Object -Unique)) { $s = Get-Service -Name $n -ErrorAction SilentlyContinue
  if ($s) { $svcs += @{ name = $s.Name; display = $s.DisplayName; status = "$($s.Status)".ToLower(); start_type = "$($s.StartType)" } } }
# Certificates (2.2.0): leaf certs in LocalMachine\My, public metadata only (the cert's public bytes, never the private key).
# Tags certs bound in HTTP.sys (IIS sites, WinRM HTTPS) by endpoint. CA certs and certs expired > 30 days are skipped.
$bind = @{}; $ep = ""
try { foreach ($l in (netsh http show sslcert)) { if ($l -match '^\s*(IP:port|Hostname:port|Central Certificate Store)\s*:\s*(\S+)') { $ep = $Matches[2] }
  elseif ($l -match '^\s*Certificate Hash\s*:\s*([0-9a-fA-F]{40})') { $h = $Matches[1].ToUpper(); $tag = if ($ep -match ':5986$') { "WinRM $ep" } else { "HTTPS $ep" }; $bind[$h] = @($bind[$h]) + $tag } } } catch {}
$certs = @(); $cut = (Get-Date).AddDays(-30)
foreach ($x in (Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue)) {
  if ($x.NotAfter -lt $cut) { continue }
  $bc = $x.Extensions | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension] }
  if ($bc -and $bc.CertificateAuthority) { continue }
  $certs += @{ store = "LocalMachine\My"; thumbprint = $x.Thumbprint; der_b64 = [Convert]::ToBase64String($x.RawData); binding = ((@($bind[$x.Thumbprint]) | Where-Object { $_ }) -join ", "); has_private_key = [bool]$x.HasPrivateKey }
  if ($certs.Count -ge 50) { break } }
# Inventory (2.3.0): OS details, installed programs (registry Uninstall keys, 64- and 32-bit), pending Windows Updates (WUA COM searcher,
# read-only, in a background job with a timeout) and reboot-required flags. Sent at most hourly (state file) or when MMIT asks, so the
# one-minute heartbeat stays small. patch_apply only runs when this host opted in (patching-enabled file from the installer).
$StateDir = Split-Path $KeyFile; $InvStamp = Join-Path $StateDir "inventory.last"; $PatchOptIn = Join-Path $StateDir "patching-enabled"; $NL = [string][char]10
function RebootRequired { (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') }
function Programs {
  $out = @(); $seen = @{}
  foreach ($p in @(@{k='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'; a='x64'}, @{k='HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'; a='x86'})) {
    foreach ($e in (Get-ItemProperty $p.k -ErrorAction SilentlyContinue)) {
      if (-not $e.DisplayName -or $e.SystemComponent -eq 1 -or $e.ParentKeyName) { continue }
      $id = "$($e.DisplayName)|$($e.DisplayVersion)|$($p.a)"; if ($seen[$id]) { continue }; $seen[$id] = 1
      $out += @{ name = "$($e.DisplayName)".Trim(); version = "$($e.DisplayVersion)"; publisher = "$($e.Publisher)"; arch = $p.a } } }
  $out }
function PendingUpdates([int]$TimeoutSec = 240) {
  $j = Start-Job { $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); $r = $s.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    foreach ($u in $r.Updates) { $cats = @($u.Categories | ForEach-Object { $_.Name })
      [pscustomobject]@{ name = $u.Title; kb = (@($u.KBArticleIDs) | ForEach-Object { "KB$_" }) -join ","; severity = "$($u.MsrcSeverity)"
        security = [bool]("$($u.MsrcSeverity)" -or ($cats -contains 'Security Updates') -or ($cats -contains 'Critical Updates')); categories = ($cats -join ", ") } } }
  if (Wait-Job $j -Timeout $TimeoutSec) { $res = @(Receive-Job $j -ErrorAction SilentlyContinue); Remove-Job $j -Force; return ,@($res | ForEach-Object { @{ name = $_.name; kb = $_.kb; severity = $_.severity; security = $_.security; available = $_.kb; current = ""; source = $_.categories } }) }
  Stop-Job $j; Remove-Job $j -Force; return $null }
function Inventory {
  $o = Get-CimInstance Win32_OperatingSystem; $pend = PendingUpdates
  @{ os = @{ family = "windows"; name = "$($o.Caption)"; version = "$($o.Version)"; build = "$($o.BuildNumber)"; kernel = "$($o.Version)"; arch = "$($o.OSArchitecture)" }
     packages = @(Programs); pending = @(if ($pend) { $pend } else { @() }); pending_error = $(if ($null -eq $pend) { "Windows Update search timed out" } else { "" })
     reboot_required = [bool](RebootRequired); patch_apply_enabled = [bool](Test-Path $PatchOptIn); collected = (Get-Date -Format "yyyy-MM-dd HH:mm:ss") } }
# Self-update (2.4.0): only runs because an admin clicked "Update agent" in MMIT (agent_update job). Download with this agent's key,
# refuse on any SHA-256 / version / PowerShell syntax mismatch (the running script is never touched then), keep .bak-<old version>,
# swap in atomically with File.Replace; the next scheduled run (within a minute) starts the new version.
function SelfUpdate($job, [string]$ScriptPath) {
  $want = "$($job.sha256)".ToUpper(); $tv = "$($job.target_version)"; $rel = "$($job.path)"; if (-not $rel) { $rel = "/api/agent/script/windows" }
  if ($want -notmatch '^[0-9A-F]{64}$') { return @{ status = "Refused"; output = "agent_update job has no valid sha256; nothing changed" } }
  if (-not $rel.StartsWith("/api/agent/script/") -or $rel.Contains("..")) { return @{ status = "Refused"; output = "agent_update path must be under /api/agent/script/; nothing changed" } }
  $tmp = "$ScriptPath.new"; $bak = "$ScriptPath.bak-$Version"
  try { Invoke-WebRequest -UseBasicParsing -Uri ($Server.TrimEnd('/') + $rel) -Headers @{ "X-Agent-Token" = $key } -OutFile $tmp -TimeoutSec 60 }
  catch { Remove-Item $tmp -Force -ErrorAction SilentlyContinue; return @{ status = "Failed"; output = "download failed ($($_.Exception.Message)); agent $Version unchanged" } }
  $got = (Get-FileHash -Algorithm SHA256 -Path $tmp).Hash.ToUpper()
  if ($got -ne $want) { Remove-Item $tmp -Force; return @{ status = "Failed"; exit_code = 2; output = "SHA-256 mismatch: expected $want, got $got; update refused, agent $Version unchanged" } }
  $txt = [IO.File]::ReadAllText($tmp)
  if ($tv -and $txt -notmatch ('(?m)^\$Version = "' + [regex]::Escape($tv) + '"')) { Remove-Item $tmp -Force; return @{ status = "Failed"; exit_code = 3; output = "downloaded script is not version $tv; update refused, agent $Version unchanged" } }
  $tok = $null; $perr = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($txt, [ref]$tok, [ref]$perr)
  if ($perr -and $perr.Count -gt 0) { Remove-Item $tmp -Force; return @{ status = "Failed"; exit_code = 4; output = "downloaded script failed the PowerShell syntax check ($($perr[0].Message)); update refused, agent $Version unchanged" } }
  try { [IO.File]::Replace($tmp, $ScriptPath, $bak) }
  catch { Remove-Item $tmp -Force -ErrorAction SilentlyContinue; return @{ status = "Failed"; exit_code = 5; output = "could not replace $ScriptPath ($($_.Exception.Message)); agent $Version unchanged" } }
  return @{ status = "Done"; exit_code = 0; output = "Agent updated $Version -> $tv (SHA-256 $got verified, syntax OK). Backup: $bak. The next scheduled run starts the new version." } }
function RunJob($job) {
  switch ($job.type) {
    "refresh_inventory" { $inv = Inventory; return @{ status = "Done"; inventory = $inv; output = "Inventory refreshed: $(@($inv.packages).Count) programs, $(@($inv.pending).Count) pending updates ($(@($inv.pending | Where-Object { $_.security }).Count) security), reboot required: $($inv.reboot_required)" } }
    "patch_dry_run" { $p = PendingUpdates; if ($null -eq $p) { return @{ status = "Failed"; output = "Windows Update search timed out" } }
      $lines = @("DRY RUN (search only, nothing downloaded or installed): $(@($p).Count) update(s) would be installed, $(@($p | Where-Object { $_.security }).Count) security.")
      foreach ($u in $p) { $lines += "  $($u.kb)  $($u.name)$(if ($u.security) { '  [security]' })" }
      return @{ status = "Done"; exit_code = 0; output = ($lines -join $NL); pending = @($p) } }
    "patch_apply" {
      if (-not (Test-Path $PatchOptIn)) { return @{ status = "Refused"; output = "Patching is not enabled on this host. Re-run the agent installer with MMIT_ENABLE_PATCHING=1." } }
      $log = @()
      try { $ses = New-Object -ComObject Microsoft.Update.Session; $r = $ses.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
        $col = New-Object -ComObject Microsoft.Update.UpdateColl
        foreach ($u in $r.Updates) { if (-not $u.EulaAccepted) { $u.AcceptEula() }; [void]$col.Add($u); $log += "queued: $($u.Title)" }
        if ($col.Count -eq 0) { return @{ status = "Done"; exit_code = 0; output = "No updates to install." } }
        $d = $ses.CreateUpdateDownloader(); $d.Updates = $col; $dr = $d.Download(); $log += "download result: $($dr.ResultCode)"
        $i = $ses.CreateUpdateInstaller(); $i.Updates = $col; $ir = $i.Install(); $log += "install result: $($ir.ResultCode) (2 = succeeded, 3 = succeeded with errors)"
        for ($k = 0; $k -lt $col.Count; $k++) { $log += "  $($col.Item($k).Title): $($ir.GetUpdateResult($k).ResultCode)" }
        $rb = [bool](RebootRequired)
        if ($rb -and $job.reboot_policy -eq "reboot_if_required") { shutdown.exe /r /t 300 /c "MMIT patch run: reboot required"; $log += "Reboot scheduled in 5 minutes (policy: reboot if required)." }
        elseif ($rb) { $log += "Reboot required; not rebooting (policy: $($job.reboot_policy))." }
        return @{ status = $(if ($ir.ResultCode -in 2, 3) { "Done" } else { "Failed" }); exit_code = [int]$ir.ResultCode; output = ($log -join $NL); reboot_required = $rb }
      } catch { return @{ status = "Failed"; output = (($log + "error: $($_.Exception.Message)") -join $NL) } } }
    "agent_update" { return SelfUpdate $job $PSCommandPath }
    default { return @{ status = "Failed"; output = "unknown job type $($job.type)" } } } }

# ---- Host firewall controller (opt-in: MMIT_HOSTFW=1). Monitor-only hosts only report a read-only inventory.
# Managed hosts apply rules ONLY inside Windows Defender Firewall group 'MMIT-Managed' (never other rules).
# ---- Signed desired-state verification (same canonical input as agent/hostfw_controller.py + agent/hostfw_guard.py):
# HMAC-SHA256 keyed with SHA-256(agent key) over json.dumps(bundle without "signature", sort_keys=True, separators=(",", ":")),
# compared in constant time. The bundle is re-canonicalized from the raw response text so PowerShell's JSON parser cannot
# change array shapes, number formats or date-looking strings.
function Read-MmitJsonValue([string]$s, [ref]$i) {
  while ($i.Value -lt $s.Length -and " `t`r`n".IndexOf($s[$i.Value]) -ge 0) { $i.Value++ }
  if ($i.Value -ge $s.Length) { throw "unexpected end of JSON" }
  $c = $s[$i.Value]
  if ($c -eq '{') {
    $i.Value++; $o = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    while ($i.Value -lt $s.Length -and " `t`r`n".IndexOf($s[$i.Value]) -ge 0) { $i.Value++ }
    if ($i.Value -lt $s.Length -and $s[$i.Value] -eq '}') { $i.Value++; return ,@{ t = "o"; v = $o } }
    while ($true) {
      while ($i.Value -lt $s.Length -and " `t`r`n".IndexOf($s[$i.Value]) -ge 0) { $i.Value++ }
      if ($i.Value -ge $s.Length -or $s[$i.Value] -ne '"') { throw "expected object key" }
      $k = [string](Read-MmitJsonValue $s $i).v
      while ($i.Value -lt $s.Length -and " `t`r`n".IndexOf($s[$i.Value]) -ge 0) { $i.Value++ }
      if ($i.Value -ge $s.Length -or $s[$i.Value] -ne ':') { throw "expected ':'" }
      $i.Value++
      $o[$k] = Read-MmitJsonValue $s $i
      while ($i.Value -lt $s.Length -and " `t`r`n".IndexOf($s[$i.Value]) -ge 0) { $i.Value++ }
      if ($i.Value -ge $s.Length) { throw "unterminated object" }
      if ($s[$i.Value] -eq ',') { $i.Value++; continue }
      if ($s[$i.Value] -eq '}') { $i.Value++; break }
      throw "expected ',' or '}'"
    }
    return ,@{ t = "o"; v = $o }
  }
  if ($c -eq '[') {
    $i.Value++; $a = New-Object System.Collections.ArrayList
    while ($i.Value -lt $s.Length -and " `t`r`n".IndexOf($s[$i.Value]) -ge 0) { $i.Value++ }
    if ($i.Value -lt $s.Length -and $s[$i.Value] -eq ']') { $i.Value++; return ,@{ t = "a"; v = $a } }
    while ($true) {
      [void]$a.Add((Read-MmitJsonValue $s $i))
      while ($i.Value -lt $s.Length -and " `t`r`n".IndexOf($s[$i.Value]) -ge 0) { $i.Value++ }
      if ($i.Value -ge $s.Length) { throw "unterminated array" }
      if ($s[$i.Value] -eq ',') { $i.Value++; continue }
      if ($s[$i.Value] -eq ']') { $i.Value++; break }
      throw "expected ',' or ']'"
    }
    return ,@{ t = "a"; v = $a }
  }
  if ($c -eq '"') {
    $i.Value++; $sb = New-Object System.Text.StringBuilder
    while ($true) {
      if ($i.Value -ge $s.Length) { throw "unterminated string" }
      $ch = $s[$i.Value]; $i.Value++
      if ($ch -eq '"') { break }
      if ($ch -eq '\') {
        if ($i.Value -ge $s.Length) { throw "bad escape" }
        $e = $s[$i.Value]; $i.Value++
        switch -CaseSensitive ([string]$e) {
          '"' { [void]$sb.Append('"') } '\' { [void]$sb.Append('\') } '/' { [void]$sb.Append('/') }
          'b' { [void]$sb.Append([char]8) } 'f' { [void]$sb.Append([char]12) } 'n' { [void]$sb.Append([char]10) }
          'r' { [void]$sb.Append([char]13) } 't' { [void]$sb.Append([char]9) }
          'u' { if ($i.Value + 4 -gt $s.Length) { throw "bad \u escape" }
                [void]$sb.Append([char][Convert]::ToInt32($s.Substring($i.Value, 4), 16)); $i.Value += 4 }
          default { throw "bad escape" }
        }
      } else { [void]$sb.Append($ch) }
    }
    return ,@{ t = "s"; v = $sb.ToString() }
  }
  foreach ($lit in @(@("true", "b", $true), @("false", "b", $false), @("null", "z", $null))) {
    if ([string]::CompareOrdinal($s, $i.Value, $lit[0], 0, $lit[0].Length) -eq 0) { $i.Value += $lit[0].Length; return ,@{ t = $lit[1]; v = $lit[2] } }
  }
  $start = $i.Value
  while ($i.Value -lt $s.Length -and "0123456789+-.eE".IndexOf($s[$i.Value]) -ge 0) { $i.Value++ }
  if ($i.Value -eq $start) { throw "unexpected character in JSON" }
  return ,@{ t = "n"; v = $s.Substring($start, $i.Value - $start) }
}
function ConvertTo-MmitJsonString([string]$v) {
  $sb = New-Object System.Text.StringBuilder; [void]$sb.Append('"')
  foreach ($ch in $v.ToCharArray()) {
    $n = [int]$ch
    if ($ch -eq '"') { [void]$sb.Append('\"') } elseif ($ch -eq '\') { [void]$sb.Append('\\') }
    elseif ($n -eq 8) { [void]$sb.Append('\b') } elseif ($n -eq 12) { [void]$sb.Append('\f') }
    elseif ($n -eq 10) { [void]$sb.Append('\n') } elseif ($n -eq 13) { [void]$sb.Append('\r') } elseif ($n -eq 9) { [void]$sb.Append('\t') }
    elseif ($n -lt 32 -or $n -ge 127) { [void]$sb.Append('\u' + $n.ToString('x4')) }
    else { [void]$sb.Append($ch) }
  }
  [void]$sb.Append('"'); return $sb.ToString()
}
function ConvertTo-MmitCanonical($node, [bool]$Top) {
  switch ($node.t) {
    "o" {
      $keys = New-Object 'System.Collections.Generic.List[string]'
      foreach ($k in $node.v.Keys) { if (-not ($Top -and $k -ceq "signature")) { $keys.Add($k) } }
      $arr = $keys.ToArray(); [Array]::Sort($arr, [StringComparer]::Ordinal)
      $parts = foreach ($k in $arr) { (ConvertTo-MmitJsonString $k) + ":" + (ConvertTo-MmitCanonical $node.v[$k] $false) }
      return "{" + (@($parts) -join ",") + "}"
    }
    "a" { $parts = foreach ($x in $node.v) { ConvertTo-MmitCanonical $x $false }; return "[" + (@($parts) -join ",") + "]" }
    "s" { return ConvertTo-MmitJsonString ([string]$node.v) }
    "n" { return [string]$node.v }
    "b" { if ($node.v) { return "true" } else { return "false" } }
    default { return "null" }
  }
}
function Get-MmitHostFwCanonical([string]$RawJson) {
  $i = [ref]0; $root = Read-MmitJsonValue $RawJson $i
  if ($root.t -ne "o") { throw "desired state must be a JSON object" }
  while ($i.Value -lt $RawJson.Length -and " `t`r`n".IndexOf($RawJson[$i.Value]) -ge 0) { $i.Value++ }
  if ($i.Value -ne $RawJson.Length) { throw "trailing data after JSON" }
  $sig = $null; if ($root.v.ContainsKey("signature") -and $root.v["signature"].t -eq "s") { $sig = [string]$root.v["signature"].v }
  return @{ canonical = (ConvertTo-MmitCanonical $root $true); signature = $sig }
}
function Test-MmitHostFwSignature([string]$RawJson, [string]$AgentKey) {
  # Returns $true only when the bundle carries a valid HMAC-SHA256 signature for this agent key.
  try {
    if (-not $RawJson -or -not $AgentKey) { return $false }
    $c = Get-MmitHostFwCanonical $RawJson
    $sig = "$($c.signature)".Trim().ToLowerInvariant()
    if ($sig -notmatch '^[0-9a-f]{64}$') { return $false }
    $sha = [Security.Cryptography.SHA256]::Create()
    $skey = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($AgentKey.Trim()))
    $h = New-Object Security.Cryptography.HMACSHA256(, $skey)
    $want = ([BitConverter]::ToString($h.ComputeHash([Text.Encoding]::UTF8.GetBytes($c.canonical))) -replace '-', '').ToLowerInvariant()
    $diff = 0; for ($j = 0; $j -lt 64; $j++) { $diff = $diff -bor ([int]$want[$j] -bxor [int]$sig[$j]) }
    return ($diff -eq 0)
  } catch { return $false }
}
function Get-MmitHostFwInventory {
  $profiles = @(); try { $profiles = @(Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction) } catch {}
  $managed = @(); try { $managed = @(Get-NetFirewallRule -Group 'MMIT-Managed' -ErrorAction SilentlyContinue | Select-Object DisplayName,Direction,Action,Enabled) } catch {}
  @{ backend = "windows_defender"; os_family = "windows"; profiles = $profiles; managed = @{ namespace = "group MMIT-Managed"; rules = $managed } }
}
function Test-MmitHostFwRule($r, [int[]]$ServerPorts) {
  $protected = @(22, 5985, 5986, 3389, 443) + $ServerPorts
  if ("$($r.action)".ToLower() -ne "deny") { return $true }
  $remote = "$($r.remote_cidr)"
  if ($remote -match '^127\.' -or $remote -eq '::1/128' -or $remote -eq '::1') { Write-Output "lockout guard: deny matches loopback"; return $false }
  if ("$($r.protocol)".ToLower() -eq "tcp") {
    foreach ($part in "$($r.port)".Split(',')) {
      $lo = 0; $hi = 0
      if ($part -match '^(\d+)-(\d+)$') { $lo = [int]$Matches[1]; $hi = [int]$Matches[2] } elseif ($part -match '^\d+$') { $lo = [int]$part; $hi = $lo } else { return $false }
      foreach ($pp in $protected) { if ($pp -ge $lo -and $pp -le $hi) { Write-Output "lockout guard: deny matches protected TCP $pp"; return $false } }
    }
  }
  return $true
}
function Get-MmitHostFwCommands($rules) {
  $cmds = @("Get-NetFirewallRule -Group 'MMIT-Managed' -ErrorAction SilentlyContinue | Remove-NetFirewallRule")
  foreach ($r in $rules) {
    $dir = $(if ("$($r.direction)" -eq "outbound") { "Outbound" } else { "Inbound" })
    $act = $(if ("$($r.action)" -eq "deny") { "Block" } else { "Allow" })
    $remote = $(if ("$($r.remote_cidr)" -eq "any") { "Any" } else { "$($r.remote_cidr)" })
    $pf = $(if ($dir -eq "Outbound") { "-RemotePort" } else { "-LocalPort" })
    $cmds += "New-NetFirewallRule -Group 'MMIT-Managed' -DisplayName 'MMIT-$($r.id)' -Direction $dir -Action $act -Protocol $("$($r.protocol)".ToUpper()) $pf $($r.port) -RemoteAddress $remote -Profile Any"
  }
  $cmds
}
function Invoke-MmitHostFw($key) {
  if ($env:MMIT_HOSTFW -notin @("1", "true", "yes", "on")) { return }
  try {
    $resp = Invoke-WebRequest -UseBasicParsing -Uri ($Server.TrimEnd('/') + "/api/agent/hostfw/desired") -Headers @{ "X-Agent-Token" = $key } -TimeoutSec 20
    $raw = [string]$resp.Content
    $d = $raw | ConvertFrom-Json
    $inv = Get-MmitHostFwInventory
    $report = @{ mode = $d.mode; backend = "windows_defender"; inventory = $inv; os_family = "windows"; rule_ids = @() }
    if ($d.mode -eq "managed" -and $d.enforce) {
      if (-not (Test-MmitHostFwSignature $raw $key)) {
        $report.status = "failed"; $report.output = "desired-state signature is missing or invalid; refusing to apply"
        [void](Post "/api/agent/hostfw/report" $report $key); return
      }
      $ports = @(); try { $u = [Uri]$Server; if (-not $u.IsDefaultPort) { $ports = @($u.Port) } } catch {}
      $ok = $true; foreach ($r in @($d.rules)) { if ($r -and -not (Test-MmitHostFwRule $r $ports)) { $ok = $false } }
      if (-not $ok) { $report.status = "failed"; $report.output = "refused by agent-side lockout guard" }
      else {
        $before = @(Get-NetFirewallRule -Group 'MMIT-Managed' -ErrorAction SilentlyContinue)
        $log = @()
        try {
          Get-NetFirewallRule -Group 'MMIT-Managed' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
          foreach ($r in @($d.rules)) { if (-not $r) { continue }
            $dir = $(if ("$($r.direction)" -eq "outbound") { "Outbound" } else { "Inbound" })
            $act = $(if ("$($r.action)" -eq "deny") { "Block" } else { "Allow" })
            $remote = $(if ("$($r.remote_cidr)" -eq "any") { "Any" } else { "$($r.remote_cidr)" })
            $portsArg = "$($r.port)".Split(',')
            if ($dir -eq "Outbound") {
              # Outbound: the rule port is the destination port (-RemotePort); -LocalPort would match the ephemeral source port.
              New-NetFirewallRule -Group 'MMIT-Managed' -DisplayName "MMIT-$($r.id)" -Direction $dir -Action $act -Protocol "$($r.protocol)".ToUpper() -RemotePort $portsArg -RemoteAddress $remote -Profile Any | Out-Null
            } else {
              New-NetFirewallRule -Group 'MMIT-Managed' -DisplayName "MMIT-$($r.id)" -Direction $dir -Action $act -Protocol "$($r.protocol)".ToUpper() -LocalPort $portsArg -RemoteAddress $remote -Profile Any | Out-Null
            }
            $log += "added MMIT-$($r.id) in group MMIT-Managed" }
          $healthy = $true; try { Invoke-WebRequest -UseBasicParsing -Uri ($Server.TrimEnd('/') + "/health") -TimeoutSec 15 | Out-Null } catch { $healthy = $false }
          if ($healthy) { $report.status = "applied" } else {
            Get-NetFirewallRule -Group 'MMIT-Managed' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
            $report.status = "rolled_back"; $log += "commit-confirm: health check failed, MMIT-Managed rules removed" }
        } catch {
          Get-NetFirewallRule -Group 'MMIT-Managed' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
          $report.status = "failed"; $log += "apply failed: $($_.Exception.Message)" }
        $report.output = ($log -join [Environment]::NewLine); $report.ruleset_hash = $d.ruleset_hash
        $report.rule_ids = @(@($d.rules) | Where-Object { $_ } | ForEach-Object { $_.id })
      }
    } else { $report.status = "monitor_only"; $report.output = "monitor_only: read-only inventory reported" }
    [void](Post "/api/agent/hostfw/report" $report $key)
  } catch { Write-Output "host firewall sync failed: $($_.Exception.Message)" }
}
function Get-MmitTelemetry {
  $listeners = @()
  try {
    $procs = @{}; Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $procs[$_.Id] = $_.ProcessName }
    foreach ($c in @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Select-Object -First 300)) {
      $listeners += @{ proto = "tcp"; bind_addr = "$($c.LocalAddress)"; port = [int]$c.LocalPort; pid = [int]$c.OwningProcess; process_name = "$($procs[[int]$c.OwningProcess])"; unit_name = ""; state = "LISTEN" }
    }
    foreach ($u in @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Select-Object -First 150)) {
      $listeners += @{ proto = "udp"; bind_addr = "$($u.LocalAddress)"; port = [int]$u.LocalPort; pid = [int]$u.OwningProcess; process_name = "$($procs[[int]$u.OwningProcess])"; unit_name = ""; state = "UNCONN" }
    }
  } catch {}
  $nics = @()
  try {
    foreach ($n in @(Get-NetAdapter -ErrorAction SilentlyContinue)) {
      $cidrs = @(Get-NetIPAddress -InterfaceIndex $n.ifIndex -ErrorAction SilentlyContinue | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })
      $nics += @{ iface = "$($n.Name)"; mac = "$($n.MacAddress)"; state = "$($n.Status)"; cidrs = $cidrs; mtu = 0; speed = "$($n.LinkSpeed)" }
    }
  } catch {}
  $routes = @()
  try {
    foreach ($rt in @(Get-NetRoute -ErrorAction SilentlyContinue | Select-Object -First 200)) {
      $routes += @{ destination = "$($rt.DestinationPrefix)"; gateway = "$($rt.NextHop)"; iface = "$($rt.InterfaceAlias)"; metric = [int]$rt.RouteMetric; proto = ""; scope = "" }
    }
  } catch {}
  $hygiene = @()
  try {
    foreach ($m in @(Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue)) {
      $hygiene += @{ kind = "admin_member"; principal = "$($m.Name)"; detail = "member of local Administrators ($($m.ObjectClass))"; severity = "Info"; fingerprint = "" }
    }
  } catch {}
  foreach ($ak in @("C:\ProgramData\ssh\administrators_authorized_keys")) {
    if (Test-Path $ak) {
      $lines = @(Get-Content $ak -ErrorAction SilentlyContinue | Where-Object { $_ -and -not $_.StartsWith("#") -and $_ -notmatch "PRIVATE KEY" })
      if ($lines.Count -gt 0) { $hygiene += @{ kind = "ssh_authorized_keys"; principal = "Administrators"; detail = "$($lines.Count) key(s) in $ak"; severity = "Info"; fingerprint = "" } }
    }
  }
  $lcerts = @()
  try {
    foreach ($x in @(Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue | Select-Object -First 50)) {
      $lcerts += @{ path = "Cert:\LocalMachine\My\$($x.Thumbprint)"; subject = "$($x.Subject)"; issuer = "$($x.Issuer)"; not_after = $x.NotAfter.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"); sans = @($x.DnsNameList.Unicode); sha256 = "$($x.Thumbprint)".ToLower() }
    }
  } catch {}
  $pkgs = @()
  try {
    foreach ($rk in @("HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*", "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*")) {
      foreach ($p in @(Get-ItemProperty $rk -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName })) {
        $pkgs += @{ name = "$($p.DisplayName)"; version = "$($p.DisplayVersion)" }
      }
    }
  } catch {}
  # 2.5.0: bounded read-only host metrics (CPU, memory, disk, uptime, network counters, service status). The server stores
  # the sections it knows and ignores this block, so it is safe for older servers too.
  $hostm = @{}
  try { $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        if ($os.TotalVisibleMemorySize) { $hostm.mem_percent = [math]::Round(100 * (1 - ($os.FreePhysicalMemory / $os.TotalVisibleMemorySize)), 1) }
        $hostm.mem_total_bytes = [int64]$os.TotalVisibleMemorySize * 1024
        $up = (Get-Date) - $os.LastBootUpTime; $hostm.uptime_seconds = [int64]$up.TotalSeconds } catch {}
  try { $cpuLoad = @(Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop | Measure-Object -Property LoadPercentage -Average).Average
        if ($null -ne $cpuLoad) { $hostm.cpu_percent = [double]$cpuLoad } } catch {}
  try { $disks = @(); foreach ($d in @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DriveType=3" -ErrorAction Stop | Select-Object -First 32)) {
          $pct = $null; if ($d.Size) { $pct = [math]::Round(100 * (1 - ($d.FreeSpace / $d.Size)), 1) }
          $disks += @{ drive = "$($d.DeviceID)"; total_bytes = [int64]$d.Size; free_bytes = [int64]$d.FreeSpace; used_percent = $pct } }
        $hostm.disks = $disks } catch {}
  try { $nets = @(); foreach ($st in @(Get-NetAdapterStatistics -ErrorAction Stop | Select-Object -First 64)) {
          $nets += @{ iface = "$($st.Name)"; rx_bytes = [int64]$st.ReceivedBytes; tx_bytes = [int64]$st.SentBytes; rx_packets = [int64]$st.ReceivedUnicastPackets; tx_packets = [int64]$st.SentUnicastPackets } }
        $hostm.net = $nets } catch {}
  try { $svcAll = @(Get-Service -ErrorAction Stop)
        $hostm.services_running = @($svcAll | Where-Object { $_.Status -eq "Running" } | Select-Object -First 500 | ForEach-Object { "$($_.Name)" })
        $hostm.services_stopped_auto = @($svcAll | Where-Object { $_.Status -eq "Stopped" -and $_.StartType -eq "Automatic" } | Select-Object -First 200 | ForEach-Object { "$($_.Name)" }) } catch {}
  return @{ listeners = $listeners; nics = $nics; routes = $routes; hygiene = $hygiene; local_certs = $lcerts; sbom = @{ pkg_manager = "windows-registry"; pkg_count = $pkgs.Count; top_packages = @($pkgs | Select-Object -First 50) }; host = $hostm }
}

function Send-MmitTelemetry([string]$AgentKey) {
  # 2.5.0: POST the telemetry suite to /api/agent/telemetry. Non-fatal: older servers answer 404 and the run continues.
  try {
    $payload = @{ version = $Version; platform = "windows"; telemetry = (Get-MmitTelemetry) }
    [void](Post "/api/agent/telemetry" $payload $AgentKey)
  } catch { Write-Output "telemetry post skipped: $($_.Exception.Message)" }
}

function Invoke-MmitServiceRestarts([string]$AgentKey) {
  $deny = @("windefend","eventlog","rpcss","lsm","dcomlaunch","netlogon","mpssvc","sshd")
  try {
    $pending = Invoke-RestMethod -Method Get -Uri ($Server.TrimEnd('/') + "/api/agent/service-restart/pending") -Headers @{ "X-Agent-Token" = $AgentKey } -TimeoutSec 20
  } catch { return }
  foreach ($j in @($pending.jobs)) {
    if (-not $j) { continue }
    $svc = "$($j.service_name)".Trim()
    $pre = "unknown"; $post = "unknown"; $rc = 0; $out = ""
    if ($svc -cnotmatch '^[A-Za-z0-9_.@-]{1,128}$' -or $svc.StartsWith("-") -or $svc.Contains("..") -or ($deny -contains $svc.ToLower())) {
      $rc = 126; $out = "Refused invalid or denylisted service name"
    } else {
      try { $pre = "$((Get-Service -Name $svc -ErrorAction Stop).Status)" } catch { $pre = "not-found" }
      try {
        Restart-Service -Name $svc -Force -ErrorAction Stop
        $rc = 0; $out = "Restart-Service succeeded"
      } catch {
        $rc = 1; $out = "$($_.Exception.Message)"
      }
      try { $post = "$((Get-Service -Name $svc -ErrorAction Stop).Status)" } catch { $post = "unknown" }
    }
    try { [void](Post "/api/agent/service-restart/report" @{ job_id = [int]$j.job_id; pre_state = $pre; post_state = $post; exit_code = $rc; output = $out } $AgentKey) } catch {}
  }
}



function Invoke-MmitScripts([string]$AgentKey) {
  try {
    $pending = Invoke-RestMethod -Method Get -Uri ($Server.TrimEnd('/') + "/api/agent/scripts/pending") -Headers @{ "X-Agent-Token" = $AgentKey } -TimeoutSec 20
  } catch { return }
  $sentinel = Join-Path (Split-Path -Parent $KeyFile) "allow-scripts"
  $optedIn = ($env:MMIT_ALLOW_SCRIPTS -eq "1") -or (Test-Path $sentinel)
  foreach ($j in @($pending.jobs | Select-Object -First 5)) {
    if (-not $j) { continue }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $rc = 1; $out = ""; $err = ""
    $plat = "$($j.platform)".Trim().ToLower()
    $body = "$($j.body)"
    $expectedSha = "$($j.sha256)".Trim().ToLower()
    $timeout = [Math]::Max(5, [Math]::Min([int]($j.timeout_sec), 300))
    $shaBytes = [System.Security.Cryptography.SHA256]::Create().ComputeHash([System.Text.Encoding]::UTF8.GetBytes($body))
    $actualSha = ([System.BitConverter]::ToString($shaBytes) -replace '-', '').ToLower()
    if (-not $optedIn) {
      $rc = 126; $err = "Script execution not enabled on this host (set MMIT_ALLOW_SCRIPTS=1 or create allow-scripts sentinel)"
    } elseif ($plat -ne "windows") {
      $rc = 125; $err = "Platform mismatch: Windows agent refused '$plat' script"
    } elseif (-not $expectedSha -or $actualSha -ne $expectedSha) {
      $rc = 126; $err = "SHA-256 verification failed"
    } else {
      $tmp = Join-Path $env:TEMP ("mmit-script-" + [Guid]::NewGuid().ToString("N") + ".ps1")
      try {
        [System.IO.File]::WriteAllText($tmp, $body, [System.Text.Encoding]::UTF8)
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = "powershell.exe"
        $psi.Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$tmp`""
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $proc = [System.Diagnostics.Process]::Start($psi)
        if ($proc.WaitForExit($timeout * 1000)) {
          $rc = [int]$proc.ExitCode
          $out = $proc.StandardOutput.ReadToEnd()
          $err = $proc.StandardError.ReadToEnd()
        } else {
          try { $proc.Kill() } catch {}
          $rc = 124; $err = "Script timed out after ${timeout}s"
        }
      } catch {
        $rc = 1; $err = "$($_.Exception.Message)"
      } finally {
        Remove-Item -Path $tmp -Force -ErrorAction SilentlyContinue
      }
    }
    $sw.Stop()
    if ($out.Length -gt 16000) { $out = $out.Substring(0, 16000) }
    if ($err.Length -gt 8000) { $err = $err.Substring(0, 8000) }
    try { [void](Post "/api/agent/scripts/report" @{ job_id = [int]$j.job_id; exit_code = $rc; stdout = $out; stderr = $err; duration_ms = [int]$sw.ElapsedMilliseconds } $AgentKey) } catch {}
  }
}

$sendInv = (-not (Test-Path $InvStamp)) -or ((Get-Item $InvStamp).LastWriteTime -lt (Get-Date).AddMinutes(-60))
$b = Ident; $b.services = $svcs; $b.certs = $certs; $b.cpu = $cpu; $b.mem = $mem; $b.disk = $disk; $b.uptime = "{0}d {1}h {2}m" -f $up.Days, $up.Hours, $up.Minutes
if ($sendInv) { try { $b.inventory = Inventory; Set-Content -Path $InvStamp -Value (Get-Date -Format o) } catch { Write-Output "inventory failed: $($_.Exception.Message)" } }
if ($sendInv) { try { $b.telemetry = Get-MmitTelemetry } catch {} }
$r = Post "/api/agent/ingest" $b $key
Send-MmitTelemetry $key
try { Invoke-MmitServiceRestarts $key } catch { Write-Output "service restart poll skipped: $($_.Exception.Message)" }   # 2.5.0: every run; approved jobs only
try { Invoke-MmitScripts $key } catch { Write-Output "script runner poll skipped: $($_.Exception.Message)" }
if ($r.send_inventory -and -not $sendInv) { Remove-Item $InvStamp -ErrorAction SilentlyContinue }
foreach ($job in @($r.jobs | Select-Object -First 5)) { if (-not $job) { continue }
  try { $res = RunJob $job } catch { $res = @{ status = "Failed"; output = "$($_.Exception.Message)" } }
  $res.job_id = $job.id; [void](Post "/api/agent/job-result" $res $key) }
if ($r.watch_services) { Set-Content -Path $WatchFile -Value (@($r.watch_services) -join [Environment]::NewLine) }
Invoke-MmitHostFw $key
if ($r.new_agent_key) { SaveKey $r.new_agent_key; Write-Output "Agent key rotated" }
Write-Output "status: $($r.status)"
