<#
.SYNOPSIS
  MMIT B-64 Windows evidence collection. READ-ONLY: it reads settings and exports them to a bundle. It never changes, enables, disables, installs or removes anything.

.DESCRIPTION
  Writes the files the MMIT Windows rule pack reads (secedit export, auditpol, gpresult, registry exports, firewall, BitLocker, Defender, features, services,
  TPM, Secure Boot, volumes, local users and groups, OS facts) into -OutDir, optionally zipped with -Zip. -Stream prints one base64 frame per file instead of
  writing anything (for a remote runner). -ComputerName collects over WinRM (add -UseSSL for 5986, and -SkipCertCheck for a lab host with a self-signed certificate) (PowerShell remoting) with a read-only script block; the credential is the caller's.
  Run it elevated: secedit, gpresult, manage-bde and some registry keys need administrator rights. Without them the affected files are simply missing and MMIT
  reports 'insufficient input' for the rules that need them, never a pass.

  Native commands used (all read-only): secedit /export (to a temp file), auditpol /get, gpresult /scope computer /x (to a temp file), reg export (to a temp file), manage-bde -status.
  Local files written: only the bundle you ask for (-OutDir / -Zip) and a temp folder that is deleted at the end.

.EXAMPLE
  .\Collect-MmitWindowsEvidence.ps1 -OutDir C:\Temp\mmit-bundle -Zip C:\Temp\host-bundle.zip
.EXAMPLE
  .\Collect-MmitWindowsEvidence.ps1 -ComputerName host1.example.test -Credential (Get-Credential) -OutDir .\bundle-host1
#>
[CmdletBinding()]
param(
  [string]$OutDir,
  [string]$Zip,
  [switch]$Stream,
  [string[]]$ComputerName,
  [System.Management.Automation.PSCredential]$Credential,
  [switch]$UseSSL,
  [switch]$SkipCertCheck
)
$ErrorActionPreference = 'Continue'
$ToolVersion = 'b64-windows-1'

#REGKEYS-BEGIN
$RegKeys = @(
  'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments'
  'HKCU\SOFTWARE\Policies\Microsoft\Windows\CloudContent'
  'HKCU\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\PushNotifications'
  'HKLM\SOFTWARE\Classes\batfile\shell\runasuser'
  'HKLM\SOFTWARE\Classes\cmdfile\shell\runasuser'
  'HKLM\SOFTWARE\Classes\exefile\shell\runasuser'
  'HKLM\SOFTWARE\Classes\mscfile\shell\runasuser'
  'HKLM\SOFTWARE\Microsoft\Policies\LAPS'
  'HKLM\SOFTWARE\Microsoft\Policies\PassportForWork\[guid]\device\policies\PINComplexity'
  'HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\ApplicationManagement'
  'HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\Connectivity'
  'HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\Cryptography!AllowFipsAlgorithmPolicy_ProviderSet'
  'HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\WindowsInkWorkspace'
  'HKLM\SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config'
  'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
  'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\DeliveryOptimization\Config'
  'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config'
  'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI'
  'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
  'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
  'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
  'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters'
  'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\policies\Explorer'
  'HKLM\SOFTWARE\Policies\Microsoft Services\AdmPwd'
  'HKLM\SOFTWARE\Policies\Microsoft\Biometrics\FacialFeatures'
  'HKLM\SOFTWARE\Policies\Microsoft\Cryptography'
  'HKLM\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002'
  'HKLM\SOFTWARE\Policies\Microsoft\FVE'
  'HKLM\SOFTWARE\Policies\Microsoft\Internet Explorer\Feeds'
  'HKLM\SOFTWARE\Policies\Microsoft\MicrosoftAccount'
  'HKLM\SOFTWARE\Policies\Microsoft\MicrosoftEdge\Internet Settings'
  'HKLM\SOFTWARE\Policies\Microsoft\MicrosoftEdge\Main'
  'HKLM\SOFTWARE\Policies\Microsoft\MicrosoftEdge\PhishingFilter'
  'HKLM\SOFTWARE\Policies\Microsoft\PassportForWork'
  'HKLM\SOFTWARE\Policies\Microsoft\PassportForWork\PINComplexity'
  'HKLM\SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\Family options'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Rpc'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
  'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile'
  'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging'
  'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile'
  'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging'
  'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile'
  'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows\AppCompat'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows\CloudContent'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\System'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows\GameDVR'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows\Network Connections'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows\Personalization'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows\System'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'
  'HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Search'
  'HKLM\SYSTEM\CurrentControlSet\Control\LSA'
  'HKLM\SYSTEM\CurrentControlSet\Control\LSA\MSV1_0'
  'HKLM\SYSTEM\CurrentControlSet\Control\LSA\pku2u'
  'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'
  'HKLM\SYSTEM\CurrentControlSet\Control\Lsa\FIPSAlgorithmPolicy'
  'HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'
  'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\Wdigest'
  'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager'
  'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\kernel'
  'HKLM\SYSTEM\CurrentControlSet\Policies\EarlyLaunch'
  'HKLM\SYSTEM\CurrentControlSet\Services\Kdc'
  'HKLM\SYSTEM\CurrentControlSet\Services\LDAP'
  'HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters'
  'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
  'HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
  'HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
  'HKLM\SYSTEM\CurrentControlSet\Services\Netbt\Parameters'
  'HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
  'HKLM\SYSTEM\CurrentControlSet\Services\PortProxy'
  'HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile'
  'HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile\Logging'
  'HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile'
  'HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile\Logging'
  'HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile'
  'HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\Logging'
  'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters'
  'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'
  'HKLM\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
  'HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10'
  'HKLM\Software\Microsoft\Policymanager\current\device\search'
  'HKLM\Software\Policies\Microsoft\Windows Defender'
  'HKLM\Software\Policies\Microsoft\Windows Defender\Exclusions'
  'HKLM\Software\Policies\Microsoft\Windows Defender\Features'
  'HKLM\Software\Policies\Microsoft\Windows Defender\MpEngine'
  'HKLM\Software\Policies\Microsoft\Windows Defender\NIS'
  'HKLM\Software\Policies\Microsoft\Windows Defender\Real-Time Protection'
  'HKLM\Software\Policies\Microsoft\Windows Defender\Reporting'
  'HKLM\Software\Policies\Microsoft\Windows Defender\Scan'
  'HKLM\Software\Policies\Microsoft\Windows Defender\Signature Updates'
  'HKLM\Software\Policies\Microsoft\Windows Defender\Spynet'
  'HKLM\Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules'
  'HKLM\Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection'
  'HKLM\Software\Policies\Microsoft\WindowsInkWorkspace'
  'HKLM\Software\Policies\Microsoft\Windows\Kernel DMA Protection'
  'HKLM\Software\Policies\Microsoft\Windows\System'
)
#REGKEYS-END

$Collect = {
  param([string[]]$RegKeys, [string]$ToolVersion)
  $ErrorActionPreference = 'Continue'
  $out = [ordered]@{}
  $errs = New-Object System.Collections.Generic.List[string]
  $utf8 = New-Object System.Text.UTF8Encoding($false)
  $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('mmit-' + [guid]::NewGuid().ToString('N'))
  [void][System.IO.Directory]::CreateDirectory($tmp)
  function Keep-Text([string]$name, $text) { if ($null -ne $text) { $out[$name] = $utf8.GetBytes([string]$text) } }
  function Keep-File([string]$name, [string]$path) { if (Test-Path -LiteralPath $path) { $out[$name] = [System.IO.File]::ReadAllBytes($path) } }
  function Note([string]$m) { $errs.Add($m) }
  function Fmt([object]$d) { if ($null -eq $d -or $d -eq [datetime]::MinValue) { '' } else { ([datetime]$d).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss') } }

  # --- tool and clock
  $now = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss')
  Keep-Text 'collector.txt' ("ToolVersion : $ToolVersion`nCollectedAt : $now`nMode : read-only")

  # --- operating system
  try {
    $os = Get-CimInstance Win32_OperatingSystem; $cs = Get-CimInstance Win32_ComputerSystem
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $fw = 'Unknown'; try { $fw = [string](Get-ComputerInfo -Property BiosFirmwareType).BiosFirmwareType } catch { Note 'BiosFirmwareType unavailable' }
    $lines = @("ProductName : $($cv.ProductName)", "EditionID : $($cv.EditionID)", "DisplayVersion : $($cv.DisplayVersion)", "BuildNumber : $($os.BuildNumber)", "UBR : $($cv.UBR)",
      "Version : $($os.Version)", "OSArchitecture : $($os.OSArchitecture)", "ProductType : $($os.ProductType)", "DomainRole : $($cs.DomainRole)", "PartOfDomain : $($cs.PartOfDomain)",
      "Domain : $($cs.Domain)", "BiosFirmwareType : $fw", "Hostname : $($env:COMPUTERNAME)")
    Keep-Text 'os.txt' ($lines -join ([char]10))
  } catch { Note ('os facts: ' + $_.Exception.Message) }

  # --- local security policy, audit policy, applied group policy
  try { secedit /export /cfg "$tmp\secedit.inf" /areas SECURITYPOLICY USER_RIGHTS | Out-Null; Keep-File 'secedit.inf' "$tmp\secedit.inf" } catch { Note 'secedit export failed' }
  try { Keep-Text 'auditpol.csv' ((auditpol /get /category:* /r) -join ([char]10)) } catch { Note 'auditpol failed' }
  try { gpresult /scope computer /x "$tmp\gpresult.xml" /f | Out-Null; Keep-File 'gpresult.xml' "$tmp\gpresult.xml" } catch { Note 'gpresult failed' }

  # --- registry: one export per key the rule pack reads
  $index = New-Object System.Collections.Generic.List[string]; $n = 0
  foreach ($key in $RegKeys) {
    $n++; $f = "$tmp\r$n.reg"
    $msg = (reg export "$key" "$f" /y 2>&1 | Out-String)
    if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $f)) { $slug = ($key -replace '[^A-Za-z0-9]+', '-').Trim('-'); if ($slug.Length -gt 80) { $slug = $slug.Substring(0, 80) }; Keep-File ('reg/{0:D3}-{1}.reg' -f $n, $slug) $f }
    elseif ($msg -match 'unable to find') { $index.Add("ABSENT $key") }
    else { Note ("reg export $key : " + $msg.Trim()) }
  }
  Keep-Text 'reg/index.txt' ($index -join ([char]10))

  # --- firewall, BitLocker, Defender
  try { Keep-Text 'firewall.txt' (Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction, AllowInboundRules, LogAllowed, LogBlocked, LogFileName, LogMaxSizeKilobytes | Format-List | Out-String -Width 4096) } catch { Note 'Get-NetFirewallProfile failed' }
  try {
    $fr = @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -PolicyStore ActiveStore | Select-Object DisplayName, Profile, Group)
    if ($fr.Count) { Keep-Text 'firewall-rules.csv' (($fr | ConvertTo-Csv -NoTypeInformation) -join ([char]10)) } else { Keep-Text 'firewall-rules.csv' '"DisplayName","Profile","Group"' }   # no rule is a valid, complete answer
  } catch { Note 'Get-NetFirewallRule failed' }
  try { Keep-Text 'bitlocker-status.txt' ((manage-bde -status) -join ([char]10)) } catch { Note 'manage-bde failed' }
  try { Keep-Text 'bitlocker.txt' (Get-BitLockerVolume | Select-Object MountPoint, VolumeType, ProtectionStatus, EncryptionMethod, VolumeStatus, LockStatus, @{n = 'KeyProtector'; e = { ($_.KeyProtector.KeyProtectorType) -join ', ' } } | Format-List | Out-String -Width 4096) } catch { Note 'Get-BitLockerVolume failed' }
  try { Keep-Text 'defender-status.txt' (Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, AntispywareEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled, IoavProtectionEnabled, NISEnabled, OnAccessProtectionEnabled, AntivirusSignatureAge, AMProductVersion, AMRunningMode, IsTamperProtected | Format-List | Out-String -Width 4096) } catch { Note 'Get-MpComputerStatus failed' }
  try { Keep-Text 'defender-preferences.txt' (Get-MpPreference | Select-Object DisableRealtimeMonitoring, DisableIOAVProtection, DisableBehaviorMonitoring, DisableScriptScanning, DisableArchiveScanning, MAPSReporting, SubmitSamplesConsent, PUAProtection, CloudBlockLevel, EnableNetworkProtection, EnableControlledFolderAccess, SignatureUpdateInterval | Format-List | Out-String -Width 4096) } catch { Note 'Get-MpPreference failed' }

  # --- features, services, platform
  try {
    $rows = @()
    try { $rows += Get-WindowsOptionalFeature -Online -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Name = $_.FeatureName; State = [string]$_.State } } } catch { Note 'Get-WindowsOptionalFeature failed' }
    if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) { try { $rows += Get-WindowsFeature | ForEach-Object { [pscustomobject]@{ Name = $_.Name; State = [string]$_.InstallState } } } catch { Note 'Get-WindowsFeature failed' } }
    try { $rows += Get-WindowsCapability -Online | Where-Object { $_.State -eq 'Installed' } | ForEach-Object { [pscustomobject]@{ Name = ($_.Name -split '~')[0]; State = 'Installed' } } } catch { Note 'Get-WindowsCapability failed' }
    Keep-Text 'features.csv' (($rows | Sort-Object Name, State | ConvertTo-Csv -NoTypeInformation) -join ([char]10))
  } catch { Note 'features failed' }
  try { Keep-Text 'services.csv' ((Get-CimInstance Win32_Service | Sort-Object Name | Select-Object Name, StartMode, State, StartName | ConvertTo-Csv -NoTypeInformation) -join ([char]10)) } catch { Note 'services failed' }
  try { Keep-Text 'tpm.txt' (Get-Tpm | Select-Object TpmPresent, TpmReady, TpmEnabled, TpmActivated, ManufacturerVersion | Format-List | Out-String -Width 4096) } catch { Note 'Get-Tpm failed' }
  try { $sb = Confirm-SecureBootUEFI; Keep-Text 'secureboot.txt' "SecureBoot : $sb" } catch { Keep-Text 'secureboot.txt' 'SecureBoot : Unsupported' }
  try { Keep-Text 'volumes.csv' ((Get-Volume | Sort-Object DriveLetter | Select-Object DriveLetter, FileSystem, @{n = 'DriveType'; e = { [string]$_.DriveType } } | ConvertTo-Csv -NoTypeInformation) -join ([char]10)) } catch { Note 'Get-Volume failed' }

  # --- local accounts and groups
  try {
    $u = Get-LocalUser | Sort-Object Name | Select-Object Name, Enabled, PasswordRequired, @{n = 'PasswordExpires'; e = { Fmt $_.PasswordExpires } }, @{n = 'PasswordLastSet'; e = { Fmt $_.PasswordLastSet } }, @{n = 'LastLogon'; e = { Fmt $_.LastLogon } }, @{n = 'SID'; e = { $_.SID.Value } }
    Keep-Text 'local-users.csv' (($u | ConvertTo-Csv -NoTypeInformation) -join ([char]10))
  } catch { Note 'Get-LocalUser failed (domain controllers have no local accounts)' }
  try {
    $g = foreach ($grp in (Get-LocalGroup | Sort-Object Name)) { try { foreach ($m in (Get-LocalGroupMember -Group $grp.Name -ErrorAction Stop)) { [pscustomobject]@{ Group = $grp.Name; Member = [string]$m.Name; ObjectClass = [string]$m.ObjectClass; PrincipalSource = [string]$m.PrincipalSource; SID = $m.SID.Value } } } catch { Note ('members of ' + $grp.Name + ' unavailable') } }
    Keep-Text 'local-groups.csv' ((@($g) | ConvertTo-Csv -NoTypeInformation) -join ([char]10))
  } catch { Note 'Get-LocalGroup failed' }

  if ($errs.Count) { Keep-Text 'collector-errors.txt' ($errs -join ([char]10)) }
  [System.IO.Directory]::Delete($tmp, $true)
  $out
}

function Write-Bundle($files) {
  if ($Stream) {
    foreach ($k in ($files.Keys | Sort-Object)) { Write-Output ('@@MMIT F ' + $k + ' ' + [Convert]::ToBase64String([byte[]]$files[$k])) }
    return
  }
  if (-not $OutDir) { Write-Error 'give -OutDir (or -Stream)'; return }
  foreach ($k in $files.Keys) {
    $p = Join-Path $OutDir ($k -replace '/', '\')
    [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($p))
    [System.IO.File]::WriteAllBytes($p, [byte[]]$files[$k])
  }
  if ($Zip) { Compress-Archive -Path (Join-Path $OutDir '*') -DestinationPath $Zip -Force }
}

if ($ComputerName) {
  if ($Zip -and $ComputerName.Count -gt 1) { Write-Error '-Zip works with one computer; use -OutDir for several (one folder per computer)'; return }
  foreach ($c in $ComputerName) {
    $icm = @{ ComputerName = $c; ScriptBlock = $Collect; ArgumentList = ($RegKeys, $ToolVersion) }
    if ($Credential) { $icm.Credential = $Credential }
    if ($UseSSL) { $icm.UseSSL = $true }
    if ($SkipCertCheck) { $icm.SessionOption = New-PSSessionOption -SkipCACheck -SkipCNCheck -SkipRevocationCheck }
    $files = Invoke-Command @icm
    $saved = $OutDir; if ($OutDir -and $ComputerName.Count -gt 1) { $script:OutDir = Join-Path $saved $c }
    Write-Bundle $files
    $script:OutDir = $saved
  }
} else {
  Write-Bundle (& $Collect $RegKeys $ToolVersion)
}
