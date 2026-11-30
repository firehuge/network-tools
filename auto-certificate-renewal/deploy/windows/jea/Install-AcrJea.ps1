<#
Registers two JEA endpoints for ACR (run elevated on the Windows server; idempotent).
  ACR.IIS      role AcrIis for -IisAccount, runs as a temporary virtual account (local admin only for the session),
               functions: cert store import/find/delete (acr-* only), HTTP.sys SSL binding, IIS inventory.
  ACR.CertReq  role AcrCertreq for -CertreqAccount, runs AS the connecting account (so CA template ACLs still apply),
               functions: Submit-AcrCsr (allowed templates only), Get-AcrIssued, Test-AcrCa.
Both: RestrictedRemoteServer (NoLanguage), transcripts in C:\ProgramData\ACR\JEA\Transcripts.
Rollback: Unregister-PSSessionConfiguration ACR.IIS / ACR.CertReq (needs an administrator).
Registering restarts WinRM, which ends any WinRM session that runs this script. Run it from the console, or
over WinRM with -AsTask (runs as SYSTEM via a one-shot scheduled task and writes C:\ProgramData\ACR\JEA\install.log).
#>
param([Parameter(Mandatory)][string]$IisAccount, [string]$CertreqAccount = '', [string]$CaConfig = '', [string]$Templates = 'ACRDevice', [switch]$Remove, [switch]$AsTask)
$ErrorActionPreference = 'Stop'
if ($AsTask) {
    $log = 'C:\ProgramData\ACR\JEA\install.log'; New-Item -ItemType Directory -Force (Split-Path $log) | Out-Null; Remove-Item $log -ErrorAction SilentlyContinue
    $a = "-NoProfile -ExecutionPolicy Bypass -Command `"& '$PSCommandPath' -IisAccount '$IisAccount' -CertreqAccount '$CertreqAccount' -CaConfig '$($CaConfig.Replace("'", "''"))' -Templates '$Templates'$(if ($Remove) { ' -Remove' }) *> '$log'`""
    $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $a
    Register-ScheduledTask -TaskName 'ACR-JEA-Install' -Action $act -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
    Start-ScheduledTask -TaskName 'ACR-JEA-Install'
    'started task ACR-JEA-Install; WinRM will restart; read install.log afterwards'
    return
}
if ($Remove) { foreach ($n in 'ACR.IIS', 'ACR.CertReq') { if (Get-PSSessionConfiguration -Name $n -ErrorAction SilentlyContinue) { Unregister-PSSessionConfiguration -Name $n -Force; "unregistered $n" } }; return }
$mod = 'C:\Program Files\WindowsPowerShell\Modules\ACRJea'
New-Item -ItemType Directory -Force "$mod\RoleCapabilities", 'C:\ProgramData\ACR\JEA\Transcripts' | Out-Null
$src = Get-Content -Raw (Join-Path $PSScriptRoot 'ACRJea.psm1')
Set-Content -Path "$mod\ACRJea.psm1" -Value ($src.Replace('@@TEMPLATES@@', $Templates).Replace('@@CACONFIG@@', $CaConfig.Replace("'", "''"))) -Encoding UTF8
New-ModuleManifest -Path "$mod\ACRJea.psd1" -RootModule 'ACRJea.psm1' -ModuleVersion '1.0.0' -Author 'ACR' -Description 'ACR JEA functions'
New-PSRoleCapabilityFile -Path "$mod\RoleCapabilities\AcrIis.psrc" -ModulesToImport 'ACRJea' `
  -VisibleFunctions 'Get-AcrInfo', 'Find-AcrCert', 'Get-AcrCertName', 'Import-AcrPfx', 'Get-AcrSslCert', 'Get-AcrSslAll', 'Set-AcrSslCert', 'Remove-AcrSslCert', 'Remove-AcrCert', 'Get-AcrSiteHttpsCount', 'Get-AcrInventory'
New-PSRoleCapabilityFile -Path "$mod\RoleCapabilities\AcrCertreq.psrc" -ModulesToImport 'ACRJea' -VisibleFunctions 'Submit-AcrCsr', 'Get-AcrIssued', 'Test-AcrCa', 'Revoke-AcrCert'
# lock the module so only administrators/SYSTEM can change it (the role files define what JEA users may do)
icacls $mod /inheritance:r /grant:r 'BUILTIN\Administrators:(OI)(CI)F' 'NT AUTHORITY\SYSTEM:(OI)(CI)F' 'BUILTIN\Users:(OI)(CI)RX' | Out-Null
$t = 'C:\ProgramData\ACR\JEA\Transcripts'
icacls $t /inheritance:r /grant:r 'BUILTIN\Administrators:(OI)(CI)F' 'NT AUTHORITY\SYSTEM:(OI)(CI)F' | Out-Null
function Reg($name, $roles, [bool]$virtual) {
    $p = "$env:TEMP\$name.pssc"
    $a = @{ Path = $p; SessionType = 'RestrictedRemoteServer'; TranscriptDirectory = $t; RoleDefinitions = $roles; LanguageMode = 'NoLanguage' }
    if ($virtual) { $a.RunAsVirtualAccount = $true }
    New-PSSessionConfigurationFile @a
    if (-not (Test-PSSessionConfigurationFile $p)) { throw "invalid $p" }
    if (Get-PSSessionConfiguration -Name $name -ErrorAction SilentlyContinue) { Unregister-PSSessionConfiguration -Name $name -Force -NoServiceRestart }
    Register-PSSessionConfiguration -Name $name -Path $p -Force -NoServiceRestart | Out-Null
    Remove-Item $p -Force; "registered $name"
}
Reg 'ACR.IIS' @{ $IisAccount = @{ RoleCapabilities = 'AcrIis' } } $true
if ($CertreqAccount) { if (-not $CaConfig) { throw '-CaConfig is required with -CertreqAccount' }; Reg 'ACR.CertReq' @{ $CertreqAccount = @{ RoleCapabilities = 'AcrCertreq' } } $false }
Restart-Service WinRM
Get-PSSessionConfiguration | Where-Object Name -like 'ACR.*' | ForEach-Object { "$($_.Name) virtual=$($_.RunAsVirtualAccount) $($_.Permission)" }
Unregister-ScheduledTask -TaskName 'ACR-JEA-Install' -Confirm:$false -ErrorAction SilentlyContinue
'done'
