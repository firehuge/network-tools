# Matt's Master IT Tool (MMIT) Windows agent installer - run in an elevated PowerShell. Idempotent: re-run to upgrade.
# $env:MMIT_SERVER / $env:MMIT_TOKEN / $env:MMIT_INSECURE=1 are set by the one-liner from the Add Agent wizard.
$ErrorActionPreference = "Stop"; $S = $env:MMIT_SERVER; $D = "$env:ProgramData\MMITAgent"; $ins = ($env:MMIT_INSECURE -eq "1")
if (-not $S) { throw "Set `$env:MMIT_SERVER" }
# -Insecure (self-signed lab cert): a compiled policy, because a scriptblock callback fails with 'no Runspace' under remoting/RMM/scheduled runs
if ($ins) { Add-Type 'using System.Net; using System.Security.Cryptography.X509Certificates; public class MmitTrustAll : ICertificatePolicy { public bool CheckValidationResult(ServicePoint s, X509Certificate c, WebRequest r, int p) { return true; } }' -ErrorAction SilentlyContinue; [System.Net.ServicePointManager]::CertificatePolicy = New-Object MmitTrustAll }
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13 } catch { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 }
New-Item -ItemType Directory -Force $D | Out-Null
# migrate legacy ITOps agent
if (Get-ScheduledTask -TaskName "ITOps One Agent" -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName "ITOps One Agent" -Confirm:$false }
if ((Test-Path "$env:ProgramData\ITOpsAgent\agent.key") -and -not (Test-Path "$D\agent.key")) { Copy-Item "$env:ProgramData\ITOpsAgent\agent.key" "$D\agent.key" }
Invoke-WebRequest -UseBasicParsing "$S/agent/download/windows-agent" -OutFile "$D\mmit-agent.ps1"
$flag = if ($ins) { "-Insecure" } else { "" }
# Opt-in (off by default): $env:MMIT_ENABLE_PATCHING=1 lets MMIT run admin-approved Windows Update installs through this agent.
if ($env:MMIT_ENABLE_PATCHING -eq "1") { Set-Content -Path "$D\patching-enabled" -Value "1" }
if (-not (Test-Path "$D\agent.key")) { & powershell -NoProfile -ExecutionPolicy Bypass -File "$D\mmit-agent.ps1" -Server $S -Enroll $env:MMIT_TOKEN $flag }
$a = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$D\mmit-agent.ps1`" -Server $S $flag"
$t = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName "MMIT Agent" -Action $a -Trigger $t -User "SYSTEM" -RunLevel Highest -Force | Out-Null
Write-Output "MMIT agent installed: scheduled task 'MMIT Agent' (SYSTEM, every 1 min)."
