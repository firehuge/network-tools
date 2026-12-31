<#
.SYNOPSIS
AWS Account Mapper - Read-Only Collector (PowerShell CLI)
Pull-only: uses the shared AwsCollectorCore.psm1 allowlisted wrapper.
By default, collects all GovCloud regions (us-gov-west-1, us-gov-east-1), or all enabled Commercial regions.
#>
[CmdletBinding()]
param(
    [ValidateSet("aws-us-gov", "aws")]
    [string]$Partition = "aws-us-gov",
    [string]$Profile = "",
    [string[]]$Regions = @(),
    [switch]$AllRegions,
    [string]$OutputDir = "./aws-mapper-output",
    [switch]$IncludeSecurityGroups,   # kept for compatibility; security groups are collected by default
    [switch]$IncludeInstances,        # kept for compatibility; instance summaries are collected by default
    [switch]$NoSecurityGroups,
    [switch]$NoInstances,
    [switch]$IncludeResolver,         # kept for compatibility; Route 53 Resolver is collected by default
    [switch]$NoResolver,
    [switch]$Zip,
    [string]$EndpointUrl = ""
)

Set-StrictMode -Version Latest
if ($PSVersionTable.PSVersion.Major -lt 6) {
    # Windows PowerShell 5.1 serializes some arrays as {"value":[...],"Count":n}; drop that legacy type data.
    Remove-TypeData -TypeName System.Array -ErrorAction SilentlyContinue
}
$ErrorActionPreference = "Stop"

Import-Module (Join-Path $PSScriptRoot "AwsCollectorCore.psm1") -Force

$collectParams = @{
    Partition             = $Partition
    Profile               = $Profile
    Regions               = $Regions
    AllRegions            = [bool]$AllRegions
    IncludeSecurityGroups = -not $NoSecurityGroups
    IncludeInstances      = -not $NoInstances
    IncludeResolver       = -not $NoResolver
    EndpointUrl           = $EndpointUrl
    OnProgress            = { param($msg, $pct) Write-Host "[$pct%] $msg" }
}
$bundle = Invoke-AwsAccountCollection @collectParams

if (-not (Test-Path -LiteralPath $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

$stamp = [DateTime]::UtcNow.ToString("yyyyMMddTHHmmssZ")
$fileName = "aws-bundle-$($bundle.accountId)-$stamp.json"
$bundlePath = Join-Path $OutputDir $fileName
$json = $bundle | ConvertTo-Json -Depth 30
$utf8NoBom = New-Object System.Text.UTF8Encoding -ArgumentList $false
[System.IO.File]::WriteAllText($bundlePath, $json, $utf8NoBom)
Write-Host "[+] Wrote bundle: $bundlePath"

if ($Zip) {
    $zipPath = [System.IO.Path]::ChangeExtension($bundlePath, ".zip")
    Compress-Archive -LiteralPath $bundlePath -DestinationPath $zipPath -Force
    Write-Host "[+] Wrote zip: $zipPath"
}

$okCount = @($bundle.manifest | Where-Object { $_.status -eq "ok" }).Count
$deniedCount = @($bundle.manifest | Where-Object { $_.status -eq "access_denied" }).Count
$naCount = @($bundle.manifest | Where-Object { $_.status -eq "not_available_in_partition" }).Count
$errCount = @($bundle.manifest | Where-Object { $_.status -in @("error", "throttled", "expired_token") }).Count
Write-Host "[*] Summary: ok=$okCount access_denied=$deniedCount not_available=$naCount errors=$errCount"
