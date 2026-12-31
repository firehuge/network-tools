# AWS Account Mapper - Shared Read-Only Collector Core Module
# Compatible with Windows PowerShell 5.1 and PowerShell 7+ (Windows/Linux/macOS).
# Single source of truth for the read-only allowlist, AWS CLI wrapper, VPN PSK
# sanitizer, credential block parser, and account collection engine.

Set-StrictMode -Version Latest
if ($PSVersionTable.PSVersion.Major -lt 6) {
    # Windows PowerShell 5.1 serializes some arrays as {"value":[...],"Count":n}; drop that legacy type data.
    Remove-TypeData -TypeName System.Array -ErrorAction SilentlyContinue
}

$script:ToolVersion = "0.3.4-beta"

# Central strict allowlist: "service:operation"
# Only read-only operations are permitted. Any other call is refused before invoking AWS CLI.
$script:AllowedOperations = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
@(
    "sts:get-caller-identity",
    "iam:list-account-aliases",
    "organizations:describe-organization",
    "organizations:list-accounts",
    "organizations:describe-account",
    "ec2:describe-regions",
    "ec2:describe-vpcs",
    "ec2:describe-subnets",
    "ec2:describe-route-tables",
    "ec2:describe-internet-gateways",
    "ec2:describe-egress-only-internet-gateways",
    "ec2:describe-nat-gateways",
    "ec2:describe-vpc-peering-connections",
    "ec2:describe-vpc-endpoints",
    "ec2:describe-vpc-endpoint-services",
    "ec2:describe-vpc-endpoint-service-configurations",
    "ec2:describe-vpc-endpoint-connections",
    "ec2:describe-transit-gateways",
    "ec2:describe-transit-gateway-attachments",
    "ec2:describe-transit-gateway-vpc-attachments",
    "ec2:describe-transit-gateway-peering-attachments",
    "ec2:describe-transit-gateway-route-tables",
    "ec2:search-transit-gateway-routes",
    "ec2:describe-vpn-gateways",
    "ec2:describe-customer-gateways",
    "ec2:describe-vpn-connections",
    "ec2:describe-network-interfaces",
    "ec2:describe-security-groups",
    "ec2:describe-network-acls",
    "ec2:describe-instances",
    "ec2:describe-prefix-lists",
    "ec2:describe-managed-prefix-lists",
    "ec2:describe-images",
    "ec2:describe-addresses",
    "ec2:get-transit-gateway-route-table-associations",
    "ec2:get-transit-gateway-route-table-propagations",
    "elbv2:describe-load-balancers",
    "elbv2:describe-target-groups",
    "elbv2:describe-target-health",
    "elbv2:describe-listeners",
    "elbv2:describe-load-balancer-attributes",
    "elb:describe-load-balancers",
    "directconnect:describe-connections",
    "directconnect:describe-virtual-interfaces",
    "directconnect:describe-direct-connect-gateways",
    "directconnect:describe-direct-connect-gateway-associations",
    "directconnect:describe-direct-connect-gateway-attachments",
    "network-firewall:list-firewalls",
    "network-firewall:describe-firewall",
    "ram:get-resource-shares",
    "ram:get-resource-share-associations",
    "route53resolver:list-resolver-endpoints",
    "route53resolver:list-resolver-rules",
    "route53resolver:list-resolver-rule-associations"
) | ForEach-Object { [void]$script:AllowedOperations.Add($_) }

function Get-SafeProp {
    param($Obj, [string]$Name)
    if ($null -eq $Obj) { return $null }
    if ($Obj -is [System.Collections.IDictionary]) {
        if ($Obj.Contains($Name)) { return $Obj[$Name] }
        return $null
    }
    $p = $Obj.PSObject.Properties[$Name]; if ($null -ne $p) { return $p.Value }
    return $null
}

function Get-AwsMapperAllowedOperations {
    return @($script:AllowedOperations)
}

function Test-AwsMapperAllowedOperation {
    param(
        [Parameter(Mandatory=$true)][string]$Service,
        [Parameter(Mandatory=$true)][string]$Operation
    )
    return $script:AllowedOperations.Contains(("$Service" + ":" + "$Operation"))
}

function Get-AwsCliExecutable {
    $cmd = Get-Command "aws" -ErrorAction SilentlyContinue
    if ($null -ne $cmd) {
        return $cmd.Source
    }
    return $null
}

function Get-AwsCliProfiles {
    $profiles = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    $homeDir = [System.Environment]::GetFolderPath("UserProfile")
    if ([string]::IsNullOrWhiteSpace($homeDir)) { $homeDir = $env:HOME }
    if ([string]::IsNullOrWhiteSpace($homeDir)) { return @() }
    $awsDir = Join-Path $homeDir ".aws"
    foreach ($fname in @("config", "credentials")) {
        $fpath = Join-Path $awsDir $fname
        if (Test-Path -LiteralPath $fpath) {
            foreach ($line in (Get-Content -LiteralPath $fpath -ErrorAction SilentlyContinue)) {
                if ($line -match '^\s*\[(?:profile\s+)?([^\]]+)\]\s*$') {
                    $p = $Matches[1].Trim()
                    if (-not [string]::IsNullOrWhiteSpace($p)) { [void]$profiles.Add($p) }
                }
            }
        }
    }
    return @($profiles | Sort-Object)
}

function ConvertFrom-AwsPortalCredentialBlock {
    param(
        [Parameter(Mandatory=$false)][string]$RawText = ""
    )
    $result = [ordered]@{
        accessKeyId     = ""
        secretAccessKey = ""
        sessionToken    = ""
        profileHint     = ""
        format          = "unknown"
        warnings        = @()
        hasAccessKey    = $false
        hasSecret       = $false
        hasSessionToken = $false
    }
    if ([string]::IsNullOrWhiteSpace($RawText)) {
        return $result
    }

    $normalized = $RawText.Replace([string][char]13 + [string][char]10, [string][char]10).Replace([string][char]13, [string][char]10)
    $lines = $normalized.Split([char]10)
    $plainLines = @()

    foreach ($rawLine in $lines) {
        $line = $rawLine.Trim()
        if ([string]::IsNullOrWhiteSpace($line) -or $line.StartsWith("#")) { continue }

        if ($line -match '^\[([^\]]+)\]$') {
            $result.profileHint = $Matches[1].Trim()
            if ($result.format -eq "unknown") { $result.format = "ini" }
            continue
        }

        if ($line -match '^(?:export\s+)?(AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN)\s*=\s*(.+)$') {
            if ($result.format -eq "unknown") { $result.format = "bash" }
            $k = $Matches[1].ToUpperInvariant()
            $v = $Matches[2].Trim()
            if (($v.StartsWith('"') -and $v.EndsWith('"')) -or ($v.StartsWith("'") -and $v.EndsWith("'"))) {
                if ($v.Length -ge 2) { $v = $v.Substring(1, $v.Length - 2) }
            }
            $v = $v.Trim()
            if ($k -eq "AWS_ACCESS_KEY_ID") { $result.accessKeyId = $v }
            elseif ($k -eq "AWS_SECRET_ACCESS_KEY") { $result.secretAccessKey = $v }
            elseif ($k -eq "AWS_SESSION_TOKEN") { $result.sessionToken = $v }
            continue
        }

        if ($line -match '^\$Env:(AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN)\s*=\s*(.+)$') {
            $result.format = "powershell"
            $k = $Matches[1].ToUpperInvariant()
            $v = $Matches[2].Trim()
            if (($v.StartsWith('"') -and $v.EndsWith('"')) -or ($v.StartsWith("'") -and $v.EndsWith("'"))) {
                if ($v.Length -ge 2) { $v = $v.Substring(1, $v.Length - 2) }
            }
            $v = $v.Trim()
            if ($k -eq "AWS_ACCESS_KEY_ID") { $result.accessKeyId = $v }
            elseif ($k -eq "AWS_SECRET_ACCESS_KEY") { $result.secretAccessKey = $v }
            elseif ($k -eq "AWS_SESSION_TOKEN") { $result.sessionToken = $v }
            continue
        }

        if ($line -match '^set\s+(AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN)\s*=\s*(.+)$') {
            $result.format = "cmd"
            $k = $Matches[1].ToUpperInvariant()
            $v = $Matches[2].Trim().Trim('"').Trim("'")
            if ($k -eq "AWS_ACCESS_KEY_ID") { $result.accessKeyId = $v }
            elseif ($k -eq "AWS_SECRET_ACCESS_KEY") { $result.secretAccessKey = $v }
            elseif ($k -eq "AWS_SESSION_TOKEN") { $result.sessionToken = $v }
            continue
        }

        if ($line -match '^(aws_access_key_id|aws_secret_access_key|aws_session_token)\s*=\s*(.+)$') {
            $result.format = "ini"
            $k = $Matches[1].ToLowerInvariant()
            $v = $Matches[2].Trim().Trim('"').Trim("'")
            if ($k -eq "aws_access_key_id") { $result.accessKeyId = $v }
            elseif ($k -eq "aws_secret_access_key") { $result.secretAccessKey = $v }
            elseif ($k -eq "aws_session_token") { $result.sessionToken = $v }
            continue
        }

        $plainLines += $line
    }

    if ([string]::IsNullOrWhiteSpace($result.accessKeyId) -and $plainLines.Count -ge 2) {
        $result.format = "plain"
        $result.accessKeyId = $plainLines[0].Trim().Trim('"').Trim("'")
        $result.secretAccessKey = $plainLines[1].Trim().Trim('"').Trim("'")
        if ($plainLines.Count -ge 3) {
            $result.sessionToken = $plainLines[2].Trim().Trim('"').Trim("'")
        }
    }

    $result.hasAccessKey = -not [string]::IsNullOrWhiteSpace($result.accessKeyId)
    $result.hasSecret = -not [string]::IsNullOrWhiteSpace($result.secretAccessKey)
    $result.hasSessionToken = -not [string]::IsNullOrWhiteSpace($result.sessionToken)

    $warns = @()
    if ($result.hasAccessKey -and $result.accessKeyId.StartsWith("ASIA") -and (-not $result.hasSessionToken)) {
        $warns += "Temporary access key (ASIA...) detected without a Session Token. Copy all three lines from your AWS access portal."
    }
    if ($result.hasAccessKey -and $result.accessKeyId.StartsWith("AKIA")) {
        $warns += "Long-term IAM user key (AKIA...) detected. Temporary SSO/access-portal credentials are recommended."
    }
    if (-not $result.hasAccessKey -or -not $result.hasSecret) {
        $warns += "Could not find both Access Key ID and Secret Access Key in the pasted text."
    }
    $result.warnings = @($warns)
    return $result
}

function Resolve-AwsErrorKind {
    param([string]$ErrorText)
    if ($ErrorText -match 'ExpiredToken|ExpiredTokenException') { return "expired_token" }
    if ($ErrorText -match 'AccessDenied|UnauthorizedOperation|AuthFailure|AccessDeniedException|Forbidden') { return "access_denied" }
    if ($ErrorText -match 'Could not connect to the endpoint|UnknownEndpoint|EndpointConnectionError|InvalidAction|NotImplemented|not available in|not supported in|OptInRequired|SubscriptionRequiredException|AWSOrganizationsNotInUseException') { return "not_available_in_partition" }
    if ($ErrorText -match 'Throttling|RequestLimitExceeded|TooManyRequestsException|SlowDown') { return "throttled" }
    return "error"
}

function Format-CliArg {
    param([string]$Arg)
    if ($Arg -match '[\s"]') {
        return '"' + ($Arg -replace '"', '\"') + '"'
    }
    return $Arg
}

function Invoke-AwsReadOnly {
    param(
        [Parameter(Mandatory=$true)][string]$Service,
        [Parameter(Mandatory=$true)][string]$Operation,
        [Parameter(Mandatory=$false)][string]$Region = "",
        [Parameter(Mandatory=$false)][string[]]$ExtraArgs = @(),
        [Parameter(Mandatory=$false)][string]$Profile = "",
        [Parameter(Mandatory=$false)][hashtable]$Credentials = $null,
        [Parameter(Mandatory=$false)][string]$EndpointUrl = "",
        [Parameter(Mandatory=$false)][int]$MaxRetries = 3
    )

    if (-not (Test-AwsMapperAllowedOperation -Service $Service -Operation $Operation)) {
        throw "FATAL: Refused non-allowlisted operation '$Service $Operation' (read-only enforcement)."
    }

    $awsBin = Get-AwsCliExecutable
    if ([string]::IsNullOrWhiteSpace($awsBin)) {
        return [ordered]@{ ok = $false; status = "error"; error = "AWS CLI ('aws') not found in PATH."; data = $null }
    }

    $argList = New-Object 'System.Collections.Generic.List[string]'
    $argList.Add($Service)
    $argList.Add($Operation)
    $argList.Add("--output")
    $argList.Add("json")
    if (-not [string]::IsNullOrWhiteSpace($Profile)) {
        $argList.Add("--profile")
        $argList.Add($Profile)
    }
    if (-not [string]::IsNullOrWhiteSpace($Region)) {
        $argList.Add("--region")
        $argList.Add($Region)
    }
    if (-not [string]::IsNullOrWhiteSpace($EndpointUrl)) {
        $argList.Add("--endpoint-url")
        $argList.Add($EndpointUrl)
    }
    foreach ($ea in $ExtraArgs) {
        if ($null -ne $ea) { $argList.Add([string]$ea) }
    }

    $attempt = 1
    while ($attempt -le $MaxRetries) {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $awsBin
        $psi.Arguments = (($argList | ForEach-Object { Format-CliArg $_ }) -join " ")
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true
        $psi.EnvironmentVariables["AWS_PAGER"] = ""
        $psi.EnvironmentVariables["AWS_EC2_METADATA_DISABLED"] = "true"

        if ($null -ne $Credentials -and (-not [string]::IsNullOrWhiteSpace($Credentials["accessKeyId"]))) {
            $psi.EnvironmentVariables["AWS_ACCESS_KEY_ID"] = [string]$Credentials["accessKeyId"]
            $psi.EnvironmentVariables["AWS_SECRET_ACCESS_KEY"] = [string]$Credentials["secretAccessKey"]
            if (-not [string]::IsNullOrWhiteSpace($Credentials["sessionToken"])) {
                $psi.EnvironmentVariables["AWS_SESSION_TOKEN"] = [string]$Credentials["sessionToken"]
            } elseif ($psi.EnvironmentVariables.ContainsKey("AWS_SESSION_TOKEN")) {
                $psi.EnvironmentVariables.Remove("AWS_SESSION_TOKEN")
            }
            if ($psi.EnvironmentVariables.ContainsKey("AWS_PROFILE")) {
                $psi.EnvironmentVariables.Remove("AWS_PROFILE")
            }
        }

        $proc = New-Object System.Diagnostics.Process
        $proc.StartInfo = $psi
        try {
            [void]$proc.Start()
            $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
            $stderrTask = $proc.StandardError.ReadToEndAsync()
            $proc.WaitForExit()
            $stdout = $stdoutTask.GetAwaiter().GetResult()
            $stderr = $stderrTask.GetAwaiter().GetResult()
            $exitCode = $proc.ExitCode
        } finally {
            $proc.Dispose()
        }

        if ($exitCode -eq 0) {
            $parsed = $null
            if (-not [string]::IsNullOrWhiteSpace($stdout)) {
                $parsed = $stdout | ConvertFrom-Json
            }
            return [ordered]@{ ok = $true; status = "ok"; error = ""; data = $parsed }
        }

        $errClean = (($stderr.Replace([string][char]13, " ").Replace([string][char]10, " ")) -replace "\s+", " ").Trim()
        if ($null -ne $Credentials) {
            foreach ($k in @("accessKeyId", "secretAccessKey", "sessionToken")) {
                $sv = [string]$Credentials[$k]
                if (-not [string]::IsNullOrWhiteSpace($sv) -and $sv.Length -ge 6) {
                    $errClean = $errClean.Replace($sv, "[REDACTED]")
                }
            }
        }
        if ($errClean.Length -gt 300) { $errClean = $errClean.Substring(0, 300) }
        $kind = Resolve-AwsErrorKind -ErrorText $errClean

        if ($kind -eq "throttled" -and $attempt -lt $MaxRetries) {
            Start-Sleep -Seconds ($attempt * 2)
            $attempt++
            continue
        }

        return [ordered]@{ ok = $false; status = $kind; error = $errClean; data = $null }
    }
}

function Remove-VpnConnectionSecrets {
    param($Payload)
    if ($null -eq $Payload) { return $Payload }
    if (($null -ne $Payload.PSObject.Properties["VpnConnections"]) -and $null -ne $Payload.VpnConnections) {
        foreach ($vpn in $Payload.VpnConnections) {
            if (($null -ne $vpn.PSObject.Properties["CustomerGatewayConfiguration"])) {
                $vpn.PSObject.Properties.Remove("CustomerGatewayConfiguration")
            }
            if (($null -ne $vpn.PSObject.Properties["Options"]) -and $null -ne $vpn.Options) {
                if (($null -ne $vpn.Options.PSObject.Properties["TunnelOptions"]) -and $null -ne $vpn.Options.TunnelOptions) {
                    foreach ($to in $vpn.Options.TunnelOptions) {
                        if (($null -ne $to.PSObject.Properties["PreSharedKey"])) {
                            $to.PSObject.Properties.Remove("PreSharedKey")
                        }
                    }
                }
            }
        }
    }
    return $Payload
}

function ConvertTo-EniSummary {
    param($Payload)
    $items = @()
    if ($null -ne $Payload -and (($null -ne $Payload.PSObject.Properties["NetworkInterfaces"])) -and $null -ne $Payload.NetworkInterfaces) {
        foreach ($eni in $Payload.NetworkInterfaces) {
            $att = $null
            if (($null -ne $eni.PSObject.Properties["Attachment"]) -and $null -ne $eni.Attachment) {
                $att = [ordered]@{
                    InstanceId   = if (($null -ne $eni.Attachment.PSObject.Properties["InstanceId"])) { $eni.Attachment.InstanceId } else { $null }
                    AttachmentId = if (($null -ne $eni.Attachment.PSObject.Properties["AttachmentId"])) { $eni.Attachment.AttachmentId } else { $null }
                    Status       = if (($null -ne $eni.Attachment.PSObject.Properties["Status"])) { $eni.Attachment.Status } else { $null }
                }
            }
            $groups = @()
            if (($null -ne $eni.PSObject.Properties["Groups"]) -and $null -ne $eni.Groups) {
                foreach ($g in $eni.Groups) {
                    $groups += [ordered]@{ GroupId = $g.GroupId; GroupName = $g.GroupName }
                }
            }
            $items += [ordered]@{
                NetworkInterfaceId = $eni.NetworkInterfaceId
                SubnetId           = if (($null -ne $eni.PSObject.Properties["SubnetId"])) { $eni.SubnetId } else { $null }
                VpcId              = if (($null -ne $eni.PSObject.Properties["VpcId"])) { $eni.VpcId } else { $null }
                AvailabilityZone   = if (($null -ne $eni.PSObject.Properties["AvailabilityZone"])) { $eni.AvailabilityZone } else { $null }
                Description        = if (($null -ne $eni.PSObject.Properties["Description"])) { $eni.Description } else { "" }
                InterfaceType      = if (($null -ne $eni.PSObject.Properties["InterfaceType"])) { $eni.InterfaceType } else { "" }
                OwnerId            = if (($null -ne $eni.PSObject.Properties["OwnerId"])) { $eni.OwnerId } else { "" }
                PrivateIpAddress   = if (($null -ne $eni.PSObject.Properties["PrivateIpAddress"])) { $eni.PrivateIpAddress } else { $null }
                Status             = if (($null -ne $eni.PSObject.Properties["Status"])) { $eni.Status } else { "" }
                RequesterId        = if (($null -ne $eni.PSObject.Properties["RequesterId"])) { $eni.RequesterId } else { $null }
                Attachment         = $att
                Groups             = $groups
            }
        }
    }
    return [ordered]@{ NetworkInterfaces = $items }
}

function ConvertTo-InstanceSummary {
    param($Payload)
    $items = @()
    if ($null -ne $Payload -and (($null -ne $Payload.PSObject.Properties["Reservations"])) -and $null -ne $Payload.Reservations) {
        foreach ($res in $Payload.Reservations) {
            if ($null -eq $res.Instances) { continue }
            foreach ($inst in $res.Instances) {
                $stateName = "unknown"
                if (($null -ne $inst.PSObject.Properties["State"]) -and $null -ne $inst.State) { $stateName = $inst.State.Name }
                $az = $null
                if (($null -ne $inst.PSObject.Properties["Placement"]) -and $null -ne $inst.Placement) { $az = $inst.Placement.AvailabilityZone }
                $nis = @()
                if (($null -ne $inst.PSObject.Properties["NetworkInterfaces"]) -and $null -ne $inst.NetworkInterfaces) {
                    foreach ($ni in $inst.NetworkInterfaces) {
                        $nis += [ordered]@{
                            NetworkInterfaceId = $ni.NetworkInterfaceId
                            SubnetId           = if (($null -ne $ni.PSObject.Properties["SubnetId"])) { $ni.SubnetId } else { $null }
                            SourceDestCheck    = if (($null -ne $ni.PSObject.Properties["SourceDestCheck"])) { $ni.SourceDestCheck } else { $null }
                            PrivateIpAddress   = if (($null -ne $ni.PSObject.Properties["PrivateIpAddress"])) { $ni.PrivateIpAddress } else { $null }
                            PrivateIpAddresses = @(if (($null -ne $ni.PSObject.Properties["PrivateIpAddresses"]) -and $null -ne $ni.PrivateIpAddresses) { foreach ($pip in $ni.PrivateIpAddresses) { [ordered]@{ PrivateIpAddress = $pip.PrivateIpAddress; Primary = $pip.Primary } } })
                        }
                    }
                }
                $items += [ordered]@{
                    InstanceId        = $inst.InstanceId
                    ImageId           = if (($null -ne $inst.PSObject.Properties["ImageId"])) { $inst.ImageId } else { $null }
                    InstanceType      = if (($null -ne $inst.PSObject.Properties["InstanceType"])) { $inst.InstanceType } else { $null }
                    VpcId             = if (($null -ne $inst.PSObject.Properties["VpcId"])) { $inst.VpcId } else { $null }
                    SubnetId          = if (($null -ne $inst.PSObject.Properties["SubnetId"])) { $inst.SubnetId } else { $null }
                    SourceDestCheck   = if (($null -ne $inst.PSObject.Properties["SourceDestCheck"])) { $inst.SourceDestCheck } else { $null }
                    ProductCodes      = if (($null -ne $inst.PSObject.Properties["ProductCodes"]) -and $null -ne $inst.ProductCodes) { @($inst.ProductCodes) } else { @() }
                    State             = $stateName
                    PrivateIpAddress  = if (($null -ne $inst.PSObject.Properties["PrivateIpAddress"])) { $inst.PrivateIpAddress } else { $null }
                    PublicIpAddress   = if (($null -ne $inst.PSObject.Properties["PublicIpAddress"])) { $inst.PublicIpAddress } else { $null }
                    Placement         = [ordered]@{ AvailabilityZone = $az }
                    NetworkInterfaces = $nis
                    Tags              = if (($null -ne $inst.PSObject.Properties["Tags"]) -and $null -ne $inst.Tags) { @($inst.Tags) } else { @() }
                }
            }
        }
    }
    return [ordered]@{ Instances = $items }
}

function Test-AwsMapperConnection {
    param(
        [string]$Partition = "aws-us-gov",
        [string]$Profile = "",
        [hashtable]$Credentials = $null,
        [string]$EndpointUrl = ""
    )
    $defaultRegion = if ($Partition -eq "aws") { "us-east-1" } else { "us-gov-west-1" }
    $r = Invoke-AwsReadOnly -Service "sts" -Operation "get-caller-identity" -Region $defaultRegion -Profile $Profile -Credentials $Credentials -EndpointUrl $EndpointUrl
    if (-not $r.ok) {
        return [ordered]@{
            ok      = $false
            status  = $r.status
            error   = $r.error
            expired = ($r.status -eq "expired_token")
        }
    }
    $arn = [string]$r.data.Arn
    $detectedPartition = $Partition
    if ($arn.StartsWith("arn:aws-us-gov:")) { $detectedPartition = "aws-us-gov" }
    elseif ($arn.StartsWith("arn:aws:")) { $detectedPartition = "aws" }

    return [ordered]@{
        ok        = $true
        status    = "ok"
        accountId = [string]$r.data.Account
        arn       = $arn
        userId    = [string]$r.data.UserId
        partition = $detectedPartition
    }
}

function Invoke-AwsAccountCollection {
    param(
        [string]$Partition = "aws-us-gov",
        [string]$Profile = "",
        [hashtable]$Credentials = $null,
        [string[]]$Regions = @(),
        [switch]$AllRegions,
        [bool]$IncludeSecurityGroups = $true,
        [bool]$IncludeInstances = $true,
        [bool]$IncludeResolver = $true,
        [string]$EndpointUrl = "",
        [scriptblock]$OnProgress = $null
    )

    $emit = {
        param([string]$msg, [int]$pct)
        if ($null -ne $OnProgress) { & $OnProgress $msg $pct }
    }

    & $emit "Verifying caller identity (sts get-caller-identity)..." 2
    $idRes = Test-AwsMapperConnection -Partition $Partition -Profile $Profile -Credentials $Credentials -EndpointUrl $EndpointUrl
    if (-not $idRes.ok) {
        throw "sts get-caller-identity failed ($($idRes.status)): $($idRes.error)"
    }

    $accountId = $idRes.accountId
    $detectedPartition = $idRes.partition
    $defaultRegion = if ($detectedPartition -eq "aws") { "us-east-1" } else { "us-gov-west-1" }
    & $emit "Connected to account $accountId ($detectedPartition)" 5

    $manifest = New-Object 'System.Collections.Generic.List[object]'
    $globalData = [ordered]@{}
    $regionalData = [ordered]@{}

    $record = {
        param([string]$scope, [string]$svc, [string]$op, [string]$st, [string]$err)
        $manifest.Add([ordered]@{
            scope     = $scope
            service   = $svc
            operation = $op
            status    = $st
            error     = $err
        })
    }

    $setGlobal = {
        param([string]$svc, [string]$op, $val)
        if (-not $globalData.Contains($svc)) { $globalData[$svc] = [ordered]@{} }
        $globalData[$svc][$op] = $val
    }

    $setRegional = {
        param([string]$reg, [string]$svc, [string]$op, $val)
        if (-not $regionalData.Contains($reg)) { $regionalData[$reg] = [ordered]@{} }
        if (-not $regionalData[$reg].Contains($svc)) { $regionalData[$reg][$svc] = [ordered]@{} }
        $regionalData[$reg][$svc][$op] = $val
    }

    $commonAuth = @{
        Profile     = $Profile
        Credentials = $Credentials
        EndpointUrl = $EndpointUrl
    }

    # Global calls
    $accountAlias = ""
    $rAlias = Invoke-AwsReadOnly -Service "iam" -Operation "list-account-aliases" -Region $defaultRegion @commonAuth
    if ($rAlias.ok) {
        $aliases = @(Get-SafeProp $rAlias.data "AccountAliases")
        if ($aliases.Count -gt 0 -and $null -ne $aliases[0]) {
            $accountAlias = [string]$aliases[0]
        }
        & $setGlobal "iam" "list-account-aliases" $rAlias.data
        & $record "global" "iam" "list-account-aliases" "ok" ""
    } else {
        & $record "global" "iam" "list-account-aliases" $rAlias.status $rAlias.error
    }

    foreach ($orgOp in @("describe-organization", "list-accounts")) {
        $rOrg = Invoke-AwsReadOnly -Service "organizations" -Operation $orgOp -Region $defaultRegion @commonAuth
        if ($rOrg.ok) {
            & $setGlobal "organizations" $orgOp $rOrg.data
            & $record "global" "organizations" $orgOp "ok" ""
        } else {
            & $record "global" "organizations" $orgOp $rOrg.status $rOrg.error
        }
    }
    # Organization account name of this account (optional; needs organizations:DescribeAccount).
    $rDesc = Invoke-AwsReadOnly -Service "organizations" -Operation "describe-account" -Region $defaultRegion -ExtraArgs @("--account-id", [string]$accountId) @commonAuth
    if ($rDesc.ok) {
        $acc = Get-SafeProp $rDesc.data "Account"
        & $setGlobal "organizations" "describe-account" ([ordered]@{ Account = [ordered]@{ Id = (Get-SafeProp $acc "Id"); Name = (Get-SafeProp $acc "Name"); Status = (Get-SafeProp $acc "Status") } })
        & $record "global" "organizations" "describe-account" "ok" ""
    } else {
        & $record "global" "organizations" "describe-account" $rDesc.status $rDesc.error
    }

    # Resolve regions
    $targetRegions = @()
    if ($Regions.Count -gt 0) {
        $targetRegions = @($Regions | ForEach-Object { $_.Trim() } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    } elseif ($AllRegions -or $detectedPartition -eq "aws") {
        $rReg = Invoke-AwsReadOnly -Service "ec2" -Operation "describe-regions" -Region $defaultRegion @commonAuth
        $regList = @(Get-SafeProp $rReg.data "Regions")
        if ($rReg.ok -and $regList.Count -gt 0 -and $null -ne $regList[0]) {
            & $record "global" "ec2" "describe-regions" "ok" ""
            $targetRegions = @($regList | Where-Object { (Get-SafeProp $_ "OptInStatus") -ne "not-opted-in" } | ForEach-Object { Get-SafeProp $_ "RegionName" })
        } else {
            & $record "global" "ec2" "describe-regions" $rReg.status $rReg.error
            # Region discovery failed: try both GovCloud regions, or the Commercial regions offered on the page.
            if ($detectedPartition -eq "aws") {
                $targetRegions = @("us-east-1", "us-east-2", "us-west-2", "us-west-1", "eu-west-1", "ap-southeast-1")
            } else {
                $targetRegions = @("us-gov-west-1", "us-gov-east-1")
            }
        }
    } else {
        $targetRegions = @("us-gov-west-1", "us-gov-east-1")
    }

    $regCount = [Math]::Max(1, $targetRegions.Count)
    $regIdx = 0

    foreach ($reg in $targetRegions) {
        $regIdx++
        $basePct = [int](10 + (($regIdx - 1) * 85 / $regCount))
        & $emit "Collecting region $reg ($regIdx/$regCount)..." $basePct

        $ec2Ops = @(
            @("ec2", "describe-vpcs", ""),
            @("ec2", "describe-subnets", ""),
            @("ec2", "describe-route-tables", ""),
            @("ec2", "describe-internet-gateways", ""),
            @("ec2", "describe-egress-only-internet-gateways", ""),
            @("ec2", "describe-nat-gateways", ""),
            @("ec2", "describe-vpc-peering-connections", ""),
            @("ec2", "describe-vpc-endpoints", ""),
            @("ec2", "describe-vpc-endpoint-services", ""),
            @("ec2", "describe-vpc-endpoint-service-configurations", ""),
            @("ec2", "describe-vpc-endpoint-connections", ""),
            @("ec2", "describe-transit-gateways", ""),
            @("ec2", "describe-transit-gateway-attachments", ""),
            @("ec2", "describe-transit-gateway-vpc-attachments", ""),
            @("ec2", "describe-transit-gateway-peering-attachments", ""),
            @("ec2", "describe-transit-gateway-route-tables", ""),
            @("ec2", "describe-vpn-gateways", ""),
            @("ec2", "describe-customer-gateways", ""),
            @("ec2", "describe-vpn-connections", "vpn"),
            @("ec2", "describe-network-interfaces", "eni"),
            @("ec2", "describe-managed-prefix-lists", ""),
            @("ec2", "describe-addresses", ""),
            @("ec2", "describe-security-groups", ""),
            @("ec2", "describe-network-acls", ""),
            @("ec2", "describe-instances", "instances"),
            @("elbv2", "describe-load-balancers", ""),
            @("elbv2", "describe-target-groups", ""),
            @("elb", "describe-load-balancers", ""),
            @("directconnect", "describe-connections", ""),
            @("directconnect", "describe-virtual-interfaces", ""),
            @("directconnect", "describe-direct-connect-gateways", ""),
            @("directconnect", "describe-direct-connect-gateway-associations", ""),
            @("directconnect", "describe-direct-connect-gateway-attachments", "")
        )
        if ($IncludeResolver) {
            $ec2Ops += ,@("route53resolver", "list-resolver-endpoints", "")
            $ec2Ops += ,@("route53resolver", "list-resolver-rules", "")
            $ec2Ops += ,@("route53resolver", "list-resolver-rule-associations", "")
        }

        if (-not $IncludeSecurityGroups) { $ec2Ops = @($ec2Ops | Where-Object { $_[1] -ne "describe-security-groups" }) }
        if (-not $IncludeInstances) { $ec2Ops = @($ec2Ops | Where-Object { $_[1] -ne "describe-instances" }) }
        $opIdx = 0
        $tgwRouteTables = @()
        $script:LastTargetGroups = @(); $script:LastTargetGroupsSeen = $false
        $script:LastLoadBalancers = @(); $script:LastLoadBalancersSeen = $false
        foreach ($entry in $ec2Ops) {
            $opIdx++
            $svc = $entry[0]; $op = $entry[1]; $flt = $entry[2]
            $r = Invoke-AwsReadOnly -Service $svc -Operation $op -Region $reg @commonAuth
            if ($r.ok) {
                $payload = $r.data
                if ($flt -eq "vpn") { $payload = Remove-VpnConnectionSecrets -Payload $payload }
                elseif ($flt -eq "eni") { $payload = ConvertTo-EniSummary -Payload $payload }
                elseif ($flt -eq "instances") { $payload = ConvertTo-InstanceSummary -Payload $payload }
                if ($svc -eq "elbv2" -and $op -eq "describe-target-groups") {
                    $script:LastTargetGroups = @(@(Get-SafeProp $payload "TargetGroups") | Where-Object { $null -ne $_ })
                    $script:LastTargetGroupsSeen = $true
                }
                if ($svc -eq "elbv2" -and $op -eq "describe-load-balancers") {
                    $script:LastLoadBalancers = @(@(Get-SafeProp $payload "LoadBalancers") | Where-Object { $null -ne $_ })
                    $script:LastLoadBalancersSeen = $true
                }
                & $setRegional $reg $svc $op $payload
                & $record $reg $svc $op "ok" ""
                if ($op -eq "describe-instances") {
                    # Look up only the AMIs in use, so firewall images (e.g. Palo Alto VM-Series) can be recognized.
                    $amiIds = @(@(Get-SafeProp $payload "Instances") | Where-Object { $null -ne $_ } | ForEach-Object { Get-SafeProp $_ "ImageId" } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Sort-Object -Unique)
                    if ($amiIds.Count -gt 0) {
                        $rImg = Invoke-AwsReadOnly -Service "ec2" -Operation "describe-images" -Region $reg -ExtraArgs (@("--image-ids") + $amiIds) @commonAuth
                        if ($rImg.ok) {
                            $imgs = @(@(Get-SafeProp $rImg.data "Images") | Where-Object { $null -ne $_ } | ForEach-Object {
                                [ordered]@{
                                    ImageId         = Get-SafeProp $_ "ImageId"
                                    Name            = Get-SafeProp $_ "Name"
                                    Description     = Get-SafeProp $_ "Description"
                                    ProductCodes    = @(@(Get-SafeProp $_ "ProductCodes") | Where-Object { $null -ne $_ })
                                    ImageOwnerAlias = Get-SafeProp $_ "ImageOwnerAlias"
                                }
                            })
                            & $setRegional $reg "ec2" "describe-images" ([ordered]@{ Images = $imgs })
                            & $record $reg "ec2" "describe-images" "ok" ""
                        } else {
                            & $record $reg "ec2" "describe-images" $rImg.status $rImg.error
                        }
                    }
                }
                $tgwRts = @(Get-SafeProp $payload "TransitGatewayRouteTables")
                if ($op -eq "describe-transit-gateway-route-tables" -and $tgwRts.Count -gt 0 -and $null -ne $tgwRts[0]) {
                    $tgwRouteTables = @($tgwRts | ForEach-Object { Get-SafeProp $_ "TransitGatewayRouteTableId" } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
                }
            } else {
                & $record $reg $svc $op $r.status $r.error
            }
            if (($opIdx % 6) -eq 0) {
                $subPct = [int]($basePct + ($opIdx * (70 / $regCount) / $ec2Ops.Count))
                & $emit "  $reg : $svc $op ($($r.status))" $subPct
            }
        }

        # Load balancer details: target health per target group, listeners and attributes per load balancer.
        $tgHealthMap = [ordered]@{}
        foreach ($tg in $script:LastTargetGroups) {
            $tgArn = Get-SafeProp $tg "TargetGroupArn"
            if ([string]::IsNullOrWhiteSpace($tgArn)) { continue }
            $rTh = Invoke-AwsReadOnly -Service "elbv2" -Operation "describe-target-health" -Region $reg -ExtraArgs @("--target-group-arn", $tgArn) @commonAuth
            if ($rTh.ok) {
                $tgHealthMap[$tgArn] = $rTh.data
                & $record $reg "elbv2" "describe-target-health" "ok" ""
            } else {
                & $record $reg "elbv2" "describe-target-health" $rTh.status $rTh.error
            }
        }
        if ($script:LastTargetGroupsSeen) { & $setRegional $reg "elbv2" "describe-target-health" $tgHealthMap }
        $lbListeners = [ordered]@{}
        $lbAttrs = [ordered]@{}
        foreach ($lb in $script:LastLoadBalancers) {
            $lbArn = Get-SafeProp $lb "LoadBalancerArn"
            if ([string]::IsNullOrWhiteSpace($lbArn)) { continue }
            $rLs = Invoke-AwsReadOnly -Service "elbv2" -Operation "describe-listeners" -Region $reg -ExtraArgs @("--load-balancer-arn", $lbArn) @commonAuth
            if ($rLs.ok) {
                $lbListeners[$lbArn] = $rLs.data
                & $record $reg "elbv2" "describe-listeners" "ok" ""
            } else {
                & $record $reg "elbv2" "describe-listeners" $rLs.status $rLs.error
            }
            $rLa = Invoke-AwsReadOnly -Service "elbv2" -Operation "describe-load-balancer-attributes" -Region $reg -ExtraArgs @("--load-balancer-arn", $lbArn) @commonAuth
            if ($rLa.ok) {
                $lbAttrs[$lbArn] = $rLa.data
                & $record $reg "elbv2" "describe-load-balancer-attributes" "ok" ""
            } else {
                & $record $reg "elbv2" "describe-load-balancer-attributes" $rLa.status $rLa.error
            }
        }
        if ($script:LastLoadBalancersSeen) {
            & $setRegional $reg "elbv2" "describe-listeners" $lbListeners
            & $setRegional $reg "elbv2" "describe-load-balancer-attributes" $lbAttrs
        }

        if ($tgwRouteTables.Count -gt 0) {
            $tgwRoutesMap = [ordered]@{}
            foreach ($rtId in $tgwRouteTables) {
                $extra = @("--transit-gateway-route-table-id", $rtId, "--filters", "Name=state,Values=active,blackhole")
                $rTgw = Invoke-AwsReadOnly -Service "ec2" -Operation "search-transit-gateway-routes" -Region $reg -ExtraArgs $extra @commonAuth
                if ($rTgw.ok) {
                    $tgwRoutesMap[$rtId] = $rTgw.data
                    & $record $reg "ec2" ("search-transit-gateway-routes:" + $rtId) "ok" ""
                } else {
                    & $record $reg "ec2" ("search-transit-gateway-routes:" + $rtId) $rTgw.status $rTgw.error
                }
            }
            & $setRegional $reg "ec2" "search-transit-gateway-routes" $tgwRoutesMap
        }

        $rNfwList = Invoke-AwsReadOnly -Service "network-firewall" -Operation "list-firewalls" -Region $reg @commonAuth
        if ($rNfwList.ok) {
            & $setRegional $reg "network-firewall" "list-firewalls" $rNfwList.data
            & $record $reg "network-firewall" "list-firewalls" "ok" ""
            $fwDetails = @()
            $fwItems = @(Get-SafeProp $rNfwList.data "Firewalls")
            if ($fwItems.Count -gt 0 -and $null -ne $fwItems[0]) {
                foreach ($fw in $fwItems) {
                    if ([string]::IsNullOrWhiteSpace($fw.FirewallArn)) { continue }
                    $rFw = Invoke-AwsReadOnly -Service "network-firewall" -Operation "describe-firewall" -Region $reg -ExtraArgs @("--firewall-arn", $fw.FirewallArn) @commonAuth
                    if ($rFw.ok) {
                        $fwDetails += $rFw.data
                        & $record $reg "network-firewall" "describe-firewall" "ok" ""
                    } else {
                        & $record $reg "network-firewall" "describe-firewall" $rFw.status $rFw.error
                    }
                }
            }
            & $setRegional $reg "network-firewall" "describe-firewall" ([ordered]@{ Firewalls = $fwDetails })
        } else {
            & $record $reg "network-firewall" "list-firewalls" $rNfwList.status $rNfwList.error
        }

        $ramShares = @()
        foreach ($ownerKind in @("SELF", "OTHER-ACCOUNTS")) {
            $rRam = Invoke-AwsReadOnly -Service "ram" -Operation "get-resource-shares" -Region $reg -ExtraArgs @("--resource-owner", $ownerKind) @commonAuth
            if ($rRam.ok) {
                $rsItems = @(Get-SafeProp $rRam.data "resourceShares"); if ($rsItems.Count -gt 0 -and $null -ne $rsItems[0]) { $ramShares += $rsItems }
                & $record $reg "ram" ("get-resource-shares:" + $ownerKind) "ok" ""
            } else {
                & $record $reg "ram" ("get-resource-shares:" + $ownerKind) $rRam.status $rRam.error
            }
        }
        & $setRegional $reg "ram" "get-resource-shares" ([ordered]@{ resourceShares = $ramShares })

        $ramAssocs = @()
        foreach ($assocKind in @("PRINCIPAL", "RESOURCE")) {
            $rRamA = Invoke-AwsReadOnly -Service "ram" -Operation "get-resource-share-associations" -Region $reg -ExtraArgs @("--association-type", $assocKind) @commonAuth
            if ($rRamA.ok) {
                $raItems = @(Get-SafeProp $rRamA.data "resourceShareAssociations"); if ($raItems.Count -gt 0 -and $null -ne $raItems[0]) { $ramAssocs += $raItems }
                & $record $reg "ram" ("get-resource-share-associations:" + $assocKind) "ok" ""
            } else {
                & $record $reg "ram" ("get-resource-share-associations:" + $assocKind) $rRamA.status $rRamA.error
            }
        }
        & $setRegional $reg "ram" "get-resource-share-associations" ([ordered]@{ resourceShareAssociations = $ramAssocs })
    }

    & $emit "Assembling account bundle..." 98
    $bundle = [ordered]@{
        schema       = "aws-account-mapper-bundle/v1"
        toolVersion  = $script:ToolVersion
        accountId    = $accountId
        accountAlias = $accountAlias
        partition    = $detectedPartition
        collectedAt  = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
        regions      = @($targetRegions)
        global       = $globalData
        regional     = $regionalData
        manifest     = @($manifest.ToArray())
    }
    & $emit "Collection complete for account $accountId." 100
    return $bundle
}

Export-ModuleMember -Function @(
    "Get-AwsMapperAllowedOperations",
    "Test-AwsMapperAllowedOperation",
    "Get-AwsCliExecutable",
    "Get-AwsCliProfiles",
    "ConvertFrom-AwsPortalCredentialBlock",
    "Invoke-AwsReadOnly",
    "Remove-VpnConnectionSecrets",
    "Test-AwsMapperConnection",
    "Invoke-AwsAccountCollection"
)
