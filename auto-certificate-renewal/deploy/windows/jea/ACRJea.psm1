# ACR JEA module. Every function validates its inputs; callers in the JEA session run in NoLanguage
# mode and can only call the functions listed in the role capability files.
$ErrorActionPreference = 'Stop'
# JEA (RestrictedRemoteServer) disables module autoloading: import what the functions use (module scope only;
# none of these become visible to the connecting user).
Import-Module Microsoft.PowerShell.Management, Microsoft.PowerShell.Utility, Microsoft.PowerShell.Security, CimCmdlets
$script:IisAppId = '{4dc3e181-e14b-4a21-b022-59fc669b0914}'
$script:AllowedTemplates = @('@@TEMPLATES@@' -split ',')
$script:CaConfig = '@@CACONFIG@@'

function _Sha([Security.Cryptography.X509Certificates.X509Certificate2]$c) {
    [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($c.RawData)).Replace('-', '').ToLower()
}
function _Ep([string]$Endpoint) {
    if ($Endpoint -notmatch '^(hostnameport=[A-Za-z0-9.*-]{1,253}:\d{1,5}|ipport=\d{1,3}(\.\d{1,3}){3}:\d{1,5})$') { throw "invalid endpoint '$Endpoint'" }
    $Endpoint
}
function _Thumb([string]$t) { if ($t -notmatch '^[0-9A-Fa-f]{40}$') { throw 'invalid thumbprint' }; $t.ToUpper() }
function _BoundThumbs { @(netsh http show sslcert | Select-String 'Certificate Hash\s*:\s*(\w+)' | ForEach-Object { $_.Matches[0].Groups[1].Value.ToUpper() }) }

# ---------------- IIS / certificate store (role AcrIis; runs as a virtual account) ----------------
function Get-AcrInfo {
    $o = Get-CimInstance Win32_OperatingSystem
    $iis = Get-ItemProperty HKLM:\SOFTWARE\Microsoft\InetStp -ErrorAction SilentlyContinue
    @{ hostname = $env:COMPUTERNAME; model = $o.Caption; version = $o.Version; iis = $(if ($iis) { "$($iis.MajorVersion).$($iis.MinorVersion)" } else { '' }); jea = $true } | ConvertTo-Json -Compress
}
function Find-AcrCert {
    param([Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9._-]{1,128}$')][string]$FriendlyName)
    $c = Get-ChildItem Cert:\LocalMachine\My | Where-Object FriendlyName -eq $FriendlyName | Microsoft.PowerShell.Utility\Select-Object -First 1
    if ($c) { @{ thumb = $c.Thumbprint; sha256 = (_Sha $c); key = $c.HasPrivateKey } | ConvertTo-Json -Compress } else { '' }
}
function Get-AcrCertName {
    param([Parameter(Mandatory)][string]$Thumbprint)
    $c = Get-Item ("Cert:\LocalMachine\My\" + (_Thumb $Thumbprint)) -ErrorAction SilentlyContinue
    if ($c) { [string]$c.FriendlyName } else { '' }
}
function Import-AcrPfx {
    param([Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9+/=]{100,200000}$')][string]$Pfx,
          [Parameter(Mandatory)][PSCredential]$Secret,  # PSCredential so the passphrase is a SecureString and not in transcripts
          [Parameter(Mandatory)][ValidatePattern('^acr-[A-Za-z0-9._-]{1,120}$')][string]$FriendlyName)
    $col = New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection
    $col.Import([Convert]::FromBase64String($Pfx), $Secret.GetNetworkCredential().Password, [Security.Cryptography.X509Certificates.X509KeyStorageFlags]'MachineKeySet,PersistKeySet')
    $my = New-Object Security.Cryptography.X509Certificates.X509Store('My', 'LocalMachine'); $my.Open('ReadWrite')
    $ca = New-Object Security.Cryptography.X509Certificates.X509Store('CA', 'LocalMachine'); $ca.Open('ReadWrite')
    $n = 0
    foreach ($c in $col) { if ($c.HasPrivateKey) { $c.FriendlyName = $FriendlyName; $my.Add($c); $n++ } elseif ($c.Subject -ne $c.Issuer) { $ca.Add($c) } }
    $my.Close(); $ca.Close()
    if ($n -ne 1) { throw "expected exactly one certificate with a private key, got $n" }
    'imported'
}
function Get-AcrSslCert {
    param([Parameter(Mandatory)][string]$Endpoint)
    $l = netsh http show sslcert (_Ep $Endpoint) | Select-String 'Certificate Hash\s*:\s*(\w+)' | Microsoft.PowerShell.Utility\Select-Object -First 1
    if ($l) { $l.Matches[0].Groups[1].Value.ToUpper() } else { '' }
}
function Get-AcrSslAll { netsh http show sslcert | Out-String }
function Set-AcrSslCert {
    param([Parameter(Mandatory)][string]$Endpoint, [Parameter(Mandatory)][string]$Thumbprint)
    $ep = _Ep $Endpoint; $t = _Thumb $Thumbprint
    $c = Get-Item "Cert:\LocalMachine\My\$t" -ErrorAction SilentlyContinue
    if (-not $c -or -not $c.HasPrivateKey) { throw "certificate $t with a private key is not in LocalMachine\My" }
    $verb = if (Get-AcrSslCert -Endpoint $ep) { 'update' } else { 'add' }
    $r = netsh http $verb sslcert $ep certhash=$t appid="$script:IisAppId" certstorename=MY
    if ($LASTEXITCODE -ne 0) { throw ($r | Out-String) }
    Get-AcrSslCert -Endpoint $ep
}
function Remove-AcrSslCert {
    param([Parameter(Mandatory)][string]$Endpoint)
    $r = netsh http delete sslcert (_Ep $Endpoint)
    if ($LASTEXITCODE -ne 0) { throw ($r | Out-String) }
    'removed'
}
function Remove-AcrCert {
    param([Parameter(Mandatory)][string]$Thumbprint)
    $t = _Thumb $Thumbprint
    $c = Get-Item "Cert:\LocalMachine\My\$t" -ErrorAction SilentlyContinue
    if (-not $c) { return 'absent' }
    if (-not ([string]$c.FriendlyName).StartsWith('acr-')) { throw 'refusing to delete a certificate ACR did not create' }
    if ((_BoundThumbs) -contains $t) { throw 'certificate is still bound' }
    Remove-Item -Path "Cert:\LocalMachine\My\$t" -DeleteKey
    'deleted'
}
function Get-AcrSiteHttpsCount {
    param([Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9 ._-]{1,128}$')][string]$Site)
    Import-Module WebAdministration
    [string](@(Get-WebBinding -Name $Site -Protocol https).Count)
}
function Get-AcrInventory {
    Import-Module WebAdministration
    $b = @{}; $cur = $null
    foreach ($l in (netsh http show sslcert)) {
        if ($l -match '^\s*(IP:port|Hostname:port)\s*:\s*(.+)$') { $cur = $Matches[2].Trim() }
        elseif ($l -match 'Certificate Hash\s*:\s*(\w+)' -and $cur) { $h = $Matches[1].ToUpper(); if (-not $b[$h]) { $b[$h] = @() }; $b[$h] += "sslcert $cur" }
    }
    $sites = @{}
    foreach ($s in Get-Website) { foreach ($wb in ($s.bindings.Collection | Where-Object protocol -eq 'https')) { $k = ($wb.bindingInformation -split ':'); $ep = if ($k[2]) { "$($k[2]):$($k[1])" } else { "0.0.0.0:$($k[1])" }; $sites[$ep] = $s.name } }
    @(Get-ChildItem Cert:\LocalMachine\My | ForEach-Object {
        $u = @($b[$_.Thumbprint.ToUpper()] | Where-Object { $_ } | ForEach-Object { $ep = $_.Substring(8); if ($sites[$ep]) { "iis-site $($sites[$ep]) ($ep)" } else { $_ } })
        @{ name = $(if ($_.FriendlyName) { $_.FriendlyName } else { $_.Subject }); der = [Convert]::ToBase64String($_.RawData); key = $_.HasPrivateKey; used = $u }
    }) | ConvertTo-Json -Depth 4 -Compress
}

# ---------------- AD CS enrollment (role AcrCertreq; runs as the connecting enrollment account) ----------------
function _Certreq([string[]]$a) {
    $d = Join-Path ([IO.Path]::GetTempPath()) ('acr-' + [guid]::NewGuid().ToString('N')); New-Item -ItemType Directory $d | Out-Null
    try {
        $a = $a | ForEach-Object { $_.Replace('@D@', $d) }
        $o = & certreq.exe @a 2>&1 | Out-String
        $id = if ($o -match 'RequestId:\s*"?(\d+)') { $matches[1] } else { '' }
        $cer = if (Test-Path "$d\r.cer") { [Convert]::ToBase64String([IO.File]::ReadAllBytes("$d\r.cer")) } else { '' }
        $p7 = if (Test-Path "$d\r.p7b") { [Convert]::ToBase64String([IO.File]::ReadAllBytes("$d\r.p7b")) } else { '' }
        @{ out = $o; id = $id; cer = $cer; p7b = $p7 } | ConvertTo-Json -Compress
    } finally { Remove-Item -Recurse -Force $d -ErrorAction SilentlyContinue }
}
function Submit-AcrCsr {
    param([Parameter(Mandatory)][ValidatePattern('^-----BEGIN (NEW )?CERTIFICATE REQUEST-----[A-Za-z0-9+/=\r\n -]+-----END (NEW )?CERTIFICATE REQUEST-----\s*$')][string]$Csr,
          [Parameter(Mandatory)][string]$Template)
    if ($script:AllowedTemplates -notcontains $Template) { throw "template '$Template' is not allowed on this endpoint" }
    $d0 = Join-Path ([IO.Path]::GetTempPath()) ('acr-csr-' + [guid]::NewGuid().ToString('N') + '.csr'); [IO.File]::WriteAllText($d0, $Csr)
    try { _Certreq @('-submit', '-q', '-config', $script:CaConfig, '-attrib', "CertificateTemplate:$Template", $d0, '@D@\r.cer', '@D@\r.p7b') }
    finally { Remove-Item -Force $d0 -ErrorAction SilentlyContinue }
}
function Get-AcrIssued {
    param([Parameter(Mandatory)][ValidateRange(1, 2147483647)][int]$RequestId)
    _Certreq @('-retrieve', '-q', '-config', $script:CaConfig, [string]$RequestId, '@D@\r.cer', '@D@\r.p7b')
}
function Test-AcrCa { certutil -config $script:CaConfig -ping 2>&1 | Out-String }
function Revoke-AcrCert {
    # needs "Issue and Manage Certificates" on the CA for the connecting account (not granted by default)
    param([Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{2,64}$')][string]$Serial,
          [ValidateRange(0, 10)][int]$Reason = 0)
    certutil -config $script:CaConfig -revoke $Serial $Reason 2>&1 | Out-String
}
