# Least privilege on Windows: JEA endpoints for ACR

ACR no longer needs an administrator on the Windows/IIS/AD CS server. Two JEA endpoints are installed by
`deploy/windows/jea/Install-AcrJea.ps1` (module `ACRJea`, role capabilities `AcrIis` and `AcrCertreq`):

| Endpoint | Who may connect | Runs as | What it can do |
|---|---|---|---|
| `ACR.IIS` | the IIS deploy account (lab: `EXAMPLE\svc-acr`) | a temporary virtual account (admin only for the session) | `Get-AcrInfo`, `Find-AcrCert`, `Get-AcrCertName`, `Import-AcrPfx` (FriendlyName must start `acr-`), `Get/Set/Remove-AcrSslCert` (HTTP.sys binding, validated endpoint + thumbprint), `Get-AcrSslAll`, `Remove-AcrCert` (only `acr-*` and only if unbound), `Get-AcrSiteHttpsCount`, `Get-AcrInventory` |
| `ACR.CertReq` | the enrollment account (lab: `EXAMPLE\svc-acr-cert`) | the connecting account (so CA template ACLs still apply) | `Submit-AcrCsr` (allowed templates only, fixed CA config), `Get-AcrIssued`, `Test-AcrCa` |

Both are `RestrictedRemoteServer` + `NoLanguage`, with transcripts in `C:\ProgramData\ACR\JEA\Transcripts`
(admins only). The PFX passphrase is sent as a PSCredential (SecureString over the PSRP key exchange), so it
is not written to transcripts.

ACR settings: device `settings.jea_configuration = "ACR.IIS"`, AD CS issuer `settings.jea_configuration = "ACR.CertReq"`
(transport `winrm`). The pinned WinRM HTTPS listener certificate is checked before credentials are sent.

## Install
Run elevated on the server: `.\Install-AcrJea.ps1 -IisAccount DOMAIN\svc-acr -CertreqAccount DOMAIN\svc-acr-cert -CaConfig 'host\CA Name' -Templates ACRDevice`.
Registration restarts WinRM, which kills a WinRM session that runs it (and anything it spawned). Over WinRM use `-AsTask`
(one-shot SYSTEM scheduled task, log in `C:\ProgramData\ACR\JEA\install.log`).

## Then remove the admin rights
Verify a deploy and an issuance through JEA first, then remove the deploy account from `Administrators`
and the enrollment account from `Remote Management Users`; JEA's RoleDefinitions grant endpoint access on their own.

## Rollback
Keep a separate break-glass administrator (lab: `EXAMPLE\acr-breakglass`; password only in your secret store).
To undo: re-add the account to `Administrators`, clear `jea_configuration`, or `Install-AcrJea.ps1 -Remove`.
Disable the break-glass account once your own admin access to the server is confirmed.
