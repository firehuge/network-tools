# AD CS (private CA) with ACR

ACR can get certificates for internal-only services from a Microsoft Enterprise CA. Use it for management
UIs, internal TLS profiles and anything that public DNS should not see. Use public ACME (Let's Encrypt) for
external services.

## Lab build (live, 2026-11-30)

| Item | Value |
|---|---|
| Forest / domain | `ad.example.com` (NetBIOS `EXAMPLE`), Windows Server 2025, first DC 192.0.2.190 |
| CA | Enterprise Root CA **ACR Lab Root CA**, RSA-4096 in the Microsoft Software KSP, SHA-384, 10-year validity, ceiling of 1 year for issued certificates |
| CDP / AIA | `http://pki.ad.example.com/` (IIS site `ACR-PKI`, maps to `C:\Windows\System32\CertSrv\CertEnroll`), plus LDAP |
| Template | `ACRDevice`: schema v2, Server Authentication EKU only, subject supplied in the request, RSA ≥ 3072, 1 year, 6-week overlap. Key usage digitalSignature + keyEncipherment. The CA signs issued certs with SHA-384. |
| Enroll right | only `EXAMPLE\svc-acr-cert` (plus the built-in Domain Admins / Enterprise Admins) |
| Service account | `EXAMPLE\svc-acr-cert`: Domain Users + Remote Management Users. It is not an admin, the password never expires, and the account cannot change it. The password is kept only in the ACR vault and the operator's secret store. |
| DNS | A records in `ad.example.com` for pa440, fgt, pano, pavm, f5, c8kv, ftd, pfsense, vyos, chr, iis, pki, web, acr. Forwarder is 192.0.2.1. |

The DSRM password is stored only in the operator's secret directory. It is not in this repository.

## How ACR requests a certificate

1. ACR makes the key pair and CSR itself. The private key never leaves ACR.
2. ACR opens WinRM over HTTPS to the CA host. It checks the listener certificate's SHA-256 pin first and
   sends no credentials if the pin does not match.
3. It writes the CSR to a temporary folder and runs
   `certreq -submit -config "<host>\<CA name>" -attrib CertificateTemplate:ACRDevice`.
4. It reads the issued certificate and the PKCS#7 chain back, then deletes the temporary folder.
5. If the template needs CA manager approval, the request stays pending. ACR records the request ID and
   collects the certificate on a later run with `certreq -retrieve`.

Issuer settings:

```json
{"transport": "winrm", "host": "192.0.2.190", "port": 5986, "winrm_cert_sha256": "<pin>",
 "ca_config": "CA01.ad.example.com\\ACR Lab Root CA", "template": "ACRDevice"}
```

Secret: `{"username": "EXAMPLE\\svc-acr-cert", "password": "..."}`.

WinRM access for a non-admin account works through two things:

- The `BUILTIN\Remote Management Users` group.
- The WinRM RootSDDL, which needs `(A;;GXGR;;;RM)`. `winrm quickconfig` on some builds leaves this out, so it
  was added in the lab.


## FIPS-CC FortiGate (Basic Constraints)

FortiOS in FIPS-CC mode refuses to import a leaf that lacks the Basic Constraints extension (CA:FALSE). The
**Microsoft default policy module does not emit Basic Constraints on end-entity certificates**, even when:

- `2.5.29.19` is added to the template's `pKICriticalExtensions`, or
- `2.5.29.19` is added to `EnableRequestExtensionList` / `EnableEnrolleeRequestExtensionList` and the CSR
  already contains Basic Constraints.

Those approaches were tested against this lab CA and the issued leaves still had no Basic Constraints. The CA
certificate itself is FIPS-acceptable (Basic Constraints CA:TRUE, critical; RSA-4096; SHA-384). The template
already meets the other FIPS-CC expectations (RSA ≥ 3072, SHA-256+, Server Authentication, digitalSignature
and keyEncipherment).

The lab uses the open-source [TameMyCerts](https://github.com/Sleepw4lker/TameMyCerts) policy module (Apache 2.0)
as a shim in front of the Windows default module. Templates **without** a policy file are unchanged. For
`ACRDevice` the policy file (`C:\ProgramData\ACR\TameMyCerts\ACRDevice.xml`) does two things:

1. Allows only `commonName` / `dNSName` values under the organisation's lab DNS suffix (required: TameMyCerts
   denies any undefined subject or SAN field on an offline template).
2. Adds Basic Constraints CA:FALSE (`OID 2.5.29.19`, DER `30 00`, Base64 `MAA=`). TameMyCerts does not mark
   custom extensions critical. If a CSR asked for CA:TRUE, the issued certificate still got CA:FALSE.

Prerequisites: .NET 10 runtime (`Microsoft.NETCore.App`), then the official `install.ps1 -PolicyDirectory
<dir>` (it restarts CertSvc and copies the default policy-module registry into `TameMyCerts.Policy`). Uninstall
with `install.ps1 -Uninstall` so those settings are copied back. ACR keeps requesting template `ACRDevice`
(including through the `ACR.CertReq` JEA endpoint); no issuer setting change is required.

ACR still refuses a FIPS-CC FortiGate deploy if the leaf has no Basic Constraints, before it changes the
device. Existing certificates issued before the policy module was installed stay as they were until renewed.

Generic policy file (save as `<PolicyDirectory>\<TemplateName>.xml`, then replace the DNS suffix). Offline
templates must allow every Subject and SAN field the enrollee will send, or TameMyCerts denies the request
(`CERT_E_INVALID_NAME`). `MAA=` is DER `30 00` (Basic Constraints CA:FALSE). Custom extensions are not marked
critical.

```xml
<?xml version="1.0" encoding="utf-8"?>
<CertificateRequestPolicy xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema">
  <Subject>
    <SubjectRule>
      <Field>commonName</Field>
      <Mandatory>true</Mandatory>
      <MaxOccurrences>1</MaxOccurrences>
      <MaxLength>253</MaxLength>
      <Patterns>
        <Pattern>
          <Expression>^[A-Za-z0-9][-A-Za-z0-9.]*\.example\.com$</Expression>
        </Pattern>
      </Patterns>
    </SubjectRule>
  </Subject>
  <SubjectAlternativeName>
    <SubjectRule>
      <Field>dNSName</Field>
      <Mandatory>true</Mandatory>
      <MaxOccurrences>20</MaxOccurrences>
      <MaxLength>253</MaxLength>
      <Patterns>
        <Pattern>
          <Expression>^[A-Za-z0-9][-A-Za-z0-9.]*\.example\.com$</Expression>
        </Pattern>
      </Patterns>
    </SubjectRule>
  </SubjectAlternativeName>
  <CustomCertificateExtensions>
    <CustomCertificateExtension>
      <Oid>2.5.29.19</Oid>
      <Value>MAA=</Value>
    </CustomCertificateExtension>
  </CustomCertificateExtensions>
</CertificateRequestPolicy>
```

## Security notes (AD CS attack paths)

- **ESC1** needs both a subject supplied in the request and an EKU that allows client authentication.
  `ACRDevice` has Server Authentication only, so it cannot be used to log on as another user. Do not add
  Client Authentication, Smart Card Logon or Any Purpose.
- **ESC4**: only admins can write the template. `svc-acr-cert` has Read + Enroll only.
- **ESC8** is NTLM relay to certsrv over HTTP. Web Enrollment is **not** installed, and ACR uses WinRM.
  If you use ACR's `web` transport instead, publish certsrv over HTTPS with Extended Protection.
- Audit: CA auditing records each request. ACR also writes `issue` entries to its own hash-chained audit log.

## Trust-chain distribution

Every client that connects to a service with an ACRDevice certificate has to trust **ACR Lab Root CA**.

| Client | How |
|---|---|
| Domain-joined Windows | Automatic. An Enterprise Root CA is published to AD (NTAuth + the Certification Authorities container), and Group Policy pushes it to every member. |
| Non-domain Windows | `certutil -addstore -f Root "ACR Lab Root CA.crt"` (get it from `http://pki.ad.example.com/`). |
| Linux (Debian/Ubuntu) | Copy it to `/usr/local/share/ca-certificates/acr-lab-root.crt`, then run `update-ca-certificates`. |
| RHEL / Fedora | Copy it to `/etc/pki/ca-trust/source/anchors/`, then run `update-ca-trust`. |
| macOS | `security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain acr-lab-root.crt` |
| Firefox | Set `security.enterprise_roots.enabled=true` (Windows/macOS) or use a policies.json `Certificates.Install` entry. |
| PAN-OS / Panorama | ACR imports the issuing chain as `acr-ca-<fp>` with the leaf. To make devices trust it as a client (for example LDAPS to the DC), mark it **Trusted Root CA** in a certificate profile. |
| F5 / FTD / pfSense / VyOS / MikroTik | ACR uploads the chain with the leaf, where the device supports it (FTD: trustChain; F5: chain on the client-ssl profile). |
| Java | `keytool -importcert -cacerts -alias acr-lab-root -file acr-lab-root.crt` |

Get the root over HTTP from the AIA URL in any issued certificate, or with
`certutil -ca.cert acr-lab-root.cer` on the CA. Check its SHA-256 fingerprint out of band before you trust it.

## Rollback

- Remove an issued certificate: revoke it (`certutil -revoke <serial>`), then publish the CRL (`certutil -crl`).
- Remove the template: unpublish it with `certutil -SetCAtemplates -ACRDevice`, then delete it in `certtmpl.msc`.
- Remove the CA: `Uninstall-AdcsCertificationAuthority -Force`, then remove the AD objects.
- Remove AD DS: `Uninstall-ADDSDomainController -LastDomainControllerInDomain -RemoveApplicationPartitions`,
  then reboot. The server goes back to a workgroup.
