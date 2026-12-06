# FIPS 140-3 and NIST alignment

**Honest summary:** ACR uses only FIPS-approved algorithms, and it can require a FIPS-mode crypto provider.
ACR itself is **not** a FIPS 140-3 validated module, and running it does not make a system validated.
Validation comes from the cryptographic module underneath. That means a CMVP-certified OpenSSL 3 FIPS
provider (or an OS crypto module such as RHEL 9's), running in its approved mode on the platform named in
its certificate. On anything else, ACR is "FIPS-aligned", not "FIPS-validated".

## Modes (`ACR_FIPS_MODE`)

| Mode | Behaviour |
|---|---|
| `off` | No FIPS checks. The algorithm policy below still applies. |
| `prefer` (default) | Reports the kernel and OpenSSL FIPS state on the About page and the API. Runs the start-up self-tests. |
| `require` | ACR will not start unless `/proc/sys/crypto/fips_enabled=1` **and** the OpenSSL that `cryptography` uses reports FIPS mode. |

Every start runs known-answer tests (SHA-256, SHA-384, AES-256-GCM) and pairwise sign/verify tests
(ECDSA P-256 and P-384, RSA-3072 PSS). If any fails, ACR does not start (FIPS 140-3 §7.10 style pre-operational testing).

To get validated operation on RHEL 9 / Rocky / Alma: run `fips-mode-setup --enable` and reboot. Then use
the distro's `python3-cryptography`, which links the system OpenSSL FIPS provider (not the pip wheel,
which bundles its own OpenSSL), and set `ACR_FIPS_MODE=require`. Ubuntu Pro FIPS works the same way.

## NIST SP 800-57 Part 1 Rev 5 (key management)

| Topic | ACR |
|---|---|
| Security strength | Default ECDSA P-256 (128-bit). Also P-384 (192), RSA-3072 (128) and RSA-4096. RSA-2048 (112) only as a flagged, per-certificate device exception. |
| Cryptoperiods | Leaf certificates follow the CA/B Forum SC-081v3 schedule (200/100/47 days for public CAs). Private-CA leaves: 1 year (ACRDevice template). A fresh key pair on every renewal, so no key reuse across certificates. |
| Key generation | Inside ACR (`cryptography` / OpenSSL DRBG). The private key never goes to the CA. |
| Key storage | AES-256-GCM envelope with a 256-bit master key outside the database (file mode 0600 or container secret). Purpose bound as AAD. See [KEY-STORAGE.md](KEY-STORAGE.md) for the FIPS-provider, PKCS#11/HSM and TPM modes. |
| Key destruction | Old device objects are deleted after rotation (keep=2). Temporary PKCS#12 files on Windows/IOS are removed after import. |
| Accountability | A hash-chained audit log (SHA-256) covers every issue, deploy, rollback, policy change and Renew now. |

## NIST SP 800-131A Rev 2 (transitions)

- Disallowed and flagged in inventory: RSA < 2048, SHA-1/MD5 signatures, DSA signature generation, non-NIST curves.
- RSA-2048 is acceptable through 2030. ACR flags it and never picks it by default.
- PKCS#12 bundles use PBES2 / PBKDF2-HMAC-SHA256 / AES-256-CBC with an HMAC-SHA256 MAC. Legacy 3DES/SHA-1
  PKCS#12 is produced only when an adapter proves the device refuses the modern format, and each use is
  logged as a `CRYPTO EXCEPTION`.

## NIST SP 800-52 Rev 2 (TLS)

- ACR's own client and server connections: TLS 1.2 and 1.3 only. TLS 1.2 suites: ECDHE/DHE with AES-GCM.
  TLS 1.3: AES-GCM / AES-CCM. No CBC, RC4, 3DES, NULL, EXPORT or CHACHA20 (not FIPS-approved).
- Device profiles ACR creates (for example a PAN-OS SSL/TLS profile) use a minimum of TLS 1.2 and a maximum of TLS 1.3.
- `probe_tls` reports devices that still accept TLS 1.0/1.1 or weak suites.

## NIST SP 800-53 Rev 5 controls

| Control | How ACR supports it |
|---|---|
| **SC-12** Cryptographic key establishment and management | Automated generation, distribution, rotation and destruction of keys. Approved algorithms only. Key custody options in KEY-STORAGE.md. |
| **SC-12(1)** Availability | Renewal starts well before expiry (ARI, or 1/3 of lifetime left). There is an expiry-before-window warning and a rollback to the previous certificate. |
| **SC-13** Cryptographic protection | FIPS-approved algorithms. `require` mode enforces a FIPS provider. The self-tests run at start-up. |
| **SC-17** PKI certificates | Certificates come from an approved service provider (public ACME CA) or the organisation's own CA (AD CS). Trust-chain distribution is documented in ADCS.md. Inventory shows the issuer, chain, key and expiry for every device. |
| SC-8 / SC-23 | Every device and CA connection uses TLS 1.2+ (or SSH). WinRM listener and SSH host keys can be pinned. |
| AU-2 / AU-9 / AU-10 | Hash-chained audit log, with tamper detection in `acr audit-verify`. |
| IA-5(2) | Private keys are encrypted at rest, and PKI credentials are scoped to one purpose (for example `svc-acr-cert` can only enroll). |
| CM-3 / CM-5 | Maintenance windows, dry-run safe mode by default, Renew now needs confirmation. |

## What would be needed for a formal claim

1. Run ACR on a platform with a CMVP-validated module in approved mode (see above). Keep the certificate number with the system documents.
2. Use the FIPS or HSM key-storage mode so private keys and the KEK are protected inside that boundary.
3. Get the ATO assessor to accept ACR as an application that relies on the OS module. ACR performs no cryptography of its own outside it.

## Device FIPS-CC modes (FortiGate)

A FortiGate in FIPS-CC mode is separate from `ACR_FIPS_MODE`. FortiOS refuses a leaf whose issuers are not
already present as CA certificates, and a leaf without Basic Constraints (CA:FALSE). ACR imports the chain
root-first and checks Basic Constraints before changing anything. The default Microsoft AD CS policy module
does not put Basic Constraints on end-entity certificates; see [ADCS.md](ADCS.md) for the policy-module
setup that does. Let's Encrypt / ACME leaves already include Basic Constraints; their root may still need
`extra_ca_pem` on the device.

## Device FIPS-CC modes

**Tested live in FIPS-CC mode:** PAN-OS 11.1.6-h7 (PA-VM, standalone) and FortiOS 7.4.9 (FortiGate 61E), with both
AD CS and Let's Encrypt (staging and production) certificates, 2026-11-30/12-01. Account setup: [VENDOR-API-SETUP.md](VENDOR-API-SETUP.md).

| | PAN-OS FIPS-CC (tested) | PAN-OS normal (tested) | FortiOS FIPS-CC (tested) |
|---|---|---|---|
| Detection | `show system info` operational-mode `fips-cc` | same, `normal` | `system fips-cc` status `enable` |
| CA chain | whole chain, root first, before the leaf (ACR does it) | after the leaf, intermediates only | whole chain, root first, before the leaf |
| Missing root (ACME cross-sign) | import refused ("Certificate chain cannot be validated, required CAs not found"); ACR now stops before any change and asks for `extra_ca_pem` | not needed | import refused; give `extra_ca_pem` |
| Leaf key format | PEM + PKCS#8 encrypted (PBES2/AES-256) | PKCS#12 | PKCS#12 (PBES2/AES-256) |
| Basic Constraints on leaf | not required by vendor docs (not tested without it: the lab AD CS leaf carries CA:FALSE from TameMyCerts) | not required | required (AD CS needs TameMyCerts) |
| Key / digest minimum | RSA 2048 / ECDSA 256, SHA-256 (ACR checks first) | ACR policy only | same as PAN-OS |

ACR detects the mode in preflight and shows a FIPS-CC badge plus the steps below on the device page.

### PAN-OS

Official Palo Alto documentation states that FIPS-CC mode is supported on all
next-generation firewalls, including VM-Series, and lists no special license as a prerequisite to enable it.
Enabling FIPS-CC is done from the Maintenance Recovery Tool and starts a factory reset: configuration,
settings and locally applied license state are erased. After the reset, a VM-Series management address comes from DHCP; a hardware appliance uses the vendor factory-default management address. Default administrator credentials become `admin` / `paloalto`.

Certificate rules in official FIPS-CC security functions:

- Self-generated and imported certificates must use RSA 2048 bits or greater, or ECDSA 256 bits or greater,
  and a digest of SHA-256 or greater. (When generating an RSA key on a FIPS-CC firewall, some PAN-OS
  versions document only 2048 or 3072 bits.)
- To import a leaf, first import the entire CA chain.
- To import a certificate and its private key, the key must be PKCS#8 PEM encrypted with a FIPS-compliant
  cipher.
- Official PAN-OS FIPS-CC docs do not require Basic Constraints on the leaf (FortiOS FIPS-CC does).
- After committing the FIPS-CC SSH settings, run `set ssh service-restart mgmt` once (console or SSH); the XML API is not affected.
- Do not restore a configuration backup taken before FIPS-CC was enabled: its admin accounts cannot log in under FIPS-CC.
  Re-create the admins (seen in the lab after a pre-FIPS restore).

A Panorama that is not in FIPS-CC mode cannot manage a FIPS-CC firewall or Log Collector. If you put a
Panorama-managed firewall into FIPS-CC, official docs require Panorama itself to be put into FIPS-CC as well
(also a factory reset). A FIPS-CC Panorama can still manage a non-FIPS firewall. Panorama must be at least
the firewall's PAN-OS version, FIPS-CC or not.

See Palo Alto Networks, [Change the Operational Mode to FIPS-CC Mode](https://docs.paloaltonetworks.com/ngfw/administration/certifications/change-the-operational-mode-to-fips-cc-mode)
and [FIPS-CC Security Functions](https://docs.paloaltonetworks.com/ngfw/administration/certifications/fips-cc-security-functions).


## Post-quantum (PQC)

AES-256 and SHA-384/512 already meet CNSA 2.0. The PQC change is in key exchange (ML-KEM, FIPS 203) and signatures (ML-DSA FIPS 204, SLH-DSA FIPS 205, LMS/XMSS SP 800-208). ACR does not issue PQC certificates yet and the devices it serves cannot use them; see [PQC.md](PQC.md) for test results and the plan.
