# Post-quantum (PQC) compliance matrix

Status as of **2026-12-03**. What our certificate and network stack had, where it stands after the lab work, and what is still needed to meet the new PQC standards (NIST FIPS 203/204/205, NIST IR 8547, NSA CNSA 2.0). Companion to [PQC.md](PQC.md) (ACR engineering notes) and [FIPS-NIST.md](FIPS-NIST.md).

## How to read this

| Mark | Meaning |
| --- | --- |
| ✅ Yes | Works / is compliant for that capability |
| 🟡 Partial | Works with limits (named in the note) |
| ❌ No | Not available, or refused when we tried |
| ⚪ Not tested | We did not test it; any value shown comes from the vendor documents only |
| **(L)** | **Lab-tested.** We ran it on the device or software in our lab (versions in the table) |
| **(D)** | **Vendor-docs-only.** Researched from the vendor's published documentation. Not run in our lab. Sources at the bottom |

A cell with no (L) or (D) is not applicable.

## Headline findings

1. **The existing CA was not PQC-compliant, by design.** It signs with RSA/ECDSA. NIST IR 8547 deprecates those after 2030 and disallows them after 2035. An Active Directory CA cannot be converted to ML-DSA in place; Microsoft requires a **new** CA. We built one (ML-DSA-87 root plus issuing CA) next to it, and left the old CA alone.
2. **Key exchange is where we can fix things today.** Palo Alto PAN-OS 11.2 (lab-tested) and F5 BIG-IP 17.5 (lab-tested) both support ML-KEM; FortiOS 7.6.1+ and Cisco IOS XE 26.1+ are documented to. None of that needs a new CA.
3. **Certificates are the blocker.** **No tested network device accepts an ML-DSA or SLH-DSA certificate**: PAN-OS 11.1 and 11.2 refuse the import, BIG-IP 17.5 stores it as an unusable "RSA, 0 bits" object. Only OpenSSL 3.5 and Windows Server 2025 use the new CA end to end. FortiOS 8.0 (docs) is the first one we found that documents ML-DSA certificates for VPN authentication.
4. **AES-256 is already compliant** (CNSA 2.0 keeps it). Nothing to change in the symmetric ciphers, but some devices still default to AES-128 in TLS.
5. **Still needed:** PAN-OS 12.1.10-h4 (Panorama needs a 224 GB disk and more RAM first), PA-440 support renewal and upgrade, vendor ML-DSA support, an ACR ML-DSA key type, and, later, composite certificates and Merkle Tree Certificates (neither is available yet).

## Matrix 1: capability by component

| Component (version) | ML-KEM in IPsec (RFC 9370) | PPK (RFC 8784) | TLS hybrid ML-KEM (`X25519MLKEM768`) | ML-DSA certs | SLH-DSA certs | AES-256 / CNSA 2.0 symmetric | FIPS mode |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Existing AD CS CA** (RSA/ECDSA, Windows Server 2025 host) | n/a | n/a | ❌ **(L)** web server on the host offers no hybrid group | ❌ **(L)** the CA key is RSA; cannot sign ML-DSA (Microsoft: new CA required **(D)**). The host OS can create ML-DSA keys (**L**) | ❌ | 🟡 hash/key sizes follow the templates; not re-audited | ⚪ |
| **New PQC CA**: AD CS standalone root `PQC-Root-CA` (ML-DSA-87) + OpenSSL 3.5.9 issuing CA `PQC-Issuing-CA` (ML-DSA-87), Windows Server 2025 build 26100 | n/a | n/a | n/a (OpenSSL 3.5 loopback with hybrid TLS and the chain: ✅ **L**) | ✅ **(L)** ML-DSA-65 and -87 leaves; chains and CRL verify | ✅ **(L)** SLH-DSA-SHA2-128s/256s leaves from the OpenSSL issuing CA (not issued by AD CS) | ✅ ML-DSA-87 + SHA-384/512 profile passes the CNSA 2.0 check **(L)** | ❌ software key store and non-validated OpenSSL; for production use an HSM |
| **ACR tool** (this repo, 0.3.0-beta.9) | n/a | n/a | n/a | 🟡 `mldsa44`/`mldsa65`/`mldsa87` levels (keys, CSRs, `opensslca` issuer on OpenSSL 3.5); refused per device where unsupported ([ENCRYPTION-LEVELS.md](ENCRYPTION-LEVELS.md)) | ❌ | ✅ AES-256/SHA-384 policy; `ACR_FIPS_MODE` exists; CNSA 1.0 levels `ec384`/`rsa3072-sha384`/`rsa4096` | 🟡 FIPS-CC targets tested (PAN-OS 11.1/12.1.9, FortiOS) with classical keys; ML-DSA refused by PAN-OS |
| **Panorama** (VM) 11.1.13-h17 → **11.2.16-h3** | ✅ **(L)** pushes `pq-kem`/`ake` config to firewalls (needs 11.2+) | ✅ **(L)** pushes PPK | ❌ **(L)** mgmt TLS classical only; needs 12.1.2+ **(D)** | ❌ **(L)** refused on 11.1 and 11.2 ("Unknown certificate algorithm") | ❌ **(L)** | ✅ AES-256-GCM in pushed profiles **(L)** | Normal mode |
| **PA-VM**, managed by Panorama, 11.1.13-h17 → **11.2.16-h3** | 🟡 **(L)** config accepted; falls back to DH21+PPK vs an 11.1 peer, mandatory refused as designed. **A real ML-KEM-to-ML-KEM tunnel is not proven yet** (no second 11.2+ peer) | ✅ **(L)** | ❌ **(L)** mgmt TLS and decryption profile have no PQC options (12.1.2+ **(D)**) | ❌ **(L)** | ❌ **(L)** (import refused) | ✅ **(L)** AES-256-GCM tunnel | Normal mode |
| **PA-440** (standalone) 11.1.6-h40, unchanged | ❌ **(L)** no `pq-kem`/`ake` in the schema; needs 11.2+ **(D)** | ✅ **(L)** tunnel up with PPK mandatory; wrong-key and PPK-off tests refused | ❌ **(L)** | ❌ **(L)** | ❌ **(L)** | ✅ **(L)** | Normal mode |
| **FIPS-CC PA-VM** (standalone) 11.1.6-h7 | ❌ 11.1 has no ML-KEM **(D)**; FIPS-CC lists have no PQC **(D)** | ⚪ login blocked | ❌ **(L)** TLS 1.3, P-256 only, hybrid refused | ⚪ (11.1 refuses it elsewhere **(L)**) | ⚪ | 🟡 **(L)** defaults to TLS_AES_128_GCM_SHA256 | ✅ **(L)** FIPS-CC |
| **F5 BIG-IP** 17.1.2.2 → **17.5.1 PR11** | ❌ **(L)** `ike-peer` offers modp/ecp groups only | ❌ **(L)** | ✅ **(L)** client-ssl **and** server-ssl: `dh-groups X25519MLKEM768:X25519:P256:P384`; classical clients fall back. Not accepted: `SECP256R1MLKEM768`, pure `MLKEM768`. Management GUI: TLS 1.2 only ❌ | ❌ **(L)** stored as "RSA, 0 bits", no ML-DSA key type | ❌ **(L)** | ✅ **(L)** | ⚪ |
| **FortiGate 61E** FortiOS 7.4.9 | ❌ needs **7.6.1+ (D)** | ⚪ | ❌ **(L)** mgmt GUI TLS 1.3, AES-256-GCM, no hybrid; GUI/SSL VPN groups need 7.6.5+ **(D)** | ❌ ML-DSA IKE auth is FortiOS **8.0 (D)** | ❌ (8.0 **D**) | ✅ **(L)** AES-256-GCM negotiated | ✅ **(L)** FIPS-CC. Fortinet: PQC groups are unavailable in FIPS-CC until FIPS 140-3 approval **(D)** |
| **Cisco Catalyst 8000V** (IOS XE, lab version not re-read) | ❌ **(D)** ML-KEM IKEv2 is for 8000 Series Secure Routers on IOS XE 26.1+ in autonomous mode, **not** C8000V | ⚪ | ⚪ | ⚪ | ⚪ | ⚪ | ⚪ |
| **Cisco FTDv** (lab version not re-read) | ⚪ **(D)** ML-KEM planned in FTD 10.5, GA targeted late 2026 | ⚪ **(D)** PPK on ASA 9.18+; FTD with 10.5 | ⚪ | ⚪ | ⚪ | ⚪ | ⚪ |
| **VyOS** (lab version not re-read) | 🟡 **(D)** strongSwan 6.0.6 with ML-KEM in the rolling/2026.11 stream; early group numbering bug (use 35/36/37). Not tested here | ⚪ | ⚪ | ⚪ | ⚪ | ⚪ | n/a |
| **pfSense** (lab version not re-read) | ⚪ **(D)** pfSense 2.9.0 ships strongSwan 6.0.3; ML-KEM depends on the crypto backend. Unverified | ⚪ | ⚪ | ⚪ | ⚪ | ⚪ | n/a |
| **MikroTik CHR** RouterOS 7.20 | ❌ **(D)** no PQC IPsec found in vendor docs | ⚪ | ⚪ | ⚪ | ⚪ | ⚪ | n/a |
| **OpenSSL 3.5+ / strongSwan 6 (reference)** | ✅ **(D)** `x25519-ke1_mlkem768` / `ke1_mlkem1024`. No peer available in the lab to run it | ✅ **(D)** | ✅ **(L)** OpenSSL 3.5.9 | ✅ **(L)** | ✅ **(L)** | ✅ | ❌ not validated |

The other lab peers (C8000V, FTDv, VyOS, pfSense, CHR) could not be probed: their management ports were not reachable from the test server, and we did not log in or change anything on them.

**ML-DSA certificates on those peers (ACR `level-test`, 2026-12-06 ~3:10–3:55 AM CST, install-only):** ❌ **(L)** on all of them. VyOS 2026.11 rolling refused the ML-DSA key ("Invalid private key on certificate"); for C8000V IOS XE 17.18.05, FTDv 7.4.2, pfSense 2.9.2 and CHR 7.24 ACR refused before sending, because their import formats (PKCS#12 / traditional PEM) cannot carry an ML-DSA key. BIG-IP 17.5.1 also refused P-521. Classical levels: [TESTING-STATUS.md](TESTING-STATUS.md#acr-level-test-live-run-on-f5-cisco-pfsense-vyos-and-mikrotik-2026-12-06-about-310355-am-cst).

## Matrix 2: before, now, next

| Component | Before (2026-12-03 morning) | Now | Needed next to meet PQC standards | Evidence |
| --- | --- | --- | --- | --- |
| Existing AD CS CA | RSA/ECDSA only: **not compliant** | Unchanged on purpose; kept for all classical certificates | Keep running in parallel until devices support ML-DSA; eventually migrate to the PQC hierarchy | **L** (host) + **D** (Microsoft) |
| New PQC CA | did not exist | **ML-DSA-87 root + issuing CA built, 8 certificate types issued, verified** | HSM-backed keys, CRL/AIA publishing, offline root; CAPolicy.inf so the CA key-usage extension is critical; leaf lifetimes from the issuing CA (397 days or less) | **L** |
| ACR | EC/RSA keys only | Unchanged | Add opt-in `mldsa87` key type and a per-target "supports PQ signatures" flag; keep EC P-384 for every current device | **L** |
| Panorama | 11.1.13-h17: PPK only | **11.2.16-h3**: ML-KEM IPsec config | Disk to 224 GB and more RAM, then **12.1.10-h4** (Palo's Preferred release) for TLS/decryption PQC | **L** |
| PA-VM | 11.1.13-h17: PPK only | **11.2.16-h3**: ML-KEM IPsec config; PPK tunnel intact | 12.1.10-h4 after Panorama; an 11.2+/12.1 peer to prove ML-KEM-to-ML-KEM | **L** |
| PA-440 | 11.1.6-h40: PPK only; **support expired 2024-05** | Unchanged | Renew support, update content to 9007+, upgrade to 12.1.10-h4 (steps in the PAAT notes) | **L** |
| FIPS-CC PA-VM | 11.1.6-h7, FIPS-CC, no PQC | Unchanged | Palo FIPS-CC lists have no PQC algorithms yet; keep strongest classical (AES-256, P-384, SHA-384, TLS 1.3) | **L** + **D** |
| F5 BIG-IP | 17.1.2.2 (not re-tested for PQC) | **17.5.1 PR11: hybrid ML-KEM TLS on client and server side** | Use the cipher-rule pattern on production VIPs; wait for ML-DSA key types and IPsec ML-KEM from F5 | **L** |
| FortiGate 61E | 7.4.9 FIPS-CC, classical | Unchanged | 7.6.1+ for ML-KEM IPsec; 8.0 for ML-DSA IKE auth; FIPS-CC support for PQC pending | **L** + **D** |
| Other peers | classical | Unchanged | Per vendor: see rows above | **D** |

## Dates that drive the plan

| Date | Requirement |
| --- | --- |
| 2027-01-01 | CNSA 2.0 required in **new** National Security System products |
| 2030-12-31 | NIST/OMB: federal high-value systems use PQC key establishment; CNSA 2.0 equipment that cannot be updated is phased out |
| 2030 / 2035 | NIST IR 8547: RSA, ECDSA, EdDSA, DH, ECDH **deprecated after 2030, disallowed after 2035** |
| 2031-12-31 | PQC signatures for federal high-value systems; CNSA 2.0 mandatory for all protocol use |

CNSA 2.0 allows **ML-KEM-1024** and **ML-DSA-87** only (plus AES-256, SHA-384/512, LMS/XMSS for firmware). ML-DSA-65 and ML-KEM-768 are FIPS-approved but not CNSA 2.0.

## What we actually ran (so the (L) marks can be checked)

- **PAN-OS 11.1 → 11.2.16-h3** on Panorama then the PA-VM; IPsec with PPK to the PA-440; `pq-kem` + `ake` pushed from Panorama, tested preferred, optional (`none`) and mandatory against the 11.1 peer, then restored.
- TLS group and signature probes (OpenSSL 3.5.9) against Panorama, PA-VM, PA-440, FIPS-CC PA-VM, F5, FortiGate and the Windows web server.
- Certificate import of the whole new hierarchy (root, issuing CA, ML-DSA and SLH-DSA leaves) into Panorama (shared and template) and, earlier, into the PA-440; test objects deleted afterwards.
- BIG-IP: temporary cipher rules, client/server SSL profiles and virtual servers (all deleted); certificate import test (deleted); existing IPsec tunnels stayed up.
- The CA build and its checks (chain verify with CRL, CNSA 2.0 profile checker, TLS 1.3 loopback with `X25519MLKEM768`).

Step-by-step procedures: the PQC CA guide (CA and AD steps, Palo Alto and F5 steps, dual-hierarchy advice) and the PAAT lab record.

## Sources (vendor documentation)

- NIST FIPS 203/204/205; NIST IR 8547: <https://csrc.nist.gov/pubs/ir/8547/final>
- NSA CNSA 2.0 algorithms: <https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF>
- Palo Alto: [RFC 9370 IKEv2](https://docs.paloaltonetworks.com/network-security/quantum-security/administration/configure-quantum-resistant-ikev2-vpns/configure-post-quantum-ikev2-vpns-with-rfc-9242-and-rfc-9370-hybrid-keys), [11.2 set commands](https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/cli-changes/new-set-commands-11-2), [12.1 certificate management features](https://docs.paloaltonetworks.com/ngfw/release-notes/12-1/features-introduced-in-pan-os/certificate-management-features), [decryption profiles](https://docs.paloaltonetworks.com/network-security/decryption/administration/decryption-overview/decryption-profiles)
- Microsoft AD CS ML-DSA: <https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/ml-dsa-overview>
- Fortinet: [PQC for IPsec key exchange (7.6.1)](https://docs.fortinet.com/document/fortigate/7.6.1/administration-guide/229631/post-quantum-cryptography-for-ipsec-key-exchange), [PQC signature authentication for VPNs (8.0)](https://docs.fortinet.com/document/fortigate/8.0.3/administration-guide/316673/signature-authentication-for-vpns-using-post-quantum-cryptography), [7.6 new features (agentless VPN, FIPS-CC note)](https://fortinetweb.s3.amazonaws.com/docs.fortinet.com/v2/attachments/688ca0ef-eaf8-11ee-8c42-fa163e15d75b/FortiOS-7.6.0-New_Features_Guide.pdf)
- Cisco: [PQC for IKEv2 on 8000 Series Secure Routers](https://www.cisco.com/c/en/us/td/docs/routers/ios-xe/security-vpn/security-vpn/m-pqc-ikev2.html), [Secure Firewall PQC roadmap](https://blogs.cisco.com/security/preparing-for-post-quantum-cryptography-the-secure-firewall-roadmap)
- strongSwan 6: <https://strongswan.org/blog/2024/12/03/strongswan-6.0.0-released.html>; VyOS: <https://github.com/vyos/vyos-1x/pull/5267>; pfSense 2.9.0: <https://docs.netgate.com/pfsense/en/latest/releases/2-9-0.html>
