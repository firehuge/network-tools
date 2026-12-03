# Post-quantum cryptography (PQC) readiness: Palo Alto lab

Researched and tested on 2026-12-03 in a home/dev lab (Panorama, a managed PA-VM, a PA-440 and a FIPS-CC PA-VM).
Scrubbed copy of a private lab record: hostnames, addresses and accounts are generic. No secrets are recorded here.

## 1. Bottom line

| Question | Answer |
| --- | --- |
| Are our Palo versions PQC-capable at all? | **Partly.** All of our boxes run PAN-OS 11.1, which supports exactly one PQC feature: **RFC 8784 post-quantum preshared keys (PPK) for IKEv2**. It works, and we proved it live (section 4). |
| ML-KEM (FIPS 203) in IPsec (RFC 9370 hybrid key exchange)? | **No on 11.1.** Needs **PAN-OS 11.2 or later** on both the firewall and Panorama. |
| ML-KEM in TLS (admin GUI, X25519MLKEM768)? | **No on 11.1.** Needs **PAN-OS 12.1.2 or later**. Live probe: all four Palos refuse a PQC-only TLS hello and fall back to classical X25519 / P-256. |
| PQC in SSL decryption (forward proxy / inbound inspection)? | **No on 11.1/11.2.** Needs **PAN-OS 12.1.2 or later**. On 11.1 the NGFW only detects PQC/hybrid groups and strips them from the ClientHello when it decrypts. |
| ML-DSA / SLH-DSA certificates (FIPS 204/205)? | **No on 11.1.** Live import of ML-DSA-65, ML-DSA-87 and SLH-DSA certs is refused on the PA-440 and on Panorama: "Unknown certificate algorithm". PAN-OS 12.1.2 can *generate* ML-DSA / SLH-DSA certs, but only "for testing"; they cannot be selected in SSL/TLS service profiles. No documented use for GlobalProtect, decryption CA, or IKE certificate auth. |
| Composite (hybrid) certificates? | **Not supported** by PAN-OS in any release we found. |
| Merkle Tree Certificates (MTC)? | **Not supported anywhere in PAN-OS.** MTC is still an IETF draft (PLANTS WG); first real deployments are browser/web PKI in 2027. |
| FIPS-CC mode? | Palo's FIPS-CC algorithm lists for 11.1, 11.2 and 12.1 contain **no ML-KEM, ML-DSA or SLH-DSA**. Treat PQC as **non-FIPS-mode only** for now. RFC 8784 PPK in FIPS-CC was **not tested** (FIPS VM login blocked, section 6). |
| Do we need "stronger than AES-256"? | **No.** AES-256 is already quantum-safe under CNSA 2.0 (Grover only halves the effective key length). The PQC change is in **key exchange** (ML-KEM) and **signatures** (ML-DSA, SLH-DSA, LMS/XMSS), not in the bulk cipher. Our tunnels already use AES-256-GCM. |

## 2. Lab version matrix (live, 2026-12-03)

| Device | Role | PAN-OS (live) | Mode | Support / updates | PQC features available today |
| --- | --- | --- | --- | --- | --- |
| Lab Panorama | Panorama (VM) | 11.1.13-h17 | normal | Premium to 2027-01-17; offers 11.1.16-h6, 11.2.16-h3, 12.1.11, 12.2.4-h3 | Template schema has `pq-ppk` (can push RFC 8784). No `pq-kem`, no TLS PQC. |
| Lab PA-VM | PA-VM, managed by Panorama | 11.1.13-h17 | normal | Flex licence + Premium to 2027-01-17 | RFC 8784 PPK only. Must stay on 11.1.13-h17 (mirrors production, earlier steer). |
| Lab PA-440 | PA-440, standalone | 11.1.6-h40 | normal | **All support/subscriptions expired 2024-05**; software check only lists up to 11.1.6-h40 | RFC 8784 PPK only. **Cannot download 11.2/12.1 without renewed support.** |
| FIPS-CC PA-VM | standalone, unlicensed | 11.1.6-h7 (last read 2026-12-01) | **fips-cc** | none (unlicensed) | Mgmt TLS: TLS 1.3, P-256/P-384 only (no X25519), refuses hybrid ML-KEM groups (live probe). |

The schema was read live with the XML API `complete` action: `network ike gateway <gw> protocol ikev2` offers `pq-ppk` on all three managed/standalone 11.1 boxes and in the Panorama template; there is no `pq-kem` and no `ake` (additional key exchange) node. The SSL/TLS service profile has no PQC key-exchange node.

## 3. What each PAN-OS release adds (Palo Alto public docs)

| Feature | Min PAN-OS | Notes | Source |
| --- | --- | --- | --- |
| IKEv2 PQ PPK, RFC 8784 | 11.1.0 (Nov 2023) | Up to 10 PPK key IDs per gateway; Preferred or Mandatory mode; Panorama can push the PPK. | [Configure RFC 8784 PPK](https://docs.paloaltonetworks.com/network-security/quantum-security/administration/configure-quantum-resistant-ikev2-vpns/configure-post-quantum-ikev2-vpns), [11.1 networking features](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-release-notes/features-introduced-in-pan-os/networking-features) |
| IKEv2 hybrid key exchange, RFC 9242 + RFC 9370 | 11.2.0 (May 2024) | Up to 7 additional KE rounds. KEMs: ML-KEM-512/768/1024, HQC-128/192/256, BIKE L1/L3/L5, FrodoKEM, Classic McEliece, NTRU-Prime sntrup761. Can be layered with PPK. CLI: `protocol ikev2 pq-kem`, IPsec profile `ake ake-1..7`. | [Configure RFC 9370](https://docs.paloaltonetworks.com/network-security/quantum-security/administration/configure-quantum-resistant-ikev2-vpns/configure-post-quantum-ikev2-vpns-with-rfc-9242-and-rfc-9370-hybrid-keys), [11.2 set commands](https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/cli-changes/new-set-commands-11-2) |
| PQC detection / block (no decrypt) | 10.2+ | Decrypt rules strip PQC groups from ClientHello; no-decrypt rules log the PQC group. | [PQC detection and control](https://docs.paloaltonetworks.com/network-security/decryption/administration/post-quantum-cryptography-decryption/detection-control-post-quantum-cryptography) |
| ML-KEM for admin TLS 1.3 (NGFW and Panorama) | 12.1.2 (Aug 2025) | SSL/TLS service profile PQC tab: ML-KEM levels 1/3/5, hybrid groups with x25519, x448, p256, p384, p521. | [12.1 certificate management features](https://docs.paloaltonetworks.com/ngfw/release-notes/12-1/features-introduced-in-pan-os/certificate-management-features), [SSL/TLS service profile](https://docs.paloaltonetworks.com/ngfw/administration/certificate-management/configure-ssl-tls-service-profile) |
| PQC SSL decryption + cipher translation | 12.1.2 | Decryption profile PQC tab (PQC-Standard ML-KEM; PQC-Experimental HQC/BIKE/FrodoKEM); X25519MLKEM768 and SecP256r1MLKEM768 listed for decryption in normal mode. | [Decryption profiles](https://docs.paloaltonetworks.com/network-security/decryption/administration/decryption-overview/decryption-profiles), [12.1 decryption ciphers](https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-cipher-suites/cipher-suites-supported-in-pan-os-12-1/cipher-suites-supported-in-pan-os-12-1-decryption) |
| ML-DSA / SLH-DSA certificate generation | 12.1.2 | "For testing only"; not selectable in SSL/TLS service profiles. | [12.1 certificate management features](https://docs.paloaltonetworks.com/ngfw/release-notes/12-1/features-introduced-in-pan-os/certificate-management-features) |
| QKD (ETSI GS QKD 014) | 12.1 | Specialized. | [Support for post-quantum features](https://docs.paloaltonetworks.com/network-security/quantum-security/administration/quantum-security-concepts/support-for-quantum-features) |
| FIPS-CC algorithm lists | 11.1 / 11.2 / 12.1 | No ML-KEM, ML-DSA or SLH-DSA in any of them. | [12.1 FIPS-CC ciphers](https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-cipher-suites/cipher-suites-supported-in-pan-os-12-1/cipher-suites-supported-in-pan-os-12-1-fips-cc) |

Other Palo Alto PQC items: PA-500, PA-1400, PA-3400 and PA-5500 datasheets now say "PQC-ready with PAN-OS 12.1" (ML-KEM, ML-DSA, SLH-DSA plus pre-standard KEMs); the Quantum-Safe Security app (cryptographic inventory, requires SCM licence) covers all non-EoL PAN-OS; downgrading below a release that holds PQ VPN config is blocked until the PQ config is removed.

**Panorama rule.** Panorama must run the same or a newer release than every firewall it manages, and its template schema must contain the field before it can push it. Panorama 11.1 can push `pq-ppk` (proved below), but not `pq-kem` / `ake` / TLS PQC. For ML-KEM IPsec both Panorama and the firewall need 11.2+; for TLS/decryption PQC both need 12.1.2+.

## 4. Live test: RFC 8784 PPK, PA-440 ↔ PA-VM (through Panorama)

### Configuration (temporary objects, names `RS95-*`)

| Item | PA-440 (direct, committed) | PA-VM (Panorama template `TPL-LAB-NETWORK`, stack `TS-LAB-EDGE`) |
| --- | --- | --- |
| Underlay | new secondary `192.0.2.235/32` on ethernet1/7 (ARP/firewall ARP checked free; a `/24` secondary is refused: "overlapping subnet") | existing `192.0.2.2/24` on ethernet1/1 |
| Tunnel interface | `tunnel.95` 10.255.95.1/30, zone ITM-VPN, VR default, mgmt profile ITM-PING | `tunnel.95` 10.255.95.2/30, zone ITM-VPN, VR-LAB, MP-LAB-PING |
| IKE crypto `RS95-PQ-IKE` | AES-256-GCM, hash non-auth, **DH group 21 (P-521)**, 8 h | same |
| IPsec crypto `RS95-PQ-IPSEC` | ESP AES-256-GCM, auth none, **PFS group 21**, 1 h | same |
| IKE gateway `RS95-PQ-GW` | IKEv2 only, PSK, `pq-ppk enabled yes`, `negotiation-mode mandatory`, key ID `RS95-PPK-1` | same, peer 192.0.2.235 |
| Tunnel | `RS95-PQ-TUN` | `RS95-PQ-TUN` |

XML shape of the PPK block (secret omitted):

```xml
<protocol><version>ikev2</version><ikev2>
  <ike-crypto-profile>RS95-PQ-IKE</ike-crypto-profile><dpd><enable>yes</enable></dpd>
  <pq-ppk><enabled>yes</enabled><negotiation-mode>mandatory</negotiation-mode>
    <keys><entry name="RS95-PPK-1"><key>(64 hex chars, out of band)</key><enabled>yes</enabled></entry></keys>
  </pq-ppk>
</ikev2></protocol>
```

Order note for Panorama templates: add the tunnel unit to `vsys1/import/network/interface` **before** adding it to the zone, or the zone `set` fails with "is not a valid reference".

### Results

| # | Test | Expected | Result |
| --- | --- | --- | --- |
| 1 | Both sides PPK mandatory, same PPK | SA up with PPK | **PASS.** Both ends: IKE SA `PSK/DH21+PPK/AES256-GCM16/COMBINED`; child SA ESP `G256` (AES-256-GCM), PFS 21; system log `ikev2-nego-ike-succ ... PPK used` on both; responder received notify 16436 (PPK_IDENTITY). |
| 2 | PA-440 PPK disabled, PA-VM mandatory | refused | **PASS.** No SA; PA-VM logs `ikev2-nego-ike-fail` as responder on every retry. |
| 3 | PA-440 PPK enabled with a different secret | refused | **PASS.** Initiator gets AUTHENTICATION_FAILED; responder logs "failed likely due to pre-shared key mismatch". |
| 4 | Restore matching PPK | SA up with PPK | **PASS.** `PSK/DH21+PPK/AES256-GCM16` again, `PPK used`. |

Data-plane ping across `tunnel.95` was not run (the XML API refuses `ping`; SSH CLI login with the read-only account failed and was not retried). SA establishment and key install on both ends are confirmed.

Commits: PA-440 jobs 44127 (add), 44136 (PPK off), 44147 (restore); one earlier failed commit 44121/44124 (the `/24` overlap), fixed by using `/32`. Panorama: partial commit job 403 (admin `<api-admin>`, template only), template-stack push job 404. Backups before any change: running-config exports of all three devices on the lab server, mode 600 with `SHA256SUMS`.

**State left:** the RS95 tunnel is **left up** as a working PPK reference for later 11.2/12.1 tests. PSK and PPK live only in 0600 files in a work folder on the lab server. Teardown: delete the tunnel, gateway, crypto profiles, tunnel interface and secondary IP on the PA-440 and commit; delete the same objects from the Panorama template (zone member before the vsys import member) and push; then shred the secret files.

## 5. Live tests: TLS and certificates

### Management TLS (OpenSSL 3.5.9 client from the lab server, read-only handshakes)

| Target | Offer `X25519MLKEM768` only | Offer hybrid + classical | Notes |
| --- | --- | --- | --- |
| PA-440 | handshake_failure alert | TLS 1.3, **X25519** | classical fallback |
| Panorama | handshake_failure | TLS 1.3, X25519 | |
| PA-VM | handshake_failure | TLS 1.3, X25519 | |
| FIPS-CC PA-VM | handshake_failure (also for `SecP256r1MLKEM768`) | TLS 1.3, **P-256**, TLS_AES_128_GCM_SHA256 | no X25519 in FIPS-CC; chooses AES-128 suite by default |

So a PQC-capable browser (Chrome/Edge/Firefox already send X25519MLKEM768) silently falls back to classical key exchange on all our Palos. That is "harvest now, decrypt later" exposure for admin sessions until 12.1.2.

### Certificates

| Test | Where | Result |
| --- | --- | --- |
| Import ML-DSA-65 root (PEM) and ML-DSA-65 leaf + key | PA-440 11.1.6-h40, Panorama 11.1.13-h17 | **Refused:** "Unknown certificate algorithm" |
| Same with ML-DSA-87 | both | Refused, same error |
| Same with SLH-DSA-SHA2-128s | both | Refused, same error |
| Control: EC P-384 leaf + key | both | Imported OK, then deleted |
| ML-DSA-65 certificate made on the lab AD CS host (Windows Server 2025 build 26100.33438, CNG KSP via `certreq`, self-signed, key usage digitalSignature) | Windows side | **Issued OK** (OID 2.16.840.1.101.3.4.3.18). Removed from the store afterwards. Its export was mislabeled "NEW CERTIFICATE REQUEST" by certreq; the body is a certificate. |
| Import that Windows ML-DSA cert into PA-440 | PA-440 | Refused ("Only self signed CA certificates can have identical subject and issuer"); the OpenSSL-made ML-DSA CA above is the conclusive test. |
| ACR (Auto-Certificate-Renewal) ML-DSA key type | ACR `main` (f063d0d) | **Not supported.** `KEY_TYPES` and the crypto policy only allow ec256, ec384, rsa3072, rsa4096. The `cryptography` 50.x library ACR already uses has ML-DSA classes, so it is a small code change, but there is no PAN-OS 11.1 target that would accept the result. |
| AD CS ML-DSA CA | lab CA | **Not attempted.** ML-DSA needs a *new* CA (no in-place migration of the existing RSA CA, Microsoft doc). The lab DC hosts the only CA, so this needs a second Windows Server 2025 VM. |

All test objects were deleted, and the candidate configs were partially reverted for our admins only. PA-440: no pending changes. Panorama: the same pre-existing system-generated pending item as before (no admin listed).

## 6. Not done and why

- **No PAN-OS upgrade** (owner decision). See section 8 for what an upgrade would unlock.
- **FIPS-CC PPK test:** API keygen as the automation account returned "Invalid Credential" twice (the stored password no longer matches). Stopped to avoid a lockout. Needs a working admin credential on that VM.
- **RFC 9370 / ML-KEM IPsec, TLS PQC, PQC decryption:** not possible on 11.1 (schema has no fields).
- **strongSwan / VyOS peers:** not needed for PPK (PA-to-PA proved it). Useful later for RFC 9370 interop once a Palo runs 11.2+.
- **F5:** not touched (the lab owner is upgrading it).

## 7. NIST and NSA status (as of 2026-12-03)

| Item | Status | Source |
| --- | --- | --- |
| FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA | Final, 2024-08-13. FIPS 203 recommends ML-KEM-768 as default. | [NIST](https://csrc.nist.gov/projects/post-quantum-cryptography) |
| SP 800-227 (using KEMs) | Final, 2025-09 | CSRC |
| HQC (code-based KEM, backup to ML-KEM) | Selected 2025-03-11; draft FIPS still not published; final expected 2027 | [NIST HQC news](https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption), [tracker](https://quantumstate.news/trackers/nist-pqc-standards) |
| FN-DSA (Falcon, FIPS 206) | In development, no draft yet | same |
| SP 800-208 LMS / XMSS (stateful hash signatures) | Final (2020); CNSA 2.0 requires them for firmware/software signing | NIST, NSA |
| Additional signatures on-ramp | Round 3, 9 candidates (HAWK later withdrawn) | CSRC |
| **NIST IR 8547 (final, 2026-10-27)** | RSA, ECDSA, EdDSA, DH, ECDH, MQV **deprecated after 2030, disallowed after 2035**. EO 14412 / OMB M-26-15: federal high-value and high-impact systems must use **PQC key establishment by 2030-12-31** and **PQC signatures by 2031-12-31**; TLS 1.3 support by 2030-01-02. | [IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), [NIST news](https://www.nist.gov/news-events/news/2026/10/nist-report-provides-guidelines-transition-post-quantum-cryptography) |
| SP 800-52r2 (TLS guidance) | NIST announced a revision to add PQC (2026-11-19) | [NIST](https://www.nist.gov/news-events/news/2026/11/nist-revise-sp-800-52-rev-2-guidelines-selection-configuration-and-use) |
| **CNSA 2.0 (NSA)** | Algorithms: AES-256, SHA-384/512, **ML-KEM-1024**, **ML-DSA-87**, LMS/XMSS (firmware signing). SLH-DSA and the smaller ML-KEM/ML-DSA sets are *not* CNSA 2.0. Current policy (CNSSP 15): CNSA 2.0 **required in all new NSS products from 2027-01-01**; equipment that cannot be updated **phased out by 2030-12-31**; CNSA 2.0 **mandatory for all protocol use by 2031-12-31**; all NSS quantum-resistant by 2035. The 2022 advisory's category table (networking equipment: support/prefer 2026, exclusive 2030) is still widely quoted. | [NSA CNSA 2.0 advisory](https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF), [CNSSP 15 summary](https://www.cipher.law/research/cnsa-2-0-requirements-timeline-compliance) |
| Hybrid TLS `X25519MLKEM768` | IETF draft (tls-ecdhe-mlkem), on by default in Chrome, Edge, Firefox, Cloudflare | IETF |
| Composite ML-DSA certificates | IETF LAMPS draft; little product support | IETF |
| **Merkle Tree Certificates** | IETF PLANTS WG draft-08 (2026-11-02), WGLC after draft-09; Chrome + Cloudflare ran a large 2026 experiment; Chrome quantum-resistant root store accepting MTC CAs in 2027; Cloudflare CA targets early 2027. Web PKI only today; no firewall/NGFW support. | [draft](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs), [Cloudflare](https://blog.cloudflare.com/pq-ca-with-mtcs/) |
| IKEv2 PQ authentication (ML-DSA in IKE_AUTH) | IETF draft `draft-ietf-ipsecme-ikev2-pqc-auth`; strongSwan only on an experimental branch | IETF, strongSwan |
| Windows AD CS ML-DSA | GA with KB5087539 (2026-05) on Server 2025; new CA required; no NDES | [Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/ml-dsa-overview) |

**AES-256.** Already quantum-safe (CNSA 2.0 keeps it). There is no "AES-512"; going "above AES-256" is not part of any standard. The upgrade is key exchange and signatures.

## 8. Readiness gap list (get ahead of the curve)

| # | Gap | Impact | Fix | Needs |
| --- | --- | --- | --- | --- |
| 1 | IPsec uses classical DH only (some ITM mesh tunnels still DH20; RS95 used DH21) | HNDL on site-to-site traffic | **Now:** add RFC 8784 PPK (Mandatory where the peer supports it) to Palo-to-Palo tunnels. Works on 11.1 today, Panorama can push it. | Out-of-band PPK distribution process |
| 2 | No ML-KEM in IKE (RFC 9370) | CNSA 2.0 (new NSS products from 2027-01-01; network gear "prefer" 2026) not met | Upgrade **Panorama first, then firewalls** to **11.2.x (min) or 12.1.x (recommended)**; configure DH21 + `ake-1 kyber-768` (or 1024 for CNSA) + PPK | **the lab owner's decision on upgrade.** Available on Panorama: 11.2.16-h3, 12.1.11. PA-440 needs support renewed first. PA-VM is pinned to 11.1.13-h17 to mirror production. |
| 3 | Admin GUI/API TLS is classical (X25519/P-256) | HNDL on admin sessions (credentials, configs) | PAN-OS **12.1.2+**: SSL/TLS service profile, TLS 1.3 min, ML-KEM level 3/5 with X25519MLKEM768 + SecP384r1MLKEM1024 | Upgrade (Panorama and firewalls) |
| 4 | Decryption cannot inspect PQC sessions; NGFW strips PQC groups | Clients lose PQC on decrypted paths; strict-PQC clients are dropped | 12.1.2+ decryption profile PQC tab; meanwhile review decryption logs for PQC groups on no-decrypt rules | Upgrade |
| 5 | No ML-DSA / composite certs on PAN-OS | Signatures stay RSA/ECDSA until Palo supports PQ certs in production | Track Palo roadmap; keep RSA-3072+/P-384 + SHA-384; shorten cert lifetimes (ACR automates this) | Vendor |
| 6 | FIPS-CC mode has no PQC algorithms | FIPS boxes can only use classical crypto (+ maybe PPK) | Keep FIPS boxes on strongest classical (P-384, AES-256-GCM, SHA-384, TLS 1.3, AES-256 suites); test PPK in FIPS-CC once the FIPS VM credential is fixed | Credential; vendor FIPS validation of ML-KEM |
| 7 | FIPS VM mgmt TLS picks TLS_AES_128_GCM_SHA256 | below CNSA 2.0 (AES-256) | Restrict the mgmt SSL/TLS service profile to AES-256-GCM, SHA-384, TLS 1.3 | Config change only |
| 8 | ACR has no ML-DSA key type | Cannot issue PQ certs when targets support them | Add opt-in `mldsa65`/`mldsa87` (CA + leaf) behind a flag; keep refused for PAN-OS < 12.1 | Small ACR change (report first) |
| 9 | Lab CA is RSA-only | No PQ PKI to test with | Build a second Windows Server 2025 VM as an ML-DSA root/sub CA (KB5087539+) in parallel | New VM |
| 10 | ITM (IPSEC-Tunnel-Maker) does not generate PPK or RFC 9370 config | Tool lags the features | Follow-up: add `pq-ppk` (PAN-OS 11.1+), `pq-kem`/`ake` (11.2+), strongSwan `ppk_id`/`ke1_mlkem768`, FortiOS 7.6 equivalents | ITM change (report first) |
| 11 | Crypto inventory | Don't know which apps already negotiate PQC | Quantum-Safe Security app (SCM) or decryption logs (no-decrypt rule) | SCM licence or log review |
| 12 | MTC | Not applicable to firewalls yet | Watch PLANTS WGLC and Chrome 2027 root program; no action | — |

## 9. Recommended upgrade path (for the lab owner to decide; nothing was upgraded)

1. Snapshot Panorama VM and export configs (done today for current state).
2. Panorama 11.1.13-h17 → 11.2.x → 12.1.x (latest offered 12.1.11). Panorama is the only box with support that does not mirror production.
3. A lab firewall on 12.1.x to test against. Options: (a) a second, non-production-mirror PA-VM; (b) the PA-440 after support renewal; (c) temporarily upgrade the lab PA-VM (conflicts with the "mirror production" rule).
4. Then test: RFC 9370 ML-KEM-768/1024 + PPK, Palo ↔ Palo and Palo ↔ strongSwan 6.x; admin TLS with X25519MLKEM768; PQC decryption; ML-DSA cert generation.
