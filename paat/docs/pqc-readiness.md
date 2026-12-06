# Post-quantum cryptography (PQC) readiness: Palo Alto lab

Researched and tested on 2026-12-03 in a home/dev lab (Panorama, a managed PA-VM, a PA-440, a FIPS-CC PA-VM, an F5 BIG-IP and a new Windows Server 2025 CA). Phase 3 (Panorama and PA-VM upgraded to 11.2.16-h3, RFC 9370 ML-KEM test, PQC CA, F5) is in sections 9 to 14.
Scrubbed copy of a private lab record: hostnames, addresses and accounts are generic. No secrets are recorded here.

## 1. Bottom line

| Question | Answer |
| --- | --- |
| Are our Palo versions PQC-capable at all? | **Partly.** All of our boxes run PAN-OS 11.1, which supports exactly one PQC feature: **RFC 8784 post-quantum preshared keys (PPK) for IKEv2**. It works, and we proved it live (section 4). |
| ML-KEM (FIPS 203) in IPsec (RFC 9370 hybrid key exchange)? | **No on 11.1. Yes on 11.2** (lab Panorama and PA-VM upgraded to 11.2.16-h3 today). Config pushes from Panorama; against an 11.1 peer, `ake-1 [kyber-768, none]` falls back to DH21+PPK and mandatory ML-KEM is refused, as designed (section 10). An ML-KEM-to-ML-KEM tunnel is not proven yet: no second 11.2+/strongSwan 6 peer. |
| ML-KEM in TLS (admin GUI, X25519MLKEM768)? | **No on 11.1 or 11.2** (re-probed after the upgrade). Needs **PAN-OS 12.1.2 or later**. Live probe: all four Palos refuse a PQC-only TLS hello and fall back to classical X25519 / P-256. |
| PQC in SSL decryption (forward proxy / inbound inspection)? | **No on 11.1/11.2** (11.2.16-h3 decryption profile schema has no PQC fields, read live). Needs **PAN-OS 12.1.2 or later**. On 11.1 the NGFW only detects PQC/hybrid groups and strips them from the ClientHello when it decrypts. |
| ML-DSA / SLH-DSA certificates (FIPS 204/205)? | **No on 11.1.** Live import of ML-DSA-65, ML-DSA-87 and SLH-DSA certs is refused on the PA-440 and on Panorama: "Unknown certificate algorithm". **Still refused on 11.2.16-h3** (new PQC-Root-CA hierarchy, shared and template, section 12). PAN-OS 12.1.2 can *generate* ML-DSA / SLH-DSA certs, but only "for testing"; they cannot be selected in SSL/TLS service profiles. No documented use for GlobalProtect, decryption CA, or IKE certificate auth. |
| Composite (hybrid) certificates? | **Not supported** by PAN-OS in any release we found. |
| Merkle Tree Certificates (MTC)? | **Not supported anywhere in PAN-OS.** MTC is still an IETF draft (PLANTS WG); first real deployments are browser/web PKI in 2027. |
| FIPS-CC mode? | Palo's FIPS-CC algorithm lists for 11.1, 11.2 and 12.1 contain **no ML-KEM, ML-DSA or SLH-DSA**. Treat PQC as **non-FIPS-mode only** for now. RFC 8784 PPK in FIPS-CC was **not tested** (FIPS VM login blocked, section 6). |
| Do we need "stronger than AES-256"? | **No.** AES-256 is already quantum-safe under CNSA 2.0 (Grover only halves the effective key length). The PQC change is in **key exchange** (ML-KEM) and **signatures** (ML-DSA, SLH-DSA, LMS/XMSS), not in the bulk cipher. Our tunnels already use AES-256-GCM. |

## 2. Lab version matrix (live, 2026-12-03)

| Device | Role | PAN-OS (live) | Mode | Support / updates | PQC features available today |
| --- | --- | --- | --- | --- | --- |
| Lab Panorama | Panorama (VM) | ~~11.1.13-h17~~ **11.2.16-h3** (upgraded 2026-12-03) | normal | Premium to 2027-01-17; offers 11.1.16-h6, 11.2.16-h3, 12.1.11, 12.2.4-h3 | Template schema has `pq-ppk` (can push RFC 8784). No `pq-kem`, no TLS PQC. |
| Lab PA-VM | PA-VM, managed by Panorama | ~~11.1.13-h17~~ **11.2.16-h3** (upgraded 2026-12-03) | normal | Flex licence + Premium to 2027-01-17 | RFC 8784 PPK + **RFC 9370 ML-KEM (`pq-kem`, `ake`)**. |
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

- ~~No PAN-OS upgrade.~~ Superseded by a later decision: Panorama and PA-VM upgraded to 11.2.16-h3 (section 9).
- **FIPS-CC PPK test on the FIPS-CC VM:** API keygen with the lab admin account returned "Invalid Credential" twice (the stored password no longer matches). Stopped to avoid a lockout. Needs a working admin credential on that VM.
- **RFC 9370 / ML-KEM IPsec, TLS PQC, PQC decryption:** not possible on 11.1 (schema has no fields).
- **strongSwan / VyOS peers:** not needed for PPK (PA-to-PA proved it). Useful later for RFC 9370 interop once a Palo runs 11.2+.
- **F5:** tested after its upgrade, section 13.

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
| 2 | No ML-KEM in IKE (RFC 9370) | CNSA 2.0 (new NSS products from 2027-01-01; network gear "prefer" 2026) not met | Upgrade **Panorama first, then firewalls** to **11.2.x (min) or 12.1.x (recommended)**; configure DH21 + `ake-1 kyber-768` (or 1024 for CNSA) + PPK | **Partly done 2026-12-03:** Panorama + PA-VM on 11.2.16-h3 (section 9). PA-440 needs support renewed, then 12.1.10-h4. KEM-to-KEM interop still needs an 11.2+/strongSwan 6 peer. |
| 3 | Admin GUI/API TLS is classical (X25519/P-256) | HNDL on admin sessions (credentials, configs) | PAN-OS **12.1.2+**: SSL/TLS service profile, TLS 1.3 min, ML-KEM level 3/5 with X25519MLKEM768 + SecP384r1MLKEM1024 | Upgrade (Panorama and firewalls) |
| 4 | Decryption cannot inspect PQC sessions; NGFW strips PQC groups | Clients lose PQC on decrypted paths; strict-PQC clients are dropped | 12.1.2+ decryption profile PQC tab; meanwhile review decryption logs for PQC groups on no-decrypt rules | Upgrade |
| 5 | No ML-DSA / composite certs on PAN-OS | Signatures stay RSA/ECDSA until Palo supports PQ certs in production | Track Palo roadmap; keep RSA-3072+/P-384 + SHA-384; shorten cert lifetimes (ACR automates this) | Vendor |
| 6 | FIPS-CC mode has no PQC algorithms | FIPS boxes can only use classical crypto (+ maybe PPK) | Keep FIPS boxes on strongest classical (P-384, AES-256-GCM, SHA-384, TLS 1.3, AES-256 suites); test PPK in FIPS-CC once the .156 credential is fixed | Credential; vendor FIPS validation of ML-KEM |
| 7 | FIPS VM mgmt TLS picks TLS_AES_128_GCM_SHA256 | below CNSA 2.0 (AES-256) | Restrict the mgmt SSL/TLS service profile to AES-256-GCM, SHA-384, TLS 1.3 | Config change only |
| 8 | ACR has no ML-DSA key type | Cannot issue PQ certs when targets support them | Add opt-in `mldsa65`/`mldsa87` (CA + leaf) behind a flag; keep refused for PAN-OS < 12.1 | Small ACR change (report first) |
| 9 | ~~Lab CA is RSA-only~~ | **Done 2026-12-03:** PQC-Root-CA (AD CS, ML-DSA-87) + PQC-Issuing-CA on a new server, section 12 | — | — |
| 10 | ITM (IPSEC-Tunnel-Maker) does not generate PPK or RFC 9370 config | Tool lags the features | Follow-up: add `pq-ppk` (PAN-OS 11.1+), `pq-kem`/`ake` (11.2+), strongSwan `ppk_id`/`ke1_mlkem768`, FortiOS 7.6 equivalents | ITM change (report first) |
| 11 | Crypto inventory | Don't know which apps already negotiate PQC | Quantum-Safe Security app (SCM) or decryption logs (no-decrypt rule) | SCM licence or log review |
| 12 | MTC | Not applicable to firewalls yet | Watch PLANTS WGLC and Chrome 2027 root program; no action | — |

## 9. Upgrade: Panorama and PA-VM to 11.2.16-h3 (2026-12-03)

**Scope.** The lab Panorama and the managed PA-VM may be upgraded. **Not touched:** the FIPS-CC VM (can't be upgraded now) and the PA-440 (to be upgraded by hand; steps below).

### Version choice

| Candidate | Palo release type (Panorama software check `<release-type>`) | PQC it adds | Blocker in this lab |
| --- | --- | --- | --- |
| 11.1.16-h6 | maintenance | nothing new (PPK only) | — |
| **11.2.16-h3** (chosen) | latest 11.2 maintenance (2026-11-20; base 11.2.0). No 11.2 build is marked "Preferred". | **RFC 9370 ML-KEM IKEv2** (`pq-kem`, `ake`), plus all 11.1 PPK | none |
| 12.1.10-h4 | **Preferred** (the only Preferred build offered) | + admin TLS ML-KEM, PQC SSL decryption, ML-DSA/SLH-DSA generation (test only) | **Panorama 12.1.2+ needs a 224 GB system disk** (lab has the default 81 GB) and Palo sizes management-only Panorama at 16 vCPU / 64 GB (lab: 8 GB). Base image 12.1.2 (1.77 GB). |
| 12.1.11, 12.2.x | newer, not Preferred | same as 12.1 | same disk/RAM; "not bleeding edge" (the lab owner) |

**Why 11.2.16-h3:** it is the lowest train with the main missing feature (ML-KEM in IPsec), it is the most patched 11.2 build, and it fits the current Panorama disk and RAM. 11.2 standard support ends 2027-05-02 (extended to 2027-08-31), so plan **12.1.10-h4 (Preferred)** as the next step once the Panorama disk (224 GB) and RAM are increased. That unlocks TLS/decryption PQC and ML-DSA generation.

Panorama disk migration for 12.1 (from Palo docs, not done): power off → add a 224 GB disk in vSphere → power on (~30 min initialisation) → `request system clone-system-disk target sdb` (reboots, 20+ min) → power off, remove the old disk, set the new disk to SCSI(0:0) → power on → `show system disk-space`.

### What was done

| Step | Detail |
| --- | --- |
| Backups | a backup folder on the lab server (UTC stamp; 6:51 AM CST): Panorama, PA-VM and PA-440 running XML, mode 600, `SHA256SUMS`. The PA-VM device-state export through Panorama returned an error (136 bytes) and was dropped; Panorama holds the PA-VM templates. |
| Panorama disk | `/opt/panrepo` was too small for two images: deleted Panorama 11.1.13-h17 then 11.1.0 images (a base can't be deleted before its maintenance image). |
| Panorama | Downloaded 11.2.0 (base) and 11.2.16-h3, installed 11.2.16-h3 (jobs 405 to 407), rebooted. Result: **11.2.16-h3**, management-only mode, content 9173. Panorama ≥ firewall at every step. |
| PA-VM (via Panorama) | Batch download/upload of 11.2.0 + 11.2.16-h3 to the device (jobs 411 to 414), install job 415 (the batch install API rejects a `<reboot>` element; reboot sent as a targeted op), reboot about 7:22 AM CST, connected again 7:28 AM CST. Result: **11.2.16-h3**, app/threat 9177, connected and in sync. |
| Licences / content | Flex + Premium valid to 2027-01-17; content above the 11.2 minimum. |
| Existing tunnels after reboot | ITM-PVM, ITM-FVM, ITM-F5V active (the other ITM peers were already down); **RS95 PPK tunnel to the 11.1 PA-440 re-established**: `PSK/DH21+PPK/AES256-GCM16/COMBINED`. |

### PA-440 (11.1.6-h40): manual steps

Target: **12.1.10-h4 (Preferred)**. The PA-440 is standalone, so there's no Panorama version constraint, and 12.1 brings every PAN-OS PQC feature. Interim alternative: 11.2.16-h3 (base 11.2.0).

1. **Renew support and subscriptions** (all expired 2024-05), then Device > Licenses > Retrieve license keys. Without support the software check offers nothing past 11.1.6-h40.
2. Export the named configuration snapshot **and** the device state (Device > Setup > Operations).
3. Update **Apps + Threats content to 9007 or later** (12.1 minimum; the box is on 9002-9554). Install the latest.
4. Optional: delete old images (10.1.x, 11.0.0, older 11.1.x) to free space.
5. `request system software check` → **download 12.1.2** (base image, do not install) → download **12.1.10-h4** → install 12.1.10-h4 → reboot. Skip-version upgrade from 11.1 to 12.1 is allowed.
6. Verify: `show system info` (sw-version 12.1.10-h4), `show vpn ike-sa gateway RS95-PQ-GW` (PPK tunnel up), then enable RFC 9370 against the PA-VM (section 10).

## 10. Live test: RFC 9370 ML-KEM (IKEv2 additional key exchange) on 11.2.16-h3

**Schema (11.2.16-h3, read live with `complete` on the Panorama template):**

- IKE crypto profile: new `ake` with `ake-1` … `ake-7` (member lists) and `enabled`. Values: `group1/2/5/14/15/16/19/20/21`, **`kyber-512`, `kyber-768`, `kyber-1024`** (Palo's label for ML-KEM-512/768/1024), `bike-L1/L3/L5`, `frodokem-*`, `hqc-128/192/256`, `classic-mceliece-348864(f)`, `ntruprime-sntrup761`, `none`. The IPsec crypto profile has the same `ake` and the PQ KEMs as PFS `dh-group` values.
- Gateway: `protocol ikev2 pq-kem` (`enable`, `negotiation-mode preferred|mandatory`, `block-vulnerable-cipher`), `ike-transform-profile` (PQ KEM transform override) and `ikev2-fragment`.
- Constraint: **`pq-kem` needs `ikev2-fragment enable yes`**, otherwise the commit is refused ("IKEv2 fragmentation must be enabled when using PQ KEM").

**Test:** the PA-VM side of `RS95-PQ-GW` (pushed from Panorama: partial commit for `<api-admin>` + TS-LAB-EDGE push each time) against the PA-440 on 11.1 (PPK, no RFC 9370). The PA-VM initiated each time (`clear` + `test vpn ike-sa`).

| # | PA-VM config (PPK mandatory unchanged) | Expected | Result |
| --- | --- | --- | --- |
| 0 | `ake-1 kyber-768` without `pq-kem` | — | `ake` alone is ignored: SA `PSK/DH21+PPK/AES256-GCM16`. Commits 420/421. |
| 1 | `pq-kem enable, preferred`, fragmentation on, `ake-1 [kyber-768]` | fall back? | **No SA.** Initiator sends IKE_SA_INIT, PA-440 answers, then nothing (no failure log within 3 min). Without `none`, the additional key exchange is mandatory per RFC 9370, whatever `negotiation-mode` says. Commits 422/423. |
| 2 | same, `ake-1 [kyber-768, none]` | fall back | **PASS.** SA `PSK/DH21+PPK/AES256-GCM16/COMBINED`, child AES-256-GCM, "PPK used". Commits 424/425. |
| 3 | `pq-kem mandatory`, `ake-1 [kyber-768]` | refused | **PASS (refused).** No IKE SA. Commits 426/427. |
| 4 | Restore: `pq-kem`, `ake`, `ikev2-fragment` removed | PPK SA | **PASS.** `PSK/DH21+PPK/AES256-GCM16/COMBINED`. Commits 428/429. |

**How to deploy ML-KEM on Palo-to-Palo (11.2+ both ends):** IKE profile DH group 20/21 + `ake-1 kyber-768` (or `kyber-1024` for CNSA 2.0), `pq-kem enable yes`, `ikev2-fragment enable yes`, keep RFC 8784 PPK. Add `none` to `ake-1` only during migration while some peers are older.

**Not proven yet:** an actual ML-KEM key exchange. That needs a second 11.2+ firewall (the PA-440 after its upgrade) or a strongSwan 6 peer (`x25519-ke1_mlkem768`). The lab server has no sudo/docker, so strongSwan could not be installed there. A small Linux VM with root, or the PA-440 on 12.1, closes this.

## 11. Re-test after the upgrade: management TLS and decryption

| Target (11.2.16-h3) | `X25519MLKEM768` / `SecP256r1MLKEM768` / `SecP384r1MLKEM1024` / `MLKEM768` / `MLKEM1024` | X25519, P-384 | Default | ML-DSA sigalgs |
| --- | --- | --- | --- | --- |
| Panorama <PANORAMA-IP> | all refused | accepted | TLS 1.3, TLS_AES_128_GCM_SHA256, rsa_pss_rsae_sha256 | refused |
| PA-VM <PA-VM-IP> | all refused | accepted | same | refused |

Decryption profile schema on 11.2.16-h3 (`ssl-protocol-settings`): only `keyxchg-algo-rsa/dhe/ecdhe` and the classic cipher/auth flags. **No PQC options**, which matches Palo's docs (PQC decryption is 12.1.2+). Not tested with traffic.

ML-DSA **generation**: not tested on 11.2; Palo documents it from 12.1.2 (testing only).

## 12. PQC CA (dual hierarchy) on a new, dedicated server

**Setup:** the existing AD CS CA is **left alone**; the lab owner built a separate, dedicated server (`<CA-SERVER-IP>`): Windows Server 2025 Datacenter Evaluation, build 26100.33438, workgroup, managed over WinRM (HTTP 5985 with NTLM message encryption) from the admin PC using a portable Python + pywinrm (no admin rights or TrustedHosts change on the PC). The Administrator credential stays in a user-only file on the PC and was never printed.

| Item | Detail |
| --- | --- |
| Root | **AD CS standalone root `PQC-Root-CA`** (`O=Example Org, C=US`), `ML-DSA:87#Microsoft Software Key Storage Provider`, KeyLength 20736, `NoHash`, 10 years. Issued-cert maximum set to 5 years. AD CS on Server 2025 **does** support ML-DSA CA keys (KB5087539+), so OpenSSL was not needed for the root. |
| Issuing | **`PQC-Issuing-CA`**, ML-DSA-87 key made by OpenSSL 3.5.9 (FireDaemon build, SHA-256 checked) in `C:\PQC\ca\private` (Administrators/SYSTEM only), CSR signed by the AD CS root with the SubCA template (request 3), 5 years, `pathlen:0`. |
| Leaves (OpenSSL issuing CA, 397 days) | `tls-mldsa65` (firewall-mgmt.example.com), `tls-mldsa87`, `ike-mldsa87` (EKU ipsecIKE), `tls-slhdsa128s`, `tls-slhdsa256s`. |
| Leaf from AD CS | `adcs-tls-mldsa65` (web-test.example.com), signed directly by the root (request 4). It got the 5-year CA default, so for AD CS leaves set lifetimes per template. |
| Composite certs | **Not possible:** neither AD CS nor OpenSSL 3.5 issues composite ML-DSA certificates (IETF draft). |
| Verification | All chains `OK` with the issuing CRL; TLS 1.3 loopback with `X25519MLKEM768` + ML-DSA-65 chain: Verification OK. |
| Profile check (profile checker) | Root, issuing, `tls-mldsa87`, `ike-mldsa87`: **CNSA 2.0 PASS**. ML-DSA-65/SLH-DSA leaves: FIPS 204/205 PASS, not CNSA 2.0. Leaf KU digitalSignature-only critical, no keyEncipherment, subjectAltName present: PASS. AD CS defaults to a **non-critical KU with digitalSignature** on the root and SubCA (fix with `CAPolicy.inf` for production). |
| Public files | `C:\PQC\pub` on the server and a folder on the lab server on the lab server (certs, chain, CRL only). |

**Import results (public certs only; test entries deleted, candidate reverted for `<api-admin>`):**

| Device | Root / issuing / ML-DSA leaves / SLH-DSA leaf |
| --- | --- |
| Panorama 11.2.16-h3, shared | **Refused**: "Unknown certificate algorithm" (all 7) |
| Panorama 11.2.16-h3, template TPL-LAB-NETWORK (what the PA-VM would receive) | **Refused**, same (all 7) |
| PA-440 / Panorama 11.1 | Refused, same error (earlier test with an identical ML-DSA-87 chain; the PA-440 was not touched again) |
| F5 BIG-IP 17.5.1 PR11 | Stored, but listed as `public-key-type RSA`, key size 0: not usable (section 13) |
| Windows Server 2025 | Parses and verifies (`certutil -dump`: ML-DSA-87, "Signature matches Public Key") |
| OpenSSL 3.5 | Full chain + CRL verify; TLS works |

**Dual-hierarchy guidance (answer to "will older devices import the CA, do signed certs need special parameters?"):**

1. Older devices **cannot use the PQC CA at all**. PAN-OS 11.x refuses the import, and F5 17.5 stores an unusable object. This is not about certificate parameters: they cannot verify an ML-DSA signature. Older devices keep classical certificates (RSA-3072+/P-384, SHA-384) from the existing AD CS CA.
2. Run the two hierarchies **in parallel** with different names. The PQC root goes only to clients that understand ML-DSA (OpenSSL 3.5+, patched Windows 11 24H2+/Server 2025).
3. PQC leaf parameters: ML-DSA-87 (CNSA 2.0) or ML-DSA-65; KU **digitalSignature only** (critical), no keyEncipherment; EKU serverAuth/clientAuth (+ ipsecIKE `1.3.6.1.5.5.7.3.17` for VPN); subjectAltName required; 397 days or less; pure ML-DSA (no pre-hash).
4. Cross-signing does not help old devices, and composite certs are not available yet.
5. Key exchange first (ML-KEM / PPK), authentication later as vendors ship ML-DSA support.

Step-by-step guide with screenshots (generic names): kept in the private lab repo.

## 13. F5 BIG-IP (<F5-MGMT-IP>) after its upgrade

**Version:** BIG-IP **17.5.1 Point Release 11** (build 0.0.12) on HD1.1; 17.1.2.2 kept on HD1.2. LTM + APM provisioned.

| Area | Result |
| --- | --- |
| Management GUI TLS (:443 on mgmt) | TLS 1.2 only (ECDHE-RSA-AES128-GCM-SHA256); no TLS 1.3, no ML-KEM |
| **Client-ssl hybrid ML-KEM** | **Works.** Cipher rule `dh-groups X25519MLKEM768:X25519:P256:P384` → OpenSSL 3.5 client negotiates **TLS 1.3 X25519MLKEM768**; X25519/P-256 clients fall back to classical. An ML-KEM-only profile accepts only X25519MLKEM768. TLS 1.3 must be allowed in the profile options (the stock `clientssl` parent has `no-tlsv1.3`). |
| **Server-ssl hybrid ML-KEM** | **Works.** server-ssl limited to X25519MLKEM768 → backend virtual limited to X25519MLKEM768: TLS 1.3, HTTP 200. Negative control (server-ssl X25519/P-256 only) → handshake refused. |
| Accepted groups | `X25519MLKEM768`, `X25519KYBER768` (pre-standard). Rejected: `SECP256R1MLKEM768`, `MLKEM768` (pure). tmsh help still lists only P256/P384/X25519. |
| ML-DSA certificates | Key types are only RSA, EC, DSA. Importing PQC-Root-CA / ML-DSA-65 / SLH-DSA certs is accepted as a file but shown as `public-key-type RSA`, key size 0 (the host OpenSSL 1.0.2 can't load the key). **Not usable.** F5 still signs with RSA-PSS when a client offers only ML-DSA sigalgs ("wrong signature type"). |
| IPsec | `ike-peer` PFS groups modp768…8192 / ecp256/384/521 only. **No ML-KEM, no RFC 9370, no RFC 8784 PPK.** |

Test objects (`rs95-pq-*` cipher rules/groups, client/server-ssl profiles, pool, three virtuals on <F5-SELF-IP>:<test ports>, two iRules, three cert entries) were created in the running config only and **all deleted** (0 left; the config was not saved). IPsec IKE SAs to the PA-VM and other peers stayed ESTABLISHED throughout.

## 14. Updated matrix and next steps

| Capability | PAN-OS 11.1 | PAN-OS 11.2.16-h3 (lab) | PAN-OS 12.1.2+ (docs) | PAN-OS 12.1.9 FIPS-CC (lab) | F5 17.5.1 PR11 (lab) |
| --- | --- | --- | --- | --- | --- |
| IKEv2 RFC 8784 PPK | yes (tested) | yes (tested) | yes | yes (schema) | no |
| IKEv2 RFC 9370 ML-KEM | no | **yes** (config + fallback tested; KEM-to-KEM pending a peer) | yes | **config yes** (ML-KEM-768/1024 AKE; live SA needs data NICs) | no |
| TLS ML-KEM, management | no | no (tested) | yes | **no** (FIPS-CC: knob absent; tested) | no (mgmt TLS 1.2) |
| TLS ML-KEM, data plane | no (decryption strips it) | no | yes (decryption) | **no** (FIPS-CC: decryption PQC knobs absent) | **yes, client + server side (tested)** |
| ML-DSA/SLH-DSA cert import | refused | refused | generate for testing only | CA import yes (`mldsa87`); ML-DSA-signed leaf refused; generate refused | stored but unusable |

Next: (1) the PA-440 to 12.1.10-h4 (steps in section 9), then an RFC 9370 ML-KEM-1024 + PPK tunnel PA-440 ↔ PA-VM; (2) grow the Panorama disk to 224 GB and RAM, then Panorama → 12.1.10-h4 → PA-VM 12.1.10-h4 for admin-TLS/decryption PQC and ML-DSA generation tests; (3) a Linux VM with root for a strongSwan 6 peer; (4) the F5 hybrid-TLS profile pattern can be used on lab VIPs now.

## 15. PAN-OS 12.1.9 FIPS-CC PA-VM (2026-12-05)

Standalone lab PA-VM: 12.1.9, `fips-cc`, unlicensed, management NIC only. Configured locally over the XML API (an 11.2 Panorama cannot manage 12.1).

| Test | Result | Evidence |
| --- | --- | --- |
| Admin TLS with ML-KEM | **Blocked (FIPS-CC)** | `ssl-tls-service-profile/protocol-settings/post-quantum-cryptography` is "unexpected here". OpenSSL 3.5.9 probe: only `secp384r1` accepted; all ML-KEM hybrids/pure ML-KEM and X25519 refused. |
| ML-DSA key generation | **Fail** | `<algorithm><ML-DSA><ml-dsa-nbits>N</ml-dsa-nbits></ML-DSA>` → "Invalid paramerter for number of bits" for every N tried; `SLH-DSA` "unexpected here". |
| ML-DSA CA import | **Pass** | PQC-Root-CA and PQC-Issuing-CA (ML-DSA-87) imported and committed, stored as algorithm `mldsa87`. |
| ML-DSA-signed leaf import | **Fail** | EC P-384 leaf (firewall CSR, signed on the PQC CA with OpenSSL 3.5.9), ML-DSA-65 and SLH-DSA leaves: "Certificate chain cannot be validated, required CAs not found". PAN-OS stores ML-DSA CAs but cannot verify ML-DSA signatures here. |
| PQC decryption profile | **Blocked (FIPS-CC)** | `ssl-protocol-settings/keyxchg-algo-pqc-*` "unexpected here". |
| IKEv2 RFC 9370 ML-KEM config | **Pass** | IKE crypto AKE-1 `ml-kem-768`/`none`, AKE-2 `ml-kem-1024`/`none`; IPsec crypto AKE-1 `ml-kem-768` (single value); gateway `pq-kem` enable, `negotiation-mode preferred`, `block-vulnerable-cipher`. ikemgr shows `pq_ake1 ML-KEM-768,NONE`, `pq_ake2 ML-KEM-1024,NONE`. |
| IKEv2 ML-KEM live SA | **Blocked** | No data-plane interfaces and no license; `test vpn ike-sa` made no SA. |

12.1 schema notes for tools: IKE gateway `protocol/ikev2/pq-kem {enable, negotiation-mode preferred|mandatory, block-vulnerable-cipher}`, `pq-ppk`, `pq-qkd`, `ike-transform-profiles`; IKE crypto `ake/enabled` and `ake-1`..`ake-7` member lists; IPsec crypto `ake/ake-1` single value (`ml-kem-512/768/1024`, `kyber`, `bike`, `frodokem`, `hqc`, `ntruprime`, `classic-mceliece`, `none`). Config root `version` is `12.1.0`; use `detail-version` (12.1.9) for display.

Tool fixes from this run: PAAT 0.3.3 (backup mode 0600, canonical live-config diff, honest "no software list" upgrade message), Auto-Certificate-Renewal (`install_signed` imports the CA chain before the leaf), IPSEC-Tunnel-Maker 0.5.7 (`detail-version`), MMIT (CIS 1.7.1 PQ check reads `pq-ppk`/`pq-kem`). FlowMapper 1.9.6 needed no change.

What would unlock the blocked rows: a **non-FIPS** 12.1.9 VM (maintenance-mode reset to normal mode; wipes config, needs the console) for admin-TLS ML-KEM, PQC decryption and ML-DSA generation; a **VM-series license, two data NICs and a 12.1 peer** (or strongSwan 6) for a live ML-KEM tunnel and decryption traffic.

## 16. Certificate encryption levels per device (2026-12-06)

A tiered OpenSSL 3.5 CA (one root + issuing CA per level, generic names "Lab Tier <level> Root/Issuing CA") issued a TLS
leaf and an IKE leaf at each level. Each was imported, bound to the firewall's management SSL/TLS profile (TLS 1.3 only,
AES-256-GCM, SHA-384, ECDHE) and probed with OpenSSL 3.5.

| Level | PAN-OS 12.1.9 FIPS-CC (PA-VM) | PAN-OS 11.1.6 non-FIPS (PA-440) | PAN-OS 11.2 (Panorama-managed PA-VM, earlier run) | OpenSSL 3.5 server |
|---|---|---|---|---|
| RSA-2048 / SHA-256 | ✅ import + mgmt TLS | ✅ | not retested | ✅ |
| RSA-3072 / SHA-256 | ✅ | ✅ | not retested | ✅ |
| RSA-4096 / SHA-384 (+ SHA-512 leaf) | ✅ | ✅ | not retested | ✅ |
| ECDSA P-256 / SHA-256 | ✅ | ✅ | not retested | ✅ |
| **ECDSA P-384 / SHA-384 (CNSA 1.0)** | ✅ **left bound to management** | ✅ | not retested | ✅ |
| ECDSA P-521 / SHA-512 | ✅ import + TLS; ❌ on-box CSR ("Invalid paramerter for number of bits") | same | not retested | ✅ |
| ML-DSA-44 / 65 / 87 | ❌ CAs import, every leaf fails "Certificate chain cannot be validated" | ❌ "Unknown certificate algorithm" (root, issuing and leaf) | ❌ same as 11.1 | ✅ TLS 1.3 + `SecP384r1MLKEM1024` / `MLKEM1024` |

Findings:

- **Highest level the 12.1.9 FIPS-CC box can use: ECDSA P-384 / SHA-384** (CNSA 1.0) with TLS 1.3, `TLS_AES_256_GCM_SHA384`
  and group `secp384r1` only. TLS 1.2, AES-128-GCM and ChaCha20 are refused. FIPS-CC removes the PQC TLS options, so the
  management plane has no ML-KEM.
- RSA certificates are served with `rsa_pss_rsae_sha256` by default; SHA-384 and SHA-512 PSS are also accepted.
- **P-521** works on PAN-OS but Chrome and Edge (BoringSSL) refuse P-521 server certificates. Do not use it on a GUI.
- **ML-DSA** works end to end only on OpenSSL 3.5-based stacks. ML-DSA-87 + ML-KEM-1024 is the full CNSA 2.0 pair.
- **Tunnels:** the 12.1.9 FIPS-CC PA-VM accepts IKEv2 cert auth with a P-384 cert, AES-256-GCM, DH 20/21 and RFC 9370
  ML-KEM-1024 as a mandatory additional key exchange. That is the strongest it offers. Peer: strongSwan 6 (proposal
  `aes256gcm16-prfsha384-ecp384-ke1_mlkem1024`). For ML-DSA authentication, test two strongSwan 6.1+ peers.
- Auto-Certificate-Renewal 0.3.0-beta.9 can issue and push each level and refuses a level a device cannot use, before any
  change (see the tool's docs/ENCRYPTION-LEVELS.md).

The tunnel test (IKEv2 certificate auth, P-384, AES-256-GCM, DH 20/21, ML-KEM-1024) is configured on the 12.1.9 PA-VM and waits for a strongSwan 6 peer.
