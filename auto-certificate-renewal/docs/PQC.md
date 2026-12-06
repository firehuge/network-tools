# Post-quantum (PQC) certificate support

Status as of 2026-12-03 (updated after the lab ML-DSA CA build and the PAN-OS 11.2 / F5 17.5 re-tests). Short version: **ACR does not issue ML-DSA, SLH-DSA or composite certificates yet**, and the network devices it renews for cannot use them either. This page records what was tested, what blocks each piece, and the plan.

## What changes and what does not

- **Symmetric crypto is already fine.** AES-256 and SHA-384/512 are in NSA CNSA 2.0 as-is. Nothing in ACR's symmetric or hash choices needs to change.
- **Key exchange** moves to ML-KEM (FIPS 203). That is a device/TLS-stack setting (for example X25519MLKEM768 in TLS 1.3, RFC 9370 in IKEv2), not something a certificate carries.
- **Signatures** move to ML-DSA (FIPS 204), SLH-DSA (FIPS 205), and LMS/XMSS for firmware signing (SP 800-208). This is the part that touches ACR: certificate keys and CA signatures.
- **Timelines.** NIST IR 8547 (final 2026-10): RSA/ECC signatures and key establishment deprecated after 2030, disallowed after 2035. CNSA 2.0 (CNSSP 15): new national-security products must support it from 2027-01-01, with full use by 2031-12-31 (2030-12-31 for most networking).

## Current ACR behavior

- `app/certs.py` `KEY_TYPES`: `ec256`, `ec384`, `rsa3072`, `rsa4096`, `rsa2048`. No PQC key type.
- `app/cryptopolicy.py` `APPROVED_KEYS` has no ML-DSA entry, so a request for `mldsa65` is refused by policy before key generation.
- The Python `cryptography` library (45+; 50.x installed in the lab) has `MLDSA65`/`MLDSA87` keys, so generation is no longer the blocker.

## Lab results (2026-12-03)

| Item | Result |
|---|---|
| OpenSSL 3.5 ML-DSA-65 / ML-DSA-87 / SLH-DSA-SHA2-128s CA and leaf | Generated fine |
| Import into PAN-OS 11.1 (firewall and Panorama) | Refused: "Unknown certificate algorithm". EC P-384 control imports fine |
| Windows Server 2025 AD CS host (build 26100, ML-DSA update KB5087539 era) | `certreq` makes a self-signed ML-DSA-65 cert with the Microsoft Software KSP. The existing RSA enterprise CA cannot sign ML-DSA; Microsoft requires a **new** CA with an ML-DSA key |
| ACR `new_key("mldsa65")` / policy | Refused (not in `KEY_TYPES` / `APPROVED_KEYS`) |
| Composite (ML-DSA + ECDSA) certs | No tooling in the lab issues them yet (IETF `draft-ietf-lamps-pq-composite-sigs` not final); no device accepts them |
| **Lab ML-DSA CA (2026-12-03, phase 3)** | New dedicated Windows Server 2025 host: AD CS standalone root `PQC-Root-CA` with an **ML-DSA-87** key (`ML-DSA:87#Microsoft Software Key Storage Provider`, KeyLength 20736, `NoHash`), plus an OpenSSL 3.5 ML-DSA-87 issuing CA `PQC-Issuing-CA` signed by it. Leaves: ML-DSA-65/87 TLS, ML-DSA-87 IKE, SLH-DSA-SHA2-128s/256s, and one AD CS-issued ML-DSA-65 leaf. All chains verify. The existing RSA lab CA was not changed |
| Import of that hierarchy into PAN-OS **11.2.16-h3** (Panorama shared and template) | Refused: "Unknown certificate algorithm" (all 7 certs) |
| Import into F5 BIG-IP version **17.5.1.11** | Accepted as a file but listed as `public-key-type RSA`, key size 0. BIG-IP key types are RSA/EC/DSA only, so not usable |
| AD CS defaults to watch | Root/SubCA get a **non-critical** Key Usage that includes digitalSignature (set `CAPolicy.inf` for a strict CA profile); a standalone CA gives leaves its CA-wide validity (5 years in the lab), so issue leaves from a template or the issuing CA |
| Merkle Tree Certificates (MTC) | IETF draft only (`draft-ietf-plants-merkle-tree-certs`); browser/CDN experiment. No CA, firewall or load-balancer support. Not applicable to ACR yet |

## Device support that ACR depends on

| Platform | ML-DSA certificate use |
|---|---|
| PAN-OS 11.1 / 11.2 | None (import refused; 11.2.16-h3 re-tested 2026-12-03) |
| PAN-OS 12.1.2+ | Can generate ML-DSA/SLH-DSA certs for testing; not selectable for admin GUI, decryption, GlobalProtect or IKE auth at time of writing |
| F5 BIG-IP 17.5.1 | None (no ML-DSA key type; cert stored as RSA/0 bits). It *does* support X25519MLKEM768 key exchange on client-ssl/server-ssl, which needs no certificate change |
| Windows Server 2025 / Windows 11 24H2+ (2026 updates) | Can validate ML-DSA chains; AD CS can be an ML-DSA CA (new CA only) |
| FIPS-CC modes | No PQC signature algorithms on the approved lists of current PAN-OS releases |

So even once ACR can issue ML-DSA, it should keep issuing EC P-384 to devices and only offer ML-DSA where the target says it can use it.

## Plan (proposal; not implemented)

1. Add opt-in key types `mldsa65` and `mldsa87` behind a setting that defaults off, with `cryptopolicy` allowing them only in non-FIPS mode until a validated module covers them.
2. Add a per-adapter capability flag (`supports_pq_sig`) and refuse PQC requests for targets without it. All current adapters would be `False`.
3. ~~Lab CA: stand up a separate ML-DSA root.~~ Done (PQC-Root-CA, above). Use it to test an ACR `mldsa87` issuer once a target supports ML-DSA. Keep certificate parameters as: KU digitalSignature only (critical), no keyEncipherment, EKU serverAuth/clientAuth (+ ipsecIKE for VPN), subjectAltName, 397 days or less.
4. Revisit composite certs when the IETF draft is final, and MTC when a CA offers it.
5. Re-test PAN-OS once the lab Panorama and firewalls are on 12.1.x (the lab is on 11.2.16-h3 now; 12.1 needs a bigger Panorama disk).

Dual hierarchy: ACR keeps renewing classical (EC P-384 / RSA-3072) certificates from the existing CA for every current device. The PQC root is a separate trust anchor; push it only to targets that can parse ML-DSA. Older devices cannot use it at all, whatever the certificate parameters.

Related: [PQC-COMPLIANCE.md](PQC-COMPLIANCE.md) (compliance matrix by component), [FIPS-NIST.md](FIPS-NIST.md).
