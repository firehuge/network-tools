# FIPS mode (BETA)

MMIT is a public BETA. It works fully offline and bundles no licensed content.

This page explains what FIPS-strict mode changes, how signatures fall back to ECDSA P-384, and the SSH and PAN-OS rules that go with FIPS.

## 1. Check the host and turn on FIPS-strict

1. Open **Admin > Crypto & keys (FIPS)** (`/admin/crypto`). Only global administrators can open it.
2. Read the three FIPS layers: kernel, Python's OpenSSL, and the OpenSSL inside `cryptography`.
   - **fips**: all three are on.
   - **partial**: some are on. This is common on a FIPS host when `cryptography` came from a pip wheel, because the wheel bundles its own OpenSSL. See `docs/security/FIPS-BUILD.md` to build it against the system OpenSSL.
   - **off**: none are on.
   MMIT never turns FIPS mode on for the host.
3. Turn on **FIPS-strict** on the same page, or set `MMIT_FIPS_STRICT=1` in the service environment (`0` forces it off). It is **off by default**.
4. Check the self-test rows on the page, or read `/admin/crypto/status.json`, which contains no key material.

## 2. What FIPS-strict changes

| Area | Behaviour in FIPS-strict |
|---|---|
| Secrets at rest | New secrets are written as AES-256-GCM (`mmit2:` tokens). Existing Fernet tokens still decrypt; run **Migrate** to convert them. |
| MD5 / SHA-1 for security uses | Refused: SNMPv3 SHA-1 authentication, legacy PKCS#12 export (3DES / SHA-1). Non-security checksums keep working. |
| Outbound TLS | TLS 1.2 minimum; TLS 1.2 suites limited to ECDHE/DHE with AES-GCM or AES-CBC-SHA256/384. |
| Outbound SSH | Ciphers AES-CTR/GCM, MACs HMAC-SHA2, key exchange ECDH NIST curves and DH group 14/16 with SHA-2, host keys ECDSA NIST and RSA-SHA2. curve25519, ML-KEM hybrids, ChaCha20, Ed25519 host keys and **SHA-1 are not offered**. A device that offers only those fails to connect while strict is on. |
| Passwords | New and re-hashed passwords use PBKDF2-HMAC-SHA256. Existing bcrypt hashes still verify at sign-in and are then replaced. Sign-in is never blocked by strict mode. |
| SSH client keys you paste | Ed25519 client keys are refused with a message. Use `ssh-keygen -t ecdsa -b 384` or RSA 3072+. |
| Backups | New backups use MMITBK2 (PBKDF2 + AES-256-GCM). The legacy MMITBK1 format cannot be selected. |

Devices that only offer older algorithms stop connecting while strict is on. Keep strict off for such devices, or give them an approved crypto profile.

## 3. ECDSA P-384 fallback for signatures

E-signatures, audit anchors and evidence-package manifests share one signing helper.

| Situation | Algorithm for new signatures |
|---|---|
| FIPS-strict off, provider offers Ed25519 (default) | Ed25519 |
| FIPS-strict on | ECDSA P-384 with SHA-384 (`ECDSA-P384-SHA384`) |
| Crypto provider has no Ed25519 | ECDSA P-384 with SHA-384, even with strict off, so signing never fails |

- Each signature records its algorithm (`esign.alg`, `audit_anchors.alg`, `signature.alg` in an evidence-package `manifest.json`; `/audit/head` returns `algorithm`).
- Old signatures are checked with the key of their recorded algorithm. If the provider cannot check Ed25519, the record shows **"unverifiable in FIPS mode"**. That does not fail the check: hash links and file hashes are still checked, so tampering is still caught. A wrong signature always fails.
- Public keys: `/approvals/pubkey.pem` serves the active key (header `X-MMIT-Signature-Alg`). Add `?alg=Ed25519` or `?alg=ECDSA-P384-SHA384` to pick one. `/approvals/ledger.json` lists `public_keys`.
- Release and update signatures use Ed25519. On a provider without Ed25519, the check falls back to MMIT's pure-Python verifier instead of crashing. That verifier is outside the validated module. A P-384 release key is not built yet.

Tested: the FIPS app items and the P-384 fallback were live-tested on Rocky Linux 9.9 in FIPS mode. Rocky 9.9's FIPS provider does offer Ed25519, but its SSH crypto policy still refuses Ed25519 SSH keys, so FIPS RHEL-family targets need ECDSA P-384 or RSA SSH keys. **Tested on Rocky 9 FIPS; Rocky 10 untested.**

## 4. SSH rules: legacy SHA-1 key exchange

Some FIPS-CC PAN-OS devices offer only `diffie-hellman-group14-sha1` on management SSH, and MMIT's SSH client (paramiko) no longer offers that key exchange.

| FIPS-strict | Per-device `legacy_sha1_kex` | Result |
|---|---|---|
| Off | Off (default) | Connection refused: "this device offers only the SHA-1 key exchange ... Use the API connection for this device, or (outside FIPS-strict mode) enable the per-device 'legacy SHA-1 key exchange' option." |
| Off | On | `group14-sha1` is offered last. If it is negotiated, MMIT raises a **Medium** finding: "SSH used the legacy SHA-1 key exchange diffie-hellman-group14-sha1 (per-device opt-in)." |
| On | Off or on | **Never allowed.** The connection is refused: "FIPS-strict mode never allows the SHA-1 key exchange diffie-hellman-group14-sha1, even with the per-device legacy option. Use the API connection for this device." |

- The opt-in applies to one device only. It does not change the SSH library's global algorithm lists.
- **PAN-OS defaults to the API path.** For PAN-OS config collection, MMIT prefers the saved API credential over SSH. Use an API credential for a PAN-OS device that offers only SHA-1 key exchange.
- **No screen yet:** the opt-in is stored per device (`legacy_sha1_kex`, default 0) and checked by host, but this build has no page or setting to turn it on. Until one exists, use the API connection for such devices.

## 5. PAN-OS compliance rules

### PAN-09: FIPS-CC mode

A PAN-OS running config never records the FIPS-CC state, so MMIT reads `operational-mode` from `show system info`.

- **Live pull over the API or SSH:** MMIT appends a labelled block to the collected config:
  ```
  # MMIT_SUPPLEMENT pan-operational-mode
  <operational-mode>fips-cc</operational-mode>
  ```
  `fips-cc`, `fips` or `cc` is a **MATCH**. `normal` is **MISSING**.
- **Stored backup without that block** (for example an older backup or an uploaded config): **REVIEW**, with "FIPS state not in config; run a live pull". It is no longer reported as MISSING.
- REVIEW and NA results never fill a checklist row as Open or NotAFinding automatically.

To clear a REVIEW, run a live network compliance scan, or pull the config again over the API, against the device at `192.0.2.10` (example).

### PAN-18: management SSH key exchange is not SHA-1 only (new, CAT II)

MMIT reads the SSH server profile bound to management.

| Management SSH profile | PAN-18 |
|---|---|
| Key-exchange list is not empty and every entry is SHA-1 (`diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1`, `diffie-hellman-group-exchange-sha1`) | **MISMATCH**, recommending `ecdh-sha2-nistp256`, `ecdh-sha2-nistp384` or `diffie-hellman-group14-sha256` |
| List includes a SHA-2 key exchange, or is SHA-2 only | **MATCH** |
| No SSH block, no management profile bound, or no explicit key-exchange list (PAN-OS defaults) | **NA** |

## 6. Certificate findings from certificate scans

The certificate scan checks the TLS ports it finds on an asset (443, 8443 and other common TLS ports; 443 if none are known).

| Finding | Severity |
|---|---|
| Certificate expired, or expires in under 7 days | High |
| Certificate expires in under 30 days | Medium |
| **Certificate chain is not trusted** by MMIT's trust store (new), for example "Certificate on port 443 (...) is not trusted: ..." | Medium |
| Weak certificate (key size or signature algorithm) | Medium |

Fix an untrusted chain by installing the full chain from a CA that clients trust, or by adding the issuing CA to the trust store. An expired management certificate shows as an expired-certificate finding.

The untrusted-chain finding was new in this release and had no automated test when the code was written. Check it on a device with a self-signed certificate before relying on it.
