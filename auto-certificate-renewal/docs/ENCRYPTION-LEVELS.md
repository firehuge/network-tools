# Encryption levels

ACR names each key / signature-hash combination as a **level**. Use a level id wherever ACR asks for a key type
(`acr add-cert --key-type`, the web form, `acr level-test --levels`). `acr levels` prints the table and what each device
kind can take; `acr levels --kind panos --version 12.1.9 --fips` shows one device.

| Level | Key / hash | Security bits | FIPS 140-3 | CNSA | Notes |
|---|---|---|---|---|---|
| `rsa2048` | RSA-2048 / SHA-256 | 112 | allowed (needs `--key-exception`) | - | Baseline only; ACR's crypto policy treats it as an exception |
| `rsa3072` | RSA-3072 / SHA-256 | 128 | yes | - | |
| `rsa3072-sha384` | RSA-3072 / SHA-384 | 128 | yes | 1.0 | |
| `rsa4096` | RSA-4096 / SHA-384 | 140 | yes | 1.0 | |
| `rsa4096-sha512` | RSA-4096 / SHA-512 | 140 | yes | 1.0 | |
| `ec256` | ECDSA P-256 / SHA-256 | 128 | yes | - | Default |
| `ec384` | ECDSA P-384 / SHA-384 | 192 | yes | 1.0 | **Recommended highest level for firewalls today** |
| `ec521` | ECDSA P-521 / SHA-512 | 256 | yes | - | Chrome/Edge (BoringSSL) refuse P-521 server certs: keep it off browser-facing GUIs |
| `mldsa44` | ML-DSA-44 (FIPS 204) | 128 | yes | - | Post-quantum; needs OpenSSL 3.5+ / `cryptography` 47+ |
| `mldsa65` | ML-DSA-65 (FIPS 204) | 192 | yes | - | Post-quantum |
| `mldsa87` | ML-DSA-87 (FIPS 204) | 256 | yes | 2.0 | Post-quantum, CNSA 2.0 signature |

Composite / hybrid (classical + ML-DSA in one certificate) is not offered: the IETF drafts are not final and OpenSSL 3.5
cannot issue or verify them.

## How ACR uses levels

- **Key and CSR:** ACR generates the key for the level and signs the CSR with the level's hash (ML-DSA has no separate hash).
- **Device gate:** before any change, `deploy` checks the level against the device kind, its version and FIPS-CC state
  (from preflight). A level the device cannot take stops the deploy with a clear message and nothing is changed.
  Set `"force_level": true` on the binding to try anyway. A dry run logs `PLAN would refuse`.
- **Browser-facing bindings** (management, httpd, GUI, portal, or `"browser_facing": true`) warn on `ec521`.
- **OpenSSL CA issuer** (`opensslca`): issues from a tiered OpenSSL CA with one `openssl ca` section per level
  (`tier-<level>` by default), locally or on a Windows CA host over pinned WinRM HTTPS. The CA keys stay on the CA host.
  Certificate profile `ike` selects the IKE extensions (serverAuth + clientAuth); other profiles use TLS server extensions.
- **`acr level-test`** issues one certificate per level from an issuer and pushes it to each device (or plans it without
  `--live`), then prints a level × device matrix with the reason for every refusal.

## Device support (lab results)

See [TESTING-STATUS.md](TESTING-STATUS.md#encryption-levels-2026-12-06) for the dates, versions and evidence.

| Level | PAN-OS 11.1 / 11.2 | PAN-OS 12.1 FIPS-CC | F5 BIG-IP 17.5 | Cisco IOS XE 17.18 | Cisco FTD 7.4 | pfSense 2.9 / VyOS / MikroTik 7.24 | Linux (nginx/apache, OpenSSL 3.5) |
|---|---|---|---|---|---|---|---|
| RSA 2048-4096, any hash | yes | yes | yes | yes | yes | yes | yes |
| ECDSA P-256 / P-384 | yes | yes | yes | **no**: ECDSA PKCS#12 import refused | yes | yes | yes |
| ECDSA P-521 | yes (import; on-box CSR refuses P-521) | yes (import; on-box CSR refuses P-521) | **no**: "unsupported named curve" | **no** | yes | yes | yes |
| ML-DSA-44/65/87 | **no**: "Unknown certificate algorithm" | **no**: CA imports, leaf fails "chain cannot be validated" | **no** | **no** (PKCS#12 cannot carry it) | **no** (ACR has no import format for it) | **no** (VyOS: "Invalid private key"; pfSense / MikroTik: no import format) | yes (clients need OpenSSL 3.5+) |

PAN-OS management TLS with ACR's strongest profile (TLS 1.3 only, AES-256-GCM, SHA-384, ECDHE) served every classical
level; TLS 1.2, AES-128-GCM and ChaCha20 were refused. For post-quantum protection on firewalls today, use `ec384`
(or `rsa4096`) certificates with an ML-KEM key exchange (TLS hybrid groups, IKEv2 RFC 9370 additional key exchange or PPK);
ML-DSA certificates work end to end only on OpenSSL 3.5-based servers and peers such as strongSwan 6.1+.
