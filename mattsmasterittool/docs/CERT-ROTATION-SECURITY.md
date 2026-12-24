# MMIT 1-Click Certificate Rotation — Security Architecture & Operations

MMIT integrates **1-click end-to-end certificate rotation** (generate key → CSR → sign via Internal AD CS or External ACME/Let's Encrypt → install → bind → commit → readback & live TLS SHA-256 verification → automatic or 1-click atomic rollback) built on vendored **Auto-Certificate-Renewal (ACR) 1.0.2** adapters and issuers.

---

## 1. Security Architecture & Key Custody

| Control | Implementation in MMIT | US Federal / Industry Alignment |
|---|---|---|
| **Private keys never leave MMIT during signing** | Keys are generated locally inside MMIT (RSA-3072/4096 or ECDSA P-256/P-384). Only the **CSR** is transmitted to AD CS or Let's Encrypt; private keys are encrypted at rest under the MMIT vault key (`DATA_DIR`). | NIST SP 800-53 `SC-12`, `SC-17`; FIPS 140-3 |
| **Pinned WinRM + JEA for Internal AD CS** | AD CS WinRM enrollment refuses unpinned HTTPS listeners (`winrm_cert_sha256` required) and targets a constrained PowerShell **Just Enough Administration (JEA)** endpoint (`ACR.CertReq`) with a least-privilege Domain Users service account (`Read + Enroll` on the device template only — never Domain Admin). | NIST SP 800-53 `AC-6`, `SC-8`, `CM-7`; CIS Windows Server |
| **DNS-01 ACME with automatic TXT cleanup** | External public certificates (Let's Encrypt staging/production or RFC 8555 ACME CAs) use DNS-01 (`route53`, `cloudflare`, `rfc2136`, `acme-dns`) so firewalls and internal appliances never expose inbound port 80. Challenge TXT records are deleted immediately in `finally` blocks. | NIST SP 800-53 `SC-7`, `SC-17`; RFC 8555 |
| **FIPS-CC & Encryption-Level Enforcement** | Before installing or rotating onto a device, MMIT enforces the tenant's encryption-level floor and checks device operational mode (`fips-cc` on PAN-OS and FortiOS) so weak keys/digests are rejected pre-install. | FIPS 140-3; NIST SP 800-131A Rev. 2 |
| **Change-Request (CR) & RBAC Gating** | `POST /certauto/certs/{cid}/rotate` requires `EDIT` permission, CSRF token validation, and an approved Change Request (`CR`) when change gating is enabled. Every step writes to MMIT's hash-chained audit log. | NIST SP 800-53 `CM-3`, `AC-2`, `AU-2`, `AU-9` |

---

## 2. Atomic 1-Click Rotation & Rollback Sequence

1. **Preflight:** Queries live device identity (`hostname`, `model`, `version`, `operational_mode`/`fips_cc`) and captures existing CA objects so rollback never removes pre-existing trust anchors.
2. **Install:** Uploads the leaf certificate, private key, and required CA chain with a scoped `mmit-*` object name (never overwriting an in-use certificate in place).
3. **Bind (optional):** Rebinds the target service (`client-ssl` VIP profile on F5 BIG-IP, `ssl-tls-profile` / `management` / `ike-gateway` / `gp-portal` on PAN-OS (firewall & Panorama templates), `admin-gui` / `sslvpn` / `ipsec-phase1` on FortiGate (including FIPS-CC), `webgui` / `ipsec-phase1` on pfSense, `trustpoint` / `ikev2-profile` on Cisco IOS-XE) and records `prev_binding`.
4. **Commit:** Executes vendor-safe commit (e.g. PAN-OS partial admin commit, F5 config persist, FortiOS atomic API commit).
5. **Readback + Live TLS SHA-256 Verification:** Reads back the installed certificate from the device API and, when a TLS endpoint (`verify_host:verify_port`) is configured, performs a live TLS handshake verifying the served leaf certificate matches the exact SHA-256 fingerprint of the rotated certificate.
6. **Automatic & Manual Rollback:** If readback or live TLS SHA-256 verification fails — or if an operator triggers 1-click **Rollback** — MMIT restores `prev_binding`, commits, removes the `mmit-*` candidate certificate and any newly created CA objects, and confirms `verified_gone=True`.

---

## 3. Supported Targets & Upstream ACR Parity

- **Internal CA:** Microsoft AD CS (`winrm` + JEA `ACR.CertReq`, or HTTPS `certsrv`), MMIT Internal Lab CA (ECDSA P-384 / SHA-384).
- **External CA:** ACME v2 (Let's Encrypt Staging/Production, ZeroSSL, Buypass, or private Step-CA/Boulder) via DNS-01 (`route53`, `cloudflare`, `rfc2136`, `acme-dns`).
- **Device Adapters:** Palo Alto PAN-OS (firewall direct & Panorama), Fortinet FortiGate (including `fips-cc` mode), F5 BIG-IP (iControl REST + Client-SSL VIP profiles), pfSense, Cisco IOS-XE, plus `simulated` for offline CI verification.
- **Upstream Parity:** All vendored issuers, DNS-01 providers, and device adapters track `firehuge/Auto-Certificate-Renewal` (`app/certauto/VENDORED_FROM.md`).
