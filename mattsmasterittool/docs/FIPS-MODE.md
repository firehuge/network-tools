# FIPS Mode & Cryptographic Algorithm Inventory

MMIT supports a FIPS 140-3 runtime policy switch (`MMIT_FIPS=1`), FIPS-approved key derivation and authenticated encryption for passwords and self-backups, hardened nginx TLS profiles (`fips` and `cnsa`), and a live Cryptographic Algorithm Inventory for assessors (NIST SP 800-53 SC-13, IRS Pub 1075, NIST SP 800-171 3.13.11).

## What MMIT Can and Cannot Claim

MMIT does not bundle its own FIPS 140-3 validated cryptographic module. Cryptographic module validation comes from the **host operating system**:

1. **Host kernel FIPS mode** (`/proc/sys/crypto/fips_enabled = 1`)
2. **System OpenSSL FIPS provider** (used by Python `ssl` and `hashlib`)
3. **`cryptography` linked against the system OpenSSL** (standard PyPI wheels bundle a non-validated OpenSSL; see `docs/security/FIPS-BUILD.md` to build against the system OpenSSL on Rocky/RHEL 9)

MMIT detects and reports all three layers independently on `/admin/crypto`, `/compliance/crypto-inventory`, and `GET /api/v1/compliance/crypto-inventory`, along with any remaining `non_fips_blockers`. MMIT never attempts to flip the host OS into FIPS mode automatically.

---

## 1. Host Prerequisites

### Rocky Linux 9 / RHEL 9
```bash
sudo fips-mode-setup --enable
sudo reboot
# Verify after reboot:
fips-mode-setup --check
cat /proc/sys/crypto/fips_enabled   # must output 1
```

### Ubuntu 22.04 / 24.04 LTS (Ubuntu Pro)
```bash
sudo pro attach <TOKEN>
sudo pro enable fips-updates
sudo reboot
# Verify after reboot:
cat /proc/sys/crypto/fips_enabled   # must output 1
```

---

## 2. Enabling the MMIT FIPS Runtime Switch

Set `MMIT_FIPS=1` in the MMIT service environment (for example `/etc/mmit/mmit.env` or container environment):

```bash
MMIT_FIPS=1
MMIT_TLS_PROFILE=fips   # or cnsa
```

- `MMIT_FIPS=1` (or `MMIT_FIPS_STRICT=1`) overrides the database setting and enforces FIPS-approved algorithms across MMIT at runtime.
- `MMIT_FIPS=0` explicitly disables the runtime switch.
- Global administrators can also toggle **FIPS-strict** in the UI at **Admin > Crypto & keys** (`/admin/crypto`) with password re-entry when neither environment variable forces it.

### What `MMIT_FIPS=1` Enforces

| Area | Behavior when `MMIT_FIPS=1` |
|---|---|
| **Non-FIPS algorithm guard** | Refuses MD5, SHA-1 (for security uses), ChaCha20-Poly1305, bcrypt (new hashes), scrypt, 3DES, RC4, and Blowfish via `app.fips.require_approved_algorithm()` and `security_hash()`. Non-security checksums (e.g., S3 ETag) explicitly pass `usedforsecurity=False`. |
| **Password hashing** | All new and re-hashed passwords use **PBKDF2-HMAC-SHA256** (600,000 iterations, 128-bit random salt, 256-bit derived key per NIST SP 800-132). Creating new bcrypt hashes is refused. |
| **Vault secrets at rest** | Enforces **AES-256-GCM** (`mmit2:` tokens, NIST SP 800-38D). Legacy Fernet tokens remain readable so admins can migrate them cleanly. |
| **Self-backup encryption** | Enforces **`MMITBK2`** format: PBKDF2-HMAC-SHA256 (600,000 iterations, random 16-byte salt) + AES-256-GCM (random 12-byte nonce, authenticated header). |
| **Session cookies & CSRF** | HMAC-SHA-256 (`itsdangerous`); legacy SHA-1 cookie fallback is disabled. |
| **E-signatures & audit anchors** | Uses **ECDSA P-384 / SHA-384** (FIPS 186-5). |
| **Outbound TLS (ssl / httpx)** | Enforces TLS 1.2+ with approved ECDHE/DHE AES-GCM and AES-SHA2 suites only. |
| **Outbound SSH (paramiko)** | Restricts to AES-GCM/AES-CTR, HMAC-SHA2, NIST-curve ECDH / DH groups 14 & 16, and ECDSA/RSA-SHA2 keys (no ChaCha20, curve25519, Ed25519 client keys, or SHA-1 KEX). |
| **SNMPv3 authentication** | Enforces SHA-2 only; refuses SHA-1 and MD5. |

---

## 3. Password Hashing & Transparent Re-Hash Migration

When `MMIT_FIPS=1` (or on a FIPS-mode host), MMIT writes all new password hashes and API client secret hashes using **PBKDF2-HMAC-SHA256** with **600,000 iterations** (NIST SP 800-132 / OWASP).

- **Zero-disruption migration:** Existing accounts with legacy bcrypt hashes or lower PBKDF2 iteration counts continue to sign in normally. Immediately upon successful password verification, `app/authguard.py` transparently re-hashes the password to PBKDF2-HMAC-SHA256 (600,000 iterations), updates `users.pw_hash`, and records an `auth.password_rehash` audit event.
- **No upfront password resets** are required when enabling `MMIT_FIPS=1`.

---

## 4. Self-Backup KDF & Cipher (`MMITBK2`)

Encrypted self-backups (`app/p4/selfbackup.py`) use a versioned binary header:

- **`MMITBK2\n` (default & enforced under `MMIT_FIPS=1`):** `MAGIC2 | iterations (u32 BE, 600,000) | salt (16 bytes) | nonce (12 bytes) | AES-256-GCM(plaintext, AAD=header)`. Every header byte (magic, iteration count, salt) is authenticated via GCM AAD.
- **`MMITBK1\n` (legacy scrypt + Fernet):** Still restores cleanly when `MMIT_FIPS=0` on a non-FIPS host. On a FIPS-mode OpenSSL host where `scrypt` is unavailable, restore fails with a clear message instructing the operator to restore on a non-FIPS host and re-export as `MMITBK2`.

---

## 5. Nginx FIPS & CNSA TLS Profiles

MMIT ships audited nginx TLS profile templates in `install/tls/`:

- **`install/tls/fips.conf` (SP 800-52 Rev 2):**
  - `ssl_protocols TLSv1.2 TLSv1.3;`
  - TLS 1.2: `ECDHE-ECDSA-AES256-GCM-SHA384`, `ECDHE-RSA-AES256-GCM-SHA384`, `ECDHE-ECDSA-AES128-GCM-SHA256`, `ECDHE-RSA-AES128-GCM-SHA256`
  - TLS 1.3: `TLS_AES_256_GCM_SHA384`, `TLS_AES_128_GCM_SHA256`
  - Curves: `prime256v1:secp384r1`
  - `ssl_prefer_server_ciphers on;` and `ssl_session_tickets off;`
  - Zero CBC, zero ChaCha20-Poly1305, zero RSA key exchange, zero DHE.
- **`install/tls/cnsa.conf` (CNSA 1.0 / 2.0 style strict subset):**
  - `ssl_protocols TLSv1.2 TLSv1.3;`
  - TLS 1.2: `ECDHE-ECDSA-AES256-GCM-SHA384`, `ECDHE-RSA-AES256-GCM-SHA384`
  - TLS 1.3: `TLS_AES_256_GCM_SHA384`
  - Curve: `secp384r1` (P-384 only)
  - `ssl_prefer_server_ciphers on;` and `ssl_session_tickets off;`
- **Certificate validation:** Run `install/tls/check-cert.sh <fips|cnsa> <cert.pem>` before activating a profile (`fips` requires RSA >= 2048 or NIST ECDSA with SHA-256+; `cnsa` requires ECDSA P-384 or RSA >= 3072 with SHA-384+).

---

## 6. Cryptographic Algorithm Inventory & Assessor Exports

- **Web UI:** `/compliance/crypto-inventory` (accessible to ISSO, Auditor, Server, Network, and Admin roles; linked from Compliance and Admin > Crypto & keys). Displays live FIPS posture, active KDFs/ciphers, non-FIPS blockers, known-answer self-tests, and the full cryptographic algorithm inventory table.
- **Assessor Exports:**
  - Formula-safe CSV: `GET /compliance/crypto-inventory.csv` (or `?format=csv`)
  - Machine-readable JSON: `GET /compliance/crypto-inventory.json` (or `?format=json`)
- **Integrator REST API:** `GET /api/v1/compliance/crypto-inventory` (requires `compliance:read` scope; documented in `docs/api/openapi-v1.json` and `docs/api/README.md`).

---

## 7. Honest Verification Status

- **Automated / unit-verified:** `MMIT_FIPS=1` runtime switch, non-FIPS algorithm refusal, PBKDF2-HMAC-SHA256 hashing & audited transparent re-hash on login, `MMITBK2` backup KDF/AES-256-GCM round-trip & legacy fallback, `/compliance/crypto-inventory` UI/CSP/RBAC/CSV/JSON, `/api/v1/compliance/crypto-inventory` scope enforcement & OpenAPI parity, and `install/tls/fips.conf` + `cnsa.conf` cipher/curve validation are all verified by automated tests (`tests/test_b20_fips_mode.py`, `tests/test_pwhash.py`, `tests/test_backup_cipher.py`, `tests/test_selfbackup_fips.py`, `tests/test_fips_policy.py`, `tests/test_tls_profiles.py`).
- **Live Rocky Linux 9 FIPS host run:** Pending (end-to-end validation on a host booted with `fips-mode-setup --enable` and system-OpenSSL-linked `cryptography` has not yet been re-run for this release).
