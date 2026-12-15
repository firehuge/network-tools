# FIPS mode, FIPS-strict and master keys

This covers backlog B-07 (MMIT's own FIPS-capable crypto) and security items CR-02 (master-key rotation, keys kept out of backups) and
CR-03 (FIPS-approved cipher for secrets at rest). Admin page: **Admin > Crypto & keys (FIPS)** (`/admin/crypto`, global administrators only).
Machine-readable status: `/admin/crypto/status.json` (no key material).

## 1. FIPS detection

MMIT reports three layers, because each can differ:

| Layer | Where MMIT reads it |
|---|---|
| Kernel | `/proc/sys/crypto/fips_enabled` |
| Python ssl / hashlib OpenSSL | `_hashlib.get_fips_mode()` |
| cryptography's OpenSSL | `cryptography` backend FIPS flag |

Level **fips** = all three on. **partial** = some on (the usual case on a FIPS host with pip wheels, because the cryptography wheel bundles
its own OpenSSL; B-20 builds it against the system OpenSSL). **off** = none. MMIT never switches a host into FIPS mode.

## 2. FIPS-strict

Setting `fips_strict` on the Crypto & keys page, or force it with env `MMIT_FIPS_STRICT=1` (`0` forces it off). When on, MMIT itself refuses
non-approved algorithms:

* **Secrets at rest:** new secrets are written as AES-256-GCM (`mmit2` tokens). Existing Fernet tokens still decrypt; run a *migration* to convert them.
* **MD5 / SHA-1 for security uses:** refused through `fips.security_hash()` / `fips.refuse_if_strict()`: SNMPv3 SHA-1 authentication
  (MD5 was already refused), legacy PKCS#12 export (3DES / SHA-1). Non-security checksums (S3 ETag in config copy, content change detection) use
  `usedforsecurity=False` or SHA-256 and keep working. `tests/test_fips_policy.py` fails if a bare `hashlib.md5(` / `sha1(` appears in `app/`.
* **Outbound TLS** (everything built on `ssl.create_default_context` and httpx, verify on or off): TLS 1.2 minimum, TLS 1.2 suites limited to
  ECDHE/DHE with AES-GCM or AES-CBC-SHA256/384. TLS 1.3 suites are left to OpenSSL (its FIPS provider removes ChaCha20 on a FIPS host).
* **Outbound SSH** (paramiko): ciphers AES-CTR/GCM, MACs HMAC-SHA2, KEX ECDH NIST curves and DH group 14/16 with SHA-2, host keys ECDSA NIST and RSA-SHA2.
  curve25519, ML-KEM hybrids, ChaCha20, Ed25519 host keys and SHA-1 are not offered. A device that only offers those fails to connect while strict is on.
* **Password hashing:** new and re-hashed passwords are PBKDF2-HMAC-SHA256 (section 9). Sign-in with an existing bcrypt hash is never blocked; it verifies, then the hash is replaced.
  TOTP stays HMAC-SHA-1 (allowed for HMAC).

The page lists the full algorithm inventory with the state now.

## 3. Self-test

The page and `status.json` run known-answer tests through the libraries MMIT uses: AES-256-GCM (NIST GCM test case 14), SHA-256,
HMAC-SHA256 (RFC 4231 #1), PBKDF2-HMAC-SHA256, HKDF-SHA256 (RFC 5869 #1), Ed25519 (RFC 8032 #1; shown as "not offered", not FAIL, when the
crypto provider has no Ed25519), an ECDSA P-384 / SHA-384 sign-verify-tamper check, a vault round trip in the current cipher, and,
in strict mode, an MD5 refusal and an outbound TLS policy check.

## 4. Secrets at rest and the key ring (CR-03)

All stored secrets (vault credentials, API tokens, SSO and webhook secrets, the backup passphrase, lab CA keys) go through `app/keyvault.py`.

* **Key ring** `keyring.json` in the key directory: `MMIT_KEY_DIR` if set, else the data directory. Mode 0600, written atomically.
  Each key is 32 random bytes with an id `k` + 8 hex characters from its SHA-256 fingerprint.
* **First start after upgrade:** the old `DATA_DIR/secrets.key` is adopted as the first key. Nothing is re-encrypted up front.
* **Formats**, both always decrypt:
  * Fernet `gAAAAA...` (AES-128-CBC + HMAC-SHA256), what every earlier version wrote.
  * `mmit2:<kid>:<base64url(nonce|ciphertext|tag)>`: AES-256-GCM, key = HKDF-SHA256(master, "mmit-vault-aes256gcm-v2"), associated data "mmit-vault-v2|<kid>".
* **Vault cipher setting:** `auto` (default: AES-256-GCM on a FIPS host or in strict, else Fernet), `aesgcm`, or `fernet`. Env `MMIT_VAULT_CIPHER` overrides.
  The non-FIPS default stays Fernet so a database can still be read by an older MMIT during a rollback.

## 5. Rotation and migration (CR-02)

* **Rotate:** adds a new primary key, marks the others retired (decrypt only), then re-encrypts every token in the database (any table/column, including
  tokens inside JSON) and the encrypted lab CA key files, one table at a time. Progress is in `crypto_rotations`. Audit tables are never rewritten.
* **Migrate:** the same pass without a new key, for example after switching the cipher to AES-256-GCM, or after importing escrowed keys.
* **Safe and resumable:** each row is updated only if it still holds the value read (`UPDATE ... WHERE rowid=? AND col=?`). A run cut short by a
  restart is resumed on the next start. Re-running is a no-op.
* **Purge retired keys:** refused while any secret still needs a retired key. Purging the adopted key also deletes the old `secrets.key`.
  **After a purge, backups made earlier restore only with an escrow that holds those keys.**
* Every action needs password re-entry and is audited. The config-redaction key is pinned in `cfgredact.key` before the first rotation, so
  redaction markers in stored config views do not change.

## 6. Backups and key escrow (CR-02)

* **Self-backups** (scheduled, manual and full download) no longer contain `keyring.json`, `secrets.key` or `cfgredact.key`. The manifest records
  `keys_included: false` and the `key_ids` the backup needs. A backup is no longer able to decrypt itself.
* **HA snapshot** (`/ha/snapshot`, encrypted with the HA token) still carries the key ring, because the standby must decrypt the primary's secrets
  after failover. Keys from it are merged into the standby's ring as decrypt-only.
* **Restore** refuses a backup whose secrets no key on this server can open, with "import the key escrow file first". Keys found in a backup (an HA
  snapshot, or a backup made before this change that still holds `secrets.key`) are merged decrypt-only and never overwrite this server's ring.
* **Escrow:** "Export escrow" downloads `mmit-key-escrow-<time>.mmitkey`: all keys, encrypted with PBKDF2-HMAC-SHA256 (600,000 rounds) + AES-256-GCM
  under a passphrase of at least 16 characters that must differ from the backup passphrase. "Import keys" adds escrowed keys as decrypt-only.

**Escrow procedure (recommended):**

1. After upgrading, export an escrow. Store it offline and apart from the backups (a different system or a sealed medium), with the passphrase held by a
   second person or in the organization's password vault.
2. Export a new escrow after every rotation, and before purging retired keys.
3. Disaster recovery on a new server: install MMIT, import the escrow on Crypto & keys, then restore the backup.
4. To keep the live keys off the data volume, set `MMIT_KEY_DIR` to a separate path, for example a systemd `LoadCredential=` / `StateDirectory`
   on another mount. Copy `keyring.json` (and `cfgredact.key` if present) there with mode 0600 before restarting.

## 7. Testing without a FIPS host

`tests/test_keyvault.py` and `tests/test_fips_policy.py` cover the key ring, both formats, rotation, resume, purge, escrow, backups and
the strict policy on any host. They force strict mode with `MMIT_FIPS_STRICT=1`. A real FIPS run (Rocky 9/10 with `fips-mode-setup`, cryptography built
against the system OpenSSL) is part of B-20.

## 8. B-20, the FIPS build: what is done

| Item | Where |
|---|---|
| PBKDF2-HMAC-SHA256 password hashing, re-hash on sign-in | section 9 |
| PBKDF2 + AES-256-GCM self-backups (MMITBK2), old scrypt + Fernet still restores | section 10 |
| SHA-256 session cookie signer | section 11 |
| nginx TLS profiles default / fips / cnsa | section 12 |
| cryptography against the system OpenSSL, FIPS host checklist | docs/security/FIPS-BUILD.md |
| Restore also checks the lab CA key files; HA snapshot carries cfgredact.key | sections 6 and 13 |

**Still not done:** a tested install on a FIPS-mode Rocky 9 / 10 host (needs a throwaway FIPS VM); per-row associated data for vault tokens (call sites do not pass row
context; it would touch every enc/dec caller); the open FIPS findings listed in FIPS-BUILD.md (scrypt for legacy backups). Ed25519 now has an ECDSA P-384 fallback (section 14); whether
Rocky 9's FIPS provider offers Ed25519 is still not confirmed on a real host.

## 9. Password hashing (B-20)

* Format: `$pbkdf2-sha256$i=600000$<salt>$<hash>` (16-byte random salt, 32-byte output, `hashlib.pbkdf2_hmac`, i.e. the OpenSSL / FIPS provider PBKDF2). Stored in the same
  `pw_hash` / `secret_hash` columns as bcrypt; the prefix tells them apart. `app/pwhash.py`.
* **Target scheme:** setting `password_hash` (Crypto & keys page) or env `MMIT_PASSWORD_HASH`: `auto` (default) = PBKDF2 on a FIPS host or in FIPS-strict, else bcrypt; `pbkdf2` / `bcrypt`
  force one. FIPS-strict always uses PBKDF2 and refuses to create a bcrypt hash.
* **Re-hash on sign-in:** after a successful local sign-in, a hash in another scheme (or with fewer than 600,000 iterations) is replaced by one in the target scheme.
  Nothing is converted up front; accounts that never sign in keep their old hash. Failed sign-ins never change a hash. LDAP / SSO accounts are untouched.
* **Rollback:** an older MMIT reads bcrypt only. On a non-FIPS host the default stays bcrypt, so rolling back works until you choose PBKDF2 (or turn strict on); after that, users whose
  hash was converted must reset their password after a rollback.
* PBKDF2 has no 72-byte limit; MMIT accepts passwords up to 1024 bytes when the target is PBKDF2 (72 for bcrypt). A PBKDF2 hash with fewer than 10,000 iterations never verifies.
* Cost: about 0.2 to 0.4 s per sign-in on current hardware (600,000 rounds). Raise `pwhash.ITERATIONS` in a later release and the next sign-in upgrades the hash.

## 10. Self-backup encryption (B-20)

* New passphrase-encrypted backups: header `MMITBK2
`, then iterations (u32), 16-byte salt, 12-byte nonce, AES-256-GCM ciphertext + tag. The key is PBKDF2-HMAC-SHA256 (600,000 rounds, stored
  in the header); the header, salt and iterations are authenticated as associated data, so any change fails the tag check.
* `MMITBK1` (scrypt + Fernet) still restores everywhere. Setting `backup_cipher` = `legacy` (or env `MMIT_BACKUP_CIPHER=legacy`) keeps writing it, for a standby or restore target that still runs an older MMIT; not allowed in FIPS-strict.
* The HA snapshot uses the same format (token as passphrase). **Upgrade the standby first, or both nodes together**: an older standby cannot read a new-format snapshot and shows a sync error until it is upgraded
  (or set `legacy` on the primary meanwhile).
* On a FIPS host, scrypt is not offered by the OpenSSL FIPS provider, so an old MMITBK1 backup can only be restored on a non-FIPS MMIT (or re-encrypted there first).

## 11. Session cookie signer (B-20)

* Cookies are signed with itsdangerous on HMAC-SHA-256 (`app/sessionsign.py`), same cookie layout as before.
* **Existing sessions:** for one session lifetime (8 hours) after the first start of this version an old SHA-1 cookie is still accepted and is re-issued as SHA-256 on the same response, so nobody is signed out
  at the upgrade. The cut-over time is written once to `DATA_DIR/session_signer_cutover` (a restart does not extend it). After the cut-over an old cookie is treated as no session: the user lands on the sign-in page.
* In FIPS-strict mode, on a FIPS host, or with `MMIT_SESSION_LEGACY=0`, old cookies are refused at once (a clean forced re-login at the upgrade).

## 12. nginx TLS profiles (B-20, SPEC-B05 tls_profile)

Files in `install/tls/` and how they are used:

| Profile | Protocols / suites | Certificate it needs |
|---|---|---|
| `default` | TLS 1.2 + 1.3, nginx defaults (exactly what MMIT shipped) | any |
| `fips` | TLS 1.2: ECDHE + AES-GCM (128/256); TLS 1.3: AES-GCM only; curves P-256, P-384; no ChaCha20, CBC, DHE, session tickets | RSA 2048+ or ECDSA P-256/384/521, SHA-256+ |
| `cnsa` | AES-256-GCM / SHA-384 only, curve P-384 | ECDSA P-384 or RSA 3072+, SHA-384+ |

* Server install: `sudo bash install/server/install.sh --tls-profile fips` (or `MMIT_TLS_PROFILE=fips`). **An upgrade without the option keeps the profile already in use** (default on installs that never chose one), so re-running the installer
  never changes a running site by itself. Before touching nginx the installer checks nginx is 1.19.4+ (needed for `ssl_conf_command`), that the certificate fits (`install/tls/check-cert.sh`), and then copies the profile to `/etc/nginx/mmit-tls.conf`.
  A new self-signed certificate is RSA 3072 (default, fips) or ECDSA P-384 / SHA-384 (cnsa). A certificate that does not fit stops the installer with nginx unchanged.
* Container: set `MMIT_TLS_PROFILE` in `.env`; the nginx entrypoint checks the certificate and installs the profile.
* MMIT only reports the profile (`/admin/crypto` and status.json: `tls_profile`, `fips_mode`); it cannot change nginx. Profiles are assert-only in SPEC-B05.
* Untested here: the box has no nginx. The cipher lists were expanded and checked with the system openssl and the certificate checker was run against RSA / EC / Ed25519 certificates; a live nginx -t and a client handshake are part of the FIPS VM test.

## 13. Restore checks and HA (B-07 leftovers, done)

* The restore key check covers the lab CA key files (`certauto_ca/*.enc`) as well as the database.
* The HA snapshot carries `cfgredact.key` and the standby adopts it, so config redaction markers are identical after a failover.

## 14. E-signature algorithm: Ed25519 and the ECDSA P-384 fallback

E-signatures (every `approvals.sign` caller: change approvals, risk acceptance, DR tests, CDRL / access review / policy acknowledgement,
proposals, finance, CIS attestations, PM, compliance profile apply (`profile`) and deviation (`profiledev`), and evidence sign-off
(`evidsign`) once that branch lands), audit anchors and evidence-package manifests share one signing helper in `app/p4/approvals.py`.

| | Algorithm for new signatures |
|---|---|
| FIPS-strict off, provider offers Ed25519 (default) | Ed25519 (unchanged) |
| FIPS-strict on | ECDSA P-384 with SHA-384 (`ECDSA-P384-SHA384`) |
| Provider has no Ed25519 (e.g. the OpenSSL 3.0 FIPS provider; Rocky 9.9's provider 1.5.2 does have it, confirmed live 2026-12-15) | ECDSA P-384 with SHA-384, even with strict off, so signing never crashes |

* **Keys.** The Ed25519 key stays in setting `esign_key`; the P-384 key is created on first use in `esign_key_p384` (PKCS#8 PEM). Both are
  stored through the vault (`cloud.enc`), so they follow the AES-256-GCM / key-ring rules in section 4. The Ed25519 public key is cached as
  `esign_pub_ed25519` while it can still be derived, so it stays publishable on a FIPS host.
* **Algorithm recorded.** `esign.alg` and `audit_anchors.alg` (added with `ALTER TABLE ADD COLUMN`; NULL means Ed25519, which covers every
  record written before this change). The algorithm is not part of the hashed record body, so existing chains are unchanged; changing the
  label only makes the signature fail. Evidence packages carry it in `manifest.json` `signature.alg`; `/audit/head` returns `algorithm`.
* **Verifying old signatures.** Each signature is checked with the key of its recorded algorithm. When the provider cannot check Ed25519,
  the record is reported as **"unverifiable in FIPS mode"**: `/approvals/verify` lists it in `unverifiable` with a note, `/audit/verify`
  counts `anchors_unverifiable`, and evidence-package verify shows `signature_status`. These do not fail the check (hash links and file
  hashes are still checked, so tampering is still caught); a wrong signature always fails. Check the Ed25519 signatures on a non-FIPS host
  with the Ed25519 public key from `/approvals/ledger.json` (`public_keys`) or `/approvals/pubkey.pem?alg=Ed25519`.
* **Public keys.** `/approvals/pubkey.pem` serves the active key (header `X-MMIT-Signature-Alg`); `?alg=Ed25519` or
  `?alg=ECDSA-P384-SHA384` picks one. `ledger.json` adds `public_keys` (every algorithm this server has signed with). P-384 signatures are
  DER-encoded ECDSA (base64); Ed25519 signatures are the raw 64 bytes (base64).
* **SSH client keys.** MMIT does not generate SSH client keys; it loads keys that users paste for scans, config export, polling and the
  ACR SSH adapter. In FIPS-strict mode Ed25519 client keys are refused with a clear message (use `ssh-keygen -t ecdsa -b 384`, or RSA
  3072+); Ed25519 host keys were already outside the approved SSH set (section 2).
* **Release signatures.** The update / tool-release key is Ed25519. On a provider without Ed25519 the check falls back to MMIT's pure-Python
  Ed25519 verifier instead of crashing; that verifier is outside the validated module. A P-384 release key is deferred (it needs the
  release pipeline, `scripts/sign_sums.py` and `install/server/mmit-update-verify.py`, to sign with both).
* **Tests.** `tests/test_fips_p384.py` covers both modes, legacy NULL-alg rows, a forged and a relabelled signature, a simulated provider
  without Ed25519 (unverifiable, not failed; hash tampering still caught), anchors, evidence packages, the self-test, the inventory, SSH key
  refusal and the release verifier fallback. Not yet run on a real FIPS-mode Rocky 9 host.
