# Key storage modes

ACR encrypts every private key and credential with **AES-256-GCM envelope encryption**:

- Each secret gets its own random 256-bit data-encryption key (DEK).
- The DEK is wrapped by a key-encryption key (KEK).
- The KEK is never in the database (KEK separation, SP 800-57 Pt1 §6.2), and each token records which KEK wrapped it.
- DEK and plaintext buffers are overwritten after use. This is best effort: Python cannot promise that no
  other copy exists, so use an HSM mode where zeroization must be guaranteed.

Set the mode with `ACR_KEY_STORAGE`.

| Mode | Where the KEK lives | Setup |
|---|---|---|
| `standard` (default) | `ACR_MASTER_KEY_FILE` (container secret), `ACR_MASTER_KEY`, or `<data>/master.key` with mode 0600 | none |
| `fips` | Same as standard, but ACR will not start unless the kernel and OpenSSL are in FIPS mode | RHEL 9: `fips-mode-setup --enable` and the distro `python3-cryptography`. See FIPS-NIST.md. |
| `pkcs11` | A non-extractable AES-256 key on an HSM token. DEKs are wrapped and unwrapped **inside** the HSM (CKM_AES_GCM). | `pip install python-pkcs11`; set `ACR_PKCS11_LIB`, `ACR_PKCS11_TOKEN`, `ACR_PKCS11_PIN_FILE` (and optionally `ACR_PKCS11_KEY`); run `acr keystore-init` |
| `tpm` | A KEK file sealed by `systemd-creds encrypt --with-key=tpm2 --name=acr-kek`. It only unseals on that machine's TPM. | `systemd-creds encrypt --with-key=tpm2 --name=acr-kek master.key /var/lib/acr/kek.cred`; set `ACR_TPM_KEK_FILE` |

Rotating or moving the KEK is two steps:

1. Start ACR with the new mode or key.
2. Run `acr keystore-rewrap --from-key-file <old master.key>`.

The rewrap is idempotent and audited (`keystore.rewrap`). `acr keystore-status` shows the mode, the KEK
id, and how many secrets use each format. Legacy `v2:` tokens (single-key AES-GCM, before 2026-11-30) are
still read and are upgraded by a rewrap.

## Which mode meets which requirement

| Requirement | standard | fips | pkcs11 (validated HSM) | tpm |
|---|---|---|---|---|
| FIPS 140-3 approved algorithms (AES-256-GCM, SHA-256) | yes | yes | yes | yes |
| FIPS 140-3 **validated module** for the crypto | no (pip wheel OpenSSL) | yes, if the OS module is CMVP-validated and in approved mode | yes, the HSM's certificate (e.g. Level 3) covers the KEK | no. The TPM chip may be validated, but the DEK/AES operations run in process. |
| SP 800-57 KEK separation and per-secret keys | yes | yes | yes | yes |
| SP 800-57 key protection in hardware | no | no | **yes** | partial (only the KEK is sealed) |
| DISA Application Security & Development STIG / App SRG: FIPS-validated crypto (SRG-APP-000514 family) and protection of data at rest (SRG-APP-000428/429). Check the exact IDs against the current STIG release. | no | **yes** | **yes** | no for the validated-crypto items, yes for at-rest protection |
| NIST SP 800-53 SC-12 / SC-13 / SC-28(1) | SC-12 partial, SC-28(1) yes (encryption at rest) | yes | yes (strongest) | SC-28(1) yes, SC-13 needs fips too |
| Guaranteed zeroization | no | no | yes (key never leaves the HSM) | no |

Recommendation: use `pkcs11` with a FIPS 140-3 Level 3 HSM for production in regulated environments, `fips`
for FIPS-required hosts without an HSM, `tpm` to bind keys to one host, and `standard` for labs.

## Status

| Mode | Tested |
|---|---|
| standard | Live: the lab-acr ACR database, rewrapped from v2 to v3 on 2026-11-30 |
| fips | Unit test (the refusal path). Not run on a FIPS-enabled OS yet. |
| pkcs11 | Integration test against SoftHSM 2 (real PKCS#11, software token). Not run on a hardware HSM yet. |
| tpm | Unit test with a faked `systemd-creds`. Not run on a TPM host yet. |
