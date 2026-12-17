# Running MMIT's cryptography on the system OpenSSL (FIPS hosts)

On a FIPS-mode host the cryptographic code that counts is the OpenSSL FIPS provider of the operating system. Python's `ssl` and `hashlib` use the system OpenSSL when Python is the
distribution's Python. The `cryptography` package is different: the wheels from PyPI bundle their own OpenSSL, which knows nothing about the host's FIPS provider. MMIT's
Crypto & keys page shows this as level **partial**: "the host and Python's OpenSSL are in FIPS mode, but cryptography's OpenSSL is not". To reach level **fips**, build `cryptography` from
source against the system OpenSSL. (Tested here: only the detection and the failure modes below; a full build and a FIPS-mode run are part of the FIPS VM test, section 6.)

## 1. Prerequisites (Rocky / RHEL / Alma 9 and 10)

```
sudo dnf install -y gcc make rust cargo openssl-devel libffi-devel pkgconf-pkg-config python3.12-devel   # python3.11-devel on a 3.11 install
```

* `openssl-devel`: headers and libraries of the system OpenSSL (3.0.x on 9, 3.5.x on 10). recent `cryptography` releases need OpenSSL 3.0 or newer (check the release notes of the version you install).
* `pkgconf-pkg-config` (or the `OPENSSL_DIR` variables below): without either the build stops with "Could not find openssl via pkg-config" (seen on the dev box).
* `python3.1x-devel` (matching the interpreter that runs the MMIT venv): without `Python.h` the C step stops with "fatal error: Python.h: No such file or directory" (seen on the dev box, after the Rust and OpenSSL steps had passed).
* A recent Rust (the build stops with the minimum version if yours is too old; the dev box built with cargo 1.85; use rustup for the build only if the distribution's is older).

## 2. Build into the MMIT venv

```
sudo -u mmit /opt/mmit/.venv/bin/pip install --no-binary cryptography --no-cache-dir --force-reinstall "cryptography>=42"
# without pkg-config, point the build at the system OpenSSL instead:
sudo -u mmit env OPENSSL_DIR=/usr OPENSSL_LIB_DIR=/usr/lib64 OPENSSL_INCLUDE_DIR=/usr/include \
  /opt/mmit/.venv/bin/pip install --no-binary cryptography --no-cache-dir --force-reinstall "cryptography>=42"
```

(`/usr/lib64` on RHEL family, `/usr/lib/x86_64-linux-gnu` on Debian / Ubuntu.) The build takes several minutes. `--no-binary cryptography` is what stops pip from taking the bundled-OpenSSL wheel.
Do the same after every MMIT upgrade that refreshes the venv requirements (the installer reinstalls from `install/requirements.txt`, which would bring the wheel back): re-run the command above, or pin it:
add `--no-binary cryptography` to the pip step of your own deployment tooling.

## 3. Check what you got

```
/opt/mmit/.venv/bin/python - <<'PY'
import ssl, hashlib, cryptography
from cryptography.hazmat.bindings._rust import openssl as ro
print("python ssl      :", ssl.OPENSSL_VERSION)
print("hashlib FIPS    :", __import__("_hashlib").get_fips_mode())
print("cryptography    :", cryptography.__version__, "FIPS:", ro.is_fips_enabled())
PY
ldd $(/opt/mmit/.venv/bin/python -c "import cryptography.hazmat.bindings._rust as r; print(r.__file__)") | grep -E 'libssl|libcrypto'
```

A source build shows `libssl.so.3` / `libcrypto.so.3` resolved from `/lib64` (the system). A wheel shows no such lines (the OpenSSL is inside the module). In MMIT: **Admin > Crypto & keys** reads "cryptography OpenSSL: FIPS provider" and the level is **fips**.

## 4. Host checklist (Rocky / RHEL 9 and 10)

1. `sudo fips-mode-setup --enable`, reboot, then `fips-mode-setup --check` ("FIPS mode is enabled") and `cat /proc/sys/crypto/fips_enabled` (1). `openssl list -providers` shows the `fips` provider.
2. Python: use the distribution's Python (`python3.12` from AppStream), not a pyenv / uv / conda Python that carries its own OpenSSL.
3. Build `cryptography` as above. `bcrypt` and the other wheels are not OpenSSL users; `bcrypt` is only used to verify legacy hashes.
4. Service environment: `MMIT_FIPS_STRICT=1` (or the switch on the Crypto & keys page). Then: vault cipher = AES-256-GCM (automatic), password hashes = PBKDF2 (automatic), new backups = MMITBK2 (automatic).
5. nginx: `sudo bash install/server/install.sh --tls-profile fips` with a certificate that fits (`install/tls/check-cert.sh fips /etc/ssl/mmit/mmit.crt`). Use `cnsa` only where required.
6. Migrate secrets (`Crypto & keys > Migrate`) so Fernet tokens become AES-256-GCM, export a fresh key escrow, and let users sign in once so bcrypt hashes convert.
7. Open the page: every self-test row PASS, level **fips**, TLS profile **fips**.

## 5. Known FIPS-mode findings to confirm on the real host

These come from how the algorithms are used, not from a FIPS run, so treat them as the first things to check:

* **Ed25519.** MMIT signs audit anchors, e-signatures and verifies release signatures with Ed25519. The OpenSSL 3.0 FIPS provider (earlier RHEL / Rocky 9 minors) does not include it; the 3.4+ line does, and **Rocky 9.9 (OpenSSL 3.5.10, Red Hat FIPS provider 1.5.2) offers it: confirmed live on 2026-12-15** (docs/handoff/FIPS-APP-STATUS.md). MMIT now falls back to ECDSA P-384 / SHA-384 for new e-signatures, audit anchors and evidence packages when strict is on or the provider has no Ed25519, and reports old Ed25519 signatures as "unverifiable in FIPS mode" there (FIPS-AND-KEYS.md section 14). The self-test shows Ed25519 as "not offered" rather than FAIL in that case. The fallback itself was confirmed live on Rocky 9.9 in FIPS-strict mode.
* **scrypt.** Not in the FIPS provider: old MMITBK1 backups cannot be decrypted by a FIPS-mode MMIT. Restore them on a non-FIPS instance, or make a new MMITBK2 backup before moving to the FIPS host.
* **bcrypt.** Runs in its own code, so legacy hashes still verify (and are replaced at sign-in); it is not an approved algorithm, which is why strict mode never creates one.
* **TOTP / HMAC-SHA-1.** HMAC with SHA-1 remains allowed; plain SHA-1 / MD5 digests are what FIPS-strict refuses for security uses.
* **TLS to devices.** Strict mode limits MMIT's own outbound TLS and SSH to approved algorithms. Older devices that only offer ChaCha20, curve25519 or Ed25519 host keys will not connect; keep strict off for those or give them an approved profile.
* **PBKDF2 inputs.** The FIPS provider wants salt >= 128 bits and output >= 112 bits: MMIT uses 16-byte salts and 32-byte output.

## 6. What a FIPS VM test must cover (deferred)

A throwaway Rocky 9 and Rocky 10 VM, FIPS enabled, MMIT installed with the steps above: the self-test page (all PASS, level fips), sign-in with a bcrypt-era hash then re-hash, a rotation and migration, backup + restore (MMITBK2),
a TLS handshake against the `fips` and `cnsa` nginx profiles (`openssl s_client -tls1_2 -cipher ...` and a rejected CBC / ChaCha20 attempt), and an Ed25519 operation on each OS. Rocky 9.9 was run live on 2026-12-15 (every item above passed; results in docs/handoff/FIPS-APP-STATUS.md); Rocky 10 is still to do. On a host with SELinux enforcing, a hand-made nginx site must listen on an http_port_t port and needs httpd_can_network_connect to reach the app port.
