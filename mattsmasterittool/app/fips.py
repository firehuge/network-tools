"""FIPS mode detection, the FIPS runtime switch (MMIT_FIPS=1 / MMIT_FIPS_STRICT=1), FIPS-strict policy, self-test, and crypto inventory.

What MMIT can and cannot claim: MMIT does not contain a validated module. Validation comes from the host: the system OpenSSL with its FIPS
provider (Python's ssl/hashlib use it) and a cryptography build linked against that OpenSSL (the PyPI wheel bundles its own OpenSSL, which is
not the validated one - see docs/FIPS-MODE.md and docs/security/FIPS-AND-KEYS.md). detect() reports each layer separately.

FIPS runtime mode (MMIT_FIPS=1, MMIT_FIPS_STRICT=1, or setting fips_strict=1) makes MMIT itself:
  * write vault secrets only as AES-256-GCM (keyvault.write_format), never Fernet;
  * write new/re-hashed passwords only as PBKDF2-HMAC-SHA256 (600,000 iterations), never bcrypt;
  * write new self-backups only as PBKDF2-HMAC-SHA256 (600,000 iterations) + AES-256-GCM (MMITBK2), never scrypt + Fernet;
  * refuse MD5/SHA-1/ChaCha20/bcrypt/scrypt/3DES/RC4 for security uses through security_hash(), require_approved_algorithm(), and refuse_if_strict();
  * restrict its own outbound TLS (Python ssl contexts: TLS 1.2+, AES-GCM / AES-SHA2 ECDHE/DHE suites) and SSH (paramiko: AES-CTR/GCM,
    HMAC-SHA2, NIST-curve ECDH / DH group 14/16, ECDSA/RSA-SHA2 keys).
It never blocks sign-in (an existing bcrypt hash still verifies and is transparently re-hashed to PBKDF2-HMAC-SHA256 at sign-in with an audit event)."""
from __future__ import annotations
import re
import os, ssl, time, hashlib, hmac, logging, threading

log = logging.getLogger("mmit.fips")
TLS12_CIPHERS = ("ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
                 "DHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-SHA384:ECDHE-RSA-AES256-SHA384:ECDHE-ECDSA-AES128-SHA256:ECDHE-RSA-AES128-SHA256")
SSH_APPROVED = {
    "_preferred_ciphers": ("aes256-gcm@openssh.com", "aes128-gcm@openssh.com", "aes256-ctr", "aes192-ctr", "aes128-ctr"),
    "_preferred_kex": ("ecdh-sha2-nistp521", "ecdh-sha2-nistp384", "ecdh-sha2-nistp256", "diffie-hellman-group16-sha512", "diffie-hellman-group-exchange-sha256", "diffie-hellman-group14-sha256"),
    "_preferred_macs": ("hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512", "hmac-sha2-256"),
    "_preferred_keys": ("ecdsa-sha2-nistp521", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp256", "rsa-sha2-512", "rsa-sha2-256"),
    "_preferred_pubkeys": ("ecdsa-sha2-nistp521", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp256", "rsa-sha2-512", "rsa-sha2-256"),
}
WEAK_HASHES = {"md5", "sha1", "md4", "md2", "ripemd160"}
NON_FIPS_ALGORITHMS = WEAK_HASHES | {
    "chacha20", "chacha20poly1305", "bcrypt", "scrypt",
    "rc4", "des", "3des", "des3", "tripledes", "blowfish",
}

class NotApproved(ValueError):
    """FIPS mode refused a non-approved algorithm."""

def _read(p):
    try: return open(p).read().strip()
    except OSError: return None

def _parse_bool_env(name: str):
    v = os.environ.get(name)
    if v is None:
        return None
    s = v.strip().lower()
    if s in ("1", "true", "yes", "on"):
        return True
    if s in ("0", "false", "no", "off"):
        return False
    return None

def kernel_fips():
    v = _read("/proc/sys/crypto/fips_enabled"); return None if v is None else v == "1"

def hashlib_fips():
    try:
        import _hashlib; return bool(_hashlib.get_fips_mode())
    except Exception: return None

def cryptography_fips():
    try:
        from cryptography.hazmat.bindings._rust import openssl as ro; return bool(ro.is_fips_enabled())
    except Exception: return None

def openssl_fips():
    """True when either Python's OpenSSL (hashlib/ssl) or cryptography's OpenSSL reports FIPS provider active."""
    return bool(hashlib_fips() or cryptography_fips())

def host_fips():
    """True when the host or a crypto layer runs in FIPS mode (kernel flag, OpenSSL default properties, or cryptography's OpenSSL)."""
    return bool(kernel_fips() or hashlib_fips() or cryptography_fips())

def runtime_switch_source() -> str:
    """Where the active FIPS runtime switch came from."""
    if _parse_bool_env("MMIT_FIPS") is not None:
        return "env:MMIT_FIPS"
    if _parse_bool_env("MMIT_FIPS_STRICT") is not None:
        return "env:MMIT_FIPS_STRICT"
    return "setting:fips_strict" if strict_enabled() else "off"

def non_fips_blockers(k=None, h=None, c=None) -> list[str]:
    """List concrete host or runtime configuration gaps that prevent full FIPS 140-3 posture."""
    k = kernel_fips() if k is None else k
    h = hashlib_fips() if h is None else h
    c = cryptography_fips() if c is None else c
    out: list[str] = []
    if not k:
        out.append("Host kernel FIPS mode is off (/proc/sys/crypto/fips_enabled is not 1)")
    if not h:
        out.append("Python ssl/hashlib OpenSSL FIPS provider is not active")
    if not c:
        out.append("cryptography OpenSSL FIPS provider is not active (PyPI wheel bundles non-validated OpenSSL)")
    tp = tls_profile()
    if tp not in ("fips", "cnsa"):
        out.append("Inbound nginx TLS profile is not set to fips or cnsa")
    try:
        if _pwt() != "pbkdf2":
            out.append("Password hashing target is bcrypt instead of PBKDF2-HMAC-SHA256")
    except Exception:
        pass
    try:
        if _bkc() != "aesgcm":
            out.append("Self-backup encryption is in legacy scrypt + Fernet mode instead of PBKDF2-HMAC-SHA256 + AES-256-GCM")
    except Exception:
        pass
    try:
        from . import keyvault
        if keyvault.write_format() != "aesgcm":
            out.append("Vault secret cipher is Fernet instead of AES-256-GCM")
    except Exception:
        pass
    return out

def detect():
    try:
        from cryptography.hazmat.backends.openssl import backend as b; import cryptography; cv, cssl = cryptography.__version__, b.openssl_version_text()
    except Exception: cv, cssl = "?", "?"
    k, h, c = kernel_fips(), hashlib_fips(), cryptography_fips()
    if k and h and c: level, why = "fips", "kernel, Python ssl/hashlib OpenSSL and cryptography's OpenSSL all report FIPS mode"
    elif k and h: level, why = "partial", "the host and Python's OpenSSL are in FIPS mode, but cryptography's OpenSSL is not (pip wheels bundle their own OpenSSL; build cryptography against the system OpenSSL)"
    elif k: level, why = "partial", "the kernel is in FIPS mode but Python's OpenSSL does not report it (check the OpenSSL FIPS provider / crypto policy)"
    elif h or c: level, why = "partial", "an OpenSSL layer runs with the FIPS provider but the kernel flag is off"
    else: level, why = "off", "no FIPS mode on this host (normal for development and most installs)"
    sw = strict_enabled()
    forced = (_parse_bool_env("MMIT_FIPS") is not None) or (_parse_bool_env("MMIT_FIPS_STRICT") is not None)
    return {
        "level": level, "why": why, "kernel_fips": k, "hashlib_fips": h, "cryptography_fips": c,
        "openssl_fips": bool(h or c),
        "python_openssl": ssl.OPENSSL_VERSION,
        "cryptography": cv, "cryptography_openssl": cssl,
        "crypto_policy": _read("/etc/crypto-policies/state/current"),
        "strict": sw, "runtime_switch": sw, "runtime_switch_source": runtime_switch_source(),
        "strict_forced": forced, "tls_profile": tls_profile(),
        "fips_mode": level == "fips",
        "non_fips_blockers": non_fips_blockers(k, h, c),
    }

_S = {"t": 0, "v": False}
def tls_profile():
    """Inbound TLS profile nginx was installed with: 'default', 'fips' or 'cnsa'; None when unknown (no nginx in front, or the file is unreadable).
    MMIT only reports it; install/tls/*.conf carry the setting. Container: MMIT_TLS_PROFILE; server: the marker line in
    /etc/nginx/mmit-tls.conf (MMIT_TLS_CONF overrides the path)."""
    v = os.environ.get("MMIT_TLS_PROFILE")
    if not v:
        m = re.search(r"^# mmit-tls-profile: ([a-z0-9_]+)", _read(os.environ.get("MMIT_TLS_CONF", "/etc/nginx/mmit-tls.conf")) or "", re.M)
        v = m.group(1) if m else None
    return v if v in ("default", "fips", "cnsa") else None

def strict_enabled():
    e = _parse_bool_env("MMIT_FIPS")
    if e is not None:
        return e
    e = _parse_bool_env("MMIT_FIPS_STRICT")
    if e is not None:
        return e
    if time.time() - _S["t"] > 5:
        try:
            from .db import q
            _S["v"] = (q("SELECT v FROM settings WHERE k='fips_strict'", one=True) or {}).get("v") == "1"
        except Exception: _S["v"] = False
        _S["t"] = time.time()
    return _S["v"]

def is_fips_mode() -> bool:
    """True when MMIT FIPS runtime mode is active (MMIT_FIPS=1, MMIT_FIPS_STRICT=1, or DB setting fips_strict=1)."""
    return strict_enabled()

def set_strict(on: bool):
    from .db import ex
    ex("INSERT INTO settings(k,v) VALUES('fips_strict',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", ("1" if on else "0",)); _S["t"] = 0
    apply_policy()

def refuse_if_strict(what: str):
    if strict_enabled(): raise NotApproved(f"FIPS-strict mode: {what} is not an approved algorithm")

def require_approved_algorithm(name: str, context: str = ""):
    """Raise NotApproved in FIPS mode if name is a non-FIPS hash, KDF, or cipher (e.g. md5, sha1, chacha20-poly1305, bcrypt, scrypt)."""
    norm = re.sub(r"[^a-z0-9]", "", (name or "").lower())
    if norm in NON_FIPS_ALGORITHMS:
        what = f"{name} ({context})" if context else name
        refuse_if_strict(what)
    return name

def security_hash(name: str, data: bytes = b""):
    """hashlib object for a SECURITY use. MD5/SHA-1 and friends are refused in FIPS-strict mode."""
    if name.lower().replace("-", "") in WEAK_HASHES: refuse_if_strict(f"{name} for a security use")
    return hashlib.new(name, data)

def nonsecurity_hash(name: str, data: bytes = b""):
    """MD5/SHA-1 where they are only a checksum or protocol identifier (S3 ETag, change detection); allowed under FIPS (usedforsecurity=False)."""
    return hashlib.new(name, data, usedforsecurity=False)

# ---------------- outbound TLS / SSH policy ----------------
_ORIG = {"cdc": ssl.create_default_context, "ssh": {}, "httpx": {}}
_PLOCK = threading.Lock()

def harden_context(ctx):
    """Apply the FIPS-strict client policy to an SSL context (TLS 1.2 minimum, approved TLS 1.2 suites). No-op unless strict."""
    if strict_enabled() and isinstance(ctx, ssl.SSLContext):
        try: ctx.minimum_version = ssl.TLSVersion.TLSv1_2; ctx.set_ciphers(TLS12_CIPHERS)
        except (ssl.SSLError, ValueError): log.warning("FIPS-strict TLS policy could not be applied to an SSL context")
    return ctx

def _cdc(*a, **k): return harden_context(_ORIG["cdc"](*a, **k))

def _wrap_httpx():
    try:
        import httpx._config as hc, httpx._transports.default as hd
    except ImportError: return
    for mod in (hc, hd):
        f = getattr(mod, "create_ssl_context", None)
        if f is None or getattr(f, "_mmit_fips", False): continue
        _ORIG["httpx"][mod.__name__] = f
        def wrapped(*a, _f=f, **k): return harden_context(_f(*a, **k))
        wrapped._mmit_fips = True; mod.create_ssl_context = wrapped

def apply_policy():
    """Install the TLS hooks (once; they act only while strict is on) and set paramiko's algorithm lists to match strict_enabled(). Idempotent."""
    on = strict_enabled()
    with _PLOCK:
        if ssl.create_default_context is not _cdc:
            ssl.create_default_context = _cdc; ssl._create_default_https_context = _cdc
        _wrap_httpx()
        try:
            import paramiko
            T = paramiko.Transport
            for attr, ok in SSH_APPROVED.items():
                if not hasattr(T, attr): continue
                if attr not in _ORIG["ssh"]: _ORIG["ssh"][attr] = getattr(T, attr)
                setattr(T, attr, tuple(a for a in ok if a in _ORIG["ssh"][attr]) if on else _ORIG["ssh"][attr])
        except ImportError: pass
    return on

def policy_summary():
    try:
        import paramiko; T = paramiko.Transport; ssh = {a: list(getattr(T, a)) for a in SSH_APPROVED if hasattr(T, a)}
    except ImportError: ssh = {}
    ctx = ssl.create_default_context()
    return {"tls_min": str(ctx.minimum_version).split(".")[-1], "tls_ciphers": [c["name"] for c in ctx.get_ciphers()], "ssh": ssh, "strict": strict_enabled()}

# ---------------- self-test (known-answer tests, run on demand) ----------------
def self_test():
    """[(name, ok, detail)]. Published test vectors (NIST GCM test case 14, FIPS 180 'abc', RFC 4231 #1, RFC 6070-style PBKDF2-SHA256, RFC 5869 #1, RFC 8032 #1)
    plus an ECDSA P-384 / SHA-384 sign-verify-tamper test. Ed25519 is reported as not offered (not failed) when the crypto provider has no
    EdDSA - e-signatures then use ECDSA P-384."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    out = []
    def t(name, fn, want):
        try: got = fn(); out.append((name, got == want, "ok" if got == want else f"got {str(got)[:40]}"))
        except Exception as e: out.append((name, False, f"{type(e).__name__}: {str(e)[:120]}"))
    t("AES-256-GCM (NIST test case 14)", lambda: AESGCM(bytes(32)).encrypt(bytes(12), bytes(16), None).hex(), "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919")
    t("SHA-256 ('abc')", lambda: hashlib.sha256(b"abc").hexdigest(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    t("HMAC-SHA256 (RFC 4231 #1)", lambda: hmac.new(b"\x0b" * 20, b"Hi There", hashlib.sha256).hexdigest(), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    t("PBKDF2-HMAC-SHA256", lambda: hashlib.pbkdf2_hmac("sha256", b"password", b"salt", 1, 32).hex(), "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
    t("HKDF-SHA256 (RFC 5869 #1)", lambda: HKDF(hashes.SHA256(), 42, bytes.fromhex("000102030405060708090a0b0c"), bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")).derive(b"\x0b" * 22).hex(),
      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    from .p4 import approvals
    if approvals.ed25519_available():
        t("Ed25519 (RFC 8032 #1)", lambda: Ed25519PrivateKey.from_private_bytes(bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")).sign(b"").hex()[:32], "e5564300c360ac729086e2cc806e828a")
    else: out.append(("Ed25519 (RFC 8032 #1)", True, "not offered by this crypto provider (FIPS); e-signatures use ECDSA P-384 / SHA-384"))
    def p384():
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.exceptions import InvalidSignature
        k = ec.generate_private_key(ec.SECP384R1()); s = k.sign(b"mmit self-test", ec.ECDSA(hashes.SHA384()))
        k.public_key().verify(s, b"mmit self-test", ec.ECDSA(hashes.SHA384()))
        try: k.public_key().verify(s, b"mmit self-tesT", ec.ECDSA(hashes.SHA384())); return "tampered message accepted"
        except InvalidSignature: return "ok"
    t("ECDSA P-384 / SHA-384 sign + verify", p384, "ok")
    def vault():
        from . import keyvault
        tok = keyvault.encrypt_bytes(b"self-test"); return (keyvault.decrypt_bytes(tok), keyvault.token_info(tok)[0])
    t("Vault round trip (current cipher)", vault, (b"self-test", __import__("app.keyvault", fromlist=["x"]).write_format()))
    if strict_enabled():
        try: security_hash("md5"); out.append(("MD5 refused for security use", False, "MD5 was allowed"))
        except NotApproved: out.append(("MD5 refused for security use", True, "refused"))
        ctx = ssl.create_default_context(); weak = [c["name"] for c in ctx.get_ciphers() if "CHACHA" not in c["name"] and c.get("protocol") == "TLSv1.2" and not any(x in c["name"] for x in ("GCM", "SHA256", "SHA384"))]
        out.append(("Outbound TLS 1.2 suites approved only", not weak and ctx.minimum_version >= ssl.TLSVersion.TLSv1_2, ", ".join(weak) or "ok"))
    return out

# ---------------- algorithm inventory (with live state) ----------------
def _bkc():
    from .p4 import selfbackup
    return selfbackup.cipher_mode()

def _pwt():
    from . import pwhash
    return pwhash.target()

def _esa():
    from .p4 import approvals
    a = approvals.active_alg()
    return "ECDSA P-384 / SHA-384" + (" (FIPS-strict)" if strict_enabled() else " (Ed25519 not offered by this provider)") if a == approvals.ALG_P384 else "Ed25519"

# ---------------- SSH client keys ----------------
def ssh_key_classes(paramiko, order=None):
    """paramiko key classes to try, in order; Ed25519 is dropped in FIPS-strict mode (not in the approved SSH set)."""
    order = order or (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey)
    return [K for K in order if not (strict_enabled() and K is getattr(paramiko, "Ed25519Key", None))]

ED25519_SSH_REFUSED = ("FIPS-strict mode: Ed25519 SSH client keys are not approved. Use an ECDSA P-384 key (ssh-keygen -t ecdsa -b 384) "
                       "or RSA 3072+, and add its public key on the device.")

def refuse_ed25519_ssh_key(paramiko, text, password=None):
    """Raise NotApproved with a clear message when strict mode skipped a key that IS a valid Ed25519 key."""
    if not strict_enabled() or not hasattr(paramiko, "Ed25519Key"): return
    import io
    try: paramiko.Ed25519Key.from_private_key(io.StringIO(text), password=password)
    except Exception: return
    raise NotApproved(ED25519_SSH_REFUSED)

def inventory():
    from . import keyvault
    fmt = keyvault.write_format(); strict = strict_enabled()
    return [
        ("Secrets at rest (vault, SSO/webhook/cloud secrets, PSKs, e-sign key)", "AES-256-GCM (mmit2)" if fmt == "aesgcm" else "Fernet (AES-128-CBC + HMAC-SHA256)", "approved" if fmt == "aesgcm" else "approved algorithms, fixed construction", "keyvault.py"),
        ("Password hashing (local users, API secrets)", "PBKDF2-HMAC-SHA256 (600k)" if _pwt() == "pbkdf2" else "bcrypt (legacy; PBKDF2 on a FIPS host / strict)",
         "approved (SP 800-132); bcrypt hashes still verify and are re-hashed at sign-in" if _pwt() == "pbkdf2" else "bcrypt not approved - switch to PBKDF2 (Crypto & keys)", "pwhash.py"),
        ("Self-backup encryption", "PBKDF2-HMAC-SHA256 (600k) + AES-256-GCM (MMITBK2)" if _bkc() == "aesgcm" else "scrypt + Fernet (MMITBK1, legacy mode)",
         "approved; old scrypt + Fernet backups still restore" if _bkc() == "aesgcm" else "scrypt not approved - use the default format", "p4/selfbackup.py"),
        ("Key escrow file", "PBKDF2-HMAC-SHA256 (600k) + AES-256-GCM", "approved", "keyvault.py"),
        ("E-signature / audit anchor / evidence package", _esa(), "approved (FIPS 186-5); old Ed25519 signatures verify where the provider offers Ed25519, else show 'unverifiable in FIPS mode'", "p4/approvals.py, p4/auditlog.py, p4/evidencepkg.py"),
        ("Release / tool-update signature check", "Ed25519 (release key)", "approved algorithm; on a FIPS provider without Ed25519 the check falls back to MMIT's pure-Python verifier (outside the validated module)", "toolupdate.py"),
        ("Hash chain, artifact hashes, webhook HMAC", "SHA-256 / HMAC-SHA256", "approved", "p4/auditlog.py, p4/tenancy.py"),
        ("Session cookie", "itsdangerous HMAC-SHA-256", "approved; old SHA-1 cookies accepted only for one session lifetime after upgrade (never in strict / on a FIPS host)", "sessionsign.py"),
        ("TOTP", "HMAC-SHA-1 (RFC 6238 default)", "allowed for HMAC", "p4/mfa.py"),
        ("Outbound TLS (httpx / ssl)", "TLS 1.2+ approved suites" if strict else "OpenSSL defaults", "enforced" if strict else "not restricted", "fips.py"),
        ("Outbound SSH (paramiko)", "AES-CTR/GCM, HMAC-SHA2, NIST ECDH" if strict else "paramiko defaults (incl. curve25519, chacha)", "enforced" if strict else "not restricted", "fips.py"),
        ("SNMPv3 auth", "SHA-2 (SHA-1 refused)" if strict else "SHA-2, SHA-1 legacy warned, MD5 refused", "enforced" if strict else "partly", "snmpv3.py"),
        ("Non-security checksums (S3 ETag, change detection)", "MD5 / SHA-256 with usedforsecurity=False", "allowed", "p4/cfgcopy.py, cisimport.py"),
    ]

def structured_inventory() -> list[dict]:
    """Structured cryptographic algorithm inventory for /compliance/crypto-inventory and /api/v1/compliance/crypto-inventory."""
    from . import keyvault
    fmt = keyvault.write_format()
    strict = is_fips_mode()
    pwt = _pwt()
    bkc = _bkc()
    tp = tls_profile()
    esa = _esa()
    return [
        {
            "subsystem": "Secrets at rest (vault, SSO, webhook, cloud, PSK)",
            "algorithm": "AES-256-GCM (mmit2)" if fmt == "aesgcm" else "Fernet (AES-128-CBC + HMAC-SHA256)",
            "key_size": "256-bit key, 96-bit nonce" if fmt == "aesgcm" else "128-bit AES + 128-bit HMAC",
            "standard": "NIST SP 800-38D" if fmt == "aesgcm" else "FIPS 197 / FIPS 198-1",
            "fips_approved": "Yes",
            "runtime_status": "Active (AES-256-GCM enforced)" if (fmt == "aesgcm" and strict) else ("Active (AES-256-GCM)" if fmt == "aesgcm" else "Legacy Fernet (switch to AES-256-GCM for FIPS)"),
            "module": "app/keyvault.py",
        },
        {
            "subsystem": "Password hashing (local users)",
            "algorithm": "PBKDF2-HMAC-SHA256 (600,000 iterations)",
            "key_size": "256-bit derived key, 128-bit salt",
            "standard": "NIST SP 800-132 / FIPS 180-4",
            "fips_approved": "Yes",
            "runtime_status": "Active for new & re-hashed passwords" if pwt == "pbkdf2" else "Available (auto-enabled in FIPS mode; currently bcrypt)",
            "module": "app/pwhash.py, app/authguard.py",
        },
        {
            "subsystem": "Password hashing (legacy verification)",
            "algorithm": "bcrypt",
            "key_size": "192-bit Blowfish state (cost 12)",
            "standard": "Non-FIPS legacy",
            "fips_approved": "No — disabled in FIPS mode",
            "runtime_status": "Blocked for new hashes; legacy hashes verify & transparently re-hash on sign-in" if (strict or pwt == "pbkdf2") else "Active (non-FIPS default)",
            "module": "app/pwhash.py, app/authguard.py",
        },
        {
            "subsystem": "API token & client secret hashing",
            "algorithm": "PBKDF2-HMAC-SHA256 (600,000 iterations)" if pwt == "pbkdf2" else "bcrypt (PBKDF2-HMAC-SHA256 in FIPS mode)",
            "key_size": "256-bit derived key" if pwt == "pbkdf2" else "192-bit Blowfish state",
            "standard": "NIST SP 800-132" if pwt == "pbkdf2" else "Non-FIPS legacy",
            "fips_approved": "Yes" if pwt == "pbkdf2" else "No — disabled in FIPS mode",
            "runtime_status": "Active (PBKDF2-HMAC-SHA256)" if pwt == "pbkdf2" else "Legacy bcrypt (PBKDF2 in FIPS mode)",
            "module": "app/pwhash.py, app/p4/apiq.py",
        },
        {
            "subsystem": "Self-backup encryption (MMITBK2)",
            "algorithm": "PBKDF2-HMAC-SHA256 (600,000 iterations) + AES-256-GCM",
            "key_size": "256-bit key, 128-bit salt, 96-bit nonce",
            "standard": "NIST SP 800-132 / SP 800-38D",
            "fips_approved": "Yes",
            "runtime_status": "Active & enforced" if (bkc == "aesgcm" and strict) else ("Active (default)" if bkc == "aesgcm" else "Disabled (legacy mode active)"),
            "module": "app/p4/selfbackup.py",
        },
        {
            "subsystem": "Self-backup encryption (MMITBK1 legacy)",
            "algorithm": "scrypt (N=32768, r=8, p=1) + Fernet",
            "key_size": "256-bit derived key, 128-bit salt",
            "standard": "RFC 7914 (non-FIPS KDF)",
            "fips_approved": "No — disabled in FIPS mode",
            "runtime_status": "Blocked for new backups; legacy decrypt only on non-FIPS OpenSSL" if bkc == "aesgcm" else "Active (legacy mode)",
            "module": "app/p4/selfbackup.py",
        },
        {
            "subsystem": "Key escrow file encryption",
            "algorithm": "PBKDF2-HMAC-SHA256 (600,000 iterations) + AES-256-GCM",
            "key_size": "256-bit key, 128-bit salt, 96-bit nonce",
            "standard": "NIST SP 800-132 / SP 800-38D",
            "fips_approved": "Yes",
            "runtime_status": "Active",
            "module": "app/keyvault.py",
        },
        {
            "subsystem": "Session cookies & CSRF signing",
            "algorithm": "HMAC-SHA-256 (itsdangerous)",
            "key_size": "256-bit MAC",
            "standard": "FIPS 198-1 / FIPS 180-4",
            "fips_approved": "Yes",
            "runtime_status": "Active (SHA-1 fallback disabled)" if strict else "Active",
            "module": "app/sessionsign.py",
        },
        {
            "subsystem": "Evidence vault, audit hash chain & manifests",
            "algorithm": "SHA-256",
            "key_size": "256-bit digest",
            "standard": "FIPS 180-4",
            "fips_approved": "Yes",
            "runtime_status": "Active",
            "module": "app/p4/auditlog.py, app/p4/evidencepkg.py",
        },
        {
            "subsystem": "Webhook & API HMAC signatures",
            "algorithm": "HMAC-SHA-256",
            "key_size": "256-bit MAC",
            "standard": "FIPS 198-1 / FIPS 180-4",
            "fips_approved": "Yes",
            "runtime_status": "Active",
            "module": "app/p4/tenancy.py, app/p4/inbound_webhooks.py",
        },
        {
            "subsystem": "E-signatures, audit anchor & evidence packages",
            "algorithm": esa,
            "key_size": "P-384 / 384-bit digest" if "P-384" in esa else "256-bit Edwards curve",
            "standard": "FIPS 186-5",
            "fips_approved": "Yes",
            "runtime_status": "Active (ECDSA P-384 enforced in FIPS mode)" if "P-384" in esa else "Active (Ed25519; switches to ECDSA P-384 in FIPS mode)",
            "module": "app/p4/approvals.py, app/p4/auditlog.py",
        },
        {
            "subsystem": "Release & tool-update signature verification",
            "algorithm": "Ed25519 (offline release key)",
            "key_size": "256-bit Edwards curve",
            "standard": "FIPS 186-5",
            "fips_approved": "Yes",
            "runtime_status": "Active (pure-Python verifier fallback outside validated module if OpenSSL FIPS omits Ed25519)",
            "module": "app/toolupdate.py",
        },
        {
            "subsystem": "Inbound TLS (nginx reverse proxy)",
            "algorithm": "TLS 1.2 / 1.3 ECDHE + AES-256-GCM (CNSA P-384)" if tp == "cnsa" else ("TLS 1.2 / 1.3 ECDHE + AES-256/128-GCM (FIPS)" if tp == "fips" else "TLS 1.2 / 1.3 (profile: " + (tp or "not detected") + ")"),
            "key_size": "256-bit AES-GCM, P-384" if tp == "cnsa" else ("128/256-bit AES-GCM, P-256/P-384" if tp == "fips" else "Nginx default"),
            "standard": "CNSA 1.0 / SP 800-52 Rev 2" if tp == "cnsa" else "NIST SP 800-52 Rev 2",
            "fips_approved": "Yes" if tp in ("fips", "cnsa") else "No — disabled in FIPS mode",
            "runtime_status": f"Active ({tp} profile)" if tp in ("fips", "cnsa") else "Not enforced (configure install/tls/fips.conf or cnsa.conf)",
            "module": "install/tls/fips.conf, install/tls/cnsa.conf",
        },
        {
            "subsystem": "Outbound TLS (Python ssl / httpx)",
            "algorithm": "TLS 1.2+ ECDHE/DHE AES-GCM / AES-SHA2" if strict else "OpenSSL default cipher suite",
            "key_size": "128/256-bit AES",
            "standard": "NIST SP 800-52 Rev 2",
            "fips_approved": "Yes" if strict else "No — disabled in FIPS mode",
            "runtime_status": "Enforced (FIPS-approved suites only)" if strict else "Unrestricted (OpenSSL defaults)",
            "module": "app/fips.py",
        },
        {
            "subsystem": "Outbound SSH (paramiko)",
            "algorithm": "AES-256/128-GCM, AES-CTR, HMAC-SHA2, NIST ECDH, ECDSA/RSA-SHA2" if strict else "Paramiko defaults (includes curve25519, ChaCha20)",
            "key_size": "128/192/256-bit AES, P-256/384/521",
            "standard": "FIPS 197 / FIPS 198-1 / SP 800-56A",
            "fips_approved": "Yes" if strict else "No — disabled in FIPS mode",
            "runtime_status": "Enforced (ChaCha20, curve25519, Ed25519, SHA-1 disabled)" if strict else "Unrestricted (paramiko defaults)",
            "module": "app/fips.py, app/sshpin.py",
        },
        {
            "subsystem": "TOTP multi-factor authentication",
            "algorithm": "HMAC-SHA-1 (RFC 6238)",
            "key_size": "160-bit HMAC",
            "standard": "RFC 6238 / FIPS 198-1",
            "fips_approved": "Yes",
            "runtime_status": "Active (HMAC-SHA-1 is approved for MAC generation)",
            "module": "app/p4/mfa.py",
        },
        {
            "subsystem": "SNMPv3 authentication",
            "algorithm": "HMAC-SHA-256/384/512" if strict else "HMAC-SHA-2 (SHA-1 legacy warned, MD5 refused)",
            "key_size": "256/384/512-bit MAC",
            "standard": "FIPS 198-1 / FIPS 180-4",
            "fips_approved": "Yes",
            "runtime_status": "Enforced (SHA-1 & MD5 refused)" if strict else "SHA-2 preferred (MD5 refused, SHA-1 legacy warned)",
            "module": "app/snmpv3.py",
        },
        {
            "subsystem": "Non-security checksums (S3 ETag, change detection)",
            "algorithm": "MD5 / SHA-256 (usedforsecurity=False)",
            "key_size": "128-bit / 256-bit digest",
            "standard": "Non-security identifier",
            "fips_approved": "Non-security",
            "runtime_status": "Active (marked usedforsecurity=False for OpenSSL FIPS compatibility)",
            "module": "app/p4/cfgcopy.py, app/fips.py",
        },
    ]

def crypto_inventory_payload() -> dict:
    """Complete live posture + structured crypto algorithm inventory for UI JSON export and /api/v1/compliance/crypto-inventory."""
    from . import keyvault
    det = detect()
    tests = self_test()
    inv = structured_inventory()
    pwt = _pwt()
    bkc = _bkc()
    fmt = keyvault.write_format()
    from . import atrest_posture
    at_rest = atrest_posture.at_rest_posture()
    inv = inv + atrest_posture.inventory_rows(at_rest)
    return {
        "runtime_switch": det["runtime_switch"],
        "runtime_switch_source": det["runtime_switch_source"],
        "fips_mode": det["fips_mode"],
        "level": det["level"],
        "why": det["why"],
        "kernel_fips": det["kernel_fips"],
        "openssl_fips": det["openssl_fips"],
        "hashlib_fips": det["hashlib_fips"],
        "cryptography_fips": det["cryptography_fips"],
        "python_openssl": det["python_openssl"],
        "cryptography_version": det["cryptography"],
        "cryptography_openssl": det["cryptography_openssl"],
        "crypto_policy": det["crypto_policy"],
        "tls_profile": det["tls_profile"],
        "active_password_kdf": "PBKDF2-HMAC-SHA256 (600,000 iterations)" if pwt == "pbkdf2" else "bcrypt (legacy)",
        "active_backup_kdf": "PBKDF2-HMAC-SHA256 (600,000 iterations)" if bkc == "aesgcm" else "scrypt (legacy)",
        "active_backup_cipher": "AES-256-GCM (MMITBK2)" if bkc == "aesgcm" else "Fernet (MMITBK1 legacy)",
        "active_vault_cipher": "AES-256-GCM (mmit2)" if fmt == "aesgcm" else "Fernet (AES-128-CBC + HMAC-SHA256)",
        "session_signing": "HMAC-SHA-256 (itsdangerous)",
        "api_token_hashing": "PBKDF2-HMAC-SHA256 (600,000 iterations)" if pwt == "pbkdf2" else "bcrypt (PBKDF2-HMAC-SHA256 in FIPS mode)",
        "evidence_vault_hash": "SHA-256 (FIPS 180-4)",
        "esign_algorithm": _esa(),
        "release_signing_note": "Ed25519 release signatures; on a FIPS OpenSSL provider without Ed25519, verification falls back to MMIT's pure-Python verifier (outside the validated module).",
        "non_fips_blockers": det["non_fips_blockers"],
        "self_test_ok": all(o for _, o, _ in tests),
        "self_test": [{"name": n, "ok": o, "detail": d} for n, o, d in tests],
        "inventory": inv,
        "inventory_count": len(inv),
        "at_rest_posture": at_rest,
    }
