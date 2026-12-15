"""FIPS mode detection, the FIPS-strict policy for MMIT's own crypto, and the self-test (B-07, part of CR-03).

What MMIT can and cannot claim: MMIT does not contain a validated module. Validation comes from the host: the system OpenSSL with its FIPS
provider (Python's ssl/hashlib use it) and a cryptography build linked against that OpenSSL (the PyPI wheel bundles its own OpenSSL, which is
not the validated one - see docs/security/FIPS-AND-KEYS.md and B-20). detect() reports each layer separately.

FIPS-strict (setting fips_strict, or MMIT_FIPS_STRICT=1/0 to force) makes MMIT itself:
  * write vault secrets only as AES-256-GCM (keyvault.write_format), never Fernet;
  * refuse MD5/SHA-1 for security uses through security_hash() and refuse_if_strict() (SNMPv3 SHA-1 auth, legacy 3DES/SHA-1 PKCS#12);
  * restrict its own outbound TLS (Python ssl contexts: TLS 1.2+, AES-GCM / AES-SHA2 ECDHE/DHE suites) and SSH (paramiko: AES-CTR/GCM,
    HMAC-SHA2, NIST-curve ECDH / DH group 14/16, ECDSA/RSA-SHA2 keys).
It never blocks sign-in (an existing bcrypt hash still verifies and is re-hashed to PBKDF2-SHA256 at sign-in)."""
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

class NotApproved(ValueError):
    """FIPS-strict refused a non-approved algorithm."""

def _read(p):
    try: return open(p).read().strip()
    except OSError: return None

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

def host_fips():
    """True when the host or a crypto layer runs in FIPS mode (kernel flag, OpenSSL default properties, or cryptography's OpenSSL)."""
    return bool(kernel_fips() or hashlib_fips() or cryptography_fips())

def detect():
    try:
        from cryptography.hazmat.backends.openssl import backend as b; import cryptography; cv, cssl = cryptography.__version__, b.openssl_version_text()
    except Exception: cv, cssl = "?", "?"
    k, h, c = kernel_fips(), hashlib_fips(), cryptography_fips()
    if k and h and c: level, why = "fips", "kernel, Python ssl/hashlib OpenSSL and cryptography's OpenSSL all report FIPS mode"
    elif k and h: level, why = "partial", "the host and Python's OpenSSL are in FIPS mode, but cryptography's OpenSSL is not (pip wheels bundle their own OpenSSL; build cryptography against the system OpenSSL - B-20)"
    elif k: level, why = "partial", "the kernel is in FIPS mode but Python's OpenSSL does not report it (check the OpenSSL FIPS provider / crypto policy)"
    elif h or c: level, why = "partial", "an OpenSSL layer runs with the FIPS provider but the kernel flag is off"
    else: level, why = "off", "no FIPS mode on this host (normal for development and most installs)"
    return {"level": level, "why": why, "kernel_fips": k, "hashlib_fips": h, "cryptography_fips": c, "python_openssl": ssl.OPENSSL_VERSION,
            "cryptography": cv, "cryptography_openssl": cssl, "crypto_policy": _read("/etc/crypto-policies/state/current"), "strict": strict_enabled(),
            "strict_forced": os.environ.get("MMIT_FIPS_STRICT") in ("0", "1"), "tls_profile": tls_profile(),
            "fips_mode": level == "fips"}

_S = {"t": 0, "v": False}
def tls_profile():
    """Inbound TLS profile nginx was installed with: 'default', 'fips' or 'cnsa'; None when unknown (no nginx in front, or the file is unreadable).
    MMIT only reports it (SPEC-B05 tls_profile is assert-only); install/tls/*.conf carry the setting. Container: MMIT_TLS_PROFILE; server: the marker line in
    /etc/nginx/mmit-tls.conf (MMIT_TLS_CONF overrides the path)."""
    v = os.environ.get("MMIT_TLS_PROFILE")
    if not v:
        m = re.search(r"^# mmit-tls-profile: ([a-z0-9_]+)", _read(os.environ.get("MMIT_TLS_CONF", "/etc/nginx/mmit-tls.conf")) or "", re.M)
        v = m.group(1) if m else None
    return v if v in ("default", "fips", "cnsa") else None

def strict_enabled():
    e = os.environ.get("MMIT_FIPS_STRICT")
    if e in ("0", "1"): return e == "1"
    if time.time() - _S["t"] > 5:
        try:
            from .db import q
            _S["v"] = (q("SELECT v FROM settings WHERE k='fips_strict'", one=True) or {}).get("v") == "1"
        except Exception: _S["v"] = False
        _S["t"] = time.time()
    return _S["v"]

def set_strict(on: bool):
    from .db import ex
    ex("INSERT INTO settings(k,v) VALUES('fips_strict',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", ("1" if on else "0",)); _S["t"] = 0
    apply_policy()

def refuse_if_strict(what: str):
    if strict_enabled(): raise NotApproved(f"FIPS-strict mode: {what} is not an approved algorithm")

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

# ---------------- algorithm inventory (from CRYPTO-INVENTORY, with the live state) ----------------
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
