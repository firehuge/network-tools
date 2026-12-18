"""Password hashing (B-20): bcrypt (legacy, every earlier version) and PBKDF2-HMAC-SHA256 (FIPS-approved, SP 800-132).

Formats (checkpw accepts both, whatever the current target):
  bcrypt  "$2b$..."                                  - written when the target scheme is bcrypt
  pbkdf2  "$pbkdf2-sha256$i=<iterations>$<b64 salt>$<b64 hash>"  - 16-byte salt, 32-byte output, hashlib.pbkdf2_hmac (OpenSSL: the FIPS provider on a FIPS host)

Target scheme for new hashes (setting password_hash, env MMIT_PASSWORD_HASH): "auto" (default) = pbkdf2 in FIPS-strict mode or on a FIPS host,
else bcrypt (so a rollback to an older MMIT can still read the users table); "pbkdf2" or "bcrypt" force one. FIPS-strict always writes pbkdf2.
On every successful local sign-in a hash that is not in the target scheme (or has fewer than the current iterations) is replaced by one that is
(authguard.verify_password -> needs_rehash / hashpw). Existing hashes keep working; nothing is migrated up front.
Verifying a legacy bcrypt hash is always allowed (it is how users get re-hashed); bcrypt is never used to create a hash in FIPS-strict mode."""
from __future__ import annotations
import os, time, base64, hashlib, hmac, secrets
import bcrypt

ITERATIONS = 600_000          # OWASP 2023 guidance for PBKDF2-HMAC-SHA256
MIN_ITER = 10_000             # SP 800-132 floor; lower stored counts are re-hashed
PREFIX = "$pbkdf2-sha256$"
MAX_PW_BYTES = 1024           # bound the work an unauthenticated caller can ask for
_T = {"t": 0, "v": "auto"}

def _b(b): return base64.b64encode(b).decode().rstrip("=")
def _ub(s): return base64.b64decode(s + "=" * (-len(s) % 4))

def target():
    """'pbkdf2' or 'bcrypt' for new hashes."""
    from . import fips
    v = os.environ.get("MMIT_PASSWORD_HASH")
    if not v:
        if time.time() - _T["t"] > 5:
            try:
                from .db import q
                _T["v"] = (q("SELECT v FROM settings WHERE k='password_hash'", one=True) or {}).get("v") or "auto"
            except Exception: _T["v"] = "auto"
            _T["t"] = time.time()
        v = _T["v"]
    if fips.strict_enabled(): return "pbkdf2"
    if v in ("pbkdf2", "bcrypt"): return v
    return "pbkdf2" if fips.host_fips() else "bcrypt"

def set_target(v):
    from .db import ex
    if v not in ("auto", "pbkdf2", "bcrypt"): raise ValueError("password hash must be auto, pbkdf2 or bcrypt")
    ex("INSERT INTO settings(k,v) VALUES('password_hash',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (v,)); _T["t"] = 0

def scheme(h):
    h = h or ""
    return "pbkdf2" if h.startswith(PREFIX) else "bcrypt" if h.startswith(("$2a$", "$2b$", "$2y$")) else "unknown"

def hash_pbkdf2(p, iterations=ITERATIONS):
    salt = secrets.token_bytes(16)
    dig = hashlib.pbkdf2_hmac("sha256", p.encode(), salt, iterations, 32)
    return "%si=%d$%s$%s" % (PREFIX, iterations, _b(salt), _b(dig))

def hashpw(p, to=None):
    explicit = to is not None
    to = to or target()
    if to == "bcrypt":
        if not explicit and len(p.encode()) > 72:
            return hash_pbkdf2(p)
        from . import fips
        fips.refuse_if_strict("bcrypt password hashing")
        return bcrypt.hashpw(p.encode(), bcrypt.gensalt()).decode()
    return hash_pbkdf2(p)

def checkpw(p, h):
    s = scheme(h)
    if s == "pbkdf2":
        try:
            _, _, it, salt, dig = h.split("$"); n = int(it[2:])
            if not (MIN_ITER <= n <= 10_000_000) or len(p.encode()) > MAX_PW_BYTES: return False
            return hmac.compare_digest(hashlib.pbkdf2_hmac("sha256", p.encode(), _ub(salt), n, len(_ub(dig))), _ub(dig))
        except (ValueError, TypeError): return False
    if s == "bcrypt":
        return len(p.encode()) <= 72 and bcrypt.checkpw(p.encode(), h.encode())
    return False

def needs_rehash(h):
    """True when a hash that just verified should be replaced (other scheme than the target, or fewer iterations)."""
    s = scheme(h); to = target()
    if s != to: return s != "unknown"
    if s == "pbkdf2":
        try: return int(h.split("$")[2][2:]) < ITERATIONS
        except (ValueError, IndexError): return True
    return False

def max_password_bytes(): return 72 if target() == "bcrypt" else MAX_PW_BYTES
