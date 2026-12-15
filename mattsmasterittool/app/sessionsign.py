"""Session cookie signer (B-20): HMAC-SHA-256 instead of itsdangerous' default HMAC-SHA-1.

Starlette's SessionMiddleware signs the cookie with itsdangerous.TimestampSigner (SHA-1 digest for both the derived key and the HMAC). MMIT
swaps in a signer built on SHA-256; the cookie format is otherwise unchanged (base64 JSON + "." + timestamp + "." + signature).

Existing cookies: for one session lifetime after the first start of this version (max_age, 8 h) a cookie signed the old way is still accepted, so
nobody is signed out at the upgrade; the middleware re-issues it signed with SHA-256 on that same response (every request touches the session).
After that window - or at once in FIPS-strict mode, on a FIPS host, or with MMIT_SESSION_LEGACY=0 - an old cookie is simply treated as no session
(the user is sent to the sign-in page; nothing breaks). The cut-over time is recorded in DATA_DIR/session_signer_cutover."""
from __future__ import annotations
import os, time, hashlib
import itsdangerous
from itsdangerous import BadSignature
from starlette.middleware.sessions import SessionMiddleware

LEGACY_GRACE_SECS = 8 * 3600   # B-20: old SHA-1 cookies are accepted for 8 h after the first start, whatever the cookie lifetime

def _legacy_until(data_dir, max_age):
    p = os.path.join(data_dir, "session_signer_cutover")
    try: return float(open(p).read().strip())
    except (OSError, ValueError):
        until = time.time() + (max_age or 8 * 3600)
        try:
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f: f.write(str(until))
        except OSError:
            try: return float(open(p).read().strip())
            except (OSError, ValueError): pass
        return until

class DualSigner(itsdangerous.TimestampSigner):
    """Signs with SHA-256. unsign() also accepts the old SHA-1 signature while legacy() says so."""
    def __init__(self, secret_key, legacy=lambda: False):
        super().__init__(secret_key, digest_method=hashlib.sha256)
        self._old = itsdangerous.TimestampSigner(secret_key); self._legacy = legacy
    def unsign(self, signed_value, max_age=None, return_timestamp=False):
        try: return super().unsign(signed_value, max_age=max_age, return_timestamp=return_timestamp)
        except BadSignature as first:
            if not self._legacy(): raise first
            return self._old.unsign(signed_value, max_age=max_age, return_timestamp=return_timestamp)

class Sha256SessionMiddleware(SessionMiddleware):
    def __init__(self, app, secret_key, data_dir=None, **kw):
        super().__init__(app, secret_key, **kw)
        until = _legacy_until(data_dir, LEGACY_GRACE_SECS) if data_dir else 0.0   # the old-signer grace is a fixed 8 h (B-20), not the cookie lifetime (72 h since B-27)
        def legacy():
            if os.environ.get("MMIT_SESSION_LEGACY") == "0" or time.time() > until: return False
            from . import fips
            return not (fips.strict_enabled() or fips.host_fips())
        self.signer = DualSigner(str(secret_key), legacy)
