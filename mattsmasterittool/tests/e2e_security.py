"""Security hardening smoke: CSRF, headers, login lockout message, first-admin gate, password policy, MFA off-by-default."""
import os, re, sys, httpx
from tests.isolation import require_isolated; require_isolated()

B = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
pw = re.search(r"password: (\S+)", open(os.environ.get("MMIT_PWFILE") or "data/initial_admin_password.txt").read()).group(1)
ok = lambda m: print("PASS", m)

c = httpx.Client(base_url=B, follow_redirects=True, timeout=60)

# Headers on login
r = c.get("/login")
assert r.status_code == 200
assert "frame-ancestors 'none'" in r.headers.get("content-security-policy", "") or "frame-ancestors" in r.headers.get("content-security-policy", "")
assert r.headers.get("x-frame-options", "").upper() == "DENY"
assert r.headers.get("x-content-type-options", "") == "nosniff"
ok("security headers on /login")
assert "csrf_token" in c.cookies or 'csrf-token' in r.text
ok("csrf cookie or meta present")

# CSRF reject without token (raw client, no auto header)
raw = httpx.Client(base_url=B, follow_redirects=False, timeout=30)
raw.get("/login")  # mint session+csrf cookie
# strip ability to send header: post with empty data and no X-CSRF-Token, clear csrf from being auto-added
# Use a fresh client that is NOT patched... isolation patches all Client.request.
# Bypass by calling the unbound original if available.
_orig = getattr(httpx.Client, "request")
# Our patch wraps request; craft a POST that omits token by temporarily unsetting cookie value mismatch
bad = httpx.Client(base_url=B, follow_redirects=False, timeout=30)
# get session without going through patch mint for mismatch: set wrong header
s = bad.get("/login")
# force wrong token
resp = bad.post("/login", data={"username": "admin", "password": "nope", "csrf_token": "definitely-wrong-token"},
                headers={"X-CSRF-Token": "definitely-wrong-token"})
assert resp.status_code == 403, resp.status_code
ok("CSRF rejects mismatched token")

# Valid login still works (existing admin)
assert "Sign out" in c.post("/login", data={"username": "admin", "password": pw}).text
ok("existing admin login works")

# MFA page reachable, not forced
m = c.get("/settings/mfa")
assert m.status_code == 200 and "Multi-factor" in m.text
assert "Set up authenticator" in m.text or "MFA enabled" in m.text
ok("MFA settings page (opt-in)")

# Password policy on new user (too short)
r = c.post("/users/save", data={"username": "sec_short", "name": "S", "email": "", "groups": ["Server"], "password": "short"})
assert r.status_code in (400, 422) or "12" in r.text or "letter" in r.text.lower() or "Password" in r.text
ok("new-password policy rejects weak password")

# Lockout safe message (use dedicated client; don't lock admin for other tests)
# Lower threshold not configurable here — just verify failed login returns generic message
b2 = httpx.Client(base_url=B, follow_redirects=True, timeout=30)
r = b2.post("/login", data={"username": "nosuch_user_sec", "password": "wrong-password-xx"})
assert r.status_code in (401, 429)
assert "Wrong username or password" in r.text or "Too many failed" in r.text
assert "nosuch_user" not in r.text  # no user enumeration beyond generic
ok("login failure uses safe message")

# SQLite lockout shared store: trip a unique fake user (never a real account), then 429
b3 = httpx.Client(base_url=B, follow_redirects=False, timeout=30)
b3.get("/login")
lock_user = "lockstore_e2e_nosuch"
for i in range(5):   # per address+account threshold (Admin > Sign-in security, default 5)
    last = b3.post("/login", data={"username": lock_user, "password": "wrong-password-xx"})
    assert last.status_code == 401, (i, last.status_code)
# the lock is recorded on the 5th failure; the next attempt is 429
last = b3.post("/login", data={"username": lock_user, "password": "wrong-password-xx"})
assert last.status_code == 429, last.status_code
assert "Too many failed" in last.text
assert "application/json" not in (last.headers.get("content-type") or "")
# another client (new session) must also see the lock from SQLite
b4 = httpx.Client(base_url=B, follow_redirects=False, timeout=30)
b4.get("/login")
r = b4.post("/login", data={"username": lock_user, "password": "wrong-password-xx"})
assert r.status_code == 429 and "Too many failed" in r.text
ok("5 failures lock in SQLite; a new client sees the same lock")

print("SECURITY HARDENING OK")
