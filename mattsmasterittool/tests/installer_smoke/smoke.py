#!/usr/bin/env python3
"""MMIT installer smoke driver (stdlib only): fresh install, first-admin, CSRF refusal, crawl, security headers, sign-in lockout.
usage: smoke.py http://127.0.0.1:PORT"""
import sys, re, time, urllib.request, urllib.parse, urllib.error, http.cookiejar
B = sys.argv[1].rstrip("/"); PW = "Smoke-Test-Pass-42x"; res = []
def rec(name, ok, note=""):
    res.append(ok); print(("PASS " if ok else "FAIL ") + name + (" | " + note if note else ""), flush=True)
class NoRedir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None
jar = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedir)
def req(path, data=None, headers=None, method=None):
    h = dict(headers or {})
    r = urllib.request.Request(B + path, data=urllib.parse.urlencode(data).encode() if data is not None else None, headers=h, method=method)
    try:
        x = op.open(r, timeout=30); return x.status, {k.lower(): v for k, v in x.headers.items()}, x.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read().decode("utf-8", "replace")
def csrf():
    for c in jar:
        if c.name == "csrf_token": return c.value
    return ""
s, h, b = req("/login"); rec("fresh install: /login redirects to first-admin", s == 303 and "first-admin" in h.get("location", ""), "%s %s" % (s, h.get("location", "")))
s, h, b = req("/setup/first-admin"); rec("first-admin form renders", s == 200 and "csrf_token" in b, str(s))
s, h, b = req("/setup/first-admin", data={"username": "smokeadmin", "name": "Smoke", "email": "", "password": PW, "password2": PW}, headers={"Origin": B})
rec("first-admin POST without CSRF token refused", s == 403, str(s))
tok = re.search(r'name="csrf_token" value="([^"]+)"', req("/setup/first-admin")[2]); tok = tok.group(1) if tok else csrf()
s, h, b = req("/setup/first-admin", data={"username": "smokeadmin", "name": "Smoke", "email": "", "password": PW, "password2": PW, "csrf_token": tok}, headers={"Origin": B})
rec("first-admin created and signed in", s == 303, "%s %s" % (s, h.get("location", "")))
s, h, b = req("/"); rec("dashboard after first-admin", s == 200 and "Sign out" in b, str(s))
s, h, b = req("/tickets/bulk", data={"ids": "1", "action": "close"}, headers={"Origin": B}); rec("authenticated mutation without CSRF token refused", s == 403, str(s))
seen, todo, bad, n5 = set(), ["/"], [], 0
skip = re.compile(r"logout|/export|download|/api/|\.zip|\.csv|\.pdf|/delete|/restore|/shutdown|/mfa/")
while todo and len(seen) < 160:
    p = todo.pop(0)
    if p in seen: continue
    seen.add(p); s, h, b = req(p)
    if s >= 500: n5 += 1; bad.append((s, p))
    elif s not in (200, 303, 302): bad.append((s, p))
    if s == 200 and "text/html" in h.get("content-type", ""):
        for l in re.findall(r'href="(/[^"#?]*)"', b):
            if l not in seen and not skip.search(l) and not l.startswith("//") and not l.startswith("/static/"): todo.append(l)
rec("crawl: %d pages, 0 server errors" % len(seen), n5 == 0 and len(seen) >= 60, "%d pages, bad=%s" % (len(seen), bad[:5]))
s, h, b = req("/login"); hl = h
for name, cond in [("CSP with nonce, no unsafe-inline scripts", "script-src 'self' 'nonce-" in hl.get("content-security-policy", "")),
                   ("X-Content-Type-Options nosniff", hl.get("x-content-type-options") == "nosniff"), ("X-Frame-Options", "x-frame-options" in hl),
                   ("Referrer-Policy", "referrer-policy" in hl), ("Cross-Origin-Opener-Policy", "cross-origin-opener-policy" in hl),
                   ("Cache-Control no-store on sign-in", "no-store" in hl.get("cache-control", "")), ("no Server header", "server" not in hl)]:
    rec("header: " + name, cond, "" if cond else str({k: v for k, v in hl.items() if k in ("server", "content-security-policy")}))
req("/logout"); jar.clear()
s, h, b = req("/login")
codes = []
for i in range(7):
    s, h, b = req("/login", data={"username": "smokeadmin", "password": "wrong-pass-%d" % i, "csrf_token": csrf()}, headers={"Origin": B}); codes.append(s)
rec("sign-in lockout engaged after repeated failures", 429 in codes[4:] or "Too many" in b, str(codes))
s, h, b = req("/login", data={"username": "smokeadmin", "password": PW, "csrf_token": csrf()}, headers={"Origin": B})
rec("correct password refused while locked, generic message, Retry-After", s in (429, 401) and ("retry-after" in h or "Too many" in b), "%s retry=%s" % (s, h.get("retry-after")))
s, h, b = req("/login", data={"username": "nosuchuser", "password": "x" * 12, "csrf_token": csrf()}, headers={"Origin": B})
rec("unknown account gets a generic error (no enumeration)", s in (401, 429) and "nosuchuser" not in b, str(s))
print("SMOKE %s (%d/%d)" % ("PASS" if all(res) else "FAIL", sum(res), len(res)))
sys.exit(0 if all(res) else 1)
