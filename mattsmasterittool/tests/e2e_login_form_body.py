"""E2E: browser-style login POST (urlencoded + multipart) without X-CSRF-Token.

Uses urllib so sitecustomize cannot inject the header and hide a body-consumption bug.
"""
import os, re, sys, urllib.request, urllib.parse, urllib.error, http.cookiejar
from tests.isolation import require_isolated; require_isolated()

B = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080").rstrip("/")

def ok(m):
    print("PASS", m)

def csrf_from(html: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]*)"', html)
    assert m, html[:500]
    return m.group(1)

def open_maybe(opener, req):
    try:
        resp = opener.open(req, timeout=30)
        return resp.getcode(), resp.headers, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode("utf-8", "replace")

cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

code, headers, html = open_maybe(opener, urllib.request.Request(B + "/login", method="GET"))
assert code == 200 and "text/html" in (headers.get("content-type") or ""), (code, headers.get("content-type"))
tok = csrf_from(html)
ok("GET /login 200 HTML with csrf_token")

def post(fields, *, multipart=False):
    if multipart:
        bound = "----mmitloginfixboundary"
        parts = []
        for k, v in fields.items():
            parts.append(
                f"--{bound}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n"
            )
        raw = ("".join(parts) + f"--{bound}--\r\n").encode()
        headers = {"Content-Type": f"multipart/form-data; boundary={bound}"}
        req = urllib.request.Request(B + "/login", data=raw, method="POST", headers=headers)
    else:
        raw = urllib.parse.urlencode(fields).encode()
        req = urllib.request.Request(
            B + "/login", data=raw, method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
    return open_maybe(opener, req)

code, headers, body = post({
    "csrf_token": tok,
    "username": "loginfix_nosuch_user",
    "password": "not-a-real-password",
})
assert code == 401, (code, headers.get("content-type"), body[:400])
assert "text/html" in (headers.get("content-type") or "")
assert "Wrong username or password" in body
assert "Field required" not in body
ok("urlencoded login without X-CSRF-Token: fields arrive, 401 HTML")

tok = csrf_from(open_maybe(opener, urllib.request.Request(B + "/login", method="GET"))[2])
code, headers, body = post({
    "csrf_token": tok,
    "username": "loginfix_nosuch_user",
    "password": "not-a-real-password",
}, multipart=True)
assert code == 401, (code, headers.get("content-type"), body[:400])
assert "text/html" in (headers.get("content-type") or "")
assert "Wrong username or password" in body
assert "Field required" not in body
ok("multipart login without X-CSRF-Token: fields arrive, 401 HTML")

# missing fields → friendly HTML, not JSON
tok = csrf_from(open_maybe(opener, urllib.request.Request(B + "/login", method="GET"))[2])
code, headers, body = post({"csrf_token": tok})
assert code in (400, 422), (code, body[:400])
assert "application/json" not in (headers.get("content-type") or "")
assert "text/html" in (headers.get("content-type") or "")
assert "Field required" not in body
ok("missing login fields render HTML, not JSON 422")

print("ALL LOGIN FORM BODY PASS")
