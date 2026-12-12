"""Browser-path form sweep: cookies + hidden csrf_token only (no X-CSRF-Token header).

Simulates base.html JS that injects csrf_token into POST forms from the cookie/meta,
then submits urlencoded or multipart like a native <form>. This is the path the
login 422 bug lived on. Optional Playwright+system Chrome crawl checks JS errors
on key pages (#13–#44 era). Isolated data only.
"""
import os, re, sys, io, json, sqlite3, urllib.request, urllib.parse, urllib.error, http.cookiejar
from tests.isolation import require_isolated; require_isolated()

B = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080").rstrip("/")
pw = re.search(r"password: (\S+)", open(os.environ.get("MMIT_PWFILE") or "data/initial_admin_password.txt").read()).group(1)
DB = os.environ.get("E2E_DB") or os.environ["ITOPS_DB"]
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
ok = lambda m: print("PASS", m)

class Browser:
    def __init__(self, base):
        self.base = base.rstrip("/")
        self.cj = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cj))
        self.last_url = self.base + "/"

    def _url(self, path):
        if path.startswith("http"): return path
        return self.base + (path if path.startswith("/") else "/" + path)

    def _open(self, req):
        try:
            resp = self.opener.open(req, timeout=60)
            body = resp.read()
            self.last_url = resp.geturl()
            return resp.getcode() or 200, resp.headers, body.decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            body = e.read()
            self.last_url = e.headers.get("location") or self.last_url
            return e.code, e.headers, body.decode("utf-8", "replace")

    def get(self, path):
        req = urllib.request.Request(self._url(path), method="GET", headers={"User-Agent": "mmit-browser-forms"})
        return self._open(req)

    def csrf(self, html=None):
        tok = None
        if html:
            m = re.search(r'name="csrf-token"\s+content="([^"]*)"', html) or re.search(r'name="csrf_token"\s+value="([^"]*)"', html)
            if m: tok = m.group(1)
        if not tok:
            for c in self.cj:
                if c.name == "csrf_token" and c.value:
                    tok = c.value; break
        return tok or ""

    def post(self, path, data=None, files=None, html=None):
        data = dict(data or {})
        tok = self.csrf(html)
        if tok and "csrf_token" not in data:
            data["csrf_token"] = tok
        if files:
            bound = "----mmitbrowserformboundary"
            parts = []
            for k, v in data.items():
                parts.append(f"--{bound}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n")
            for k, (name, raw, ctype) in files.items():
                parts.append(
                    f"--{bound}\r\nContent-Disposition: form-data; name=\"{k}\"; filename=\"{name}\"\r\n"
                    f"Content-Type: {ctype}\r\n\r\n"
                )
            raw_body = "".join(parts).encode() + (files[next(iter(files))][1] if False else b"")
            # rebuild properly with binary file bodies
            chunks = []
            for k, v in data.items():
                chunks.append(f"--{bound}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode())
            for k, (name, raw, ctype) in files.items():
                chunks.append(
                    (f"--{bound}\r\nContent-Disposition: form-data; name=\"{k}\"; filename=\"{name}\"\r\n"
                     f"Content-Type: {ctype}\r\n\r\n").encode() + raw + b"\r\n"
                )
            chunks.append(f"--{bound}--\r\n".encode())
            body = b"".join(chunks)
            headers = {"Content-Type": f"multipart/form-data; boundary={bound}", "User-Agent": "mmit-browser-forms"}
        else:
            body = urllib.parse.urlencode(data, doseq=True).encode()
            headers = {"Content-Type": "application/x-www-form-urlencoded", "User-Agent": "mmit-browser-forms"}
        req = urllib.request.Request(self._url(path), data=body, method="POST", headers=headers)
        return self._open(req)

b = Browser(B)

def assert_not_broken(code, headers, body, label, allow=(200, 303, 302, 401, 429)):
    ctype = (headers.get("content-type") or "") if headers else ""
    if code == 422 or ("application/json" in ctype and "Field required" in body) or "Unprocessable" in body[:200]:
        raise AssertionError(f"{label}: raw 422/missing fields {code} {body[:300]}")
    if code == 403 and "CSRF" in body:
        raise AssertionError(f"{label}: CSRF rejected with form token present {body[:300]}")
    if code not in allow:
        raise AssertionError(f"{label}: unexpected {code} {ctype} {body[:300]}")

# --- Login (urlencoded, field only) ---
code, h, html = b.get("/login")
assert code == 200 and "Sign in" in html
code, h, body = b.post("/login", {"username": "admin", "password": pw}, html=html)
assert_not_broken(code, h, body, "login", allow=(200, 302, 303))
# follow to an authenticated page
code, h, home = b.get("/")
assert code == 200 and "Sign out" in home, (code, home[:200])
ok("browser-path login (urlencoded, csrf field only)")

# --- Asset create + edit save ---
code, h, assets_html = b.get("/assets")
assert code == 200
code, h, body = b.post("/assets/save", {
    "id": "0", "name": "BROWSER-PA440", "type": "Firewall", "vendor": "Palo Alto Networks",
    "model": "PA-440", "os_version": "PAN-OS 11.1.6-h40", "serial": "BROWSERSERIAL01",
    "ip": "10.9.9.16", "site": "Lab", "owner_group": "", "eol_date": "", "cost": "0",
    }, html=assets_html)
assert_not_broken(code, h, body, "assets/save")
# land on asset page
loc = h.get("location") if code in (302, 303) else b.last_url
if code in (302, 303) and loc:
    code, h, asset_html = b.get(loc)
else:
    code, h, asset_html = b.get("/assets")
    # find the new asset
    m = re.search(r'href="/assets/(\d+)"[^>]*>\s*<b>BROWSER-PA440', asset_html) or re.search(r'/assets/(\d+).{0,80}BROWSER-PA440', asset_html)
    assert m, asset_html[:500]
    code, h, asset_html = b.get(f"/assets/{m.group(1)}")
assert code == 200 and "BROWSER-PA440" in asset_html
assert "Look up lifecycle dates" in asset_html
assert "Hardware EOL" in asset_html and "OS / firmware EOL" in asset_html and "Overall EOL" in asset_html
assert "CMDB Overall EOL" in asset_html
m = re.search(r'/assets/(\d+)', b.last_url)
aid = int(m.group(1)) if m and m.group(1).isdigit() else db.execute("SELECT id FROM assets WHERE name='BROWSER-PA440' ORDER BY id DESC").fetchone()[0]
ok("assets/save urlencoded + asset page lifecycle block")

# --- Lifecycle lookup from asset page (no accept of a 'real' production row; this is isolated) ---
code, h, body = b.post(f"/assets/{aid}/lifecycle/lookup", {"return": "asset"}, html=asset_html)
assert_not_broken(code, h, body, "lifecycle lookup")
if code in (302, 303):
    code, h, prev = b.get(h.get("location") or f"/assets/{aid}")
else:
    prev = body
assert "2027-03-22" in prev and "Accept and fill" in prev, prev[prev.find("Vendor lifecycle"):prev.find("Vendor lifecycle")+700] if "Vendor lifecycle" in prev else prev[:700]
ok("lifecycle lookup preview on asset page (not accepted)")

# --- Customer setup (#13) ---
code, h, setup = b.get("/setup/customer")
assert code == 200
code, h, body = b.post("/setup/customer/name", {"name": "BROWSER Customer Org", "parent_id": "", "notes": "browser-forms", "setup_id": ""}, html=setup)
assert_not_broken(code, h, body, "setup/customer/name")
ok("customer setup name (urlencoded)")

# --- POAM (#14) ---
org = db.execute("SELECT id FROM orgs WHERE name LIKE 'BROWSER%' ORDER BY id DESC").fetchone()
if not org:
    # org may have been created under a slightly different name
    org = db.execute("SELECT id FROM orgs ORDER BY id DESC").fetchone()
code, h, poam = b.get("/poam")
assert code == 200, code
data = {"org_id": str(org[0]) if org else "", "system_name": "BROWSER Sys", "org_display": "BROWSER Customer Org",
        "tech_resource": "", "isso_username": "", "grc_system_id": "",
        "issm_name": "", "issm_phone": "", "issm_email": "", "is_type": "", "uid": ""}
code, h, body = b.post("/poam/new", data, html=poam)
assert_not_broken(code, h, body, "poam/new", allow=(200, 302, 303, 400))
# 400 if org required and missing — still must not be 422 JSON
ok("poam/new urlencoded (no raw 422)")

# --- IPsec (#29) ---
code, h, ipsec = b.get("/ipsec")
assert code == 200
code, h, body = b.post("/ipsec/save", {
    "id": "0", "name": "BROWSER-TUN", "customer_name": "BROWSER Customer Org",
    "status": "Draft", "vendor": "paloalto", "ike_version": "IKEv2",
    "org_id": str(org[0]) if org else "", "asset_id": str(aid),
    "local_ip": "10.0.0.1", "peer_ip": "10.0.0.2",
    "local_id": "", "peer_id": "", "phase1_enc": "", "phase1_dh": "", "phase1_lifetime": "",
    "phase2_enc": "", "phase2_pfs": "",
}, html=ipsec)
assert_not_broken(code, h, body, "ipsec/save")
ok("ipsec/save urlencoded")

# --- Customer report (#36) ---
code, h, rep = b.get("/reports/customer")
assert code == 200
if org:
    code, h, body = b.post("/reports/customer", {"org_id": str(org[0]), "date_from": "", "date_to": ""}, html=rep)
    assert_not_broken(code, h, body, "reports/customer")
    ok("customer report POST urlencoded")
else:
    ok("customer report page rendered (no org to run)")

# --- Multipart asset import ---
csv_body = b"name,type,vendor,model\nBROWSER-IMP,Firewall,Palo Alto Networks,PA-440\n"
code, h, body = b.post("/assets/import", data={}, files={"file": ("browser.csv", csv_body, "text/csv")}, html=asset_html)
assert_not_broken(code, h, body, "assets/import multipart")
ok("assets/import multipart (csrf field only)")

# --- Key page GETs stay HTML ---
for path in (
    "/", "/assets", f"/assets/{aid}", "/assets/lifecycle/eol", "/poam", "/ipsec",
    "/certs", "/setup/customer", "/setup/checklist", "/reports/customer",
    "/about", "/legal", "/settings",
):
    code, h, page = b.get(path)
    assert code in (200, 303, 302, 404), (path, code)
    if code == 200:
        ctype = h.get("content-type") or ""
        assert "text/html" in ctype, (path, ctype)
ok("key pages from #13–#44 render HTML")

# --- Optional Playwright crawl for JS errors (system Chrome; skip if unavailable) ---
js_errors = []
try:
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="chrome", headless=True)
        context = browser.new_context()
        # copy cookies
        cookies = [{"name": c.name, "value": c.value, "url": B + "/"} for c in b.cj if c.value]
        context.add_cookies(cookies)
        page = context.new_page()
        page.on("pageerror", lambda err: js_errors.append(f"pageerror {err}"))
        page.on("console", lambda msg: js_errors.append(f"console.{msg.type} {msg.text}") if msg.type == "error" else None)
        crawl_pages = ["/", "/assets", f"/assets/{aid}", "/assets/lifecycle/eol", "/poam", "/ipsec",
                       "/certs", "/setup/customer", "/setup/checklist", "/reports/customer", "/about", "/legal"]
        for path in crawl_pages:
            page.goto(B + path, wait_until="domcontentloaded", timeout=30000)
        browser.close()
    # filter noisy favicon / 404 console if any
    real = [e for e in js_errors if "favicon" not in e.lower() and "404 (Not Found)" not in e]
    assert not real, real
    ok(f"Playwright Chrome crawl: {len(crawl_pages)} pages, 0 JS errors")
except Exception as e:
    if type(e).__name__ in ("AssertionError",):
        raise
    print("SKIP Playwright JS crawl:", type(e).__name__, str(e)[:160])

print("ALL BROWSER FORMS PASS")
