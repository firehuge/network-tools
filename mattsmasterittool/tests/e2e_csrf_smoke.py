"""POST-level CSRF smoke: real login form + major state-changing forms with csrf_token.

Also checks: JS fetch helper emits X-CSRF-Token; agent / Bearer APIs still work without CSRF.
"""
import os, re, sys, json, httpx
from tests.isolation import require_isolated; require_isolated()

B = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
pw = re.search(r"password: (\S+)", open(os.environ.get("MMIT_PWFILE") or "data/initial_admin_password.txt").read()).group(1)
ok = lambda m: print("PASS", m)
fail = lambda m: (_ for _ in ()).throw(AssertionError(m))

c = httpx.Client(base_url=B, follow_redirects=True, timeout=120)

def csrf():
    return c.cookies.get("csrf_token") or ""

def post(path, data=None, files=None, expect_not_csrf=True):
    data = dict(data or {})
    tok = csrf()
    if "csrf_token" not in data:
        data["csrf_token"] = tok
    r = c.post(path, data=data, files=files, headers={"X-CSRF-Token": tok})
    if expect_not_csrf:
        assert r.status_code != 403 or "CSRF" not in r.text, f"CSRF blocked {path}: {r.status_code} {r.text[:200]}"
    return r

# --- Login through real form (GET mint + POST with token) ---
r = c.get("/login")
assert r.status_code == 200 and csrf(), "login page must mint csrf"
r = post("/login", {"username": "admin", "password": pw})
assert "Sign out" in r.text, r.text[:300]
ok("login via real form + CSRF")

# --- JS fetch helper present on authenticated pages ---
home = c.get("/").text
assert "mmitCsrf" in home and "X-CSRF-Token" in home, "base.html must patch fetch with X-CSRF-Token"
ok("JS fetch CSRF helper in base.html")
# Spot-check pages that use fetch POST
for path, needle in [("/dcim", "mmitCsrf"), ("/grc", "mmitCsrf")]:
    t = c.get(path).text
    # page may 200 or redirect; helper comes from base when rendered
    if "Sign out" in t:
        assert "mmitCsrf" in t or "X-CSRF-Token" in t
ok("fetch-using pages inherit CSRF helper")

# --- Customer setup ---
r = post("/setup/customer/name", {"name": "CSRF Smoke Org", "parent_id": "", "notes": "e2e", "setup_id": ""})
assert r.status_code == 200 and ("CSRF Smoke Org" in r.text or "Customer" in r.text or "setup" in r.url.path)
# extract setup_id if present
m = re.search(r'name="setup_id" value="(\d+)"', r.text)
sid = m.group(1) if m else ""
if sid:
    r = post("/setup/customer/settings", {"setup_id": sid, "starter_groups": "Network", "skip": "1"})
    assert r.status_code == 200
ok("customer setup POSTs with CSRF")

# --- Assignment preview (may have no orgs/rows — must not 403 CSRF) ---
r = c.get("/setup/assign")
assert r.status_code == 200
# If an org exists from setup, try preview with empty selection (expect soft error, not CSRF)
org_m = re.search(r'<option value="(\d+)"', r.text)
if org_m:
    r = post("/setup/assign/preview", {"module": "assets", "org_id": org_m.group(1), "note": "csrf-smoke"})
    assert r.status_code == 200
ok("assignment page CSRF-safe POST")

# --- POA&M new (needs org_id) ---
orgs_page = c.get("/poam").text
om = re.search(r'name="org_id"[^>]*>.*?value="(\d+)"', orgs_page, re.S) or re.search(r'<option value="(\d+)"', orgs_page)
if om:
    r = post("/poam/new", {"org_id": om.group(1), "system_name": "CSRF-SYS", "org_display": "", "tech_resource": "",
                           "isso_username": "", "grc_system_id": "", "issm_name": "", "issm_phone": "",
                           "issm_email": "", "is_type": "", "uid": ""})
    assert "CSRF validation failed" not in r.text
    ok("POA&M create with CSRF")
else:
    # still POST something that hits the route for CSRF (expect 4xx/redirect, not 403 CSRF)
    r = post("/poam/new", {"org_id": "", "system_name": "CSRF-SYS"})
    assert "CSRF validation failed" not in r.text
    ok("POA&M POST CSRF-safe (no org available)")

# --- Ticket note (records save path) ---
T = c.get("/tickets").text
tm = re.search(r'href="/tickets/(\d+)"', T)
if tm:
    tid = tm.group(1)
    r = post(f"/tickets/{tid}/notes", {"note": "csrf-smoke note", "visibility": "internal"})
    assert "CSRF validation failed" not in r.text
    ok(f"ticket #{tid} note with CSRF")
else:
    ok("ticket note skipped (no tickets)")

# --- Change ---
import datetime as _dt
_start = (_dt.datetime.now() + _dt.timedelta(days=1)).strftime("%Y-%m-%dT10:00")
_end = (_dt.datetime.now() + _dt.timedelta(days=1)).strftime("%Y-%m-%dT12:00")
r = post("/changes/new", {"title": "CSRF change", "description": "smoke", "change_type": "Standard", "risk": "Low",
                         "start": _start, "end": _end, "owner_group": "Network", "backout": "none"})
assert "CSRF validation failed" not in r.text
ok("change create with CSRF")

# --- Asset edit ---
A = c.get("/assets").text
aids = [int(x) for x in re.findall(r'href="/assets/(\d+)"', A) if x.isdigit() and int(x) > 0]
if aids:
    aid = str(aids[0])
    ad = c.get(f"/assets/{aid}").text
    nm = re.search(r'name="name"[^>]*value="([^"]*)"', ad)
    name = nm.group(1) if nm else "CSRF-ASSET-KEEP"
    r = post("/assets/save", {"id": aid, "name": name, "type": "Server", "vendor": "", "model": "", "os_version": "",
                              "serial": "", "ip": "10.255.255.1", "site": "", "owner_group": "Server",
                              "eol_date": "", "cost": "0"})
    assert "CSRF validation failed" not in r.text
    ok(f"asset #{aid} save with CSRF")
else:
    ok("asset save skipped (no assets)")
    aid = None


# --- Netcfg destinations (safe no-op-ish) ---
r = c.get("/netcfg")
assert r.status_code == 200
nd = c.get("/netcfg/destinations")
assert nd.status_code == 200, f"destinations status {nd.status_code} (aid:int route fix)"
r = post("/netcfg/destinations", {"label": "csrf-smoke-dest", "bucket": "csrf-smoke-bucket", "endpoint": "",
                                  "region": "us-east-1", "prefix": "", "access_key": "AKIACSRFSMOKE",
                                  "secret_key": "csrfsmokeSecretKeyValue12", "org_id": "", "path_style": "1", "kind": "s3"})
assert "CSRF validation failed" not in r.text
ok("netcfg destinations POST with CSRF")

# --- Lifecycle accept path (lookup → preview → accept if available) ---
if aid:
    r = post(f"/assets/{aid}/lifecycle/lookup", {})
    assert "CSRF validation failed" not in r.text
    # try accept if a preview id appears
    prev = c.get(f"/assets/{aid}/lifecycle").text
    pm = re.search(r'/lifecycle/preview/(\d+)/accept', prev) or re.search(r'preview/(\d+)', prev)
    if pm:
        pid = pm.group(1)
        r = post(f"/assets/{aid}/lifecycle/preview/{pid}/accept", {})
        assert "CSRF validation failed" not in r.text
        ok(f"lifecycle accept preview #{pid} with CSRF")
    else:
        ok("lifecycle lookup with CSRF (no preview to accept)")
else:
    ok("lifecycle skipped (no asset)")

# --- Backup: run + download link (GET) + download-full POST ---
r = post("/settings/backup/run", {})
assert "CSRF validation failed" not in r.text
ok("backup run with CSRF")
bk = c.get("/settings/backup").text
assert "mmitCsrf" in bk or "csrf" in bk.lower()
dm = re.search(r'/settings/backup/download/([A-Za-z0-9._-]+)', bk)
if dm:
    # GET download must work (safe method, no CSRF required)
    d = c.get(f"/settings/backup/download/{dm.group(1)}")
    assert d.status_code in (200, 404), d.status_code
    ok("backup download GET ok")
r = post("/settings/backup/download-full", {"use_saved": "1"})
assert "CSRF validation failed" not in r.text
ok("backup download-full POST with CSRF")

# --- Settings (theme / test-alert style) ---
r = post("/settings/test-alert", {})
assert "CSRF validation failed" not in r.text
ok("settings test-alert with CSRF")

# --- MFA enroll start (opt-in; do not force confirm) ---
r = post("/settings/mfa/start", {})
assert "CSRF validation failed" not in r.text
assert r.status_code == 200
ok("MFA enroll start with CSRF")

# --- CSRF still rejects bad token ---
bad = c.post("/settings/test-alert", data={"csrf_token": "bad"}, headers={"X-CSRF-Token": "bad"})
assert bad.status_code == 403
ok("mismatched CSRF still rejected")

# --- Agent API without CSRF (exempt /api/) ---
# enroll needs a valid enroll token from settings — use X-Agent-Token ingest path smoke if an agent exists
# Minimal: POST /api/agent/enroll with empty body should be 4xx from app logic, NOT 403 CSRF
ar = httpx.Client(base_url=B, timeout=30).post("/api/agent/enroll", json={})
assert ar.status_code != 403 or "CSRF" not in ar.text, ar.text[:200]
ok(f"agent /api/agent/enroll not CSRF-blocked (status {ar.status_code})")

# --- Bearer token path: client credentials if available, else OpenAPI doc GET ---
# Creating an API client requires org; just hit a protected API without token → 401 not 403 CSRF
br = httpx.Client(base_url=B, timeout=30).get("/api/v1/assets")
assert br.status_code in (401, 403), br.status_code
assert "CSRF" not in br.text
# With bogus Bearer — still not CSRF
br2 = httpx.Client(base_url=B, timeout=30).get("/api/v1/assets", headers={"Authorization": "Bearer not-a-real-token"})
assert br2.status_code in (401, 403)
assert "CSRF" not in (br2.text or "")
ok("Bearer /api/v1/* not CSRF-blocked")

# OAuth2 token endpoint: a real machine client (no session, no CSRF cookie) must reach the handler.
# urllib, not httpx: run_all auto-injects CSRF into httpx, which hid this in the lab (403 from a real client).
import urllib.request, urllib.error, urllib.parse
try:
    urllib.request.urlopen(urllib.request.Request(B + "/oauth/token", data=urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": "nope", "client_secret": "nope"}).encode()), timeout=30); code = 200
except urllib.error.HTTPError as e: code, body = e.code, e.read().decode(errors="replace")
assert code == 401 and "invalid_client" in body, (code, body[:200])
ok("/oauth/token reachable by a sessionless machine client (401 invalid_client, not CSRF 403)")

# --- Browser-session /api/* mutations now require CSRF (the blanket /api/ exemption is gone) ---
# urllib with the session cookie copied by hand: run_all's sitecustomize auto-injects CSRF into httpx, which would hide a gap.
def raw_post(path, body=b"{}", headers=None, cookies=True):
    h = {"Content-Type": "application/json", "Accept": "application/json", **(headers or {})}
    if cookies:
        h["Cookie"] = "; ".join(f"{k}={v}" for k, v in c.cookies.items())
    try:
        resp = urllib.request.urlopen(urllib.request.Request(B + path, data=body, headers=h, method="POST"), timeout=30)
        return resp.status, resp.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")
pin = json.dumps({"href": "/assets", "pinned": True}).encode()
for path, body in [("/api/ui/pins", pin), ("/api/activity/seen", b"{}"), ("/api/monitoring/thresholds", b"{}"),
                   ("/api/monitoring/maintenance", b"{}"), ("/api/audit/verify", b"{}"), ("/statuspage/settings", b"{}")]:
    code, body_txt = raw_post(path, body)
    assert code == 403 and "CSRF" in body_txt, (path, code, body_txt[:200])
    code, _ = raw_post(path, body, {"X-CSRF-Token": "forged-" + "x" * 30})
    assert code == 403, (path, "forged", code)
ok("cookie-session POST to /api/ui/pins, /api/activity/seen, /api/monitoring/*, /api/audit/verify, /statuspage/* without (or with forged) CSRF -> 403")
code, body_txt = raw_post("/api/ui/pins", pin, {"X-CSRF-Token": csrf()})
assert code == 200 and '"pins"' in body_txt, (code, body_txt[:200])
code, body_txt = raw_post("/api/audit/verify", b"{}", {"X-CSRF-Token": csrf()})
assert code == 200 and "status" in body_txt, (code, body_txt[:200])
ok("cookie-session POST /api/ui/pins and /api/audit/verify with X-CSRF-Token -> 200")
# Machine callers: no cookies, no CSRF; reach their own token check (401), never CSRF 403
for path, hdr in [("/api/agent/ingest", {"X-Agent-Token": "nope"}), ("/api/backups/report", {"X-Backup-Token": "nope"}),
                  ("/api/fim/report", {"X-FIM-Token": "nope"}), ("/api/oncall/trigger", {"X-Page-Token": "nope"}),
                  ("/api/topology/neighbors", {"X-Topo-Token": "nope"})]:
    code, body_txt = raw_post(path, b"{}", hdr, cookies=False)
    assert code == 401 and "CSRF" not in body_txt, (path, code, body_txt[:200])
ok("machine /api/* callbacks (agent/backup/FIM/on-call/topology tokens) bypass CSRF and hit their own auth (401)")
code, body_txt = raw_post("/api/monitoring/thresholds", b"{}", {"Authorization": "Bearer not-a-real-token"}, cookies=False)
assert code != 403 and "CSRF validation failed" not in body_txt, (code, body_txt[:200])  # no session -> login page (which has a csrf meta tag)
ok(f"Bearer POST without CSRF is not CSRF-blocked (status {code}; no session -> login)")

print("CSRF SESSION SMOKE OK")
