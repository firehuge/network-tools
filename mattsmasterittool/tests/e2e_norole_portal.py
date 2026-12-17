"""Accounts with no IT-staff role are portal users (server-side), and /ha/status hides detail from anonymous callers.
- no role at all, or only unknown/retired role names -> the same customer allow-list as a Customer, for every GET and POST route;
- they only see their own tickets (a staff ticket is 404), cannot edit changes, land on a home page that explains why;
- legacy 'Security' role keeps mapping to ISSO (ISSO pages open);
- /ha/status: anonymous -> {"ok": ...} only; global admin session or the HA bearer token -> role/lag/last_error. Usage: BASE."""
import os, re, sys, sqlite3, hashlib, secrets, httpx
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, ".")
from tests.isolation import require_isolated; require_isolated()
from app import nav
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
db = sqlite3.connect(os.environ["E2E_DB"], timeout=10); db.row_factory = sqlite3.Row
H = {"Accept": "text/html"}
def ok(m): print("PASS", m)
def S(n, p):
    c = httpx.Client(base_url=B, follow_redirects=True, timeout=60, headers=H)
    r = c.post("/login", data={"username": n, "password": p}); assert "Sign out" in r.text, (n, r.status_code); return c, r

# --- helper semantics (pure)
assert nav.is_customer_only({"group_list": []}) and nav.has_no_role({"group_list": []}); ok("no role -> portal user, flagged as 'no role'")
assert nav.is_customer_only({"group_list": ["Retired-Team"]}) and not nav.has_no_role({"group_list": ["Retired-Team"]}); ok("unknown role names only -> portal user")
assert nav.is_customer_only({"groups": ""}) and not nav.is_customer_only({"groups": "Security"}); ok("raw DB rows work too; legacy Security is staff (ISSO)")
assert not nav.is_customer_only({"group_list": [], "is_platform_admin": True}) and not nav.is_customer_only({"group_list": ["Customer", "Auditor"]}); ok("global admin / any staff role -> not portal")

adm, _ = S("admin", pw); P = "NoRole-Portal-Pass-77!"
adm.post("/users/save", data={"username": "nr_tmpl", "password": P, "name": "tmpl", "email": "nr_tmpl@e2e.local", "groups": "Customer"})
h = db.execute("SELECT pw_hash FROM users WHERE username='nr_tmpl'").fetchone()[0]
for un, g in (("nr_none", ""), ("nr_unknown", "Retired-Team"), ("nr_sec", "Security")):
    db.execute("DELETE FROM users WHERE username=?", (un,))
    db.execute("INSERT INTO users(username,pw_hash,name,email,groups,source) VALUES(?,?,?,?,?,'local')", (un, h, un, f"{un}@e2e.local", g))
db.commit()

none, r = S("nr_none", P)
assert str(r.url).rstrip("/") == B.rstrip("/") and "has no role yet" in r.text and "Report an issue" in r.text; ok("no-role login lands on home with the 'no role yet' explanation + customer actions")
assert "Devices (" not in r.text and "Device checklists" not in r.text; ok("no-role home shows no internal tiles")
menu = set(re.findall(r'href="(/[^"#?]*)"', r.text))
assert "/assets" not in menu and "/settings" not in menu and "/tickets" in menu; ok("no-role menu is the customer menu")

spec = adm.get("/openapi.json", headers={"Accept": "application/json"}).json()
gets = sorted(p for p, ops in spec["paths"].items() if "get" in ops)
posts = sorted(p for p, ops in spec["paths"].items() if "post" in ops)
SIDE = re.compile(r"logout|download|restore|promote|/poll|/sync|/run\b|keygen|wipe|delete|test-alert|/act\b|/ack|/issue|\.(xlsx|pdf|zip|ckl|cklb|docx)$|/export|/qr\.png|/oauth|/sso/|/scim|/\.well|/agent|/api/|/page/")
PUBLIC = {"/ha/health", "/ha/status", "/setup/first-admin", "/forgot", "/reset/{tok}"}  # self-service password reset pages need no session
def fill(p): return re.sub(r"\{[^}]+\}", "999999", p)
unk, _ = S("nr_unknown", P)
for name, c, gl in (("no role", none, []), ("unknown role", unk, ["Retired-Team"])):
    def chk(p):
        path = fill(p); return p, c.get(path).status_code, nav.customer_may_open({"group_list": gl}, path)
    with ThreadPoolExecutor(8) as ex: res = list(ex.map(chk, [p for p in gets if not SIDE.search(p)]))
    bad = [(p, s) for p, s, allowed in res if not allowed and s not in (401, 403) and p not in PUBLIC]
    assert not bad, (name, bad[:20])
    assert not [p for p, s, _a in res if s >= 500], name
    n403 = sum(1 for _p, s, _a in res if s == 403)
    for p in ("/assets", "/finance", "/monitoring", "/findings", "/vault", "/settings", "/isso", "/netcfg", "/changes/new"):
        assert c.get(p).status_code == 403, (name, p)
    for p in ("/", "/tickets", "/catalog", "/kb", "/contacts"):
        assert c.get(p).status_code == 200, (name, p)
    pbad = []
    for p in posts:
        if SIDE.search(p) and not re.search(r"delete|wipe|restore|promote", p): continue
        path = fill(p)
        if p in PUBLIC or nav.customer_may_open({"group_list": gl}, path): continue
        r = c.post(path, data={})
        if r.status_code not in (401, 403): pbad.append((p, r.status_code, str(r.url)))
    assert not pbad, (name, pbad[:20])
    ok(f"{name}: {n403} staff GET routes + every staff POST route answer 403 (server-side); request pages 200")

# tickets: only their own; staff-only actions refused
adm.post("/tickets/new", data={"title": "nr staff-only ticket", "description": "internal", "priority": "P3"})
tid = db.execute("SELECT id FROM tickets WHERE title='nr staff-only ticket' ORDER BY id DESC").fetchone()[0]
assert none.get(f"/tickets/{tid}").status_code == 404 and "nr staff-only ticket" not in none.get("/tickets").text; ok("no-role user cannot see other people's tickets")
assert none.post(f"/tickets/{tid}/update", data={"status": "Closed", "group_name": "Network"}).status_code in (403, 404); ok("no-role user cannot change ticket status")
cid = db.execute("SELECT id FROM changes ORDER BY id DESC LIMIT 1").fetchone()
if cid:
    s = none.post(f"/changes/{cid[0]}/save", data={"title": "x"}).status_code; assert s in (403, 404), s; ok("no-role user cannot edit a change record")

# legacy Security -> ISSO
sec_c, _ = S("nr_sec", P)
assert sec_c.get("/isso").status_code == 200 and sec_c.get("/findings").status_code == 200; ok("legacy 'Security' role still maps to ISSO (ISSO pages open)")

# --- /ha/status
anon = httpx.get(B + "/ha/status", timeout=20)
assert anon.status_code in (200, 503) and set(anon.json()) == {"ok"}, anon.text; ok(f"anonymous /ha/status -> only ok={anon.json()['ok']} (HTTP {anon.status_code})")
assert set(httpx.get(B + "/ha/status", headers={"Authorization": "Bearer wrong"}, timeout=20).json()) == {"ok"}; ok("wrong HA token -> still minimal")
a2 = httpx.Client(base_url=B, timeout=20); a2.post("/login", data={"username": "admin", "password": pw})
d = a2.get("/ha/status").json(); assert {"ok", "role", "last_sync", "lag_s", "last_error"} <= set(d), d; ok("global admin session -> full HA detail")
assert set(none.get("/ha/status").json()) == {"ok"}; ok("signed-in non-admin -> minimal")
old = db.execute("SELECT v FROM settings WHERE k='ha_token_hash'").fetchone()
tok = secrets.token_urlsafe(24)
db.execute("INSERT INTO settings(k,v) VALUES('ha_token_hash',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (hashlib.sha256(tok.encode()).hexdigest(),)); db.commit()
try:
    d = httpx.get(B + "/ha/status", headers={"Authorization": "Bearer " + tok}, timeout=20).json(); assert "role" in d and "lag_s" in d, d; ok("HA bearer token -> full HA detail")
finally:
    if old: db.execute("UPDATE settings SET v=? WHERE k='ha_token_hash'", (old[0],))
    else: db.execute("DELETE FROM settings WHERE k='ha_token_hash'")
    db.commit()
assert httpx.get(B + "/ha/health", timeout=20).status_code == 200; ok("/ha/health unchanged (200 on primary)")

for un in ("nr_tmpl", "nr_none", "nr_unknown", "nr_sec"): db.execute("DELETE FROM users WHERE username=?", (un,))
db.execute("DELETE FROM tickets WHERE title='nr staff-only ticket'"); db.commit()
print("ALL NOROLE PORTAL PASS")
