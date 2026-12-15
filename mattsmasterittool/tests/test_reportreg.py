"""B-12: report registry and catalogue: categories, alphabetical order, RBAC-filtered catalogue, search, secret-name guard, type inference.
Script style (own temp DB), offline."""
import os, sys, tempfile, re
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app import reportreg as R, exports, listquery as lq
from app.db import ex, hashpw, q, now
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"
def login(cl, un):
    t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})

# registry rules
assert R.CATEGORIES == tuple(sorted(R.CATEGORIES)); ok("categories are alphabetical")
for bad in (dict(key="Bad Key", title="x", fn=lambda c: []), dict(key="x1", title="x", category="Nope", fn=lambda c: []), dict(key="x2", title="x"), dict(key="x3", title="x", fn=lambda c: [], base_sql="SELECT 1")):
    try: R._check(R.ReportDef(**bad)); raise SystemExit("accepted " + str(bad))
    except ValueError: pass
ok("bad key, category, or source is refused at registration")
cols = R.infer_cols(["id", "name", "password", "api_key", "secret_token", "Monthly cost", "when"], [{"id": 1, "name": "a", "Monthly cost": 12.5, "when": "2026-01-02"}])
keys = [c.key for _, c in cols]; assert "password" not in keys and "api_key" not in keys and "secret_token" not in keys and "id" in keys; ok("secret-looking columns never become report columns")
t = {c.label: c.type for _, c in cols}; assert t["id"] == "int" and t["Monthly cost"] in ("num", "money") and t["when"] == "date" and t["name"] == "text"; ok("column types inferred from the data")
assert all(re.match(r"^[A-Za-z_]\w*$", k) for k in keys); ok("column keys are safe identifiers even when a legacy name has spaces")

R.sync_legacy(); n = len(R.REGISTRY); R.sync_legacy(); assert len(R.REGISTRY) == n and n >= 25; ok("legacy reports wrapped once (idempotent), %d registered" % n)
assert all(d.category in R.CATEGORIES for d in R.REGISTRY.values()); ok("every report has a valid category")

with TestClient(app) as plat, TestClient(app) as net, TestClient(app) as mgr:
    for un, g, pa in (("padm", "Admin", 1), ("netuser", "Network", 0), ("mgr", "Managers", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, pa))
    login(plat, "padm"); login(net, "netuser"); login(mgr, "mgr")
    def titles(cl, qs=""):
        h = cl.get("/reports" + qs).text; return re.findall(r'<td><b>(?:<a [^>]*>)?([^<]+)', h), h
    ta, ha = titles(plat); assert len(ta) >= 25 and "Audit log" in " ".join(ta); ok("global admin sees the full catalogue including the audit log")
    tn, hn = titles(net); assert "Audit log (who did what)" not in tn and len(tn) <= len(ta); ok("a non-admin's catalogue omits the audit log")
    for cl in (net, mgr):
        h = cl.get("/reports").text
        for key in set(re.findall(r'/export/([a-z0-9_]+)\?fmt=csv', h)):
            assert cl.get(f"/export/{key}?fmt=csv").status_code in (200, 429), key
    ok("every report listed is one the user can actually export (no dead links)")
    assert "/export/audit?fmt=csv" not in hn
    ok("a report the user cannot open is not in the HTML at all")
    cats = re.findall(r"<h2 style=\"margin:1.2em 0 .4em\">([^<]+)</h2>", ha); assert cats == sorted(cats); ok("catalogue groups are alphabetical")
    for sec in ha.split("<h2")[2:]:
        names = re.findall(r'<td><b>(?:<a [^>]*>)?([^<]+)', sec); assert names == sorted(names, key=str.lower), names
    ok("reports inside each category are alphabetical")
    t1, _ = titles(plat, "?rq=ticket"); assert t1 and len(t1) < len(ta); ok("search narrows the catalogue")
    t2, h2 = titles(plat, "?rq=zzzznothing"); assert t2 == [] and "No reports match" in h2; ok("an empty search says so")
    t3, h3 = titles(plat, "?cat=Nope"); assert len(t3) == len(ta); ok("unknown category is ignored, not an error")
    t4, h4 = titles(plat, "?rq=%3Cscript%3E"); assert t4 == [] and "<script>" not in h4.split("<footer")[0].split("Search reports")[1][:400]; ok("search text is escaped")
    t5, _ = titles(plat, "?cat=Security"); assert 0 < len(t5) < len(ta); ok("category filter works")
print("ALL PASS")
