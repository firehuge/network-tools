"""M-26-14 log retention: defaults 183/365, banner when shorter, archive whole old days to gzip + SHA-256 manifest, delete rows only
after the file verifies, prune expired archives, tenant-scoped archive search, admin-only download/settings, validation. Usage: BASE."""
import os, re, sys, gzip, json, hashlib, sqlite3, datetime as dt, httpx
sys.path.insert(0, ".")
from tests.isolation import require_isolated; require_isolated()
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
DBP = os.environ["E2E_DB"]; db = sqlite3.connect(DBP, timeout=10); db.row_factory = sqlite3.Row
ARCH = os.path.join(os.path.dirname(os.path.abspath(DBP)), "log-archive")
def ok(m): print("PASS", m)
def C(u, p):
    c = httpx.Client(base_url=B, follow_redirects=False, timeout=120, headers={"Origin": B}); c.post("/login", data={"username": u, "password": p}); return c
def clean():
    db.execute("DELETE FROM logs WHERE app='lrtest'"); db.execute("DELETE FROM org_members WHERE username LIKE 'lr_%'"); db.execute("DELETE FROM users WHERE username LIKE 'lr_%'")
    db.execute("DELETE FROM assets WHERE name LIKE 'LR-%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'LR %'")
    db.execute("DELETE FROM settings WHERE k IN ('syslog_retention_days','log_archive_days')"); db.commit()
clean()
adm = C("admin", pw)
t = adm.get("/logs/retention").text
assert "183 days" in t and "365 days" in t and "M-26-14" in t and "M-21-31" in t; ok("defaults are M-26-14: 183 searchable / 365 archive")
assert "Review log retention" not in adm.get("/logs").text; ok("no warning on /logs at defaults")
for n in ("A", "B"): adm.post("/orgs/new", data={"name": f"LR {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"LR {n}",)).fetchone()[0] for n in ("A", "B")}
aA = db.execute("INSERT INTO assets(name,type,status,org_id) VALUES('LR-A','Firewall','up',?)", (O["A"],)).lastrowid
aB = db.execute("INSERT INTO assets(name,type,status,org_id) VALUES('LR-B','Firewall','up',?)", (O["B"],)).lastrowid
T = lambda d: (dt.datetime.now() - dt.timedelta(days=d)).replace(microsecond=0).isoformat(sep=" ")
D = lambda d: (dt.date.today() - dt.timedelta(days=d)).isoformat()
rows = [(T(200), aA, "lr-old-a login failed for bob"), (T(200), aB, "lr-old-b config saved"), (T(400), aA, "lr-ancient"), (T(10), aA, "lr-recent")]
for rx, aid, m in rows: db.execute("INSERT INTO logs(ts,rx,host,src_ip,asset_id,facility,severity,app,msg) VALUES(?,?,?,?,?,1,4,'lrtest',?)", (rx, rx, "fw", "10.0.0.1", aid, m))
db.commit()
r = adm.post("/logs/retention/run"); assert r.status_code == 303, r.status_code
left = [x[0] for x in db.execute("SELECT msg FROM logs WHERE app='lrtest'")]
assert left == ["lr-recent"], left; ok("rows older than 183 days left search; recent row kept")
f200 = os.path.join(ARCH, D(200)[:4], f"logs-{D(200)}.jsonl.gz"); assert os.path.isfile(f200)
lines = [json.loads(x) for x in gzip.open(f200, "rt")]; assert sorted(l["msg"] for l in lines) == ["lr-old-a login failed for bob", "lr-old-b config saved"]; ok("old day archived to gzip JSON lines")
man = [json.loads(x) for x in open(os.path.join(ARCH, "manifest.jsonl"))]
m200 = [m for m in man if m.get("day") == D(200) and m["action"] == "archived"][0]
assert m200["sha256"] == hashlib.sha256(open(f200, "rb").read()).hexdigest() and m200["rows"] == 2; ok("manifest has the file's SHA-256 and line count")
assert not os.path.exists(os.path.join(ARCH, D(400)[:4], f"logs-{D(400)}.jsonl.gz")) and any(m["action"].startswith("deleted") and m["day"] == D(400) for m in man); ok("archive older than 365 days deleted and logged")
name = os.path.basename(f200)
t = adm.get("/logs/retention").text; assert name in t and m200["sha256"][:16] in t; ok("retention page lists archives with fingerprint")
assert adm.get(f"/logs/archive/{name}").status_code == 200; ok("global admin downloads an archive")
j = adm.get(f"/logs/archive/{name}/search", params={"q": "login failed"}).json(); assert len(j) == 1 and "bob" in j[0]["msg"]; ok("search inside an archived day")
assert adm.get("/logs/archive/..%2F..%2Fitops.db").status_code == 404 and adm.get("/logs/archive/x.gz").status_code == 404; ok("archive names are validated (no path traversal)")
P = "Lr-Tenant-Pass-21!"
for un, org, g in (("lr_aisso", "A", "ISSO"), ("lr_bisso", "B", "ISSO")):
    adm.post("/users/save", data={"username": un, "password": P, "name": un, "email": f"{un}@e2e.local", "groups": g}); adm.post(f"/orgs/{O[org]}/member", data={"username": un, "role": "isso"})
A, Bc = C("lr_aisso", P), C("lr_bisso", P)
ja = A.get(f"/logs/archive/{name}/search").json(); jb = Bc.get(f"/logs/archive/{name}/search").json()
assert [x["msg"] for x in ja] == ["lr-old-a login failed for bob"] and [x["msg"] for x in jb] == ["lr-old-b config saved"]; ok("tenant archive search only returns own devices' lines")
assert A.get(f"/logs/archive/{name}").status_code == 403 and A.post("/logs/retention", data={"searchable_days": "30", "archive_days": "0"}).status_code == 403; ok("tenant staff cannot download whole files or change retention")
assert adm.post("/logs/retention", data={"searchable_days": "90", "archive_days": "60"}).status_code == 400; ok("archive must be longer than searchable")
assert adm.post("/logs/retention", data={"searchable_days": "0", "archive_days": "0"}).status_code == 400
r = adm.post("/logs/retention", data={"searchable_days": "30", "archive_days": "0"}); assert r.status_code == 303 and "shorter than M-26-14" in r.headers["location"].replace("%20", " ").replace("+", " ")
assert "Review log retention" in adm.get("/logs").text; ok("shorter settings warn on /logs and /logs/retention")
assert adm.post("/logs/retention/m2614").status_code == 303 and db.execute("SELECT v FROM settings WHERE k='log_archive_days'").fetchone()[0] == "365"; ok("one click back to M-26-14")
r = adm.post("/logs/settings", data={"syslog_fwd_host": ""}); assert db.execute("SELECT v FROM settings WHERE k='syslog_retention_days'").fetchone()[0] == "183"; ok("saving forwarding no longer resets retention")
assert db.execute("SELECT COUNT(*) FROM audit WHERE action LIKE 'log retention%'").fetchone()[0] >= 3; ok("retention changes audited")
clean(); print("LOG RETENTION ALL OK")
