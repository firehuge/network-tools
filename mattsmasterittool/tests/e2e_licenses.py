"""License compliance e2e. Part 1 (global admin, legacy/global rows): SCCM-style import, device / core (with minimums) /
named-user metrics, active vs expired entitlements, exposure + shelfware, prohibited software, de-duplicated alerts, ELP CSV / JSON.
Part 2 (tenancy): platform admin + tenants A/B/C, readonly, multi-tenant ISSO; import/replace/hosts/products/entitlements/
assignments/check/ELP/API/unmanaged isolation, cross-tenant refs denied. Refuses to run if any alert sink is configured.
Usage: BASE."""
import os, re, sys, sqlite3, datetime as dt, httpx
sys.path.insert(0, "."); from app.db import hashpw
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
SAM = ("sam_products", "sam_entitlements", "sam_inventory", "sam_hosts", "sam_users", "sam_alerted", "sam_assign", "sam_org_hosts")
# Isolated harness: clear sinks left by earlier suites (e2e_test sets webhook_url)
if os.environ.get("MMIT_E2E"):
    for k in ("webhook_url","splunk_hec_url","smtp_host","alert_emails"):
        db.execute("INSERT INTO settings(k,v) VALUES(?, '') ON CONFLICT(k) DO UPDATE SET v=''", (k,))
    db.commit()
sinks = {r[0] for r in db.execute("SELECT k FROM settings WHERE k IN ('webhook_url','splunk_hec_url','smtp_host','alert_emails') AND COALESCE(v,'')!=''")}
assert not sinks, f"refusing: alert sinks configured {sorted(sinks)} (no external sends during validation)"
for t in SAM: db.execute(f"DELETE FROM {t}")
db.execute("DELETE FROM alerts WHERE kind='LICENSE'"); db.execute("DELETE FROM users WHERE username IN ('lic_fin','lic_net')")
# 0.39: with "License entitlements" on the milestone reminder schedule, expiring entitlements go into the daily digest instead of a
# LICENSE alert. This suite checks the per-check LICENSE alerts, so it runs with that schedule off and restores it at the end.
_ms_lic = db.execute("SELECT enabled FROM ms_schedules WHERE kind='license'").fetchone()[0]; db.execute("UPDATE ms_schedules SET enabled=0 WHERE kind='license'")
db.execute("INSERT INTO users(username,pw_hash,groups,source) VALUES('lic_fin',?,'Finance','local')", (hashpw("Fin-pass-1234!"),))
db.execute("INSERT INTO users(username,pw_hash,groups,source) VALUES('lic_net',?,'Network','local')", (hashpw("Net-pass-1234!"),)); db.commit()
def C(u, p): c = httpx.Client(base_url=B, follow_redirects=False, timeout=60); c.post("/login", data={"username": u, "password": p}); return c
def msg(r): return httpx.URL(r.headers.get("location", "")).params.get("msg", "")
f = C("admin", pw); assert C("lic_net", "Net-pass-1234!").get("/licenses").status_code == 403; ok("Network role gets 403; global admin can open")
inv = "Netbios_Name0,DisplayName0,Version0,User,NumberOfCores,NumberOfProcessors\n" + "\n".join([
    "WS1,Microsoft Visio Professional 2021,16.0.1,alice,4,1", "WS2,Microsoft Visio Professional 2021,16.0.1,bob,4,1", "WS3,Microsoft Visio Standard 2016,16.0.4,carol,4,1",
    "DB1,Microsoft SQL Server 2022 (64-bit),16.0.1000,,6,2", "DB2,Microsoft SQL Server 2022 (64-bit),16.0.1000,,24,2",
    "WS1,qBittorrent,4.6,alice,4,1", "WS2,Notepad++,8.6,bob,4,1", "WS3,Microsoft 365 Apps for enterprise,16.0,carol,4,1"])
r = f.post("/licenses/import", data={"kind": "inventory"}, files={"file": ("sccm.csv", inv)}); assert "Imported 8" in msg(r), msg(r); ok("SCCM-style inventory CSV imported (header aliases)")
assert "Bad regex" in msg(f.post("/licenses/products", data={"name": "x", "match_re": "(", "metric": "device"})); ok("bad regex rejected")
def prod(**k): f.post("/licenses/products", data=k); return db.execute("SELECT id FROM sam_products WHERE name=?", (k["name"],)).fetchone()[0]
visio = prod(name="Visio Pro", publisher="Microsoft", match_re="^Microsoft Visio Professional", metric="device")
sql = prod(name="SQL Server 2022", publisher="Microsoft", match_re="^Microsoft SQL Server 2022", metric="core", core_min_proc="8", core_min_server="16")
m365 = prod(name="Microsoft 365", publisher="Microsoft", match_re="^Microsoft 365 Apps", metric="user")
tor = prod(name="BitTorrent clients", match_re="torrent", metric="device", prohibited="on")
np = prod(name="Notepad++", match_re="^Notepad\\+\\+", metric="device")
d = lambda n: (dt.date.today() + dt.timedelta(days=n)).isoformat()
f.post("/licenses/entitlements", data={"product_id": visio, "qty": "1", "unit_cost": "590", "po": "PO-1", "start": d(-300), "end_date": d(30)})
f.post("/licenses/entitlements", data={"product_id": visio, "qty": "5", "unit_cost": "590", "po": "PO-OLD", "end_date": d(-1)})
f.post("/licenses/entitlements", data={"product_id": sql, "qty": "40", "unit_cost": "3945", "po": "PO-2"})
f.post("/licenses/entitlements", data={"product_id": m365, "qty": "5", "unit_cost": "396", "po": "PO-3"})
f.post("/licenses/users", data={"product_id": m365, "usernames": "carol, dave, erin"})
assert "Dates must be" in msg(f.post("/licenses/entitlements", data={"product_id": np, "qty": "1", "end_date": "next year"})); ok("entitlement date validation")
P = {p["name"]: p for p in f.get("/api/licenses/position").json()}
v = P["Visio Pro"]; assert v["consumed"] == 2 and v["entitled"] == 1 and v["status"] == "Under-licensed" and v["exposure"] == 590; ok("device metric: Visio 2 installs vs 1 active (expired PO ignored) -> Under-licensed, $590 exposure")
assert "WS3" not in v["devices"]; ok("regex matches Professional only, not Standard")
s = P["SQL Server 2022"]; assert s["consumed"] == 16 + 24 and s["entitled"] == 40 and s["status"] == "Compliant"; ok("core metric: 6-core/2-proc server rounds up to 16, 24-core counts 24 -> 40 = Compliant")
m = P["Microsoft 365"]; assert m["consumed"] == 3 and m["status"] == "Over-licensed" and m["shelfware"] == 792; ok("named-user metric: 3 users vs 5 seats -> Over-licensed, $792 shelfware")
t = P["BitTorrent clients"]; assert t["status"] == "Prohibited software installed" and t["devices"] == ["WS1"]; ok("prohibited software flagged on WS1")
assert P["Notepad++"]["status"] == "Under-licensed" and P["Notepad++"]["exposure"] == 0; ok("free/unpriced product still shows shortfall")
r = f.post("/licenses/check"); n1 = int(re.search(r"(\d+) new alerts", msg(r)).group(1)); assert n1 >= 4, msg(r)
al = [a["message"] for a in db.execute("SELECT message FROM alerts WHERE kind='LICENSE'")]
assert any("Visio" in a and "shortfall" in a for a in al) and any("Prohibited software" in a for a in al) and any("expires" in a for a in al); ok(f"check raised {n1} alerts (shortfall, prohibited, expiring)")
assert "0 new alerts" in msg(f.post("/licenses/check")); ok("re-check does not re-alert")
csvt = f.get("/licenses/elp.csv").text; assert "Visio Pro" in csvt and "Under-licensed" in csvt; ok("ELP CSV export")
page = f.get("/licenses").text; assert "Microsoft Visio Standard 2016" in page and "Exposure" in page; ok("unmanaged software list shows unmatched installs")
# ---------------- Part 2: tenancy ----------------
P2 = "Lic-Tenant-Pass-9!"
db.execute("DELETE FROM org_members WHERE username LIKE 'lt_%'"); db.execute("DELETE FROM users WHERE username LIKE 'lt_%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'LicT %'"); db.commit()
for n in ("A", "B", "C"): f.post("/orgs/new", data={"name": f"LicT {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"LicT {n}",)).fetchone()[0] for n in ("A", "B", "C")}
for un, grp, mem in (("lt_a", "Finance", [("A", "tenant_admin")]), ("lt_aro", "Auditor", [("A", "readonly")]), ("lt_b", "Finance", [("B", "operator")]),
                     ("lt_c", "Finance", [("C", "tenant_admin")]), ("lt_isso", "ISSO", [("A", "isso"), ("B", "isso")]), ("lt_net", "Network", [("A", "operator")])):
    f.post("/users/save", data={"username": un, "password": P2, "name": un, "email": f"{un}@e2e.local", "groups": grp})
    for o, role in mem: f.post(f"/orgs/{O[o]}/member", data={"username": un, "role": role})
A, ARO, Bc, Cc, IS = (C(x, P2) for x in ("lt_a", "lt_aro", "lt_b", "lt_c", "lt_isso"))
assert C("lt_net", P2).get("/licenses").status_code == 403 and A.get("/licenses").status_code == 200 and ARO.get("/licenses").status_code == 200; ok("unlocked for tenants with license roles; Network member still 403")
assert C("lic_fin", "Fin-pass-1234!").get("/api/licenses/position").json() == []; ok("no-membership Finance user sees an empty position (fail-closed)")
def pos(c, org=0): r = c.get("/api/licenses/position", params={"org": org} if org else None); return r.status_code, ({p["name"]: p for p in r.json()} if r.status_code == 200 else {})
# shared catalog products (platform) + tenant-owned product
shared = prod(name="LT Shared Visio", match_re="^LT Visio", metric="device"); shcore = prod(name="LT Shared SQL", match_re="^LT SQL", metric="core", notes="platform-internal")
r = A.post("/licenses/products", data={"name": "LT A-secret", "match_re": "^LT Secret", "metric": "device"}); assert r.status_code == 400; ok("tenant create without org_id rejected (no shared-catalog writes)")
A.post("/licenses/products", data={"name": "LT A-secret", "match_re": "^LT Secret", "metric": "device", "org_id": O["A"]}); asec = db.execute("SELECT id, org_id FROM sam_products WHERE name='LT A-secret'").fetchone()
assert asec["org_id"] == O["A"]; ok("tenant product stamped to its org")
assert A.post("/licenses/products", data={"name": "x", "match_re": "x", "org_id": O["B"]}).status_code == 403; ok("A cannot create product in B")
assert A.post("/licenses/products", data={"pid": shared, "name": "pwn", "match_re": "x"}).status_code == 404 and A.post(f"/licenses/products/{shared}/delete").status_code == 404; ok("tenant cannot edit/delete shared catalog product")
assert Bc.post(f"/licenses/products/{asec['id']}/delete").status_code == 404 and Bc.post("/licenses/products", data={"pid": asec["id"], "name": "pwn", "match_re": "x"}).status_code == 404; ok("B cannot edit/delete A's product (404)")
# inventory imports (same hostname 'lt-srv' in A and B)
invA = "host,software,version,user\nlt-srv,LT SQL 2022,1,\nlt-ws1,LT Visio Pro,1,alice\nlt-ws1,LT Secret Tool,1,alice\nlt-ws1,LT OnlyInA,1,alice\n"
invB = "host,software,version,user\nlt-srv,LT SQL 2022,1,\nlt-wb,LT Secret Tool,1,\nlt-wb,LT OnlyInB,1,\n"
assert A.post("/licenses/import", data={"kind": "inventory"}, files={"file": ("a.csv", invA)}).status_code == 400; ok("tenant import without org_id rejected")
assert A.post("/licenses/import", data={"kind": "inventory", "org_id": O["B"]}, files={"file": ("a.csv", invA)}).status_code == 403; ok("A cannot import into B")
assert "Imported 4" in msg(A.post("/licenses/import", data={"kind": "inventory", "org_id": O["A"]}, files={"file": ("a.csv", invA)})); ok("A imports into A")
assert "Imported 3" in msg(Bc.post("/licenses/import", data={"kind": "inventory", "org_id": O["B"]}, files={"file": ("b.csv", invB)})); ok("B imports into B")
assert ARO.post("/licenses/import", data={"kind": "inventory", "org_id": O["A"]}, files={"file": ("a.csv", invA)}).status_code == 403; ok("readonly cannot import")
assert "Imported 1" in msg(A.post("/licenses/import", data={"kind": "hosts", "org_id": O["A"]}, files={"file": ("h.csv", "host,procs,cores\nlt-srv,1,8\n")}))
Bc.post("/licenses/import", data={"kind": "hosts", "org_id": O["B"]}, files={"file": ("h.csv", "host,procs,cores\nlt-srv,2,32\n")})
assert A.post("/licenses/import", data={"kind": "hosts"}, files={"file": ("h.csv", "host,cores\nlt-srv,99\n")}).status_code == 400; ok("tenant host-cores import org-scoped; global sam_hosts platform-only")
# entitlements / references
assert Bc.post("/licenses/entitlements", data={"product_id": asec["id"], "qty": "9", "org_id": O["B"]}).status_code == 404; ok("B cannot reference A's product in an entitlement (404)")
assert A.post("/licenses/entitlements", data={"product_id": shared, "qty": "3", "org_id": O["B"]}).status_code == 403; ok("A cannot write B entitlement")
assert A.post("/licenses/entitlements", data={"product_id": shared, "qty": "3", "contract_id": "1", "org_id": O["A"]}).status_code == 403; ok("tenant cannot link Finance contracts (finance still locked)")
A.post("/licenses/entitlements", data={"product_id": shared, "qty": "3", "unit_cost": "10", "po": "PO-A", "org_id": O["A"]})
Bc.post("/licenses/entitlements", data={"product_id": shared, "qty": "7", "po": "PO-B", "org_id": O["B"]})
assert ARO.post("/licenses/entitlements", data={"product_id": shared, "qty": "1", "org_id": O["A"]}).status_code == 403; ok("readonly cannot add entitlement")
eB = db.execute("SELECT id FROM sam_entitlements WHERE po='PO-B'").fetchone()[0]; eleg = db.execute("SELECT id FROM sam_entitlements WHERE org_id IS NULL LIMIT 1").fetchone()[0]
assert A.post(f"/licenses/entitlements/{eB}/delete").status_code == 404 and A.post(f"/licenses/entitlements/{eleg}/delete").status_code == 404; ok("A cannot delete B's or legacy global entitlement (404)")
assert Bc.post("/licenses/users", data={"product_id": asec["id"], "usernames": "x", "org_id": O["B"]}).status_code == 404; ok("B cannot assign users on A's product")
# positions
_, pa = pos(A); _, pb = pos(Bc); _, pc = pos(Cc)
assert "LT A-secret" in pa and "LT A-secret" not in pb and "LT A-secret" not in pc; ok("tenant product visible only to owner")
assert pa["LT Shared Visio"]["entitled"] == 3 and pb["LT Shared Visio"]["entitled"] == 7 and pa["LT Shared Visio"]["devices"] == ["lt-ws1"]; ok("shared product: entitlements/devices isolated per tenant")
assert pa["LT Shared SQL"]["consumed"] == 8 and pb["LT Shared SQL"]["consumed"] == 32 and pa["LT Shared SQL"]["notes"] == ""; ok("same hostname in A/B: own core counts only; shared notes hidden from tenants")
assert pa["LT A-secret"]["devices"] == ["lt-ws1"]; ok("A's product rule never counts B's identical software")
assert pc["LT Shared Visio"]["consumed"] == 0 and not any(p["consumed"] for p in pc.values()); ok("C sees no A/B consumption")
assert "Visio Pro" not in str(pa) or all("WS" not in d for p in pa.values() for d in p["devices"]); ok("tenants never see legacy/global inventory")
st, _ = pos(A, O["B"]); assert st == 403; ok("tenant org filter outside scope -> 403")
_, pi = pos(IS); assert pi["LT Shared SQL"]["consumed"] == 40 and pi["LT Shared Visio"]["entitled"] == 10 and "LT A-secret" in pi; ok("multi-tenant ISSO sees A∪B (hosts keyed per org)")
assert pos(IS, O["C"])[0] == 403 and pos(IS, O["B"])[1]["LT Shared Visio"]["entitled"] == 7; ok("ISSO filter to one of its tenants works; C denied")
_, pg = pos(f); _, pgA = pos(f, O["A"])
assert pg["LT Shared SQL"]["consumed"] == 40 and "Visio Pro" in pg and pgA["LT Shared Visio"]["entitled"] == 3 and "Visio Pro" in pgA and pgA["Visio Pro"]["consumed"] == 0; ok("global admin: all-tenant + legacy view, and per-tenant filter")
# downloads / page / unmanaged
ca = A.get("/licenses/elp.csv").text; cb = Bc.get("/licenses/elp.csv").text
assert "LT A-secret" in ca and "LT A-secret" not in cb and "WS1" not in ca and "WS1" not in cb and "lt-wb" not in ca; ok("ELP CSV download scoped per tenant (shared catalog names only, no foreign hosts)")
ha = A.get("/licenses").text; hb = Bc.get("/licenses").text
assert "LT OnlyInA" in ha and "LT OnlyInB" not in ha and "LT OnlyInB" in hb and "LT OnlyInA" not in hb and "Microsoft Visio Standard" not in ha; ok("page + unmanaged list scoped (no cross-tenant/legacy software names)")
assert "platform-internal" not in ha and "PO-B" not in ha; ok("page hides shared notes and other tenants' POs")
# check: tenant-triggered alerts only for own orgs; readonly denied
assert ARO.post("/licenses/check").status_code == 403; ok("readonly cannot run check")
db.execute("DELETE FROM alerts WHERE kind='LICENSE' AND message LIKE '[LicT %'"); db.commit()
m = msg(Bc.post("/licenses/check")); nb = int(re.search(r"(\d+) new alerts", m).group(1))
al = [a[0] for a in db.execute("SELECT message FROM alerts WHERE kind='LICENSE' AND message LIKE '[LicT %'")]
assert nb >= 1 and al and all(a.startswith("[LicT B] ") for a in al); ok(f"B check raised {nb} alert(s), all labelled B")
assert "0 new alerts" in msg(Bc.post("/licenses/check")); ok("tenant re-check dedupes")
# replace only affects own org
assert "Imported 1" in msg(A.post("/licenses/import", data={"kind": "inventory", "org_id": O["A"], "replace": "on"}, files={"file": ("r.csv", "host,software\nlt-ws2,LT Visio Pro\n")}))
nA = db.execute("SELECT COUNT(*) FROM sam_inventory WHERE source='import' AND org_id=?", (O["A"],)).fetchone()[0]; nB = db.execute("SELECT COUNT(*) FROM sam_inventory WHERE source='import' AND org_id=?", (O["B"],)).fetchone()[0]
nL = db.execute("SELECT COUNT(*) FROM sam_inventory WHERE source='import' AND org_id IS NULL").fetchone()[0]
assert nA == 1 and nB == 3 and nL == 8; ok("A replace removes only A's import rows (B and legacy untouched)")
assert db.execute("SELECT COUNT(*) FROM sam_inventory WHERE source='import' AND org_id IS NULL").fetchone()[0] == 8 and db.execute("SELECT COUNT(*) FROM sam_entitlements WHERE org_id IS NULL").fetchone()[0] == 4; ok("legacy NULL rows never auto-assigned")
for t_ in SAM: db.execute(f"DELETE FROM {t_}")
db.execute("DELETE FROM alerts WHERE kind='LICENSE'"); db.execute("DELETE FROM org_members WHERE username LIKE 'lt_%'"); db.execute("DELETE FROM users WHERE username LIKE 'lt_%'")
db.execute("DELETE FROM orgs WHERE name LIKE 'LicT %'"); db.execute("DELETE FROM users WHERE username IN ('lic_fin','lic_net')"); db.commit()
db.execute("UPDATE ms_schedules SET enabled=? WHERE kind='license'", (_ms_lic,)); db.commit()
print("ALL LICENSES PASS")
