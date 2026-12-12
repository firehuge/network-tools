"""Phase 3 tickets + changes: notes (internal / customer-visible), attachments, edit history, ticket<->change M2M, affected items, impact, conflicts, exports."""
import sys, re, os, httpx
B = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
pw = re.search(r"password: (\S+)", open(os.environ.get("MMIT_PWFILE") or "data/initial_admin_password.txt").read()).group(1)
c = httpx.Client(base_url=B, follow_redirects=True, timeout=60); assert "Sign out" in c.post("/login", data={"username": "admin", "password": pw}).text
ok = lambda m: print("PASS", m)
c.post("/users/save", data={"username": "e2ecust", "name": "E2E Customer", "groups": ["Customer"], "password": "CustomerPass-123!"})
aid = int(re.search(r'href="/assets/([1-9]\d*)"', c.get("/assets").text).group(1))
r = c.post("/tickets/quick", data={"asset_id": str(aid), "title": "E2E ticket notes"}); tid = int(re.search(r"/tickets/(\d+)", str(r.url)).group(1))
c.post("/users/save", data={"username": "e2ecust", "name": "E2E Customer", "groups": ["Customer"]})
c.post(f"/tickets/{tid}/notes", data={"note": "INTERNAL-SECRET triage note", "visibility": "internal"})
r = c.post(f"/tickets/{tid}/notes", data={"note": "Customer update: working on it", "visibility": "customer"}, files={"files": ("evidence.txt", b"log line 1\nlog line 2\n", "text/plain")})
assert "with 1 attachment" in r.text and "evidence.txt" in r.text; ok("internal + customer-visible notes, attachment")
att = re.search(rf'href="(/tickets/{tid}/attachments/\d+)"', r.text).group(1); assert c.get(att).content == b"log line 1\nlog line 2\n"; ok("attachment download")
nid = re.findall(rf'/tickets/{tid}/notes/(\d+)/edit', r.text)[0]
r = c.post(f"/tickets/{tid}/notes/{nid}/edit", data={"note": "INTERNAL-SECRET triage note v2", "visibility": "internal"}); assert "edit history (1)" in r.text and "v2" in r.text; ok("note edit keeps history")
# ticket -> new change, link both ways
r = c.post(f"/tickets/{tid}/new-change", data={"change_type": "Normal"}); cid = int(re.search(r"/changes/(\d+)", str(r.url)).group(1)); assert f"#{tid}" in r.text; ok(f"change #{cid} created from ticket, linked")
r2 = c.post("/tickets/quick", data={"asset_id": str(aid), "title": "E2E second ticket"}); tid2 = int(re.search(r"/tickets/(\d+)", str(r2.url)).group(1))
r = c.post(f"/changes/{cid}/link", data={"ticket_id": str(tid2)}); assert f"#{tid2}" in r.text and f"#{tid}" in r.text; ok("change shows 2 linked tickets (many-to-many)")
assert f"/changes/{cid}" in c.get(f"/tickets/{tid2}").text; ok("ticket shows linked change")
# affected items: search, bulk by site/type/subnet, circuits, services
assert "select all" in c.get(f"/changes/{cid}?qs=DEMO").text; ok("CMDB search in change")
r = c.post(f"/changes/{cid}/items", data={"assets": [str(aid)], "type": "Firewall", "subnet": "10.10.0.0/24", "services": ["1"], "with_circuits": "1"}); assert "Added" in r.text, r.text[:500]
n = int(re.search(r"(\d+) affected items total", r.text).group(1)); assert n >= 3; ok(f"bulk add by type + subnet + service → {n} items")
assert "Impact summary" in r.text and "By criticality" in r.text and "Owners to notify" in r.text; ok("impact summary")
r = c.post(f"/changes/{cid}/notify"); assert "Notice raised" in r.text; ok("notify owners")
# conflict: two changes in the same window touching the same asset
for x in (cid,): c.post(f"/changes/{x}/schedule", data={"start": "2030-01-05T22:00", "end": "2030-01-06T02:00"})
r = c.post(f"/tickets/{tid2}/new-change", data={}); cid2 = int(re.search(r"/changes/(\d+)", str(r.url)).group(1))
c.post(f"/changes/{cid2}/items", data={"assets": [str(aid)]}); r = c.post(f"/changes/{cid2}/schedule", data={"start": "2030-01-06T00:00", "end": "2030-01-06T04:00"}, follow_redirects=True)
assert "Calendar conflict" in r.text and f"#{cid}" in r.text; ok("calendar conflict warning on shared asset")
A = c.get(f"/assets/{aid}").text; assert f"/changes/{cid}" in A and "upcoming" in A; ok("asset page lists upcoming changes")
c.post(f"/tickets/{tid2}/unlink/{cid}", data={}); assert f"/tickets/{tid2}" not in c.get(f"/changes/{cid}").text.split("Linked tickets")[1].split("Link ticket")[0]; ok("unlink")
for rep in ("ticket_notes", "change_assets", "ticket_changes"):
    x = c.get(f"/reports/view/{rep}/export?fmt=csv"); assert x.status_code == 200 and len(x.text.splitlines()) > 1, rep
assert "visibility" in c.get("/reports/view/ticket_notes/export?fmt=csv").text; ok("exports: ticket_notes / change_assets / ticket_changes")
# customer view: internal notes + attachments of internal notes hidden
cc = httpx.Client(base_url=B, follow_redirects=True, timeout=60)
c.post("/users/save", data={"username": "e2ecust2", "name": "Cust", "groups": ["Customer"], "password": "CustomerPass-123!"})
# Tenancy v2: the customer is an explicit operator member of customer org "TC Cust A"; a second org B holds a decoy ticket.
import sqlite3; _db = sqlite3.connect(os.environ.get("ITOPS_DB") or os.environ["E2E_DB"], timeout=30)
for _n in ("TC Cust A", "TC Cust B"):
    if not _db.execute("SELECT 1 FROM orgs WHERE name=?", (_n,)).fetchone(): c.post("/orgs/new", data={"name": _n})
OA, OB = (_db.execute("SELECT id FROM orgs WHERE name=?", (_n,)).fetchone()[0] for _n in ("TC Cust A", "TC Cust B"))
c.post(f"/orgs/{OA}/member", data={"username": "e2ecust2", "role": "operator"})
btid = int(re.search(r"/tickets/(\d+)", str(c.post("/tickets/quick", data={"title": "B-tenant secret ticket", "org_id": str(OB)}).url)).group(1))
assert "Sign out" in cc.post("/login", data={"username": "e2ecust2", "password": "CustomerPass-123!"}).text
assert cc.get(f"/tickets/{btid}").status_code == 404 and "B-tenant secret ticket" not in cc.get("/tickets").text; ok("customer cannot see tenant B ticket (404, not listed)")
assert cc.post("/tickets/quick", data={"title": "x", "org_id": str(OB)}).status_code == 403; ok("customer cannot open a ticket in tenant B")
assert cc.post("/tickets/quick", data={"title": "x", "asset_id": "999999"}).status_code == 404; ok("guessed asset id 404")
assert cc.get(f"/tickets/{tid}").status_code == 404; ok("customer cannot open someone else's ticket")
r = cc.post("/tickets/quick", data={"title": "Customer portal request"}); ctid = int(re.search(r"/tickets/(\d+)", str(r.url)).group(1))
assert _db.execute("SELECT org_id FROM tickets WHERE id=?", (ctid,)).fetchone()[0] == OA; ok("customer ticket owned by its single org")
c.post(f"/tickets/{ctid}/notes", data={"note": "STAFF-ONLY detail", "visibility": "internal"}, files={"files": ("internal.txt", b"x", "text/plain")})
c.post(f"/tickets/{ctid}/notes", data={"note": "Hello customer", "visibility": "customer"})
cv = cc.get(f"/tickets/{ctid}").text; assert "Hello customer" in cv and "STAFF-ONLY" not in cv and "internal.txt" not in cv and "Linked changes" not in cv; ok("customer sees only customer-visible notes/attachments")
r = cc.post(f"/tickets/{ctid}/notes", data={"note": "Customer reply", "visibility": "internal"}); assert "Customer-visible note added" in r.text; ok("customer notes forced customer-visible")
assert cc.post(f"/tickets/{ctid}/update", data={"status": "Closed", "group_name": "Network"}).status_code == 403; ok("customer cannot change status")
print("PHASE3 TICKETS/CHANGES OK")
