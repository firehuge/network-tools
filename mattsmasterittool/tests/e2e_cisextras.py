"""CIS extras (plan steps 5-7): POA&M from a failed/manual check (no duplicates, tenant + role checks), SHA-256 on evidence
(saved at upload, re-checked on download and on the evidence page; tampered file refused), manual-check view per device and
across Palo Alto / FortiGate devices. Synthetic framework rows only. Fixtures CX-* / cx_*."""
import os, re, sys, sqlite3, hashlib, httpx
from tests.isolation import require_isolated; require_isolated()
B = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080").rstrip("/")
pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
db = sqlite3.connect(os.environ.get("E2E_DB") or os.environ["ITOPS_DB"], timeout=30); db.row_factory = sqlite3.Row
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app import content
def ok(m): print("PASS", m)
HTML = {"Accept": "text/html,application/xhtml+xml"}
P2 = "Cx-Extras-Pass-9!"
def C(un, p):
    c = httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Origin": B, **HTML}); c.post("/login", data={"username": un, "password": p}); return c
KEY = "cis:pan-os:1-2-0"
def clean():
    for a in db.execute("SELECT id FROM assets WHERE name LIKE 'CX-%'").fetchall():
        for t in ("cis_attest", "checklist", "stv_rule_art", "stv_artifacts", "asset_frameworks", "poam_items"): db.execute(f"DELETE FROM {t} WHERE asset_id=?", (a[0],))
        db.execute("DELETE FROM assets WHERE id=?", (a[0],))
    db.execute("DELETE FROM poam_milestone_hist WHERE item_id NOT IN (SELECT id FROM poam_items)")
    db.execute("DELETE FROM poam_plans WHERE system_name LIKE 'CX %'")
    db.execute("DELETE FROM org_members WHERE username LIKE 'cx_%'"); db.execute("DELETE FROM users WHERE username LIKE 'cx_%'")
    db.execute("DELETE FROM orgs WHERE name LIKE 'CX %'"); db.commit()
clean()
had = db.execute("SELECT id FROM frameworks WHERE key=?", (KEY,)).fetchone()
fid = had[0] if had else content.save_framework(KEY, "CA synthetic PAN-OS benchmark", "1.2.0", "cis", [
    dict(ctrl_id="2.5", rule_id="CIS 2.5", title="CA human item", severity="Level 1", check_text="human", automated="Manual"),
    dict(ctrl_id="1.2.5", rule_id="CIS 1.2.5", title="CA semi item", severity="Level 2", check_text="semi", automated="Manual"),
    dict(ctrl_id="6.2", rule_id="CIS 6.2", title="CA config item", severity="Level 1", check_text="config", automated="Manual")], "e2e")[0]
adm = C("admin", pw)
for n in ("A", "B"): adm.post("/orgs/new", data={"name": f"CX {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"CX {n}",)).fetchone()[0] for n in ("A", "B")}
aid = db.execute("INSERT INTO assets(name,type,vendor,ip,org_id) VALUES('CX-PA-FW','Firewall','Palo Alto Networks','192.0.2.20',?)", (O["A"],)).lastrowid
bid = db.execute("INSERT INTO assets(name,type,vendor,ip,org_id) VALUES('CX-PA-B','Firewall','Palo Alto Networks','192.0.2.21',?)", (O["B"],)).lastrowid
db.commit(); content.assign(fid, [aid, bid])
pk = {r["ctrl_id"]: r["id"] for r in db.execute("SELECT id, ctrl_id FROM fw_controls WHERE framework_id=?", (fid,))}
for un, org, role, g in (("cx_net", "A", "operator", "Network"), ("cx_ro", "A", "readonly", "Network"), ("cx_bnet", "B", "operator", "Network")):
    adm.post("/users/save", data={"username": un, "password": P2, "name": un, "email": f"{un}@e2e.local", "groups": g})
    adm.post(f"/orgs/{O[org]}/member", data={"username": un, "role": role})
net, ro, bnet = C("cx_net", P2), C("cx_ro", P2), C("cx_bnet", P2)
# --- step 6: evidence hashes
net.post(f"/devices/{aid}/checklist/{pk['2.5']}", data={"status": "Not_Reviewed", "artifact": "AD export: svc-userid in Event Log Readers", "akind": "evidence"},
         files={"file": ("users.csv", b"user,group\nsvc-userid,Event Log Readers\n", "text/csv")})
rows = db.execute("SELECT id, kind, path, text, sha256, size FROM stv_artifacts WHERE asset_id=? AND control_pk=? ORDER BY id", (aid, pk["2.5"])).fetchall()
assert len(rows) == 2 and all(r["sha256"] for r in rows), [dict(r) for r in rows]
f = [r for r in rows if r["kind"] == "file"][0]; t = [r for r in rows if r["kind"] != "file"][0]
assert f["sha256"] == hashlib.sha256(b"user,group\nsvc-userid,Event Log Readers\n").hexdigest() and f["size"] == len(b"user,group\nsvc-userid,Event Log Readers\n")
assert t["sha256"] == hashlib.sha256(t["text"].encode()).hexdigest(); ok("file and pasted evidence get SHA-256 + size when saved")
r = net.get(f"/devices/{aid}/checklist/artifact/{f['id']}"); assert r.status_code == 200 and r.headers.get("x-evidence-sha256") == f["sha256"]; ok("download sends the saved hash")
assert "SHA-256" in net.get(f"/devices/{aid}/checklist?pk={pk['2.5']}&fwk=cis").text; ok("checklist shows the hash next to each artifact")
j = net.get(f"/devices/{aid}/checklist/evidence?fmt=json").json(); assert j["ok"] and j["checked"] >= 2; ok("evidence check: all match")
open(f["path"], "ab").write(b"tampered\n")
j = net.get(f"/devices/{aid}/checklist/evidence?fmt=json").json(); assert not j["ok"] and any(i["state"] == "changed" for i in j["items"]); ok("changed file is caught by the evidence check")
assert net.get(f"/devices/{aid}/checklist/artifact/{f['id']}").status_code == 409; ok("changed file is refused on download (409)")
assert "Changed" in net.get(f"/devices/{aid}/checklist/evidence").text; ok("evidence page shows Changed")
os.remove(f["path"]); assert any(i["state"] == "missing" for i in net.get(f"/devices/{aid}/checklist/evidence?fmt=json").json()["items"]); ok("deleted file shows Missing")
assert bnet.get(f"/devices/{aid}/checklist/evidence?fmt=json").status_code in (403, 404); ok("evidence page is tenant scoped")
# --- step 5: POA&M button
assert "Add to POA&amp;M" in net.get(f"/devices/{aid}/checklist?pk={pk['2.5']}&fwk=cis").text; ok("manual check not done shows the POA&M button")
r = net.post(f"/devices/{aid}/checklist/{pk['2.5']}/poam", data={"scheduled": "2027-01-31"}); assert r.status_code == 303 and "/poam/" in r.headers["location"], (r.status_code, r.text[:300])
it = db.execute("SELECT * FROM poam_items WHERE asset_id=? AND control_pk=?", (aid, pk["2.5"])).fetchall(); assert len(it) == 1
it = it[0]; assert it["org_id"] == O["A"] and "2.5" in it["weakness"] and "manual" in it["weakness"] and it["scheduled_completion"] == "2027-01-31" and it["identified_by"] == "MMIT device checklist"
ok("POA&M item created for the device's customer (plan made if none), linked to device and control")
r = net.post(f"/devices/{aid}/checklist/{pk['2.5']}/poam"); assert "Already" in r.headers["location"].replace("+", " ").replace("%20", " ")
assert db.execute("SELECT COUNT(*) FROM poam_items WHERE asset_id=? AND control_pk=?", (aid, pk["2.5"])).fetchone()[0] == 1; ok("second click opens the same item (no duplicate)")
content.set_status(aid, pk["6.2"], "NotAFinding", "e2e", "e2e")
r = net.post(f"/devices/{aid}/checklist/{pk['6.2']}/poam"); assert "Only failed" in r.headers["location"].replace("+", " ").replace("%20", " "); ok("passed check cannot go on the POA&M")
content.set_status(aid, pk["6.2"], "Open", "e2e", "e2e")
r = net.post(f"/devices/{aid}/checklist/{pk['6.2']}/poam"); assert r.status_code == 303
assert "failed" in db.execute("SELECT weakness FROM poam_items WHERE asset_id=? AND control_pk=?", (aid, pk["6.2"])).fetchone()[0]; ok("failed check goes on the POA&M as failed")
assert ro.post(f"/devices/{aid}/checklist/{pk['1.2.5']}/poam").status_code == 403; ok("read-only tenant role cannot add POA&M items")
assert bnet.post(f"/devices/{aid}/checklist/{pk['1.2.5']}/poam").status_code in (403, 404); ok("other tenant cannot add POA&M items")
# --- step 7: manual view
t = net.get(f"/devices/{aid}/checklist/manual").text
assert "2.5" in t and "1.2.5" in t and "CA config item" not in t and "POAM-" in t; ok("manual view lists only checks that need a person, with the POA&M link")
t = net.get("/checklists/manual").text; assert "CX-PA-FW" in t and "CX-PA-B" not in t; ok("all-devices manual view is tenant scoped")
assert "CX-PA-B" in adm.get("/checklists/manual").text; ok("admin sees all Palo Alto / FortiGate devices")
assert bnet.get(f"/devices/{aid}/checklist/manual").status_code in (403, 404); ok("other tenant cannot open the manual view")
clean(); print("CIS EXTRAS ALL OK")
