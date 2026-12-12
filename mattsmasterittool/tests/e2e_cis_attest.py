"""CIS attestation workflow (ISSO e-signature, expiry, drift re-review) and the CIS registry on the device checklist.
Synthetic framework rows and configs only (no licensed CIS text). Fixtures CA-* / ca_*; no notifications sent."""
import os, re, sys, sqlite3, json, httpx
from tests.isolation import require_isolated; require_isolated()
B = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080").rstrip("/")
pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
db = sqlite3.connect(os.environ.get("E2E_DB") or os.environ["ITOPS_DB"], timeout=30); db.row_factory = sqlite3.Row
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app import content
from app.p4 import cisattest
def ok(m): print("PASS", m)
HTML = {"Accept": "text/html,application/xhtml+xml"}
P2 = "Ca-Attest-Pass-9!"
def C(un, p):
    c = httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Origin": B, **HTML}); c.post("/login", data={"username": un, "password": p}); return c
KEY = "cis:pan-os:1-2-0"
def clean():
    a = db.execute("SELECT id FROM assets WHERE name='CA-PA-FW'").fetchone()
    if a:
        for t in ("cis_attest", "checklist", "stv_rule_art", "stv_artifacts", "asset_frameworks"): db.execute(f"DELETE FROM {t} WHERE asset_id=?", (a[0],))
        db.execute("DELETE FROM assets WHERE id=?", (a[0],))
    db.execute("DELETE FROM org_members WHERE username LIKE 'ca_%'"); db.execute("DELETE FROM users WHERE username LIKE 'ca_%'")
    db.execute("DELETE FROM orgs WHERE name='CA Org'"); db.commit()
clean()
had = db.execute("SELECT id FROM frameworks WHERE key=?", (KEY,)).fetchone()
fid = had[0] if had else content.save_framework(KEY, "CA synthetic PAN-OS benchmark", "1.2.0", "cis", [
    dict(ctrl_id="2.5", rule_id="CIS 2.5", title="CA human item", severity="Level 1", check_text="human", automated="Manual"),
    dict(ctrl_id="1.2.5", rule_id="CIS 1.2.5", title="CA semi item", severity="Level 2", check_text="semi", automated="Manual"),
    dict(ctrl_id="6.2", rule_id="CIS 6.2", title="CA config item", severity="Level 1", check_text="config", automated="Manual")], "e2e")[0]
aid = db.execute("INSERT INTO assets(name,type,vendor,ip) VALUES('CA-PA-FW','Firewall','Palo Alto Networks','192.0.2.10')").lastrowid; db.commit()
content.assign(fid, [aid])
pk = {r["ctrl_id"]: r["id"] for r in db.execute("SELECT id, ctrl_id FROM fw_controls WHERE framework_id=?", (fid,))}
adm = C("admin", pw)
for un, g in (("ca_net", "Network"), ("ca_isso", "ISSO"), ("ca_isso2", "ISSO")):
    adm.post("/users/save", data={"username": un, "password": P2, "name": un, "email": f"{un}@e2e.local", "groups": g})
adm.post("/orgs/new", data={"name": "CA Org"}); oid = db.execute("SELECT id FROM orgs WHERE name='CA Org'").fetchone()[0]
db.execute("UPDATE assets SET org_id=? WHERE id=?", (oid, aid)); db.commit()
for un, role in (("ca_net", "operator"), ("ca_isso", "isso"), ("ca_isso2", "isso")): adm.post(f"/orgs/{oid}/member", data={"username": un, "role": role})
net, isso, isso2 = C("ca_net", P2), C("ca_isso", P2), C("ca_isso2", P2)

# 1) queue badges on the checklist
r = adm.get(f"/devices/{aid}/checklist?fwk=cis")
assert r.status_code == 200 and "needs attestation: 2" in r.text, r.text[:400]; ok("checklist shows 2 items needing ISSO attestation (human + semi); config item excluded")
assert "needs attestation" in adm.get(f"/devices/{aid}/checklist?fwk=cis&aq=needs").text; ok("needs-attestation filter")
# 2) config item cannot be attested
r = net.post(f"/devices/{aid}/checklist/{pk['6.2']}/attest/propose", data={"status": "NotAFinding", "note": "x"})
assert r.status_code == 303 and "no attestation needed" in r.headers["location"].replace("+", " ").replace("%20", " "), (r.status_code, r.text[:300]); ok("config-mode item refuses attestation")
# 3) proposal with evidence
net.post(f"/devices/{aid}/checklist/{pk['2.5']}", data={"status": "Not_Reviewed", "artifact": "AD export: svc-userid member of Event Log Readers only", "akind": "evidence"})
r = net.post(f"/devices/{aid}/checklist/{pk['2.5']}/attest/propose", data={"status": "NotAFinding", "note": "Checked AD groups for the User-ID account; export attached"})
assert r.status_code == 303; att = db.execute("SELECT * FROM cis_attest WHERE asset_id=? AND control_pk=?", (aid, pk["2.5"])).fetchone()
assert att and att["state"] == "proposed" and att["evidence_sha"]; ok("Network user proposed an attestation with evidence hash")
assert db.execute("SELECT COALESCE((SELECT status FROM checklist WHERE asset_id=? AND control_pk=?),'Not_Reviewed')", (aid, pk["2.5"])).fetchone()[0] == "Not_Reviewed"; ok("proposal alone does not change the status")
# 4) only ISSO decides; password and SoD enforced
r = net.post(f"/devices/{aid}/checklist/attest/{att['id']}/decide", data={"decision": "approve", "password": P2}); assert r.status_code == 403; ok("non-ISSO cannot sign")
r = isso.post(f"/devices/{aid}/checklist/attest/{att['id']}/decide", data={"decision": "approve", "password": "wrong"})
assert "password" in r.headers.get("location", "").lower() and db.execute("SELECT state FROM cis_attest WHERE id=?", (att["id"],)).fetchone()[0] == "proposed", (r.status_code, r.headers.get("location"), db.execute("SELECT state FROM cis_attest WHERE id=?", (att["id"],)).fetchone()[0], db.execute("SELECT v FROM settings WHERE k='approvals_enforce'").fetchone()); ok("wrong password: not signed")
isso2.post(f"/devices/{aid}/checklist/{pk['1.2.5']}/attest/propose", data={"status": "Open", "note": "self"})
own = db.execute("SELECT id FROM cis_attest WHERE asset_id=? AND control_pk=? AND state='proposed'", (aid, pk["1.2.5"])).fetchone()[0]
r = isso2.post(f"/devices/{aid}/checklist/attest/{own}/decide", data={"decision": "approve", "password": P2})
assert "separation" in r.headers["location"].lower().replace("+", " ").replace("%20", " "); ok("separation of duties: proposer cannot sign")
# 5) evidence changed after proposal -> must re-submit
net.post(f"/devices/{aid}/checklist/{pk['2.5']}", data={"status": "Not_Reviewed", "artifact": "late addition", "akind": "evidence"})
r = isso.post(f"/devices/{aid}/checklist/attest/{att['id']}/decide", data={"decision": "approve", "password": P2})
assert "evidence changed" in r.headers["location"].lower().replace("+", " ").replace("%20", " "); ok("evidence changed after proposal blocks signing")
net.post(f"/devices/{aid}/checklist/{pk['2.5']}/attest/propose", data={"status": "NotAFinding", "note": "Re-submitted with the late addition"})
att = db.execute("SELECT * FROM cis_attest WHERE asset_id=? AND control_pk=? AND state='proposed'", (aid, pk["2.5"])).fetchone()
r = isso.post(f"/devices/{aid}/checklist/attest/{att['id']}/decide", data={"decision": "approve", "note": "reviewed", "password": P2})
assert r.status_code == 303 and "signed" in r.headers["location"].lower(), r.headers.get("location")
s = db.execute("SELECT * FROM cis_attest WHERE id=?", (att["id"],)).fetchone(); ck = db.execute("SELECT status, source FROM checklist WHERE asset_id=? AND control_pk=?", (aid, pk["2.5"])).fetchone()
assert s["state"] == "signed" and s["expires"] and s["esign_id"] and ck["status"] == "NotAFinding" and ck["source"] == "attested"
es = db.execute("SELECT kind, signer, decision FROM esign WHERE id=?", (s["esign_id"],)).fetchone(); assert tuple(es) == ("cisattest", "ca_isso", "approve")
ok("ISSO signed: status set, e-signature recorded, expiry set")
assert "attested" in adm.get(f"/devices/{aid}/checklist?fwk=cis").text; ok("checklist shows attested badge")
_q = adm.get("/checklists/attestations?state=signed"); assert "CA-PA-FW" in _q.text, (_q.status_code, _q.text[-600:]); ok("attestation queue page lists it")
# 6) expiry returns the item to Not Reviewed with an alert
db.execute("UPDATE cis_attest SET expires='2000-01-01 00:00:00' WHERE id=?", (s["id"],)); db.commit()
assert cisattest.expire_due() >= 1
assert db.execute("SELECT state FROM cis_attest WHERE id=?", (s["id"],)).fetchone()[0] == "expired"
assert db.execute("SELECT status FROM checklist WHERE asset_id=? AND control_pk=?", (aid, pk["2.5"])).fetchone()[0] == "Not_Reviewed"; ok("expired attestation -> Not Reviewed")
# 7) drift: device facts behind a semi item change after signing -> re-review
db.execute("INSERT OR REPLACE INTO stv_rule_art VALUES(?,?,?,?,?,?,?,?)", (aid, pk["1.2.5"], "CIS-REG", "EVIDENCE", json.dumps(["certificate web: issuer CA1"]), "[semi] x", "e2e", "2026-01-01")); db.commit()
net.post(f"/devices/{aid}/checklist/{pk['1.2.5']}/attest/propose", data={"status": "NotAFinding", "note": "Cert chains to the corporate CA"})
a2 = db.execute("SELECT * FROM cis_attest WHERE asset_id=? AND control_pk=? AND state='proposed'", (aid, pk["1.2.5"])).fetchone()
assert a2["facts_sha"]; isso.post(f"/devices/{aid}/checklist/attest/{a2['id']}/decide", data={"decision": "approve", "password": P2})
assert cisattest.recheck(aid) == 0; ok("unchanged facts: attestation stays signed")
db.execute("UPDATE stv_rule_art SET lines=? WHERE asset_id=? AND control_pk=? AND rule_id='CIS-REG'", (json.dumps(["certificate web: issuer SELF"]), aid, pk["1.2.5"])); db.commit()
assert cisattest.recheck(aid, source="e2e drift") == 1
assert db.execute("SELECT state FROM cis_attest WHERE id=?", (a2["id"],)).fetchone()[0] == "rereview"
assert db.execute("SELECT status FROM checklist WHERE asset_id=? AND control_pk=?", (aid, pk["1.2.5"])).fetchone()[0] == "Not_Reviewed"; ok("changed device facts -> re-review, status back to Not Reviewed")
# 8) reject path
net.post(f"/devices/{aid}/checklist/{pk['1.2.5']}/attest/propose", data={"status": "NotAFinding", "note": "again"})
a3 = db.execute("SELECT id FROM cis_attest WHERE asset_id=? AND control_pk=? AND state='proposed'", (aid, pk["1.2.5"])).fetchone()[0]
isso.post(f"/devices/{aid}/checklist/attest/{a3}/decide", data={"decision": "reject", "note": "chain not shown", "password": P2})
assert db.execute("SELECT state FROM cis_attest WHERE id=?", (a3,)).fetchone()[0] == "rejected"; ok("ISSO can reject")
clean()
if not had: db.execute("DELETE FROM fw_controls WHERE framework_id=?", (fid,)); db.execute("DELETE FROM frameworks WHERE id=?", (fid,)); db.commit()
print("ALL CIS ATTEST PASS")
