"""Approvals + e-sign e2e: SoD on CAB changes (requester and repeat signers refused), password re-auth (missing/wrong refused, lockout
after 5), Ed25519-signed hash-chained records, tamper detection, risk-acceptance and DR signing, inbox page. Usage: tests/e2e_approvals.py BASE."""
import os, re, sys, base64, sqlite3, httpx
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
def S(n, p):
    s = httpx.Client(base_url=B, follow_redirects=True, timeout=60); assert "Sign out" in s.post("/login", data={"username": n, "password": p}).text, n; return s
c = S("admin", pw); db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
P = "Approv-e2e-Pass-1"
for n, g in [("ap_req", "Network"), ("ap_net", "Network"), ("ap_isso1", "ISSO"), ("ap_isso2", "ISSO")]:
    db.execute("DELETE FROM users WHERE username=?", (n,)); db.commit()
    c.post("/users/save", data={"username": n, "password": P, "name": n.upper(), "email": f"{n}@e2e.local", "groups": g})
db.execute("DELETE FROM esign_fail"); db.commit()
c.post("/approvals/policy", data={"enforce": "on"})
# Tenancy v2: requester + approvers are explicit members of org "AP Cust A"; ap_bnet is a Network approver in org B only.
for _n in ("AP Cust A", "AP Cust B"):
    if not db.execute("SELECT 1 FROM orgs WHERE name=?", (_n,)).fetchone(): c.post("/orgs/new", data={"name": _n})
OA, OB = (db.execute("SELECT id FROM orgs WHERE name=?", (_n,)).fetchone()[0] for _n in ("AP Cust A", "AP Cust B"))
db.execute("DELETE FROM users WHERE username='ap_bnet'"); db.execute("DELETE FROM org_members WHERE username LIKE 'ap_%'"); db.commit()
c.post("/users/save", data={"username": "ap_bnet", "password": P, "name": "AP_BNET", "email": "ap_bnet@e2e.local", "groups": "Network"})
for _u, _o, _r in (("ap_req", OA, "operator"), ("ap_net", OA, "operator"), ("ap_isso1", OA, "isso"), ("ap_isso2", OA, "isso"), ("ap_bnet", OB, "tenant_admin")):
    c.post(f"/orgs/{_o}/member", data={"username": _u, "role": _r})
req, net, i1, i2 = S("ap_req", P), S("ap_net", P), S("ap_isso1", P), S("ap_isso2", P)
r = req.post("/changes/new", data={"title": "E2E esign change", "change_type": "Normal", "risk": "High", "start": "2030-01-01T01:00", "end": "2030-01-01T02:00", "owner_group": "Network",
                                  "impl_plan": "apply", "backout": "revert", "test_plan": "verify"})  # High risk -> owning team, ISSO, CAB
cid = int(re.search(r"/changes/(\d+)", str(r.url)).group(1))
assert db.execute("SELECT org_id FROM changes WHERE id=?", (cid,)).fetchone()[0] == OA; ok("tenant change owned by requester's org")
bn = S("ap_bnet", P); assert bn.post(f"/changes/{cid}/decide", data={"decision": "Approved", "password": P}).status_code == 404; ok("org-B Network approver cannot sign org-A change (404)")
assert bn.post("/changes/bulk", data={"ids": str(cid), "action": "state", "status": "Cancelled"}).status_code == 404; ok("org-B bulk state change on A's change denied")
D = lambda s, **k: s.post(f"/changes/{cid}/decide", data=dict({"decision": "Approved", "comment": "ok"}, **k)).text
step = lambda: db.execute("SELECT COUNT(*) FROM change_approvals WHERE change_id=? AND decision='Approved'", (cid,)).fetchone()[0]
assert "approve your own" in D(req, password=P) and step() == 0; ok("SoD: requester can't approve own change")
assert "password required" in D(net) and step() == 0; ok("no password = no signature")
assert "password required" in D(net, password="wrong") and step() == 0; ok("wrong password refused")
D(net, password=P); assert step() == 1; ok("step 1 e-signed with password")
db.execute("UPDATE change_approvals SET group_name='Network' WHERE change_id=? AND step=2", (cid,)); db.commit()
assert "already signed" in D(net, password=P) and step() == 1; ok("SoD: same person can't sign two steps")
db.execute("UPDATE change_approvals SET group_name='ISSO' WHERE change_id=? AND step=2", (cid,)); db.commit()
D(i1, password=P); D(c, password=pw); assert db.execute("SELECT status FROM changes WHERE id=?", (cid,)).fetchone()[0] == "Approved"; ok("3-step CAB approval complete")
rec = db.execute("SELECT * FROM esign WHERE kind='change' AND ref=? ORDER BY id", (str(cid),)).fetchall()
assert len(rec) == 3 and rec[1]["prev_hash"] == rec[0]["hash"] and rec[0]["signer_name"] == "AP_NET" and rec[0]["ts"].endswith("Z"); ok("records chained, named, UTC-timestamped")
from cryptography.hazmat.primitives.serialization import load_pem_public_key
pub = load_pem_public_key(c.get("/approvals/pubkey.pem").content); pub.verify(base64.b64decode(rec[2]["sig"]), rec[2]["hash"].encode()); ok("Ed25519 signature verifies with published public key")
assert c.get("/approvals/verify").json()["ok"]; ok("chain verifies")
db.execute("UPDATE esign SET comment='tampered' WHERE id=?", (rec[1]["id"],)); db.commit()
v = c.get("/approvals/verify").json(); assert not v["ok"] and v["problems"][0]["id"] == rec[1]["id"]; ok("tampering detected at the altered record")
db.execute("UPDATE esign SET comment='ok' WHERE id=?", (rec[1]["id"],)); db.commit(); assert c.get("/approvals/verify").json()["ok"]
# risk acceptance via ISSO
db.execute("DELETE FROM assets WHERE name='ap-e2e-a-srv'"); aid = db.execute("INSERT INTO assets(name,type,status,org_id) VALUES('ap-e2e-a-srv','Server','Active',?)", (OA,)).lastrowid; db.commit()
fid = db.execute("INSERT INTO findings(asset_id,source,ref,title,severity,status,kind,first_seen,disposition,disp_just,milestone,disp_by,isso_status) VALUES(?,'nessus','e2e','E2E risk item','High','Open','vuln','2026-10-01','Risk Acceptance','compensating control','2027-01-01','ap_isso1','Pending')", (aid,)).lastrowid; db.commit()
assert "approve your own" in i1.post(f"/isso/decide/{fid}", data={"decision": "Verified", "password": P}).text; ok("SoD: risk acceptance requester can't accept own risk")
assert bn.post(f"/isso/decide/{fid}", data={"decision": "Verified", "password": P}).status_code in (403, 404) and db.execute("SELECT status FROM findings WHERE id=?", (fid,)).fetchone()[0] == "Open"; ok("org-B user cannot accept org-A risk")
i2.post(f"/isso/decide/{fid}", data={"decision": "Verified", "password": P, "comment": "AO accepts"})
assert db.execute("SELECT status FROM findings WHERE id=?", (fid,)).fetchone()[0] == "Accepted Risk" and db.execute("SELECT 1 FROM esign WHERE kind='risk' AND ref=?", (str(fid),)).fetchone(); ok("risk acceptance e-signed")
# inbox + lockout
cid2 = int(re.search(r"/changes/(\d+)", str(req.post("/changes/new", data={"title": "E2E inbox change", "change_type": "Normal", "start": "2030-02-01T01:00", "end": "2030-02-01T02:00", "owner_group": "Network", "impl_plan": "apply", "backout": "revert"}).url)).group(1))
t = net.get("/approvals").text; assert "E2E inbox change" in t and "verified" in t; ok("inbox lists pending item; ledger shows verified")
assert "someone else must sign" in req.get("/approvals").text; ok("requester sees own item as not signable")
for _ in range(5): net.post(f"/changes/{cid2}/decide", data={"decision": "Approved", "password": "bad"})
assert "locked" in net.post(f"/changes/{cid2}/decide", data={"decision": "Approved", "password": P}).text; ok("lockout after 5 wrong passwords")
assert S("ap_req", P).get("/approvals/ledger.json").status_code == 403; ok("ledger export restricted to ISSO/Auditor")
c.post(f"/changes/{cid2}/status", data={"status": "Cancelled"}); db.execute("DELETE FROM esign_fail"); db.commit()
c.post("/approvals/policy", data={"enforce": "off"})
print("ALL APPROVALS PASS")
