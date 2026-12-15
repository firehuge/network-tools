"""Tamper-evident audit log (hash chain + signed checkpoints + append-only triggers) and time-boxed, read-only, tenant-scoped
Auditor accounts. Usage: BASE."""
import os, re, sys, time, base64, sqlite3, datetime as dt, httpx
sys.path.insert(0, ".")
from tests.isolation import require_isolated; require_isolated()
from cryptography.hazmat.primitives.serialization import load_pem_public_key
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
db = sqlite3.connect(os.environ["E2E_DB"], timeout=20); db.row_factory = sqlite3.Row
def ok(m): print("PASS", m)
def C(u, p, follow=False):
    c = httpx.Client(base_url=B, follow_redirects=follow, timeout=120, headers={"Origin": B}); r = c.post("/login", data={"username": u, "password": p}); return c, r
def clean():
    db.execute("DELETE FROM org_members WHERE username LIKE 'al_%'"); db.execute("DELETE FROM users WHERE username LIKE 'al_%'")
    db.execute("DELETE FROM assets WHERE name LIKE 'AL-%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'AL %'"); db.commit()
clean()
adm, _ = C("admin", pw)
for _ in range(4): adm.get("/audit/verify?fmt=json")   # each check is itself audited: makes sure there are rows to chain
v = adm.get("/audit/verify?fmt=json").json()
assert v["ok"] and v["rows_checked"] > 0 and v["pending"] == 0, v; ok(f"chain verifies ({v['rows_checked']} rows sealed)")
for sql in ("UPDATE audit SET action='tampered' WHERE id=(SELECT MIN(id) FROM audit)", "DELETE FROM audit WHERE id=(SELECT MIN(id) FROM audit)",
            "UPDATE audit SET hash='00' WHERE id=(SELECT MIN(id) FROM audit)", "DELETE FROM audit_anchors"):
    try: db.execute(sql); db.commit(); raise SystemExit(f"FAIL trigger let through: {sql}")
    except sqlite3.DatabaseError as e: db.rollback(); assert "append-only" in str(e) or "sealed" in str(e), e
ok("database refuses edits, deletes and re-sealing of audit rows and checkpoints")
# An attacker with file access drops the trigger and edits a row: verification finds it
rid, orig = db.execute("SELECT id, action FROM audit WHERE hash IS NOT NULL ORDER BY id LIMIT 1 OFFSET 2").fetchone()
trg = db.execute("SELECT sql FROM sqlite_master WHERE name='trg_audit_no_edit'").fetchone()[0]
db.execute("DROP TRIGGER trg_audit_no_edit"); db.execute("UPDATE audit SET action=? WHERE id=?", (orig + " (edited)", rid)); db.commit()
v = adm.get("/audit/verify?fmt=json").json(); assert not v["ok"] and v["first_bad_row"] == rid, v; ok("edited row detected: first bad row reported")
assert "was changed" in adm.get("/audit/verify").text; ok("verify page says the log was changed")
db.execute("UPDATE audit SET action=? WHERE id=?", (orig, rid)); db.execute(trg); db.commit()
assert adm.get("/audit/verify?fmt=json").json()["ok"]; ok("restoring the row makes the chain verify again")
h = adm.get("/audit/head").json()
pub = load_pem_public_key(h["public_key_pem"].encode()); pub.verify(base64.b64decode(h["sig"]), f"MMIT-AUDIT-HEAD|{h['last_id']}|{h['head_hash']}|{h['ts']}".encode())
ok("signed head verifies with the published Ed25519 key")
t = adm.get("/audit").text; assert "Log intact" in t and "Fingerprint" in t; ok("audit log page shows status and fingerprints")
assert adm.get("/audit.csv").text.startswith("id,ts,who,event_type,outcome,src_ip,target,action,prev_hash,hash"); ok("CSV export includes the hash chain")
# Auditor accounts
for n in ("A", "B"): adm.post("/orgs/new", data={"name": f"AL {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"AL {n}",)).fetchone()[0] for n in ("A", "B")}
db.execute("INSERT INTO assets(name,type,status,org_id) VALUES('AL-A-FW','Firewall','up',?)", (O["A"],)); db.execute("INSERT INTO assets(name,type,status,org_id) VALUES('AL-B-FW','Firewall','up',?)", (O["B"],)); db.commit()
P = "Al-Admin-Pass-88!"
for un, org, role, g in (("al_tadm", "A", "tenant_admin", "Network"), ("al_bnet", "B", "operator", "Network")):
    adm.post("/users/save", data={"username": un, "password": P, "name": un, "email": f"{un}@e2e.local", "groups": g}); adm.post(f"/orgs/{O[org]}/member", data={"username": un, "role": role})
TA, _ = C("al_tadm", P); BN, _ = C("al_bnet", P)
assert TA.get("/auditors").status_code == 200 and BN.get("/auditors").status_code == 403; ok("customer admin can manage auditors; plain staff cannot")
exp = (dt.date.today() + dt.timedelta(days=14)).isoformat(); AP = "Auditor-Pass-Long-1!"
assert TA.post("/auditors/new", data={"username": "al_aud", "name": "Ann Auditor", "password": AP, "expires": exp, "org_ids": [str(O["B"])]}).status_code == 403; ok("customer admin cannot grant another customer")
assert TA.post("/auditors/new", data={"username": "al_aud", "name": "Ann", "password": AP, "expires": (dt.date.today() + dt.timedelta(days=400)).isoformat(), "org_ids": [str(O["A"])]}).status_code == 400; ok("expiry capped at 180 days")
assert TA.post("/auditors/new", data={"username": "al_aud", "name": "Ann", "password": "short", "expires": exp, "org_ids": [str(O["A"])]}).status_code == 400; ok("password length enforced")
assert TA.post("/auditors/new", data={"username": "al_aud", "name": "Ann Auditor", "password": AP, "expires": exp, "org_ids": [str(O["A"])]}).status_code == 303
r = db.execute("SELECT groups, auditor, expires_at FROM users WHERE username='al_aud'").fetchone(); assert r["groups"] == "Auditor" and r["auditor"] == 1 and r["expires_at"].startswith(exp)
assert db.execute("SELECT role FROM org_members WHERE username='al_aud'").fetchone()[0] == "readonly"; ok("auditor created: Auditor role, read-only membership, end date")
AU, rr = C("al_aud", AP); assert rr.status_code in (302, 303)
t = AU.get("/assets").text; assert "AL-A-FW" in t and "AL-B-FW" not in t; ok("auditor sees only the customers given")
for path in ("/audit", "/vuln-due", "/grc", "/conmon", "/logs/retention"): assert AU.get(path).status_code == 200, path
ok("auditor can open audit, due dates, RMF, ConMon and log retention pages")
assert AU.post("/tickets/new", data={"title": "x", "description": "y"}).status_code == 403 and AU.post("/assets/save", data={"name": "AL-x"}).status_code == 403; ok("auditor cannot create or change anything")
assert "Auditor accounts are read-only" in AU.post("/vuln-due/recalc").text; ok("read-only message is plain")
ta = AU.get("/audit").text; assert "al_tadm" in ta or "Auditor account al_aud created" in ta; assert "al_bnet" not in AU.get("/audit.csv").text; ok("auditor's audit view is limited to people on their customers")
db.execute("UPDATE users SET expires_at=? WHERE username='al_aud'", ((dt.datetime.now() - dt.timedelta(minutes=1)).replace(microsecond=0).isoformat(sep=" "),)); db.commit()
r = AU.get("/assets"); assert r.status_code in (302, 303, 401) and "/login" in r.headers.get("location", "/login"); ok("expired auditor is signed out on the next click")
assert db.execute("SELECT active FROM users WHERE username='al_aud'").fetchone()[0] == 0
_, rr = C("al_aud", AP); assert rr.status_code not in (302, 303) or "/login" in rr.headers.get("location", ""), rr.status_code; ok("expired auditor cannot sign in")
assert TA.post("/auditors/al_aud/extend", data={"expires": exp}).status_code == 303; AU2, rr = C("al_aud", AP); assert AU2.get("/audit").status_code == 200; ok("extend restores access")
assert TA.post("/auditors/al_aud/revoke").status_code == 303; assert AU2.get("/audit").status_code in (302, 303); ok("end access now works immediately")
time.sleep(4)
acts = [r[0] for r in db.execute("SELECT action FROM audit WHERE action LIKE 'Auditor account al_aud%'")]
assert any("created" in a for a in acts) and any("extended" in a for a in acts) and any("revoked" in a for a in acts); ok("auditor lifecycle is in the audit log")
assert adm.get("/audit/verify?fmt=json").json()["ok"]; ok("chain still intact after the run")
clean(); print("AUDIT LOG ALL OK")
