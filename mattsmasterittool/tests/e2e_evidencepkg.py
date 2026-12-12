"""Signed audit evidence package: build (ISSO tenant user, time-boxed Auditor), manifest hashes + Ed25519 signature, no credentials
or config text inside, download audited, verify page catches a changed or added file and a bad signature, tenant isolation.
Fixtures EP-* / ep_*. Usage: BASE."""
import os, re, sys, io, json, sqlite3, hashlib, zipfile, datetime as dt, httpx
sys.path.insert(0, ".")
from tests.isolation import require_isolated; require_isolated()
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
db = sqlite3.connect(os.environ["E2E_DB"], timeout=10); db.row_factory = sqlite3.Row
def ok(m): print("PASS", m)
def C(u, p):
    c = httpx.Client(base_url=B, follow_redirects=False, timeout=120, headers={"Origin": B})
    r = c.post("/login", data={"username": u, "password": p}); assert r.status_code in (302, 303), (u, r.status_code); return c
def clean():
    db.execute("DELETE FROM evidence_packages WHERE org_id IN (SELECT id FROM orgs WHERE name LIKE 'EP %')")
    db.execute("DELETE FROM changes WHERE title LIKE 'EP-%'"); db.execute("DELETE FROM grc_systems WHERE name LIKE 'EP %'")
    db.execute("DELETE FROM org_members WHERE username LIKE 'ep_%'"); db.execute("DELETE FROM users WHERE username LIKE 'ep_%'")
    db.execute("DELETE FROM assets WHERE name LIKE 'EP-%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'EP %'"); db.commit()
clean()
adm = C("admin", pw)
for n in ("A", "B"): adm.post("/orgs/new", data={"name": f"EP {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"EP {n}",)).fetchone()[0] for n in ("A", "B")}
db.execute("INSERT INTO assets(name,type,vendor,ip,org_id,snmp_community,agent_token) VALUES('EP-FW','Firewall','Fortinet','192.0.2.30',?,'secretcommunityEP','tokEPsecret')", (O["A"],))
db.execute("INSERT INTO assets(name,type,vendor,ip,org_id) VALUES('EP-B-FW','Firewall','Fortinet','192.0.2.31',?)", (O["B"],))
db.execute("INSERT INTO changes(title,change_type,risk,requester,start,end,status,org_id) VALUES('EP-chg','Normal','Low','admin','2026-11-02 10:00','2026-11-02 11:00','Completed',?)", (O["A"],))
S = db.execute("INSERT INTO grc_systems(name,acronym,kind,impact_c,impact_i,impact_a,baseline,state,org_id,created) VALUES('EP Payroll','EPP','system','low','low','low','LOW','operational',?,'2026-11-01 00:00:00')", (O["A"],)).lastrowid; db.commit()
P = "Ep-Pkg-Pass-31!"
for un, org, role, g in (("ep_isso", "A", "isso", "ISSO"), ("ep_bisso", "B", "isso", "ISSO"), ("ep_net", "A", "operator", "Network")):
    adm.post("/users/save", data={"username": un, "password": P, "name": un, "email": f"{un}@e2e.local", "groups": g})
    adm.post(f"/orgs/{O[org]}/member", data={"username": un, "role": role})
IS, BI, NET = C("ep_isso", P), C("ep_bisso", P), C("ep_net", P)
assert NET.get("/evidence-package").status_code == 403; ok("Network role cannot build packages")
r = IS.post("/evidence-package/build", data={"org_id": str(O["A"]), "system_id": str(S), "since": "2026-11-01", "until": dt.date.today().isoformat()}); assert r.status_code == 303, (r.status_code, r.text[:300])
p = db.execute("SELECT * FROM evidence_packages WHERE org_id=? ORDER BY id DESC", (O["A"],)).fetchone(); assert p and p["requester"] == "ep_isso"; ok("tenant ISSO builds a package for their customer")
assert BI.post("/evidence-package/build", data={"org_id": str(O["A"])}).status_code == 403; ok("other customer's ISSO cannot build it")
assert BI.get(f"/evidence-package/{p['id']}/download").status_code == 403; ok("or download it")
r = IS.get(f"/evidence-package/{p['id']}/download"); assert r.status_code == 200 and hashlib.sha256(r.content).hexdigest() == p["sha256"] == r.headers["x-package-sha256"]
data = r.content; z = zipfile.ZipFile(io.BytesIO(data)); names = set(z.namelist())
need = {"manifest.json", "manifest.sig", "rmf/ssp.oscal.json", "rmf/poam.oscal.json", "rmf/ar.oscal.json", "rmf/oscal-check.json", "rmf/emass/poam.xlsx",
        "inventory/devices.csv", "inventory/eos-edge.csv", "change/changes.csv", "change/approvals-ledger.json", "change/verify.json", "change/drift.csv",
        "change/config-hashes.csv", "vuln/findings.csv", "audit/audit-log.csv", "audit/audit-verify.json", "stig/attestations.csv"}
assert need <= names, need - names; ok("package has OSCAL, eMASS, inventory, EOS edge, change, ledger, drift, config hashes, vulns, audit log")
man = json.loads(z.read("manifest.json"))
assert all(hashlib.sha256(z.read(f["path"])).hexdigest() == f["sha256"] for f in man["files"]) and man["requester"] == "ep_isso" and man["scope"]["customer_id"] == O["A"]
assert man["generator"]["version"] and json.loads(z.read("rmf/ssp.oscal.json"))["system-security-plan"]["metadata"]["oscal-version"] == "1.2.3"; ok("manifest lists every file's SHA-256, generator, scope and requester")
blob = b"".join(z.read(n) for n in names)
assert b"secretcommunityEP" not in blob and b"tokEPsecret" not in blob and b"EP-B-FW" not in blob; ok("no device credentials and nothing from the other customer")
assert b"EP-chg" in z.read("change/changes.csv"); ok("changes in the period are included")
pub = IS.get("/approvals/pubkey.pem").content
from cryptography.hazmat.primitives.serialization import load_pem_public_key
import base64
load_pem_public_key(pub).verify(base64.b64decode(z.read("manifest.sig")), z.read("manifest.json")); ok("manifest.sig verifies with the published public key (offline check)")
r = IS.post("/evidence-package/verify", files={"file": ("p.zip", data, "application/zip")}, headers={"Accept": "application/json"}).json()
assert r["ok"] and r["signature_ok"] and r["known_package"] == p["id"]; ok("verify page: unchanged package passes and is matched to its build")
def rezip(mod):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as w:
        for n in z.namelist(): w.writestr(n, mod(n, z.read(n)))
        if mod("__extra__", None) is not None: w.writestr("extra.txt", b"x")
    return out.getvalue()
bad = rezip(lambda n, d: (d + b"\nEP-tamper" if n == "change/changes.csv" else d) if d is not None else None)
r = IS.post("/evidence-package/verify", files={"file": ("p.zip", bad, "application/zip")}, headers={"Accept": "application/json"}).json()
assert not r["ok"] and r["signature_ok"] and "changed: change/changes.csv" in r["problems"]; ok("a changed file is caught")
bad = rezip(lambda n, d: (json.dumps(dict(json.loads(d), requester="someone")).encode() if n == "manifest.json" else d) if d is not None else None)
r = IS.post("/evidence-package/verify", files={"file": ("p.zip", bad, "application/zip")}, headers={"Accept": "application/json"}).json(); assert not r["signature_ok"]; ok("an edited manifest fails the signature")
bad = rezip(lambda n, d: d if d is not None else b"")
r = IS.post("/evidence-package/verify", files={"file": ("p.zip", bad, "application/zip")}, headers={"Accept": "application/json"}).json(); assert "not in manifest: extra.txt" in r["problems"]; ok("an added file is caught")
assert db.execute("SELECT COUNT(*) FROM audit WHERE action LIKE ?", (f"evidence package #{p['id']}%",)).fetchone()[0] >= 2; ok("build and download are in the audit log")
# time-boxed auditor
exp = (dt.date.today() + dt.timedelta(days=30)).isoformat()
assert adm.post("/auditors/new", data={"username": "ep_aud", "name": "EP Auditor", "password": "Ep-Auditor-Pass-77!", "expires": exp, "org_ids": [str(O["A"])]}).status_code == 303
AU = C("ep_aud", "Ep-Auditor-Pass-77!")
assert AU.post("/evidence-package/build", data={"org_id": str(O["A"])}).status_code == 303 and AU.get(f"/evidence-package/{p['id']}/download").status_code == 200; ok("read-only Auditor can build and download for their customer")
assert AU.post("/evidence-package/build", data={"org_id": str(O["B"])}).status_code == 403; ok("but not for another customer")
clean(); print("EVIDENCE PACKAGE ALL OK")
