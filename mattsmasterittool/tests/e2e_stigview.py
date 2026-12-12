"""Device checklist (STIG Viewer) e2e: two-pane list + filters, edit + artifact + file, manual attestation, snapshots compare, pull (no creds / unreachable), CSV, roles. Usage: BASE."""
import os, re, sys, sqlite3, httpx
from tests.e2e_skip import skip
sys.path.insert(0, "."); from app.db import hashpw
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
row = db.execute("SELECT asset_id FROM asset_frameworks WHERE framework_id=(SELECT id FROM frameworks WHERE key='stig:rhel_9_stig')").fetchone()
cis_row = db.execute("SELECT id FROM frameworks WHERE kind='cis' ORDER BY id LIMIT 1").fetchone()
SEEDED = []
if not row or not cis_row:
    # Content not imported in this isolated DB: seed a tiny synthetic RHEL 9 STIG + CIS-style framework (no DISA/CIS text).
    def _fw(key, name, kind, dtype):
        r = db.execute("SELECT id FROM frameworks WHERE key=?", (key,)).fetchone()
        if r: return r[0]
        fid = db.execute("INSERT INTO frameworks(key,name,version,kind,device_type,source,n) VALUES(?,?,?,?,?,'e2e synthetic',3)", (key, name, "e2e", kind, dtype)).lastrowid
        SEEDED.append(fid); return fid
    sfw = _fw("stig:rhel_9_stig", "Red Hat Enterprise Linux 9 STIG (e2e synthetic)", "stig", "Server")
    cfw = cis_row[0] if cis_row else _fw("cis:e2e_synthetic", "CIS-style Synthetic Server Benchmark (e2e)", "cis", "Server")
    for fid, rows in ((sfw, [("V-900001", "SV-900001r1_rule", "RHEL 9 must not permit direct root logins over SSH", "CAT II", "Automated"),
                             ("V-900002", "SV-900002r1_rule", "RHEL 9 must enable auditd", "CAT II", "Automated"),
                             ("V-900003", "SV-900003r1_rule", "RHEL 9 must display a logon banner", "CAT III", "Manual")]),
                      (cfw, [("1.1.1", "", "Ensure a login banner is set", "Level 1", "Automated"),
                             ("1.2.1", "", "Ensure management over HTTP is disabled", "Level 1", "Automated"),
                             ("2.1", "", "Ensure a widget is reviewed", "Level 2", "Manual")])):
        for cid, rid, title, sev, auto in rows:
            db.execute("INSERT OR IGNORE INTO fw_controls(framework_id,ctrl_id,vuln_id,rule_id,title,severity,check_text,fix_text,discussion,automated) VALUES(?,?,?,?,?,?,?,?,?,?)",
                       (fid, cid, cid if cid.startswith("V-") else "", rid, title, sev, f"Check {cid}.", f"Fix {cid}.", f"Synthetic discussion for {cid}.", auto))
    aid0 = db.execute("INSERT INTO assets(name,type,vendor,os_version,status,ip,owner_group) VALUES('e2e-stv-rhel9','Server','Red Hat','RHEL 9.4','unknown','10.77.0.9','Server')").lastrowid
    db.execute("INSERT OR IGNORE INTO asset_frameworks(asset_id,framework_id) VALUES(?,?)", (aid0, sfw)); db.commit()
    print("NOTE seeded synthetic RHEL 9 STIG + CIS-style framework (STIG/CIS content is not imported in this isolated DB)")
    row = db.execute("SELECT asset_id FROM asset_frameworks WHERE framework_id=(SELECT id FROM frameworks WHERE key='stig:rhel_9_stig')").fetchone()
    cis_row = db.execute("SELECT id FROM frameworks WHERE kind='cis' ORDER BY id LIMIT 1").fetchone()
aid = row[0]; cis = cis_row[0]
db.execute("INSERT OR IGNORE INTO asset_frameworks VALUES(?,?)", (aid, cis)); db.execute("UPDATE fw_controls SET severity='Level 2', automated='Manual' WHERE framework_id=? AND id=(SELECT MIN(id) FROM fw_controls WHERE framework_id=?)", (cis, cis))
for t in ("stv_artifacts", "stv_snapshots"): db.execute(f"DELETE FROM {t} WHERE asset_id=?", (aid,))
db.execute("DELETE FROM device_creds WHERE asset_id=?", (aid,)); db.execute("DELETE FROM users WHERE username='stv_ro'")
db.execute("INSERT INTO users(username,pw_hash,groups,source) VALUES('stv_ro',?,'Helpdesk','local')", (hashpw("Ro-pass-1234!x"),))
# Tenancy v2 is fail-closed: the read-only viewer needs membership of the device's customer.
_oid = db.execute("SELECT org_id FROM assets WHERE id=?", (aid,)).fetchone()[0]
if _oid is None:
    _oid = (db.execute("SELECT id FROM orgs WHERE name='E2E STV'").fetchone() or [None])[0] or db.execute("INSERT INTO orgs(name) VALUES('E2E STV')").lastrowid
    db.execute("UPDATE assets SET org_id=? WHERE id=?", (_oid, aid))
db.execute("DELETE FROM org_members WHERE username='stv_ro'"); db.execute("INSERT INTO org_members(username,org_id,role) VALUES('stv_ro',?,'readonly')", (_oid,)); db.commit()
mpk = db.execute("SELECT MIN(id) FROM fw_controls WHERE framework_id=?", (cis,)).fetchone()[0]
spk = db.execute("SELECT MIN(id) FROM fw_controls WHERE framework_id=(SELECT id FROM frameworks WHERE key='stig:rhel_9_stig')").fetchone()[0]
def C(u, p): c = httpx.Client(base_url=B, follow_redirects=False, timeout=60); c.post("/login", data={"username": u, "password": p}); return c
def msg(r): return httpx.URL(r.headers.get("location", "")).params.get("msg", "")
a = C("admin", pw); U = f"/devices/{aid}/checklist"
assert "Choose a framework" in a.get(U).text; h = a.get(U + "?fwk=stig").text; assert "Device checklist" in h and "stv-list" in h and "Pull current artifacts" in h and "CIS CSV" in h, h[:300]; ok("two-pane page")
h = a.get(U + "?fwk=cis&lvl=L2").text; assert h.count('href="?pk=') >= 1 and 'CAT II' not in h.split('stv-list')[1] and "Manual" in h, "level filter"; ok("CIS level filter + Manual tag")
assert "Discussion" in a.get(f"{U}?fwk=stig&pk={spk}").text; ok("detail pane")
a.post(U + "/snapshot", data={"label": "before"})
m = msg(a.post(f"{U}/{spk}", data={"status": "Open", "details": "PermitRootLogin yes", "akind": "config", "artifact": "PermitRootLogin yes"}, files={"file": ("sshd.txt", b"PermitRootLogin yes\n")})); assert m == "Saved", m
h = a.get(f"{U}?fwk=stig&pk={spk}").text; assert "PermitRootLogin yes" in h and "sshd.txt" in h and "Last reviewed by admin" in h; ok("status + artifact + evidence file with reviewer/timestamp")
xid = db.execute("SELECT id FROM stv_artifacts WHERE asset_id=? AND kind='file'", (aid,)).fetchone()[0]; assert a.get(f"{U}/artifact/{xid}").content == b"PermitRootLogin yes\n"; ok("evidence download")
assert "Attestation needs" in msg(a.post(f"{U}/{mpk}", data={"status": "NotAFinding", "attest": "1"})); m = msg(a.post(f"{U}/{mpk}", data={"status": "NotAFinding", "attest": "1", "details": "Checked console"})); assert m == "Saved"
assert "Attested by admin" in a.get(f"{U}?fwk=cis&pk={mpk}").text; ok("manual attestation")
a.post(U + "/snapshot", data={"label": "after"}); s = [r[0] for r in db.execute("SELECT id FROM stv_snapshots WHERE asset_id=? ORDER BY id", (aid,))]
h = a.get(f"{U}?a={s[0]}&b={s[1]}").text; assert "changed between" in h and "<b>Open</b>" in h and "PermitRootLogin" in h; ok("snapshot compare: status + artifact side by side")
assert "No API/SSH credentials" in msg(a.post(U + "/pull")); ok("pull without creds is graceful")
from app.cloud import enc
db.execute("INSERT INTO device_creds(asset_id,method,vendor,host,port,creds_enc,verify_tls,enabled) VALUES(?,?,?,?,?,?,0,1)", (aid, "ssh", "linux", "127.0.0.1", 1, enc({"username": "x", "password": "y"}))); db.commit()
m = msg(a.post(U + "/pull")); assert "unreachable" in m and "Collected from 0" in m, m; ok("pull unreachable device is graceful + snapshot")
c = a.get(U + ".csv?kind=cis").text; assert c.startswith("Benchmark,Control,Level") and "Checked console" in c and "Manual" in c; ok("CIS CSV")
assert a.get(f"/checklist/{aid}/{cis}/export?fmt=ckl").status_code == 200; ok("ckl export reused")
r = C("stv_ro", "Ro-pass-1234!x"); assert r.get(U).status_code == 200 and r.post(f"{U}/{spk}", data={"status": "Open"}).status_code == 403; ok("read-only role can view, not edit")
db.execute("DELETE FROM device_creds WHERE asset_id=?", (aid,)); db.execute("DELETE FROM asset_frameworks WHERE asset_id=? AND framework_id=?", (aid, cis)); db.commit()
if SEEDED:
    for fid in SEEDED: db.execute("DELETE FROM asset_frameworks WHERE framework_id=?", (fid,)); db.execute("DELETE FROM fw_controls WHERE framework_id=?", (fid,)); db.execute("DELETE FROM frameworks WHERE id=?", (fid,))
    db.execute("DELETE FROM assets WHERE name='e2e-stv-rhel9'"); db.commit()
print("ALL STIGVIEW PASS")
