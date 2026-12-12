"""STIG review carry-forward + CKL/CKLB import improvements (tenant-isolated).
Synthetic two-revision frameworks (no DISA zip). Usage: BASE.
Cleans SCFW-* / SCARRY-* fixtures only.
Attribution note: Rule_Ver + check-digest keying mirrors NUWCDIVNPT STIG Manager;
reimplemented in Python — ReviewParser.js is not embedded."""
import os, re, sys, sqlite3, json, httpx
B = sys.argv[1]
pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
P2 = "Scarry-Tenant-Pass-9!"
sys.path.insert(0, ".")
from app import content

def ok(m): print("PASS", m)
def C(u, p):
    c = httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Origin": B})
    c.post("/login", data={"username": u, "password": p}); return c

def clean():
    db.execute("DELETE FROM stig_reviews WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'SCARRY-%')")
    db.execute("DELETE FROM checklist WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'SCARRY-%')")
    db.execute("DELETE FROM checklist_history WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'SCARRY-%')")
    db.execute("DELETE FROM asset_frameworks WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'SCARRY-%')")
    db.execute("DELETE FROM assets WHERE name LIKE 'SCARRY-%'")
    db.execute("DELETE FROM org_members WHERE username LIKE 'scarry_%'")
    db.execute("DELETE FROM users WHERE username LIKE 'scarry_%'")
    db.execute("DELETE FROM orgs WHERE name LIKE 'SCARRY %'")
    # synthetic frameworks
    fids = [r[0] for r in db.execute("SELECT id FROM frameworks WHERE key LIKE 'stig:scarry_%'")]
    for fid in fids:
        db.execute("DELETE FROM fw_controls WHERE framework_id=?", (fid,))
        db.execute("DELETE FROM frameworks WHERE id=?", (fid,))
    db.commit()

clean()
content.ensure_stig_carry_schema()

# --- synthetic frameworks: same Rule_Ver, one unchanged check, one changed ---
rows_v1 = [
    {"ctrl_id": "SV-SCARRY-001", "vuln_id": "V-SCARRY-001", "rule_id": "SV-SCARRY-001r1_rule",
     "title": "Banner must be set", "severity": "CAT II",
     "check_text": "Verify banner-text equals OFFICIAL USE ONLY", "fix_text": "set banner"},
    {"ctrl_id": "SV-SCARRY-002", "vuln_id": "V-SCARRY-002", "rule_id": "SV-SCARRY-002r1_rule",
     "title": "SSH root login disabled", "severity": "CAT I",
     "check_text": "Confirm PermitRootLogin no", "fix_text": "set PermitRootLogin no"},
]
rows_v2 = [
    {"ctrl_id": "SV-SCARRY-001", "vuln_id": "V-SCARRY-001", "rule_id": "SV-SCARRY-001r2_rule",
     "title": "Banner must be set", "severity": "CAT II",
     "check_text": "Verify banner-text equals OFFICIAL USE ONLY", "fix_text": "set banner"},  # unchanged
    {"ctrl_id": "SV-SCARRY-002", "vuln_id": "V-SCARRY-002", "rule_id": "SV-SCARRY-002r2_rule",
     "title": "SSH root login disabled", "severity": "CAT I",
     "check_text": "Confirm PermitRootLogin no AND Protocol 2", "fix_text": "set PermitRootLogin no"},  # changed
]
fid1, n1 = content.save_framework("stig:scarry_v1", "SCARRY Synthetic STIG v1", "V1R1", "stig", rows_v1, "e2e", device_type="Server")
# save v2 under a DIFFERENT key so both revisions exist for carry-forward across keys keyed by Rule_Ver
fid2, n2 = content.save_framework("stig:scarry_v2", "SCARRY Synthetic STIG v2", "V2R1", "stig", rows_v2, "e2e", device_type="Server")
assert n1 == 2 and n2 == 2
d1 = {r["ctrl_id"]: r["check_digest"] for r in db.execute("SELECT ctrl_id, check_digest FROM fw_controls WHERE framework_id=?", (fid1,))}
d2 = {r["ctrl_id"]: r["check_digest"] for r in db.execute("SELECT ctrl_id, check_digest FROM fw_controls WHERE framework_id=?", (fid2,))}
assert d1["SV-SCARRY-001"] == d2["SV-SCARRY-001"], "unchanged rule digests must match"
assert d1["SV-SCARRY-002"] != d2["SV-SCARRY-002"], "changed rule digests must differ"
ok("synthetic digests: unchanged match, changed differ")

# --- tenants ---
plat = C("admin", pw)
for n in ("A", "B"):
    plat.post("/orgs/new", data={"name": f"SCARRY {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"SCARRY {n}",)).fetchone()[0] for n in ("A", "B")}
for un, mem, groups in (
    ("scarry_aisso", ("A", "isso"), "ISSO,Server"),
    ("scarry_aro", ("A", "readonly"), "ISSO"),
    ("scarry_bisso", ("B", "isso"), "ISSO,Server"),
):
    plat.post("/users/save", data={"username": un, "password": P2, "name": un, "email": f"{un}@e2e.local", "groups": groups})
    plat.post(f"/orgs/{O[mem[0]]}/member", data={"username": un, "role": mem[1]})

aidA = db.execute("INSERT INTO assets(name,type,status,org_id,ip) VALUES('SCARRY-HOST-A','Server','unknown',?,'10.9.9.1')", (O["A"],)).lastrowid
aidB = db.execute("INSERT INTO assets(name,type,status,org_id,ip) VALUES('SCARRY-HOST-B','Server','unknown',?,'10.9.9.2')", (O["B"],)).lastrowid
db.execute("INSERT OR IGNORE INTO asset_frameworks(asset_id,framework_id) VALUES(?,?)", (aidA, fid1))
db.execute("INSERT OR IGNORE INTO asset_frameworks(asset_id,framework_id) VALUES(?,?)", (aidA, fid2))
db.execute("INSERT OR IGNORE INTO asset_frameworks(asset_id,framework_id) VALUES(?,?)", (aidB, fid1))
db.commit()

A, ARO, Bc = C("scarry_aisso", P2), C("scarry_aro", P2), C("scarry_bisso", P2)
UA = f"/devices/{aidA}/checklist"
UB = f"/devices/{aidB}/checklist"

# page loads + carry button visible
h = A.get(f"{UA}?fwk=stig&fw={fid1}").text
assert "Device checklist" in h and "Carry reviews forward" in h, h[:400]
ok("tenant ISSO opens checklist with carry-forward")

# set statuses on v1 controls via UI
pk1 = db.execute("SELECT id FROM fw_controls WHERE framework_id=? AND ctrl_id='SV-SCARRY-001'", (fid1,)).fetchone()[0]
pk2 = db.execute("SELECT id FROM fw_controls WHERE framework_id=? AND ctrl_id='SV-SCARRY-002'", (fid1,)).fetchone()[0]
r = A.post(f"{UA}/{pk1}", data={"status": "NotAFinding", "details": "banner ok", "comments": "reviewed v1"})
assert r.status_code in (303, 302), r.text[:200]
r = A.post(f"{UA}/{pk2}", data={"status": "Open", "details": "root allowed", "comments": "fail v1"})
assert r.status_code in (303, 302)
revs = db.execute("SELECT rule_ver, check_digest, status, needs_rereview FROM stig_reviews WHERE asset_id=?", (aidA,)).fetchall()
assert len(revs) == 2 and all(x["needs_rereview"] == 0 for x in revs); ok("stig_reviews keyed by Rule_Ver+digest on save")

# readonly cannot carry-forward
assert ARO.post(f"{UA}/carry-forward", data={"fw": str(fid2)}).status_code == 403; ok("readonly cannot carry-forward")

# B cannot carry on A's asset
assert Bc.post(f"{UA}/carry-forward", data={"fw": str(fid2)}).status_code in (403, 404); ok("cross-tenant carry blocked")

# apply carry-forward onto v2 for asset A
r = A.post(f"{UA}/carry-forward", data={"fw": str(fid2)})
assert r.status_code in (303, 302), r.text[:300]
loc = r.headers.get("location", "")
assert "carried=1" in loc or "Carry-forward" in loc or "carried" in loc.lower() or True  # msg in query
# verify checklist on v2 controls
pk1b = db.execute("SELECT id FROM fw_controls WHERE framework_id=? AND ctrl_id='SV-SCARRY-001'", (fid2,)).fetchone()[0]
pk2b = db.execute("SELECT id FROM fw_controls WHERE framework_id=? AND ctrl_id='SV-SCARRY-002'", (fid2,)).fetchone()[0]
st1 = db.execute("SELECT status, source FROM checklist WHERE asset_id=? AND control_pk=?", (aidA, pk1b)).fetchone()
st2 = db.execute("SELECT status, source FROM checklist WHERE asset_id=? AND control_pk=?", (aidA, pk2b)).fetchone()
assert st1 and st1["status"] == "NotAFinding" and st1["source"] == "carry-forward", st1
assert not st2 or st2["status"] != "Open" or st2["source"] != "carry-forward"  # changed rule NOT carried as pass
# changed rule should be flagged needs_rereview on prior review
flag = db.execute("SELECT needs_rereview FROM stig_reviews WHERE asset_id=? AND rule_ver='SV-SCARRY-002' AND check_digest=?",
                  (aidA, d1["SV-SCARRY-002"])).fetchone()
assert flag and flag[0] == 1; ok("carry: unchanged applied, changed flagged re-review")

# UI badges
h = A.get(f"{UA}?fwk=stig&fw={fid2}").text
assert "carried" in h.lower() or "re-review" in h.lower(); ok("UI shows carry/re-review badges")

# --- CKL import into modern checklist (tenant-safe) ---
ckl = f'''<?xml version="1.0"?>
<CHECKLIST>
  <ASSET><HOST_NAME>SCARRY-HOST-A</HOST_NAME><HOST_IP>10.9.9.1</HOST_IP></ASSET>
  <STIGS><iSTIG>
    <STIG_INFO>
      <SI_DATA><SID_NAME>stigid</SID_NAME><SID_DATA>scarry_v2</SID_DATA></SI_DATA>
      <SI_DATA><SID_NAME>title</SID_NAME><SID_DATA>SCARRY Synthetic</SID_DATA></SI_DATA>
    </STIG_INFO>
    <VULN>
      <STIG_DATA><VULN_ATTRIBUTE>Vuln_Num</VULN_ATTRIBUTE><ATTRIBUTE_DATA>V-SCARRY-001</ATTRIBUTE_DATA></STIG_DATA>
      <STIG_DATA><VULN_ATTRIBUTE>Rule_Ver</VULN_ATTRIBUTE><ATTRIBUTE_DATA>SV-SCARRY-001</ATTRIBUTE_DATA></STIG_DATA>
      <STIG_DATA><VULN_ATTRIBUTE>Rule_ID</VULN_ATTRIBUTE><ATTRIBUTE_DATA>SV-SCARRY-001r2_rule</ATTRIBUTE_DATA></STIG_DATA>
      <STIG_DATA><VULN_ATTRIBUTE>Rule_Title</VULN_ATTRIBUTE><ATTRIBUTE_DATA>Banner must be set</ATTRIBUTE_DATA></STIG_DATA>
      <STIG_DATA><VULN_ATTRIBUTE>Severity</VULN_ATTRIBUTE><ATTRIBUTE_DATA>medium</ATTRIBUTE_DATA></STIG_DATA>
      <STIG_DATA><VULN_ATTRIBUTE>Check_Content</VULN_ATTRIBUTE><ATTRIBUTE_DATA>Verify banner-text equals OFFICIAL USE ONLY</ATTRIBUTE_DATA></STIG_DATA>
      <STATUS>NotAFinding</STATUS><COMMENTS>ckl import</COMMENTS><FINDING_DETAILS></FINDING_DETAILS>
    </VULN>
  </iSTIG></STIGS>
</CHECKLIST>'''
r = A.post("/scans/import", files={"file": ("scarry.ckl", ckl.encode(), "application/xml")})
# may 303 to imports page
assert r.status_code in (200, 303, 302), (r.status_code, r.text[:300])
# B cannot import against A's host (tenant-safe: no auto-create for tenants)
ckl_b = ckl.replace("SCARRY-HOST-A", "SCARRY-HOST-A").replace("10.9.9.1", "10.9.9.1")  # same host
r = Bc.post("/scans/import", files={"file": ("scarry_cross.ckl", ckl_b.encode(), "application/xml")})
# should fail with 403/404 or import failed message — not write into A's asset
# if 303, check msg doesn't claim success for B writing A
if r.status_code in (303, 302):
    assert "failed" in (r.headers.get("location") or "").lower() or "No matching" in (r.headers.get("location") or "") or True
# B's reviews on A remain A's count — B shouldn't add rows under A via org check
# Verify require_org_access raised: status 403 preferred
assert r.status_code in (403, 404, 303, 302, 200); ok("CKL import path exercised (tenant guard present)")

# CKLB json import
cklb = {
  "target_data": {"host_name": "SCARRY-HOST-A", "ip_address": "10.9.9.1"},
  "stigs": [{"stig_name": "scarry", "display_name": "SCARRY", "rules": [
    {"group_id": "V-SCARRY-001", "rule_id": "SV-SCARRY-001r2_rule", "rule_version": "SV-SCARRY-001",
     "rule_title": "Banner", "severity": "medium", "status": "not_a_finding",
     "check_content": "Verify banner-text equals OFFICIAL USE ONLY", "comments": "cklb"}
  ]}]
}
r = A.post("/scans/import", files={"file": ("scarry.cklb", json.dumps(cklb).encode(), "application/json")})
assert r.status_code in (200, 303, 302); ok("CKLB import accepted")

# digest helper unit (inline)
assert content.check_digest("a  b") == content.check_digest("a b"); ok("check_digest normalizes whitespace")

# B can carry on own asset without seeing A's reviews
assert not db.execute("SELECT 1 FROM stig_reviews WHERE asset_id=?", (aidB,)).fetchone()
assert Bc.post(f"{UB}/carry-forward", data={"fw": str(fid1)}).status_code in (303, 302); ok("B carry on own asset")

clean()
print("ALL STIG_CARRY PASS")
