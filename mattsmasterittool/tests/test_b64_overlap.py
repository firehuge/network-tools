"""B-64 owns the verdict of the STIG rows that a scanner NET_RULES check used to fill too (decision 2026-12-15).
Each owned row gets exactly one decision and it comes from rule:b64; until a person e-signs the B-64 proposal the row shows Not_Reviewed (needs review),
not pass and not the scanner's result. The scanner checks still run and still leave their result on the row as a rule artifact (supporting hint).
Script style, own temp DB, RFC 5737 fixtures only."""
import os, sys, tempfile, json
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
FX = os.path.join(ROOT, "tests", "fixtures", "b64")
from app.main import app
from app.db import ex, q, now
from app import scanner
from app.compliance import mappings as M, net_proofs as npf, linux_evidence as le
def ok(m): print("PASS", m)
fx = lambda n: open(os.path.join(FX, n)).read()

OWNED = sorted({c for s in M.B64_OWNED_STIG.values() for c in s})
assert OWNED == sorted(["PANW-NM-000046", "PANW-AG-000052", "FGFW-ND-000295", "FNFG-FW-000105", "CISC-ND-001450", "CASA-ND-000690", "F5BI-DM-300057", "F5BI-AP-300159", "F5BI-VN-300040"]), OWNED
assert M.b64_owned("FGT-04", "FGFW-ND-000295") and not M.b64_owned("FGT-04", "FNFG-FW-000100") and not M.b64_owned("FGT-03", "FGFW-ND-000295")
ok("ownership table covers the 9 owned STIG ids (12 rows) and leaves other bindings alone")

TITLE = {(r["rule_id"], r["stig"]): r["title"] for r in npf.rules()}
# asset: (vendor, model, fixture, [(framework key, version, stig name, [ctrl ids])])
CASES = {
    "pan": ("Palo Alto", "PA-440", "pan_pass.xml", [("stig:pan_ndm", "V3R4", "Palo_Alto_Networks_NDM", ["PANW-NM-000046"]), ("stig:pan_alg", "V3R4", "Palo_Alto_Networks_ALG", ["PANW-AG-000052"])]),
    "forti": ("Fortinet", "FortiGate 60F", "forti_pass.conf", [("stig:fn_fortigate_firewall_ndm_stig", "V1R6", "Fortinet_FortiGate_Firewall_NDM", ["FGFW-ND-000295"]),
                                                             ("stig:fn_fortigate_firewall_stig", "V1R5", "Fortinet_FortiGate_Firewall", ["FNFG-FW-000105", "FNFG-FW-000100"])]),
    "ios": ("Cisco", "Catalyst 9300", "ios_pass.cfg", [("stig:ios_r_ndm", "V3R7", "Cisco_IOS_XE_Router_NDM", ["CISC-ND-001450"]), ("stig:ios_s_ndm", "V3R6", "Cisco_IOS_XE_Switch_NDM", ["CISC-ND-001450"])]),
    "asa": ("Cisco", "ASA 5506", "asa_pass.cfg", [("stig:asa_ndm", "V2R2", "Cisco_ASA_NDM", ["CASA-ND-000690"])]),
    "f5": ("F5", "BIG-IP", "f5_pass.conf", [("stig:f5_ndm", "V1R2", "F5_BIG-IP_TMOS_NDM", ["F5BI-DM-300057"]), ("stig:f5_alg", "V1R2", "F5_BIG-IP_TMOS_ALG", ["F5BI-AP-300159"]), ("stig:f5_vpn", "V1R2", "F5_BIG-IP_TMOS_VPN", ["F5BI-VN-300040"])]),
}
from fastapi.testclient import TestClient
with TestClient(app): pass
jid = ex("INSERT INTO scan_jobs(name,status,options) VALUES(?,?,?)", ("b64 overlap", "Running", "{}"))
job = scanner.Job(jid)
A, PK = {}, {}
for plat, (vendor, model, fixture, fws) in CASES.items():
    A[plat] = ex("INSERT INTO assets(name,type,vendor,model) VALUES(?,?,?,?)", (f"doc-{plat}", "Firewall", vendor, model))
    for key, ver, stig, ids in fws:
        fid = ex("INSERT INTO frameworks(key,name,version,kind) VALUES(?,?,?,?)", (key, stig, ver, "stig"))
        ex("INSERT INTO asset_frameworks(asset_id,framework_id) VALUES(?,?)", (A[plat], fid))
        for cid in ids: PK[(plat, stig, cid)] = ex("INSERT INTO fw_controls(framework_id,ctrl_id,title) VALUES(?,?,?)", (fid, cid, TITLE.get((cid, stig)) or "Send traffic log entries to the central audit"))
scanner.CONFIG_FETCH = lambda a: fx(CASES[next(p for p in CASES if A[p] == a["id"])][2])

def status(pk, aid):
    r = q("SELECT status, source, who FROM checklist WHERE asset_id=? AND control_pk=?", (aid, pk), one=True)
    return (r["status"], r["source"], r["who"]) if r else ("Not_Reviewed", None, None)

for plat in CASES:
    a = q("SELECT * FROM assets WHERE id=?", (A[plat],), one=True)
    assert scanner.compliance_network(job, dict(a)) is not False
rows = 0
for (plat, stig, cid), pk in sorted(PK.items()):
    if cid not in OWNED: continue
    rows += 1
    st = status(pk, A[plat])
    assert st[0] == "Not_Reviewed", (plat, stig, cid, st)   # needs review until signed: not pass, not the scanner result
    res = q("SELECT * FROM linux_evid_results WHERE asset_id=? AND rule=? AND bucket='b64' ORDER BY id DESC", (A[plat], cid))
    assert res and res[0]["proposed_by"] == "rule:b64" and not res[0]["signoff_by"], (plat, cid, [dict(r) for r in res])
    assert len({r["rule"] for r in res}) == 1
    others = q("SELECT * FROM linux_evid_results WHERE asset_id=? AND rule=? AND bucket!='b64'", (A[plat], cid))
    assert not others, (cid, [dict(r) for r in others])
assert rows == 10, rows   # 9 ids, CISC-ND-001450 is on two frameworks here... counted per framework row
ok("after a scan, every owned row is Not_Reviewed (needs review) and its only decision row is the unsigned rule:b64 proposal")

# the scanner checks still ran and left their result on the owned rows as a rule artifact
hints = q("SELECT a.asset_id, a.rule_id, c.ctrl_id FROM stv_rule_art a JOIN fw_controls c ON c.id=a.control_pk")
got = {(h["rule_id"], h["ctrl_id"]) for h in hints}
assert ("FGT-04", "FGFW-ND-000295") in got, sorted(got)
ok("scanner results stay on the row as a rule artifact: " + ", ".join(sorted(f"{r}->{c}" for r, c in got)))

# a binding that is not owned still fills: FGT-04 -> FNFG-FW-000100
pk = PK[("forti", "Fortinet_FortiGate_Firewall", "FNFG-FW-000100")]
assert status(pk, A["forti"])[0] in ("NotAFinding", "Open"), status(pk, A["forti"])
ok("FGT-04 still sets its other STIG row (FNFG-FW-000100)")

# a status that an older scanner run left on an owned row is reset to needs review by the next run, unless a person signed the proposal
from app import content
pk = PK[("forti", "Fortinet_FortiGate_Firewall_NDM", "FGFW-ND-000295")]
content.set_status(A["forti"], pk, "NotAFinding", "config-audit", "auto", details="old scanner result")
npf.run_asset(A["forti"], fx("forti_pass.conf"), None, None, "live pull")
assert status(pk, A["forti"])[0] == "Not_Reviewed", status(pk, A["forti"])
pk2 = PK[("pan", "Palo_Alto_Networks_NDM", "PANW-NM-000046")]
content.set_status(A["pan"], pk2, "Open", "someone", "manual", details="person's own status")
npf.run_asset(A["pan"], fx("pan_pass.xml"), None, None, "live pull")
assert status(pk2, A["pan"])[0] == "Open", status(pk2, A["pan"])
ok("an unsigned B-64 row resets a status the scanner left earlier to needs review, and leaves a person's manual status alone")
# signing the proposal makes the B-64 decision count
rid = q("SELECT id FROM linux_evid_results WHERE asset_id=? AND rule='FGFW-ND-000295' AND bucket='b64' ORDER BY id DESC LIMIT 1", (A["forti"],), one=True)["id"]
ex("UPDATE linux_evid_results SET signoff_by='isa', signoff_verdict='pass', signoff_ts=? WHERE id=?", (now(), rid))
le.apply_result(rid, who="isa")
assert status(PK[("forti", "Fortinet_FortiGate_Firewall_NDM", "FGFW-ND-000295")], A["forti"])[0] == "NotAFinding"
ok("once the B-64 proposal is signed, the row takes the signed verdict")

# a signed row keeps its signed verdict when the evidence is run again
npf.run_asset(A["forti"], fx("forti_pass.conf"), None, None, "live pull")
assert status(PK[("forti", "Fortinet_FortiGate_Firewall_NDM", "FGFW-ND-000295")], A["forti"])[0] == "NotAFinding"
ok("a signed B-64 row keeps its signed verdict on the next run")
print("ALL PASS")
