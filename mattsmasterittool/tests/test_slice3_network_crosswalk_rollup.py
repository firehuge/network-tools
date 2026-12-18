"""MMIT 0.44 Slice 3: network/firewall proofs roll up into framework crosswalks (PCI-DSS 4.0) and
FedRAMP Rev 5 / DoD IL4-IL5 overlays.

Vendors: PAN-OS, FortiGate, Junos, Cisco IOS-XE, pfSense, F5 BIG-IP. Uses the real network evidence engine
(app/compliance/net_proofs.py) on the repo's synthetic pass/fail fixtures, the real pfSense scanner path
(scanner.compliance_network, config fetch stubbed), and checklist rows in the DISA zero-padded form (SC-07 (05)).
Offline, own temp DB, 192.0.2.x documentation IPs only, temp directory removed in finally:.
"""
from __future__ import annotations

import io
import json
import os
import shutil
import sys
import tempfile
import zipfile

D = tempfile.mkdtemp(prefix="mmit_slice3_net_")
os.environ["ITOPS_DB"] = os.path.join(D, "test.db")
os.environ["DATA_DIR"] = D
for _k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[_k] = "0"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from app.db import ex, now, q  # noqa: E402
from app.compliance import auditor_export, linux_evidence as le, net_proofs as npf  # noqa: E402
from app.p4 import crosswalks as CW, tenancy as ten  # noqa: E402

FIX = os.path.join(ROOT, "tests", "fixtures", "b64")
OVERLAYS = ("fedramp_rev5_low", "fedramp_rev5_moderate", "fedramp_rev5_high", "dod_il4", "dod_il5")
PCI_FOCUS = ("1.2", "1.3", "1.4", "2.2", "4.2", "10.2", "10.3", "10.4", "10.5", "10.6")
PCI_MANUAL = ("1.1", "9.2", "9.4", "12.1", "12.6", "12.8")


def ok(msg: str) -> None:
    print("PASS", msg)


def _org(name: str) -> int:
    return ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?, NULL, ?)", (name, now()))


def _asset(name: str, typ: str, vendor: str, model: str, org: int, n: int) -> int:
    return ex("INSERT INTO assets(name, type, vendor, model, ip, org_id) VALUES(?,?,?,?,?,?)", (name, typ, vendor, model, f"192.0.2.{n}", org))


def _fixture(fn: str) -> str:
    with open(os.path.join(FIX, fn), encoding="utf-8") as f:
        return f.read()


def _assign_vendor_stigs(aid: int, prefix: str) -> None:
    for f in q("SELECT id FROM frameworks WHERE kind='stig' AND key LIKE ?", (f"stig:{prefix}%",)):
        ex("INSERT OR IGNORE INTO asset_frameworks(asset_id, framework_id) VALUES(?,?)", (aid, f["id"]))


def _evid(aid: int) -> dict[str, dict]:
    """Latest network evidence row per rule."""
    out: dict[str, dict] = {}
    for r in q("SELECT * FROM linux_evid_results WHERE asset_id=? AND domain='network' ORDER BY id DESC", (aid,)):
        out.setdefault(r["rule"], dict(r))
    return out


def _sign_b64(aid: int, rules: tuple[str, ...]) -> dict[str, str]:
    """E-sign each B-64 proposal with its own proposed verdict (what a reviewer confirming the proposal does)."""
    rows = _evid(aid)
    signed = {}
    for rid in rules:
        r = rows[rid]
        assert r["bucket"] == "b64" and r["verdict"] == "review" and r["proposed_verdict"] in ("pass", "fail"), (rid, r["bucket"], r["verdict"], r["proposed_verdict"])
        le.signoff(r["id"], "isso_test", r["proposed_verdict"], "fixture review")
        signed[rid] = r["proposed_verdict"]
    return signed


def _expect(pos: dict, ids: list[str]) -> str:
    p = sum(pos.get(c, {}).get("pass", 0) for c in ids)
    f = sum(pos.get(c, {}).get("fail", 0) for c in ids)
    return "partial" if p and f else "not_satisfied" if f else "satisfied" if p else "manual_needed"


def _pci(org: int) -> dict[str, dict]:
    return {r["id"]: r for r in CW.evaluate_crosswalk("pci_dss_4", org)["requirements"]}


def _ov(key: str, org: int) -> tuple[dict[str, str], dict[str, str], dict]:
    ev = CW.evaluate_overlay(key, org)
    return {c["control_id"]: c["status"] for c in ev["controls"]}, {e["id"]: e["status"] for e in ev["additional_requirements"]}, ev


def _pf_fixture() -> tuple[str, str]:
    src = open(os.path.join(ROOT, "tests", "test_vyos_ros_pfsense.py"), encoding="utf-8").read()
    ns: dict = {}
    exec(src[src.index("PF = "):src.index('r = ev("pfsense"')], ns)
    hdr = "# MMIT_SOURCE mode=full_cli\n"
    return hdr + ns["PF"], hdr + ns["PF_HARD"]


class _Job:
    id = 1

    def __init__(self):
        self.dir = D

    def log(self, _m):
        pass


def run_all() -> None:
    from app import db as _db, scanner
    import app.p4 as _p4
    _db.init()
    _p4.init13()

    # Library: network STIG rule metadata (rule id, V-ID, NIST) as an operator import would store it.
    rules = json.load(open(os.path.join(ROOT, "app", "p4", "data", "network_manual_rules.json"), encoding="utf-8"))
    fwmap: dict[str, int] = {}
    for r in rules:
        k = "stig:" + r["stig"].lower()
        if k not in fwmap:
            fwmap[k] = ex("INSERT INTO frameworks(key,name,version,kind) VALUES(?,?,?,'stig')", (k, r["stig"], "lib"))
        ex("INSERT OR IGNORE INTO fw_controls(framework_id,ctrl_id,vuln_id,title,severity,nist) VALUES(?,?,?,?,?,?)",
           (fwmap[k], r["rule_id"], r["v_id"], "rule", r["severity"], r["nist"]))

    org_a = _org("Org A")        # pass proofs
    org_b = _org("Org B")        # fail proofs
    org_c = _org("Org C")        # network evidence with NO STIG library assigned
    org_d = _org("Org D")        # checklist stored in DISA zero-padded / enhancement form

    vendors = {
        "pan": ("Firewall", "Palo Alto", "PA-VM", "palo_alto", "pan_pass.xml", "pan_fail.xml"),
        "forti": ("Firewall", "Fortinet", "FortiGate VM", "fortinet_fortigate", "forti_pass.conf", "forti_fail.conf"),
        "junos": ("Firewall", "Juniper", "vSRX", "juniper_srx", "junos_pass.conf", "junos_fail.set"),
        "ios": ("Router", "Cisco", "C8000V", "cisco_ios_xe", "ios_pass.cfg", "ios_fail.cfg"),
        "f5": ("Load Balancer", "F5", "BIG-IP VE", "f5_big", "f5_pass.conf", "f5_fail.conf"),
    }
    A: dict[tuple[str, str], int] = {}
    n = 10
    for org, side in ((org_a, "pass"), (org_b, "fail")):
        for v, (typ, ven, model, prefix, fp, ff) in vendors.items():
            n += 1
            aid = _asset(f"{v}-{side}", typ, ven, model, org, n)
            A[(v, side)] = aid
            _assign_vendor_stigs(aid, prefix)
            res = npf.run_asset(aid, _fixture(fp if side == "pass" else ff), None)
            assert res and res["n"] > 0, (v, side, res)
    ok("network evidence engine evaluated pass and fail fixtures for PAN-OS, FortiGate, Junos, IOS-XE, F5")

    # ---------------------------------------------------------------- normalization helpers
    for raw, want in (("SC-07", ["SC-7"]), ("SC-7(5)", ["SC-7"]), ("SC-07 (05)", ["SC-7"]), ("SC-07(05)", ["SC-7"]),
                      ("SC-7(17);CM-6", ["SC-7", "CM-6"]), ("AU-12;CM-6", ["AU-12", "CM-6"]), ("V-228838", []), ("PFS-05", [])):
        assert CW._norm_nist(raw) == want, (raw, CW._norm_nist(raw))
    ok("control-id normalization: SC-07 -> SC-7, SC-7(5) / SC-07 (05) -> SC-7, multi-control lists split, V-IDs ignored")

    # ---------------------------------------------------------------- B-64 proposals are not scored until signed (honest Type B)
    ios_pass = _evid(A[("ios", "pass")])
    assert ios_pass["CISC-RT-000400"]["proposed_verdict"] == "pass" and ios_pass["CISC-RT-000400"]["verdict"] == "review"
    auto_sc7_pass = q("SELECT COUNT(*) n FROM checklist k JOIN fw_controls c ON c.id=k.control_pk JOIN assets a ON a.id=k.asset_id "
                     "WHERE a.org_id=? AND k.status='NotAFinding' AND c.nist LIKE '%SC-7%'", (org_a,), one=True)["n"]
    pa = CW.nist_posture(org_a)
    assert pa.get("SC-7", {}).get("pass", 0) == auto_sc7_pass, (pa.get("SC-7"), auto_sc7_pass)
    unsigned = [r for (v, s), aid in A.items() for r in _evid(aid).values() if r["bucket"] == "b64" and not r["signoff_by"]]
    assert unsigned and all(r["verdict"] == "review" for r in unsigned)
    ok("unsigned B-64 proposals (e.g. IOS-XE deny-by-default SC-7) do not count as pass or fail")

    # Sign B-64 proposals with their proposed verdict.
    b64_pick = {
        "pan": ("PANW-AG-000051",),                      # SC-7(5)
        "forti": ("FNFG-FW-000105",),                     # AU-5(2)
        "junos": ("JUSX-AG-000128", "JUSX-DM-000007"),    # SC-7(5), AU-12;CM-6
        "ios": ("CISC-RT-000400", "CISC-RT-000240"),      # SC-7, SC-7(5)
        "f5": ("F5BI-FW-300020",),                       # SC-7(5)
    }
    signed: dict[tuple[str, str], dict[str, str]] = {}
    for side in ("pass", "fail"):
        for v, picks in b64_pick.items():
            signed[(v, side)] = _sign_b64(A[(v, side)], picks)
    for v in b64_pick:
        assert set(signed[(v, "pass")].values()) == {"pass"}, (v, signed[(v, "pass")])
        assert set(signed[(v, "fail")].values()) == {"fail"}, (v, signed[(v, "fail")])
    ok("signed B-64 verdicts recorded: pass side pass, fail side fail (SC-7 enhancements incl. SC-7(5))");

    # ---------------------------------------------------------------- per-vendor contribution (checklist filled by the evidence engine)
    def vendor_status(aid: int, ctrl: str) -> set[str]:
        rows = q("SELECT k.status FROM checklist k JOIN fw_controls c ON c.id=k.control_pk WHERE k.asset_id=? AND c.ctrl_id=?", (aid, ctrl))
        return {r["status"] for r in rows}

    expect = {  # vendor: [(rule, pass-side status, fail-side status)]
        "pan": [("PANW-AG-000051", "NotAFinding", "Open"), ("PANW-AG-000149", "NotAFinding", "Open"), ("PANW-NM-000051", "Open", "Open")],
        "forti": [("FNFG-FW-000105", "NotAFinding", "Open"), ("FGFW-ND-000105", "Open", "Open")],
        "junos": [("JUSX-AG-000128", "NotAFinding", "Open"), ("JUSX-DM-000007", "NotAFinding", "Open"), ("JUSX-DM-000087", "Open", "Open")],
        "ios": [("CISC-RT-000400", "NotAFinding", "Open"), ("CISC-RT-000240", "NotAFinding", "Open"), ("CISC-ND-000980", "Open", "Open")],
        "f5": [("F5BI-FW-300020", "NotAFinding", "Open"), ("F5BI-VN-300025", "Open", "Open")],
    }
    for v, rows in expect.items():
        for rid, sp, sf in rows:
            assert vendor_status(A[(v, "pass")], rid) == {sp}, (v, rid, vendor_status(A[(v, "pass")], rid))
            assert vendor_status(A[(v, "fail")], rid) == {sf}, (v, rid, vendor_status(A[(v, "fail")], rid))
    ok("each vendor's decided proofs land on its STIG checklist rows (PAN-OS, FortiGate, Junos, IOS-XE, F5)")

    # ---------------------------------------------------------------- pfSense through the real scanner path
    pf_bad, pf_good = _pf_fixture()
    fips_fw = q("SELECT id FROM frameworks WHERE key='fips:140-3'", one=True)["id"]
    PF: dict[str, int] = {}
    for org, side, cfg in ((org_a, "pass", pf_good), (org_b, "fail", pf_bad)):
        n += 1
        aid = _asset(f"pf-{side}", "Firewall", "pfSense", "pfSense", org, n)
        PF[side] = aid
        ex("INSERT INTO asset_frameworks(asset_id, framework_id) VALUES(?,?)", (aid, fips_fw))
        scanner.fetch_config = lambda job, a, vendor, _c=cfg: _c
        assert scanner.compliance_network(_Job(), dict(q("SELECT * FROM assets WHERE id=?", (aid,), one=True)))
    pf_rows = {s: q("SELECT c.ctrl_id, c.nist, k.status FROM checklist k JOIN fw_controls c ON c.id=k.control_pk WHERE k.asset_id=?", (PF[s],)) for s in PF}
    assert [(r["ctrl_id"], r["nist"], r["status"]) for r in pf_rows["pass"]] == [("FIPS-05", "SC-13", "NotAFinding")], pf_rows["pass"]
    ok("pfSense: scanner checks run, but only the FIPS/SNMP check (FIPS-05 -> SC-13) is persisted; DISA has no pfSense STIG (Type B gap)")

    # FIPS checklist proofs for SC-13 on the other vendors (PAN-09 / FGT-07 FIPS-CC mode land on FIPS-01 -> SC-13).
    fips01 = q("SELECT id FROM fw_controls WHERE framework_id=? AND ctrl_id='FIPS-01'", (fips_fw,), one=True)["id"]
    for v in ("pan", "forti", "junos", "ios", "f5"):
        for side, st in (("pass", "NotAFinding"), ("fail", "Open")):
            aid = A[(v, side)]
            ex("INSERT OR IGNORE INTO asset_frameworks(asset_id, framework_id) VALUES(?,?)", (aid, fips_fw))
            ex("INSERT INTO checklist(asset_id, control_pk, status, source, who) VALUES(?,?,?,'auto','config-audit')", (aid, fips01, st))

    # ---------------------------------------------------------------- Org A (pass) rollup
    pa = CW.nist_posture(org_a)
    for c in ("SC-7", "SC-13", "AU-12"):
        assert pa.get(c, {}).get("pass", 0) > 0 and pa.get(c, {}).get("fail", 0) == 0, (c, pa.get(c))
    pci_a = _pci(org_a)
    # The PAN-OS "pass" fixture still fails some automated CM-6 rules, so Req 1.2 (SC-7, CM-3, CM-6) is honestly partial.
    assert pci_a["1.2"]["status"] == _expect(pa, pci_a["1.2"]["nist_800_53"]) and pci_a["1.2"]["status"] in ("satisfied", "partial"), pci_a["1.2"]
    assert pci_a["1.4"]["status"] == "satisfied", pci_a["1.4"]
    assert pci_a["4.2"]["status"] == "satisfied", pci_a["4.2"]       # SC-13 from FIPS proofs incl. pfSense FIPS-05
    assert pci_a["10.2"]["status"] == "satisfied", pci_a["10.2"]     # AU-12 from signed Junos audit-record proof
    for rid in PCI_MANUAL:
        assert pci_a[rid]["mode"] == "manual_only" and pci_a[rid]["status"] == "manual_needed", (rid, pci_a[rid]["status"])
    ok("Org A: PCI-DSS 4.0 Req 1 (1.2, 1.4), Req 4 (4.2) and Req 10 (10.2) satisfied from passing network proofs; manual controls stay Type C")

    for key in OVERLAYS:
        c, extra, ev = _ov(key, org_a)
        assert c["SC-7"] == "satisfied" and c["SC-13"] == "satisfied" and c["AU-12"] == "satisfied", (key, c["SC-7"], c["SC-13"], c["AU-12"])
        assert ev["sprs_isolated"] is True and ev["parameters"], key
    ok("Org A: FedRAMP Rev 5 Low/Moderate/High and DoD IL4/IL5 overlays show SC-7, SC-13, AU-12 satisfied")

    for rid in PCI_FOCUS:
        if pci_a[rid]["mode"] != "manual_only":
            assert pci_a[rid]["status"] == _expect(pa, pci_a[rid]["nist_800_53"]), (rid, pci_a[rid])
    ok("Org A: every PCI Req 1/2/4/10 auto requirement equals the status derived from its mapped 800-53 network proofs")

    # ---------------------------------------------------------------- Org B (fail) rollup
    pb = CW.nist_posture(org_b)
    for c in ("SC-7", "CM-6", "SC-13", "AU-12", "IA-2"):
        assert pb.get(c, {}).get("fail", 0) > 0, (c, pb.get(c))
    pci_b = _pci(org_b)
    for rid in ("1.2", "1.3", "1.4"):
        assert pci_b[rid]["status"] in ("not_satisfied", "partial") and pci_b[rid]["fail_count"] > 0, (rid, pci_b[rid]["status"])
        assert pci_b[rid]["status"] == _expect(pb, pci_b[rid]["nist_800_53"]), (rid, pci_b[rid])
    assert pci_b["2.2"]["status"] in ("not_satisfied", "partial"), pci_b["2.2"]["status"]
    assert pci_b["4.2"]["status"] in ("not_satisfied", "partial"), pci_b["4.2"]["status"]
    for rid in PCI_MANUAL:
        assert pci_b[rid]["status"] == "manual_needed", (rid, pci_b[rid]["status"])
    ok("Org B: PCI-DSS 4.0 Req 1 not satisfied, Req 2 / Req 4 failing from network proofs; manual controls stay Type C")

    for key in OVERLAYS:
        c, extra, ev = _ov(key, org_b)
        for cid in ("SC-7", "SC-13", "CM-6", "IA-2"):
            assert c[cid] in ("not_satisfied", "partial"), (key, cid, c[cid])
        assert c["AU-12"] in ("not_satisfied", "partial"), (key, c["AU-12"])
    c4, extra4, ev4 = _ov("dod_il4", org_b)
    assert extra4["DOD-IL4-STIG"] in ("not_satisfied", "partial") and extra4["DOD-IL4-SCCA"] == "manual_needed"
    assert "FIPS" in ev4["parameters"].get("sc-13_prm_1", "") and ev4["parameters"].get("sc-7_prm_1")
    cm, extram, evm = _ov("fedramp_rev5_moderate", org_b)
    assert extram["FR-MOD-FIPS"] in ("not_satisfied", "partial") and extram["FR-MOD-3PAO"] == "manual_needed"
    assert "FIPS" in evm["parameters"].get("sc-13_prm_1", "")
    ok("Org B: overlays show SC-7, SC-13 (FIPS), CM-6, IA-2, AU-12 failing; FIPS extra requirements fail; agency-only items stay manual")

    # ---------------------------------------------------------------- cross-tenant isolation
    pci_a2 = _pci(org_a)
    assert {k: v["status"] for k, v in pci_a2.items()} == {k: v["status"] for k, v in pci_a.items()}
    assert pci_a2["4.2"]["status"] == "satisfied"
    assert CW.nist_posture(org_a).get("SC-7", {}).get("fail", 0) == 0
    for key in OVERLAYS:
        c, _, _ = _ov(key, org_a)
        assert c["SC-7"] == "satisfied" and c["SC-13"] == "satisfied", (key, c["SC-7"], c["SC-13"])
    ok("cross-tenant isolation: Org B firewall failures never enter Org A PCI / FedRAMP / DoD rollups")

    # ---------------------------------------------------------------- fix 1: evidence with no STIG library assigned
    n += 1
    c_pan = _asset("pan-nolib", "Firewall", "Palo Alto", "PA-VM", org_c, n)
    npf.run_asset(c_pan, _fixture("pan_pass.xml"), None)
    assert q("SELECT COUNT(*) n FROM checklist WHERE asset_id=?", (c_pan,), one=True)["n"] == 0
    pc = CW.nist_posture(org_c)
    assert "RA-5" not in pc, pc.get("RA-5")
    assert pc.get("CM-7", {}).get("pass", 0) >= 1, pc
    c22 = _pci(org_c)["2.2"]
    assert c22["pass_count"] >= 1 and c22["status"] == _expect(pc, c22["nist_800_53"]), c22
    n += 1
    c_ios = _asset("ios-nolib", "Router", "Cisco", "C8000V", org_c, n)
    npf.run_asset(c_ios, _fixture("ios_fail.cfg"), None)
    b = _evid(c_ios)["CISC-RT-000400"]
    assert b["verdict"] == "review"
    pc = CW.nist_posture(org_c)
    assert pc.get("SC-7", {}).get("fail", 0) == 0, pc.get("SC-7")   # unsigned proposal is not a failure
    le.signoff(b["id"], "isso_test", "fail", "deny-by-default missing")
    pc = CW.nist_posture(org_c)
    assert pc.get("SC-7", {}).get("fail", 0) >= 1, pc.get("SC-7")   # signed failure rolls up without a checklist row
    assert _pci(org_c)["1.3"]["status"] in ("not_satisfied", "partial")
    assert "RA-5" not in pc
    ok("fix: network evidence on devices without an assigned STIG library rolls up (passes and signed fails); unsigned stays unscored; no RA-5 misattribution")

    # ---------------------------------------------------------------- fix 2 / normalization: DISA zero-padded ids with enhancements
    fw_d = ex("INSERT INTO frameworks(key,name,version,kind) VALUES('stig:test_padded','Padded STIG','x','stig')")
    n += 1
    d_fw = _asset("f5-padded", "Load Balancer", "F5", "BIG-IP VE", org_d, n)
    ex("INSERT INTO asset_frameworks(asset_id, framework_id) VALUES(?,?)", (d_fw, fw_d))
    for cid, nist, st in (("PAD-1", "SC-07 (05)", "Open"), ("PAD-2", "CM-06", "NotAFinding"), ("PAD-3", "AU-02", "NotAFinding")):
        pk = ex("INSERT INTO fw_controls(framework_id,ctrl_id,title,severity,nist) VALUES(?,?,?,?,?)", (fw_d, cid, "rule", "CAT II", nist))
        ex("INSERT INTO checklist(asset_id, control_pk, status) VALUES(?,?,?)", (d_fw, pk, st))
    pd = CW.nist_posture(org_d)
    assert pd["SC-7"]["fail"] == 1 and pd["CM-6"]["pass"] == 1 and pd["AU-2"]["pass"] == 1, pd
    assert _pci(org_d)["1.2"]["status"] == "partial" and _pci(org_d)["10.2"]["status"] == "satisfied"
    assert _ov("dod_il5", org_d)[0]["SC-7"] == "not_satisfied"
    ok("zero-padded / enhancement NIST ids (SC-07 (05), CM-06, AU-02) roll up to SC-7, CM-6, AU-2")

    # ---------------------------------------------------------------- SPRS stays on 800-171
    before = q("SELECT COUNT(*) n FROM sprs_assess", one=True)["n"]
    for key in OVERLAYS:
        CW.set_pack_enabled(org_b, "overlay", key, True, "isso_b")
    CW.set_pack_enabled(org_b, "crosswalk", "pci_dss_4", True, "isso_b")
    CW.evaluate_crosswalk("pci_dss_4", org_b)
    assert q("SELECT COUNT(*) n FROM sprs_assess", one=True)["n"] == before
    ok("SPRS stays isolated on NIST 800-171 (enabling PCI / FedRAMP / DoD packs writes no SPRS assessment)")

    # ---------------------------------------------------------------- Auditor ZIP / PDF
    CW.set_pack_enabled(org_a, "crosswalk", "pci_dss_4", True, "isso_a")
    CW.set_pack_enabled(org_a, "overlay", "fedramp_rev5_moderate", True, "isso_a")
    for org, who, want in ((org_a, "isso_a", "satisfied"), (org_b, "isso_b", "not_satisfied")):
        bundle = auditor_export.collect(org_id=org, include_pii=False, requester=who)
        zb, man = auditor_export.build_zip(bundle)
        assert auditor_export.verify_zip(zb)["ok"]
        with zipfile.ZipFile(io.BytesIO(zb)) as zf:
            names = zf.namelist()
            assert "crosswalks.json" in names and "overlays.json" in names, names
            cws = json.loads(zf.read("crosswalks.json"))
            ovs = json.loads(zf.read("overlays.json"))
            pdf = zf.read("executive-summary.pdf")
        assert pdf[:4] == b"%PDF"
        pci = next(c for c in cws if c["key"] == "pci_dss_4")
        row = {r["id"]: r for r in pci["requirements"]}
        live = _pci(org)
        assert row["1.2"]["status"] == live["1.2"]["status"], (org, row["1.2"]["status"])
        assert row["1.2"]["fail_count"] == live["1.2"]["fail_count"]
        if org == org_b:
            assert row["1.2"]["fail_count"] > 0 and row["1.2"]["status"] in ("partial", "not_satisfied")
        else:
            assert row["1.2"]["pass_count"] > 0
        keys = {o["key"] for o in ovs}
        assert ("fedramp_rev5_moderate" in keys) if org == org_a else set(OVERLAYS) <= keys
        for o in ovs:
            sc7 = next(c for c in o["controls"] if c["control_id"] == "SC-7")
            live_sc7 = _ov(o["key"], org)[0]["SC-7"]
            assert sc7["status"] == live_sc7 == want, (org, o["key"], sc7["status"], live_sc7)
        assert not CW.is_pack_enabled(org_c, "crosswalk", "pci_dss_4")
    bundle_c = auditor_export.collect(org_id=org_c, include_pii=False, requester="isso_c")
    assert not bundle_c.get("crosswalks") and not bundle_c.get("overlays")
    ok("Auditor ZIP/PDF include rolled-up PCI-DSS 4.0 and overlay results per org; orgs without enabled packs get none")

    print("ALL SLICE 3 NETWORK CROSSWALK ROLLUP TESTS PASS")


if __name__ == "__main__":
    try:
        run_all()
    finally:
        shutil.rmtree(D, ignore_errors=True)
