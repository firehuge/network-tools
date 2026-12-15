"""Unit tests: SSG datastream choice for RHEL clones (LS-01), mostly-notapplicable detection, STIG auto-fill by V-ID (LS-05)."""
import os, sys, tempfile
D = tempfile.mkdtemp(); os.environ.setdefault("ITOPS_DB", os.path.join(D, "t.db"))
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT)
from app import scanner, content
from app.db import q, ex, init as db_init

BENCH = '<xccdf-1.2:Benchmark id="b">{plat}<xccdf-1.2:version>1</xccdf-1.2:version></xccdf-1.2:Benchmark>'
def _ds(d, name, plats):
    p = os.path.join(d, name); open(p, "w").write("<root>" + BENCH.format(plat="".join(f'<xccdf-1.2:platform idref="{c}"/>' for c in plats)) + "</root>"); return p

def test_candidates_prefer_clone_content():
    assert scanner.ssg_candidates({"ID": "rocky", "VERSION_ID": "9.9"}) == ["ssg-rl9-ds.xml", "ssg-rhel9-ds.xml"]
    assert scanner.ssg_candidates({"ID": "rocky", "VERSION_ID": "10.3"}) == ["ssg-rl10-ds.xml", "ssg-rhel10-ds.xml"]
    assert scanner.ssg_candidates({"ID": "almalinux", "VERSION_ID": "9.5"}) == ["ssg-almalinux9-ds.xml", "ssg-rhel9-ds.xml"]
    assert scanner.ssg_candidates({"ID": "ol", "VERSION_ID": "9.4"}) == ["ssg-ol9-ds.xml", "ssg-rhel9-ds.xml"]
    assert scanner.ssg_candidates({"ID": "centos", "VERSION_ID": "9"})[0] == "ssg-cs9-ds.xml"
    assert scanner.ssg_candidates({"ID": "rhel", "VERSION_ID": "9.4"}) == ["ssg-rhel9-ds.xml"]
    assert scanner.ssg_candidates({"ID": "ubuntu", "VERSION_ID": "22.04"}) == ["ssg-ubuntu2204-ds.xml"]
    assert scanner.ssg_candidates({"ID": "somelinux", "ID_LIKE": "rhel centos fedora", "VERSION_ID": "9.1"}) == ["ssg-rhel9-ds.xml"]
    assert scanner.ssg_candidates({"ID": "plan9"}) == []

def test_datastream_lookup_order(tmp_path, monkeypatch):
    d = str(tmp_path); monkeypatch.setattr(scanner, "SSG_DIRS", [d])
    rocky = {"ID": "rocky", "VERSION_ID": "9.9"}
    _ds(d, "ssg-rhel9-ds.xml", ["cpe:/o:redhat:enterprise_linux:9"])
    assert os.path.basename(scanner.ssg_datastream(rocky)) == "ssg-rhel9-ds.xml"      # upstream zip has no rl9: fall back to RHEL
    _ds(d, "ssg-rl9-ds.xml", ["cpe:/o:redhat:enterprise_linux:9", "cpe:/o:rocky:rocky:9"])
    assert os.path.basename(scanner.ssg_datastream(rocky)) == "ssg-rl9-ds.xml"        # distro content wins when present
    assert os.path.basename(scanner.ssg_datastream({"ID": "rhel", "VERSION_ID": "9.4"})) == "ssg-rhel9-ds.xml"
    assert scanner.ssg_datastream({"ID": "rocky", "VERSION_ID": "8.9"}) is None

def test_clone_platform_relax(tmp_path, monkeypatch):
    d = str(tmp_path); monkeypatch.setattr(scanner, "SSG_DIRS", [d])
    rhel = _ds(d, "ssg-rhel9-ds.xml", ["cpe:/o:redhat:enterprise_linux:9"])
    rl = _ds(d, "ssg-rl9-ds.xml", ["cpe:/o:redhat:enterprise_linux:9", "cpe:/o:rocky:rocky:9"])
    rocky = {"ID": "rocky", "VERSION_ID": "9.9"}
    assert scanner.clone_needs_relax(rhel, rocky) and not scanner.clone_needs_relax(rl, rocky)
    assert not scanner.clone_needs_relax(rhel, {"ID": "rhel", "VERSION_ID": "9.4"})
    out = scanner.relax_clone_platform(rhel, rocky)
    assert out != rhel and os.path.basename(out) == "ssg-rhel9-rocky9-ds.xml"
    assert "platform idref" not in open(out).read() and "platform idref" in open(rhel).read()   # copy changed, original untouched
    assert scanner.relax_clone_platform(rhel, rocky) == out                                     # cached
    assert scanner.relax_clone_platform(rl, rocky) == rl
    assert scanner.relax_clone_platform(rhel, {"ID": "rhel", "VERSION_ID": "9.4"}) == rhel

def test_mostly_not_applicable():
    na = [("r", "notapplicable", None)] * 477; ns = [("r", "notselected", None)] * 100
    assert scanner.mostly_not_applicable(na + ns) == (True, 477, 477)
    normal = [("r", "fail", None)] * 261 + [("r", "pass", None)] * 162 + [("r", "notapplicable", None)] * 44 + [("r", "notchecked", None)] * 10
    assert scanner.mostly_not_applicable(normal)[0] is False
    assert scanner.mostly_not_applicable([("r", "notselected", None)])[0] is False
    assert scanner.mostly_not_applicable([("r", "notapplicable", None)] * 9 + [("r", "pass", None)])[0] is True

def test_ssg_rules_reads_v_ids(tmp_path):
    ds = tmp_path / "ds.xml"
    ds.write_text('''<root xmlns:x="http://checklists.nist.gov/xccdf/1.2"><Rule id="xccdf_org.ssgproject.content_rule_a"><title>A</title>
      <reference href="https://www.cyber.mil/stigs/srg-stig-tools/">V-257777</reference><reference href="https://www.cyber.mil/stigs/srg-stig-tools/#v">SV-257777r1_rule</reference></Rule>
      <Rule id="xccdf_org.ssgproject.content_rule_b"><title>B</title><reference href="https://www.cyber.mil/">RHEL-09-211010</reference></Rule></root>''')
    scanner._BENCH.clear(); r = scanner.ssg_rules(str(ds))
    assert r["xccdf_org.ssgproject.content_rule_a"]["stig_v"] == ["V-257777"] and r["xccdf_org.ssgproject.content_rule_a"]["stig"] == []
    assert r["xccdf_org.ssgproject.content_rule_b"]["stig"] == ["RHEL-09-211010"]

def test_auto_fill_matches_v_id():
    db_init(); content.init8()
    fid, _ = content.save_framework("stig:ls05_test", "LS05 synthetic STIG", "V1R1", "stig",
        [dict(ctrl_id="RHEL-09-211010", vuln_id="V-257777", rule_id="SV-257777r1_rule", title="t1", severity="medium"),
         dict(ctrl_id="RHEL-09-211020", vuln_id="V-257779", rule_id="SV-257779r1_rule", title="t2", severity="medium")], "test")
    aid = ex("INSERT INTO assets(name,ip) VALUES('LS05-ASSET','192.0.2.55')")
    ex("INSERT OR IGNORE INTO asset_frameworks(asset_id,framework_id) VALUES(?,?)", (aid, fid))
    n = content.auto_fill(aid, [dict(ctrl_id="V-257777", vuln_id="V-257777", status="Open", fw_kind="stig"),
                                dict(ctrl_id="RHEL-09-211020", status="NotAFinding", fw_kind="stig")], "oscap")
    assert n == 2
    st = {r["ctrl_id"]: r["status"] for r in q("SELECT c.ctrl_id, k.status FROM checklist k JOIN fw_controls c ON c.id=k.control_pk WHERE k.asset_id=?", (aid,))}
    assert st == {"RHEL-09-211010": "Open", "RHEL-09-211020": "NotAFinding"}
