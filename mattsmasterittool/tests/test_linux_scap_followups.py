"""Unit tests: Linux SCAP follow-ups (LS-06..LS-10) - pure helpers."""
import os, sys, tempfile
D = tempfile.mkdtemp(); os.environ.setdefault("ITOPS_DB", os.path.join(D, "t.db"))
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT)
import pytest
from app.compliance import linux_scans as ls

@pytest.mark.parametrize("opts,want", [({}, [None]), ({"profile": "stig"}, ["stig"]), ({"profiles": "stig, cis_server_l1"}, ["stig", "cis_server_l1"]),
                                       ({"profiles": ["stig", " cis "]}, ["stig", "cis"]), ({"profiles": "stig cis", "profile": "x"}, ["stig", "cis"]), ({"profiles": ""}, [None])])
def test_wanted_profiles(opts, want): assert ls.wanted_profiles(opts) == want


def test_ssg_meta(tmp_path):
    p = tmp_path / "ssg-x-ds.xml"
    p.write_text('<ds:data-stream-collection xmlns:ds="x"><ds:data-stream id="d" timestamp="2026-12-13T00:00:00"/><xccdf-1.2:version update="https://github.com/ComplianceAsCode/content/releases/latest">0.1.83</xccdf-1.2:version></ds:data-stream-collection>')
    assert ls.ssg_meta(str(p)) == {"date": "2026-12-13", "version": "0.1.83"}
    q2 = tmp_path / "other.xml"; q2.write_text('<a><status date="2025-01-02">draft</status></a>')
    assert ls.ssg_meta(str(q2)) == {"date": "2025-01-02"}
    assert ls.ssg_meta(str(tmp_path / "missing.xml")) == {}


def test_xccdf_score_and_severity(tmp_path):
    from app import scanner
    p = tmp_path / "r.xml"
    p.write_text('<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2"><TestResult id="t"><score system="urn:xccdf:scoring:default" maximum="100.000000">44.109425</score></TestResult></Benchmark>')
    assert scanner.parse_xccdf_score(str(p)) == 44.11
    p.write_text('<Benchmark><TestResult id="t"></TestResult></Benchmark>'); assert scanner.parse_xccdf_score(str(p)) is None
    p.write_text('<Benchmark></Benchmark>'); assert scanner.parse_xccdf_score(str(p)) is None
    assert [scanner.xccdf_sev(x) for x in ("high", "MEDIUM", "low", "info", "unknown", "", None, "weird")] == ["High", "Medium", "Low", "Info", "Unknown", "Unknown", "Unknown", "Unknown"]


def test_real_rocky_scores():
    import glob
    from app import scanner
    fs = glob.glob(os.environ.get("MMIT_SCAP_REAL_DIR", "/nonexistent-mmit-scap-real-dir") + "/rocky*/rl*-results.xml"); fs = [f for f in fs if os.path.basename(f) in ("rl9-stig-results.xml", "rl10-stig-results.xml", "rl9-cis_server_l1-results.xml")]
    if not fs: pytest.skip("real scan results not present")
    for f in fs:
        v = scanner.parse_xccdf_score(f); assert v is not None and 0 < v < 100


def test_fix_text():
    from app.compliance import linux_remediation as lr
    fx = dict(ansible="    - name: Ensure aide is installed\n      ansible.builtin.package:\n        name: aide\n      tags:\n      - low_disruption\n      - package_aide_installed\n", bash="",
              vars_text="    var_x: !!str 600", disruption="low", complexity="low", reboot="no", notes=["Note one."])
    t = lr.fix_text(fx, "DISA STIG")
    assert "Ensure aide is installed" in t and "low_disruption" not in t and "var_x" in t and "DISA STIG" in t and "Note one." in t and "Ansible tasks" in t
    assert "shell script" in lr.fix_text(dict(ansible="", bash="echo fix"), "")
    assert lr.fix_text(dict(ansible="", bash=""), "x") is None and lr.fix_text(None) is None
    assert len(lr.fix_text(dict(ansible="    - name: " + "x" * 9000), "", limit=500)) < 600
