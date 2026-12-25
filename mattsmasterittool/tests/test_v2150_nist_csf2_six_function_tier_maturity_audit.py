"""Tests for v21.50 Enterprise NIST CSF 2.0 Six-Function Tier Maturity & Organizational Profile Gap Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2150_nist_csf2_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/nist-csf2-six-function-tier-maturity-audit"
TABLE = "k_nist_csf2_function_profiles"
BANNED = "c" + "ov"
MARKER = "# ---------------- v21.50 enterprise NIST CSF 2.0 six-function"
COLUMNS = (
    "id", "org_id", "profile_code", "business_unit", "profile_scope",
    "gv_tier", "id_tier", "pr_tier", "de_tier", "rs_tier", "rc_tier", "target_tier",
    "c_scrm_govern_integrated", "board_risk_appetite_approved", "current_vs_target_action_plan",
    "sp800_53_crosswalk_mapped", "continuous_telemetry_linked", "last_assessment_date",
    "open_tier1_subcategories", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_profiles", "critical_findings", "high_findings", "medium_findings", "compliant_profiles",
    "avg_composite_tier", "profiles_below_target_tier", "profiles_missing_govern_board_approval",
    "profiles_missing_cscrm_governance", "stale_assessments", "csf2_maturity_score_pct", "overall_status",
)
FRAMEWORK_REFS = [
    "NIST CSF 2.0 (Feb 2024)", "NIST CSF 2.0 Govern (GV) Function", "NIST SP 800-53 Rev. 5 Crosswalk",
    "NIST SP 800-161 Rev. 1 C-SCRM", "NIST CSF 2.0 Implementation Tiers 1-4",
]
SEED_CODES = ["CSF-01", "CSF-02", "CSF-03", "CSF-04", "CSF-05", "CSF-06"]
INSERT_COLS = (
    "org_id", "profile_code", "business_unit", "profile_scope",
    "gv_tier", "id_tier", "pr_tier", "de_tier", "rs_tier", "rc_tier", "target_tier",
    "c_scrm_govern_integrated", "board_risk_appetite_approved", "current_vs_target_action_plan",
    "sp800_53_crosswalk_mapped", "continuous_telemetry_linked", "last_assessment_date",
    "open_tier1_subcategories", "notes",
)
INSERT_SQL = (
    "INSERT INTO k_nist_csf2_function_profiles(" + ", ".join(INSERT_COLS) + ") VALUES("
    + ",".join("?" for _ in INSERT_COLS) + ")"
)


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ago(n):
    return (dt.date.today() - dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_nist_csf2_function_profiles_table()
    c.execute("DELETE FROM k_nist_csf2_function_profiles")


def _prof(c, code, unit="Generic Business Unit", **kw):
    row = dict(
        org_id=1, profile_code=code, business_unit=unit, profile_scope="enterprise_core",
        gv_tier=3, id_tier=3, pr_tier=3, de_tier=3, rs_tier=3, rc_tier=3, target_tier=3,
        c_scrm_govern_integrated=1, board_risk_appetite_approved=1, current_vs_target_action_plan=1,
        sp800_53_crosswalk_mapped=1, continuous_telemetry_linked=1, last_assessment_date=_ago(10),
        open_tier1_subcategories=0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["profiles"] if p["profile_code"] == code)


def _rules(p):
    return {f["rule_id"] for f in p["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2150_nist_csf2", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows(runs=2):
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    for _ in range(runs):
        mod.seed_2150_nist_csf2_function_profiles_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_nist_csf2_function_profiles ORDER BY profile_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            c.execute(INSERT_SQL, tuple(r[k] for k in INSERT_COLS))
    return mod, rows, td


def test_empty_org_baseline(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code in (401, 403)
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_nist_csf2_function_profiles_table()
        c.execute("DROP TABLE IF EXISTS k_nist_csf2_function_profiles")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_profiles"] == 0 and s["overall_status"] == "pass"
    assert s["avg_composite_tier"] == 0.0 and s["csf2_maturity_score_pct"] == 0.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("overall_status", "avg_composite_tier", "csf2_maturity_score_pct"))
    assert d["profiles"] == [] and d["findings"] == []
    assert d["framework_refs"] == FRAMEWORK_REFS
    with conn() as c:
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_nist_csf2_function_profiles)").fetchall())
    assert cols == COLUMNS
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "ensure_nist_csf2_function_profiles_table()" in mig
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block
    assert "WHERE org_id = ?" in block
    assert "date.today()" in block and "utcnow" not in block


def test_compliant_tier3_and_tier4_profiles(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prof(c, "OK-3")
        _prof(c, "OK-4", profile_scope="federal_enclave", gv_tier=4, id_tier=4, pr_tier=4, de_tier=4, rs_tier=4, rc_tier=4, target_tier=4)
        _prof(c, "OK-EDGE", last_assessment_date=_ago(365))
    d = _get(TestClient(fastapi_app))
    s = d["summary"]
    assert s["total_profiles"] == 3 and s["compliant_profiles"] == 3
    assert s["critical_findings"] == 0 and s["high_findings"] == 0 and s["medium_findings"] == 0
    assert s["overall_status"] == "pass" and d["findings"] == []
    for code, comp in (("OK-3", 3.0), ("OK-4", 4.0), ("OK-EDGE", 3.0)):
        p = _one(d, code)
        assert p["status"] == "pass" and p["severity"] == "none" and p["findings"] == []
        assert p["composite_tier"] == comp and p["functions_below_target"] == []
    assert _one(d, "OK-EDGE")["stale_assessment"] is False
    assert s["avg_composite_tier"] == round(10.0 / 3.0, 2)


def test_tier1_govern_critical_finding(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prof(c, "GV1", gv_tier=1)
        _prof(c, "DE1", de_tier=1, target_tier=3)
        _prof(c, "OPEN", open_tier1_subcategories=10, current_vs_target_action_plan=0)
        _prof(c, "LOWTGT", gv_tier=2, id_tier=1, target_tier=2, current_vs_target_action_plan=1)
    d = _get(TestClient(fastapi_app))
    gv = _one(d, "GV1")
    assert gv["status"] == "fail" and gv["severity"] == "critical"
    assert "CSF2-CRIT-GV-TIER1" in _rules(gv)
    assert "CSF2-HIGH-BELOW-TARGET" not in _rules(gv)
    assert gv["functions_below_target"] == ["GV"]
    de = _one(d, "DE1")
    assert de["status"] == "fail" and "CSF2-CRIT-FUNCTION-TIER1" in _rules(de)
    op = _one(d, "OPEN")
    assert op["status"] == "fail" and "CSF2-CRIT-OPEN-TIER1-NO-PLAN" in _rules(op)
    lt = _one(d, "LOWTGT")
    assert "CSF2-CRIT-FUNCTION-TIER1" not in _rules(lt) and "CSF2-CRIT-GV-TIER1" not in _rules(lt)
    assert d["summary"]["overall_status"] == "fail"
    assert d["summary"]["critical_findings"] >= 3
    for f in d["findings"]:
        assert set(f) == {"profile_code", "rule_id", "severity", "message", "framework_ref"}
        assert f["framework_ref"] in FRAMEWORK_REFS


def test_below_target_gap_without_action_plan(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prof(c, "GAP", de_tier=2, rs_tier=2, current_vs_target_action_plan=0)
        _prof(c, "GAPPLAN", pr_tier=2, current_vs_target_action_plan=1)
    d = _get(TestClient(fastapi_app))
    g = _one(d, "GAP")
    assert g["functions_below_target"] == ["DE", "RS"]
    assert {"CSF2-HIGH-BELOW-TARGET", "CSF2-HIGH-NO-ACTION-PLAN"} <= _rules(g)
    assert g["severity"] == "high" and g["status"] == "warn"
    gp = _one(d, "GAPPLAN")
    assert _rules(gp) == {"CSF2-HIGH-BELOW-TARGET"}
    assert d["summary"]["profiles_below_target_tier"] == 2
    assert d["summary"]["overall_status"] == "warn"


def test_missing_board_risk_appetite_and_cscrm_governance(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prof(c, "BOARD", board_risk_appetite_approved=0)
        _prof(c, "SCRM", c_scrm_govern_integrated=0, profile_scope="third_party_supply_chain")
    d = _get(TestClient(fastapi_app))
    b = _one(d, "BOARD")
    assert _rules(b) == {"CSF2-HIGH-BOARD-RISK-APPETITE"} and b["severity"] == "high"
    sc = _one(d, "SCRM")
    assert _rules(sc) == {"CSF2-HIGH-CSCRM-GOVERNANCE"} and sc["status"] == "warn"
    s = d["summary"]
    assert s["profiles_missing_govern_board_approval"] == 1
    assert s["profiles_missing_cscrm_governance"] == 1
    assert s["high_findings"] == 2 and s["compliant_profiles"] == 0


def test_stale_assessment_missing_crosswalk_and_telemetry(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prof(c, "STALE", last_assessment_date=_ago(366))
        _prof(c, "EMPTY", last_assessment_date="")
        _prof(c, "XWALK", sp800_53_crosswalk_mapped=0)
        _prof(c, "TELEM", continuous_telemetry_linked=0)
    d = _get(TestClient(fastapi_app))
    assert _rules(_one(d, "STALE")) == {"CSF2-MED-STALE-ASSESSMENT"}
    assert _one(d, "STALE")["assessment_age_days"] == 366
    assert _rules(_one(d, "EMPTY")) == {"CSF2-MED-STALE-ASSESSMENT"}
    assert _rules(_one(d, "XWALK")) == {"CSF2-MED-SP80053-CROSSWALK"}
    t = _one(d, "TELEM")
    assert _rules(t) == {"CSF2-MED-TELEMETRY"} and t["severity"] == "medium" and t["status"] == "warn"
    s = d["summary"]
    assert s["stale_assessments"] == 2 and s["medium_findings"] == 4
    assert s["overall_status"] == "warn"


def test_composite_tier_math_and_functions_below_target(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prof(c, "MATH", gv_tier=4, id_tier=3, pr_tier=3, de_tier=2, rs_tier=2, rc_tier=1, target_tier=3)
        _prof(c, "BASE", gv_tier=2, id_tier=2, pr_tier=2, de_tier=2, rs_tier=2, rc_tier=2, target_tier=2)
    d = _get(TestClient(fastapi_app))
    m = _one(d, "MATH")
    assert m["composite_tier"] == 2.5
    assert m["min_function_tier"] == 1
    assert m["functions_below_target"] == ["DE", "RS", "RC"]
    assert m["rc_tier"] == 1 and "CSF2-CRIT-FUNCTION-TIER1" in _rules(m)
    b = _one(d, "BASE")
    assert b["composite_tier"] == 2.0 and b["functions_below_target"] == [] and b["status"] == "pass"
    s = d["summary"]
    assert s["avg_composite_tier"] == 2.25
    assert s["csf2_maturity_score_pct"] == round(2.25 / 4.0 * 100.0, 2)


def test_strict_org_id_multi_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _prof(c, "ORG1", org_id=1)
        _prof(c, "ORG2-A", org_id=2, gv_tier=1)
        _prof(c, "ORG2-B", org_id=2, board_risk_appetite_approved=0)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [p["profile_code"] for p in d1["profiles"]] == ["ORG1"]
    assert d1["summary"]["overall_status"] == "pass" and d1["org_id"] == 1
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert [p["profile_code"] for p in d2["profiles"]] == ["ORG2-A", "ORG2-B"]
    assert all(p["org_id"] == 2 for p in d2["profiles"])
    assert d2["summary"]["overall_status"] == "fail"
    _auth(monkeypatch, org=3)
    d3 = _get(TestClient(fastapi_app))
    assert d3["profiles"] == [] and d3["summary"]["total_profiles"] == 0
    assert kcontracts.build_nist_csf2_six_function_tier_maturity_audit(org_id=None)["profiles"] == []
    assert kcontracts.build_nist_csf2_six_function_tier_maturity_audit(org_id="2")["summary"]["total_profiles"] == 2


def test_demo_seeder_idempotent_and_findings_mix(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows(runs=3)
    with td:
        assert [r["profile_code"] for r in rows] == SEED_CODES
        main_src = inspect.getsource(mod.main)
        assert "seed_2150_nist_csf2_function_profiles_demo(s, org, A)" in main_src
    d = _get(TestClient(fastapi_app))
    assert [p["profile_code"] for p in d["profiles"]] == SEED_CODES
    assert _one(d, "CSF-01")["status"] == "pass" and _one(d, "CSF-01")["composite_tier"] == 4.0
    assert _one(d, "CSF-02")["status"] == "pass" and _one(d, "CSF-02")["composite_tier"] == 3.0
    c3 = _one(d, "CSF-03")
    assert _rules(c3) == {"CSF2-MED-TELEMETRY"} and c3["severity"] == "medium"
    c4 = _one(d, "CSF-04")
    assert {"CSF2-HIGH-BELOW-TARGET", "CSF2-HIGH-CSCRM-GOVERNANCE"} <= _rules(c4) and c4["severity"] == "high"
    c5 = _one(d, "CSF-05")
    assert c5["status"] == "fail" and "CSF2-CRIT-GV-TIER1" in _rules(c5)
    assert "CSF2-CRIT-OPEN-TIER1-NO-PLAN" in _rules(c5)
    c6 = _one(d, "CSF-06")
    assert {"CSF2-MED-STALE-ASSESSMENT", "CSF2-HIGH-BOARD-RISK-APPETITE"} <= _rules(c6)
    s = d["summary"]
    assert s["total_profiles"] == 6 and s["compliant_profiles"] == 2
    assert s["critical_findings"] >= 1 and s["high_findings"] >= 1 and s["medium_findings"] >= 1
    assert s["overall_status"] == "fail"
    assert s["profiles_missing_cscrm_governance"] == 1 and s["profiles_missing_govern_board_approval"] == 1
    assert s["stale_assessments"] == 1


def test_apispec_and_openapi_registration(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["framework_refs"] == FRAMEWORK_REFS
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    spec_src = (ROOT / "app/p4/apispec.py").read_text()
    assert spec_src.count("SINGLE_OBJECTS = ") == 1
    assert "nist-csf2-six-function-tier-maturity-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "nist-csf2-six-function-tier-maturity-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_2150_nist_csf2_function_profiles_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/nist-csf2-six-function-tier-maturity-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
