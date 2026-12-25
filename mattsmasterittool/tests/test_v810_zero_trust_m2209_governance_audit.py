"""Tests for v8.10 Enterprise & Federal Zero Trust Architecture (OMB M-22-09 / CISA ZTMM 2.0 / DoD Zero Trust FY27) Executive Governance & Pillar Maturity Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v810_zt_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

URL = "/api/v1/contracts/zero-trust-m2209-governance-audit"
ROOT = Path(__file__).resolve().parent.parent
BANNED = "c" + "ov"
ALL_CODES = {
    "phishing_resistant_mfa_below_mandate", "multiple_pillars_traditional", "deadline_passed_below_advanced",
    "phishing_resistant_mfa_below_target", "edr_enrollment_below_baseline", "east_west_encryption_below_baseline",
    "zt_budget_gap_unfunded", "single_pillar_traditional", "executive_sponsor_missing", "zt_poam_backlog_elevated",
}
COLUMNS = (
    "id", "program_code", "program_name", "business_unit", "framework_profile", "contract_id",
    "identity_stage", "devices_stage", "networks_stage", "apps_workloads_stage", "data_stage",
    "phishing_resistant_mfa_pct", "edr_enrolled_pct", "encrypted_east_west_pct", "target_deadline_date",
    "funded_budget_usd", "required_budget_usd", "open_zt_poam_items", "executive_sponsor_assigned",
    "status", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_programs", "pass_count", "warn_count", "fail_count", "overall_grade", "average_score",
    "average_pillar_maturity", "avg_phishing_resistant_mfa_pct", "avg_edr_enrolled_pct", "avg_encrypted_east_west_pct",
    "total_funded_budget_usd", "total_required_budget_usd", "total_budget_gap_usd", "total_open_zt_poam_items",
    "mfa_breach_count", "overdue_deadline_count", "critical_findings", "high_findings", "medium_findings",
)
REFERENCES = [
    "OMB M-22-09 Moving the U.S. Government Toward Zero Trust Cybersecurity Principles",
    "CISA Zero Trust Maturity Model (ZTMM) v2.0 Five-Pillar Framework",
    "DoD Zero Trust Strategy & FY2027 Target Level Implementation Plan",
    "NIST SP 800-207 Zero Trust Architecture",
]


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _shift(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_zero_trust_governance_table()
    c.execute("DELETE FROM k_zero_trust_governance_programs")


def _prog(c, code, name="Generic Program", **kw):
    row = dict(
        program_code=code, program_name=name, business_unit="Operations", framework_profile="enterprise_zt",
        contract_id=None, identity_stage="advanced", devices_stage="advanced", networks_stage="advanced",
        apps_workloads_stage="advanced", data_stage="advanced", phishing_resistant_mfa_pct=98.0,
        edr_enrolled_pct=97.0, encrypted_east_west_pct=95.0, target_deadline_date=_shift(300),
        funded_budget_usd=500000.0, required_budget_usd=500000.0, open_zt_poam_items=1,
        executive_sponsor_assigned=1, status="active", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_zero_trust_governance_programs(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _prog(c, "ZT-01")
    _prog(c, "ZT-02", phishing_resistant_mfa_pct=74.9)
    _prog(c, "ZT-03", phishing_resistant_mfa_pct=75.0)
    _prog(c, "ZT-04", phishing_resistant_mfa_pct=94.9)
    _prog(c, "ZT-05", phishing_resistant_mfa_pct=95.0)
    _prog(c, "ZT-06", identity_stage="traditional", devices_stage="traditional")
    _prog(c, "ZT-07", data_stage="traditional")
    _prog(c, "ZT-08", target_deadline_date=_shift(-10), identity_stage="initial", devices_stage="initial",
          networks_stage="initial", apps_workloads_stage="advanced", data_stage="advanced")
    _prog(c, "ZT-09", target_deadline_date=_shift(-10))
    _prog(c, "ZT-10", target_deadline_date=_shift(0), identity_stage="initial")
    _prog(c, "ZT-11", edr_enrolled_pct=89.9)
    _prog(c, "ZT-12", edr_enrolled_pct=90.0)
    _prog(c, "ZT-13", encrypted_east_west_pct=79.9)
    _prog(c, "ZT-14", encrypted_east_west_pct=80.0)
    _prog(c, "ZT-15", funded_budget_usd=100000.0, required_budget_usd=350000.0)
    _prog(c, "ZT-16", funded_budget_usd=100000.0, required_budget_usd=349999.0)
    _prog(c, "ZT-17", executive_sponsor_assigned=0)
    _prog(c, "ZT-18", open_zt_poam_items=10)
    _prog(c, "ZT-19", open_zt_poam_items=9)
    _prog(c, "ZT-20", target_deadline_date=None)
    _prog(c, "ZT-21", target_deadline_date="not-a-date")
    _prog(c, "ZT-22", phishing_resistant_mfa_pct=140.0, edr_enrolled_pct=-5.0, encrypted_east_west_pct=250.0,
          funded_budget_usd=-50.0, required_budget_usd=-10.0)
    _prog(c, "ZT-23", identity_stage="bogus", devices_stage="Optimal", networks_stage="OPTIMAL",
          apps_workloads_stage="initial", data_stage="advanced")
    _prog(c, "ZT-24", framework_profile="omb_m2209", status="certified", contract_id=8810)
    _prog(c, "ZT-25", framework_profile="dod_zt_fy27", status="at_risk", contract_id=8811,
          funded_budget_usd=10.0, required_budget_usd=20.0)
    _prog(c, "ZT-26", framework_profile="cisa_ztmm_2_0", status="remediating")
    _prog(c, "ZT-27", phishing_resistant_mfa_pct=40.0, identity_stage="traditional", devices_stage="traditional",
          networks_stage="traditional", target_deadline_date=_shift(-90), edr_enrolled_pct=50.0,
          encrypted_east_west_pct=30.0, funded_budget_usd=0.0, required_budget_usd=900000.0,
          executive_sponsor_assigned=0, open_zt_poam_items=20, status="at_risk")


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d, code):
    return {f["code"]: f["severity"] for f in d["findings"] if f["program_code"] == code}


def test_empty_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_zero_trust_governance_programs")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    assert s["total_programs"] == 0
    assert s["average_score"] == 100.0
    assert s["overall_grade"] == "PASS"
    assert s["pass_count"] == s["warn_count"] == s["fail_count"] == 0
    assert s["total_budget_gap_usd"] == 0 and s["average_pillar_maturity"] == 0.0
    assert d["programs"] == [] and d["findings"] == [] and d["prioritized_remediation"] == []
    for k in SUMMARY_KEYS:
        assert k in s, k
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_zero_trust_governance_programs)").fetchall()}
    assert cols == set(COLUMNS)


def test_json_structure_calculations_and_scoring(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    for k in ("generated_at", "as_of_date", "filters", "summary", "programs", "findings",
              "prioritized_remediation", "calculation_notes", "standards_references"):
        assert k in d, k
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert set(d["filters"]) == {"framework_profile", "status", "at_risk_only", "funding_gap_only", "contract_id"}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    m = {x["program_code"]: x for x in d["programs"]}
    assert s["total_programs"] == 27
    assert s["pass_count"] + s["warn_count"] + s["fail_count"] == 27
    assert s["average_score"] == round(sum(x["zt_readiness_score"] for x in d["programs"]) / 27, 1)
    assert s["average_pillar_maturity"] == round(sum(x["pillar_maturity_avg"] for x in d["programs"]) / 27, 2)
    assert s["avg_phishing_resistant_mfa_pct"] == round(sum(x["phishing_resistant_mfa_pct"] for x in d["programs"]) / 27, 2)
    assert s["avg_edr_enrolled_pct"] == round(sum(x["edr_enrolled_pct"] for x in d["programs"]) / 27, 2)
    assert s["avg_encrypted_east_west_pct"] == round(sum(x["encrypted_east_west_pct"] for x in d["programs"]) / 27, 2)
    assert s["total_funded_budget_usd"] == round(sum(x["funded_budget_usd"] for x in d["programs"]), 2)
    assert s["total_required_budget_usd"] == round(sum(x["required_budget_usd"] for x in d["programs"]), 2)
    assert s["total_budget_gap_usd"] == round(sum(x["budget_gap_usd"] for x in d["programs"]), 2)
    assert s["total_open_zt_poam_items"] == sum(x["open_zt_poam_items"] for x in d["programs"])
    assert s["mfa_breach_count"] == sum(1 for x in d["programs"] if x["phishing_resistant_mfa_pct"] < 75.0)
    assert s["overdue_deadline_count"] == sum(1 for x in d["programs"] if x["days_to_deadline"] is not None and x["days_to_deadline"] < 0) == 3
    assert s["overall_grade"] == "FAIL"
    assert m["ZT-01"]["pillar_maturity_avg"] == 3.0 and m["ZT-01"]["days_to_deadline"] == 300
    assert m["ZT-08"]["pillar_maturity_avg"] == 2.4 and m["ZT-08"]["days_to_deadline"] == -10
    assert m["ZT-06"]["traditional_pillar_count"] == 2 and m["ZT-06"]["pillar_maturity_avg"] == 2.2
    assert m["ZT-15"]["budget_gap_usd"] == 250000.0
    assert m["ZT-20"]["days_to_deadline"] is None and m["ZT-20"]["target_deadline_date"] is None
    assert m["ZT-21"]["days_to_deadline"] is None
    z22 = m["ZT-22"]
    assert z22["phishing_resistant_mfa_pct"] == 100.0 and z22["edr_enrolled_pct"] == 0.0 and z22["encrypted_east_west_pct"] == 100.0
    assert z22["funded_budget_usd"] == 0.0 and z22["required_budget_usd"] == 0.0 and z22["budget_gap_usd"] == 0.0
    z23 = m["ZT-23"]
    assert z23["identity_stage"] == "traditional" and z23["devices_stage"] == "optimal" and z23["networks_stage"] == "optimal"
    assert z23["pillar_maturity_avg"] == round((1 + 4 + 4 + 2 + 3) / 5.0, 2)
    assert {f["code"] for f in d["findings"]} == ALL_CODES
    assert d["prioritized_remediation"] and d["prioritized_remediation"][0]["severity"] == "CRITICAL"
    assert [x["priority"] for x in d["prioritized_remediation"]] == list(range(1, len(d["prioritized_remediation"]) + 1))
    assert [x["citation"] for x in d["standards_references"]] == REFERENCES


def test_finding_severities_and_grades(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    m = {x["program_code"]: x for x in d["programs"]}
    assert _codes(d, "ZT-01") == {}
    assert _codes(d, "ZT-02") == {"phishing_resistant_mfa_below_mandate": "CRITICAL"}
    assert _codes(d, "ZT-03") == {"phishing_resistant_mfa_below_target": "HIGH"}
    assert _codes(d, "ZT-04") == {"phishing_resistant_mfa_below_target": "HIGH"}
    assert _codes(d, "ZT-05") == {}
    assert _codes(d, "ZT-06") == {"multiple_pillars_traditional": "CRITICAL"}
    assert _codes(d, "ZT-07") == {"single_pillar_traditional": "MEDIUM"}
    assert _codes(d, "ZT-08") == {"deadline_passed_below_advanced": "CRITICAL"}
    assert _codes(d, "ZT-09") == {}
    assert _codes(d, "ZT-10") == {}
    assert _codes(d, "ZT-11") == {"edr_enrollment_below_baseline": "HIGH"}
    assert _codes(d, "ZT-12") == {}
    assert _codes(d, "ZT-13") == {"east_west_encryption_below_baseline": "HIGH"}
    assert _codes(d, "ZT-14") == {}
    assert _codes(d, "ZT-15") == {"zt_budget_gap_unfunded": "HIGH"}
    assert _codes(d, "ZT-16") == {}
    assert _codes(d, "ZT-17") == {"executive_sponsor_missing": "MEDIUM"}
    assert _codes(d, "ZT-18") == {"zt_poam_backlog_elevated": "MEDIUM"}
    assert _codes(d, "ZT-19") == {}
    assert _codes(d, "ZT-20") == {} and _codes(d, "ZT-21") == {}
    assert _codes(d, "ZT-22") == {"edr_enrollment_below_baseline": "HIGH"}
    assert _codes(d, "ZT-23") == {"single_pillar_traditional": "MEDIUM"}
    assert _codes(d, "ZT-27") == {
        "phishing_resistant_mfa_below_mandate": "CRITICAL", "multiple_pillars_traditional": "CRITICAL",
        "deadline_passed_below_advanced": "CRITICAL", "edr_enrollment_below_baseline": "HIGH",
        "east_west_encryption_below_baseline": "HIGH", "zt_budget_gap_unfunded": "HIGH",
        "executive_sponsor_missing": "MEDIUM", "zt_poam_backlog_elevated": "MEDIUM",
    }
    for code in ("ZT-02", "ZT-06", "ZT-08", "ZT-27"):
        assert m[code]["risk_grade"] == "FAIL", code
    for code in ("ZT-03", "ZT-04", "ZT-11", "ZT-13", "ZT-15", "ZT-22"):
        assert m[code]["risk_grade"] == "WARN", code
    for code in ("ZT-01", "ZT-05", "ZT-07", "ZT-09", "ZT-10", "ZT-12", "ZT-14", "ZT-16", "ZT-17", "ZT-18",
                 "ZT-19", "ZT-20", "ZT-21", "ZT-23", "ZT-24", "ZT-25", "ZT-26"):
        assert m[code]["risk_grade"] == "PASS", code
    assert m["ZT-02"]["zt_readiness_score"] == 75.0
    assert m["ZT-07"]["zt_readiness_score"] == 95.0
    assert m["ZT-03"]["zt_readiness_score"] == 88.0
    assert m["ZT-27"]["zt_readiness_score"] == 0.0
    sev = [f["severity"] for f in d["findings"]]
    assert sev == sorted(sev, key={"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}.get)


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, framework_profile="OMB-M2209")
    assert d["filters"]["framework_profile"] == "omb_m2209"
    assert [x["program_code"] for x in d["programs"]] == ["ZT-24"]
    d = _get(client, framework_profile="dod_zt_fy27")
    assert [x["program_code"] for x in d["programs"]] == ["ZT-25"]
    d = _get(client, status="certified")
    assert d["filters"]["status"] == "certified" and [x["program_code"] for x in d["programs"]] == ["ZT-24"]
    d = _get(client, status="AT-RISK")
    assert sorted(x["program_code"] for x in d["programs"]) == ["ZT-25", "ZT-27"]
    d = _get(client, at_risk_only="1")
    assert d["filters"]["at_risk_only"] is True
    codes = sorted(x["program_code"] for x in d["programs"])
    assert codes == sorted(x["program_code"] for x in d["programs"] if x["status"] == "at_risk" or x["risk_grade"] == "FAIL")
    assert {"ZT-02", "ZT-06", "ZT-08", "ZT-25", "ZT-27"} <= set(codes)
    assert "ZT-01" not in codes
    assert {f["program_code"] for f in d["findings"]} <= set(codes)
    d = _get(client, at_risk_only="0")
    assert d["summary"]["total_programs"] == 27
    d = _get(client, funding_gap_only="true")
    assert d["filters"]["funding_gap_only"] is True
    assert sorted(x["program_code"] for x in d["programs"]) == ["ZT-15", "ZT-16", "ZT-25", "ZT-27"]
    d = _get(client, contract_id=8810)
    assert d["filters"]["contract_id"] == 8810
    assert [x["program_code"] for x in d["programs"]] == ["ZT-24"]
    d = _get(client, framework_profile="bogus", status="bogus", contract_id="abc")
    assert d["summary"]["total_programs"] == 27


def test_markdown_output(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    for fmt in ("md", "markdown"):
        r = client.get(URL, params={"format": fmt})
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/markdown")
        body = r.text
        assert body.startswith("# Executive Zero Trust Architecture")
        for h in ("## Summary", "## Programs", "## Findings", "## Prioritized Remediation", "## Standards References"):
            assert h in body
        assert "ZT-02" in body and "phishing_resistant_mfa_below_mandate" in body
        assert "OMB M-22-09" in body and "CISA Zero Trust Maturity Model" in body and "NIST SP 800-207" in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "certified"})
    assert "phishing_resistant_mfa_below_mandate" not in r.text and "ZT-24" in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v810", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_db(mod, runs=1):
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE fin_customer_contracts (id INTEGER PRIMARY KEY, name TEXT)")
    c.executemany("INSERT INTO fin_customer_contracts(id, name) VALUES(?, ?)", [(1, "Demo A"), (2, "Demo B")])
    c.commit()
    c.close()
    s = mod.Seeder(db)
    for _ in range(runs):
        mod.seed_810_zero_trust_m2209_governance_demo(s, 1, {})
    s.db.commit()
    s.db.row_factory = sqlite3.Row
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_zero_trust_governance_programs ORDER BY program_code").fetchall()]
    s.db.close()
    return td, rows


def test_demo_seed_six_programs_grades_and_idempotent(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    main_src = inspect.getsource(mod.main)
    assert "seed_810_zero_trust_m2209_governance_demo(s, org, A)" in main_src
    assert main_src.index("seed_790_workforce_8140_key_personnel_demo(s, org, A)") < main_src.index("seed_810_zero_trust_m2209_governance_demo(s, org, A)")
    assert BANNED not in inspect.getsource(mod.seed_810_zero_trust_m2209_governance_demo).lower()
    td, rows = _seed_demo_db(mod, runs=2)
    with td:
        assert len(rows) == 6
        for r in rows:
            assert BANNED not in " ".join(str(x) for x in r.values()).lower()

    with conn() as c:
        _reset(c)
        for row in rows:
            cols = [k for k in row if k != "id"]
            c.execute("INSERT INTO k_zero_trust_governance_programs(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(row[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    m = {x["program_name"]: x for x in d["programs"]}
    legacy = m["Legacy Mission Enclave"]
    assert legacy["risk_grade"] == "FAIL"
    assert legacy["phishing_resistant_mfa_pct"] == 52.0 and legacy["traditional_pillar_count"] == 3
    assert legacy["budget_gap_usd"] == 650000.0 and legacy["days_to_deadline"] == -60
    assert {"phishing_resistant_mfa_below_mandate", "multiple_pillars_traditional", "deadline_passed_below_advanced"} <= set(legacy["finding_codes"])
    field = m["Field Operations Network"]
    assert field["risk_grade"] == "FAIL"
    assert field["phishing_resistant_mfa_pct"] == 68.0 and field["traditional_pillar_count"] == 2
    assert field["edr_enrolled_pct"] == 72.0 and field["executive_sponsor_assigned"] == 0
    core = m["Enterprise Corporate Core"]
    assert core["risk_grade"] == "WARN"
    assert core["phishing_resistant_mfa_pct"] == 88.0 and core["edr_enrolled_pct"] == 94.0
    assert core["encrypted_east_west_pct"] == 76.0 and core["budget_gap_usd"] == 300000.0
    portal = m["Defense Logistics Portal"]
    assert portal["risk_grade"] == "WARN"
    assert portal["phishing_resistant_mfa_pct"] == 92.0 and portal["edr_enrolled_pct"] == 86.0
    assert portal["open_zt_poam_items"] == 12
    for name in ("Federal Cloud Sovereign Enclave", "Modern SaaS Platform"):
        x = m[name]
        assert x["risk_grade"] == "PASS" and x["finding_codes"] == []
        assert x["traditional_pillar_count"] == 0 and x["budget_gap_usd"] == 0.0
        assert min(x["phishing_resistant_mfa_pct"], x["edr_enrolled_pct"], x["encrypted_east_west_pct"]) >= 98.0
    s = d["summary"]
    assert (s["pass_count"], s["warn_count"], s["fail_count"]) == (2, 2, 2)
    assert s["overall_grade"] == "FAIL"
    assert s["mfa_breach_count"] == 2 and s["overdue_deadline_count"] == 1


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("ZERO_TRUST_SCHEMA = "):]
    assert BANNED not in txt.lower()
    assert BANNED not in (ROOT / "tests/test_v810_zero_trust_m2209_governance_audit.py").read_text().lower()
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_810_zero_trust_m2209_governance_demo"):seed_src.index("def main(argv=None):")]
    assert BANNED not in seed_src.lower()
    assert "zero-trust-m2209-governance-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
