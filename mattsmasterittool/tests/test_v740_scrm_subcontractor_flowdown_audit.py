"""Tests for v7.40 Enterprise & GovCon Supply-Chain SCRM (NIST SP 800-161), Subcontractor DFARS 252.204-7012/7019/7020 Flow-Down, CMMC SPRS & NDAA 889 Supplier Assurance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v740_scrm_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

URL = "/api/v1/contracts/scrm-subcontractor-flowdown-audit"
ROOT = Path(__file__).resolve().parent.parent
BANNED = "c" + "ov"
ALL_CODES = {
    "missing_dfars_7012_flowdown", "ndaa_889_rep_not_current", "foci_supply_chain_risk", "sprs_missing_or_below_floor",
    "sprs_assessment_stale", "subtier_visibility_unverified", "single_source_open_scrm_poam", "subcontractor_suspended",
    "open_scrm_poam_items", "single_source_concentration", "sprs_below_target",
}
COLUMNS = (
    "id", "sub_code", "supplier_name", "cage_code", "supplier_tier", "contract_id", "annual_subcontract_usd",
    "handles_cui", "dfars_7012_flowdown_signed", "sprs_score", "sprs_assessment_date", "cmmc_target_level",
    "ndaa_889_rep_current", "foci_risk_flag", "single_source_critical", "subtier_visibility_verified",
    "open_scrm_poam_count", "status", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_suppliers", "pass_count", "warn_count", "fail_count", "overall_grade", "average_score",
    "total_subcontract_spend_usd", "cui_supplier_count", "missing_dfars_flowdown_count", "ndaa_889_noncompliant_count",
    "foci_flagged_count", "sprs_below_floor_count", "single_source_critical_count", "open_scrm_poam_total",
)
REFERENCES = [
    "NIST SP 800-161 Rev. 1 Cybersecurity Supply Chain Risk Management (C-SCRM)",
    "DFARS 252.204-7012 / 7019 / 7020 Subcontractor Flow-Down & SPRS",
    "NDAA Section 889 Part B Telecommunications Prohibition",
    "FAR 52.204-21 Basic Safeguarding of Contractor Information Systems",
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
    kcontracts.ensure_scrm_subcontractor_flowdown_table()
    c.execute("DELETE FROM k_scrm_subcontractor_flowdowns")


def _sup(c, code, name="Generic Supplier", **kw):
    row = dict(
        sub_code=code, supplier_name=name, cage_code="1AB23", supplier_tier="tier1_standard", contract_id=None,
        annual_subcontract_usd=100000.0, handles_cui=1, dfars_7012_flowdown_signed=1, sprs_score=110,
        sprs_assessment_date=_shift(-100), cmmc_target_level=2, ndaa_889_rep_current=1, foci_risk_flag=0,
        single_source_critical=0, subtier_visibility_verified=1, open_scrm_poam_count=0, status="active", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_scrm_subcontractor_flowdowns(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _sup(c, "SCRM-01")
    _sup(c, "SCRM-02", dfars_7012_flowdown_signed=0)
    _sup(c, "SCRM-03", handles_cui=0, dfars_7012_flowdown_signed=0, sprs_score=None, sprs_assessment_date=None)
    _sup(c, "SCRM-04", ndaa_889_rep_current=0)
    _sup(c, "SCRM-05", foci_risk_flag=1)
    _sup(c, "SCRM-06", sprs_score=None)
    _sup(c, "SCRM-07", sprs_score=87)
    _sup(c, "SCRM-08", sprs_score=88)
    _sup(c, "SCRM-09", sprs_score=99)
    _sup(c, "SCRM-10", sprs_score=100)
    _sup(c, "SCRM-11", handles_cui=0, sprs_score=40)
    _sup(c, "SCRM-12", sprs_assessment_date=_shift(-1096))
    _sup(c, "SCRM-13", sprs_assessment_date=_shift(-1095))
    _sup(c, "SCRM-14", sprs_assessment_date=None)
    _sup(c, "SCRM-15", sprs_assessment_date="not-a-date")
    _sup(c, "SCRM-16", handles_cui=0, sprs_assessment_date=_shift(-2000))
    _sup(c, "SCRM-17", subtier_visibility_verified=0)
    _sup(c, "SCRM-18", single_source_critical=1, open_scrm_poam_count=2)
    _sup(c, "SCRM-19", single_source_critical=1)
    _sup(c, "SCRM-20", open_scrm_poam_count=1)
    _sup(c, "SCRM-21", status="suspended")
    _sup(c, "SCRM-22", supplier_tier="cloud_subprocessor", status="offboarding", contract_id=7474)
    _sup(c, "SCRM-23", supplier_tier="tier2_component", status="remediation", dfars_7012_flowdown_signed=0,
         ndaa_889_rep_current=0, foci_risk_flag=1, sprs_score=50)
    _sup(c, "SCRM-24", supplier_tier="managed_service", handles_cui=0, foci_risk_flag=1)
    _sup(c, "SCRM-25", supplier_tier="tier1_critical", sprs_score=95, subtier_visibility_verified=0)


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d, code):
    return {f["code"]: f["severity"] for f in d["findings"] if f["sub_code"] == code}


def test_empty_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_scrm_subcontractor_flowdowns")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    assert s["total_suppliers"] == 0
    assert s["average_score"] == 100.0
    assert s["overall_grade"] == "PASS"
    assert s["pass_count"] == s["warn_count"] == s["fail_count"] == 0
    assert s["total_subcontract_spend_usd"] == 0
    assert d["suppliers"] == [] and d["findings"] == [] and d["prioritized_remediation"] == []
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_scrm_subcontractor_flowdowns)").fetchall()}
    assert cols == set(COLUMNS)


def test_json_structure_calculations_and_scoring(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    for k in ("generated_at", "as_of_date", "filters", "summary", "suppliers", "findings",
              "prioritized_remediation", "calculation_notes", "standards_references"):
        assert k in d, k
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert set(d["filters"]) == {"supplier_tier", "status", "cui_only", "flowdown_gap_only", "foci_only", "contract_id"}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    m = {x["sub_code"]: x for x in d["suppliers"]}
    assert s["total_suppliers"] == 25
    assert s["pass_count"] + s["warn_count"] + s["fail_count"] == 25
    assert s["average_score"] == round(sum(x["compliance_score"] for x in d["suppliers"]) / 25, 1)
    assert s["overall_grade"] == "FAIL"
    assert m["SCRM-01"]["sprs_age_days"] == 100
    assert m["SCRM-12"]["sprs_age_days"] == 1096
    assert m["SCRM-13"]["sprs_age_days"] == 1095
    assert m["SCRM-14"]["sprs_age_days"] is None
    assert m["SCRM-15"]["sprs_age_days"] is None
    assert m["SCRM-06"]["sprs_score"] is None
    assert s["total_subcontract_spend_usd"] == round(sum(x["annual_subcontract_usd"] for x in d["suppliers"]), 2)
    assert s["cui_supplier_count"] == sum(1 for x in d["suppliers"] if x["handles_cui"]) == 21
    assert s["missing_dfars_flowdown_count"] == 2
    assert s["ndaa_889_noncompliant_count"] == 2
    assert s["foci_flagged_count"] == 3
    assert s["sprs_below_floor_count"] == 3
    assert s["single_source_critical_count"] == 2
    assert s["open_scrm_poam_total"] == 3
    assert {f["code"] for f in d["findings"]} == ALL_CODES
    assert d["prioritized_remediation"] and d["prioritized_remediation"][0]["severity"] == "CRITICAL"
    assert [x["priority"] for x in d["prioritized_remediation"]] == list(range(1, len(d["prioritized_remediation"]) + 1))
    assert [x["citation"] for x in d["standards_references"]] == REFERENCES


def test_finding_severities_and_grades(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    m = {x["sub_code"]: x for x in d["suppliers"]}
    assert _codes(d, "SCRM-01") == {}
    assert _codes(d, "SCRM-02") == {"missing_dfars_7012_flowdown": "CRITICAL"}
    assert _codes(d, "SCRM-03") == {}
    assert _codes(d, "SCRM-04") == {"ndaa_889_rep_not_current": "CRITICAL"}
    assert _codes(d, "SCRM-05") == {"foci_supply_chain_risk": "CRITICAL"}
    assert _codes(d, "SCRM-06") == {"sprs_missing_or_below_floor": "CRITICAL"}
    assert _codes(d, "SCRM-07") == {"sprs_missing_or_below_floor": "CRITICAL"}
    assert _codes(d, "SCRM-08") == {"sprs_below_target": "MEDIUM"}
    assert _codes(d, "SCRM-09") == {"sprs_below_target": "MEDIUM"}
    assert _codes(d, "SCRM-10") == {}
    assert _codes(d, "SCRM-11") == {}
    assert _codes(d, "SCRM-12") == {"sprs_assessment_stale": "HIGH"}
    assert _codes(d, "SCRM-13") == {}
    assert _codes(d, "SCRM-14") == {"sprs_assessment_stale": "HIGH"}
    assert _codes(d, "SCRM-15") == {"sprs_assessment_stale": "HIGH"}
    assert _codes(d, "SCRM-16") == {}
    assert _codes(d, "SCRM-17") == {"subtier_visibility_unverified": "HIGH"}
    assert _codes(d, "SCRM-18") == {
        "single_source_open_scrm_poam": "HIGH", "open_scrm_poam_items": "MEDIUM", "single_source_concentration": "MEDIUM",
    }
    assert _codes(d, "SCRM-19") == {"single_source_concentration": "MEDIUM"}
    assert _codes(d, "SCRM-20") == {"open_scrm_poam_items": "MEDIUM"}
    assert _codes(d, "SCRM-21") == {"subcontractor_suspended": "HIGH"}
    assert _codes(d, "SCRM-22") == {}
    assert _codes(d, "SCRM-23") == {
        "missing_dfars_7012_flowdown": "CRITICAL", "ndaa_889_rep_not_current": "CRITICAL",
        "foci_supply_chain_risk": "CRITICAL", "sprs_missing_or_below_floor": "CRITICAL",
    }
    assert _codes(d, "SCRM-24") == {"foci_supply_chain_risk": "CRITICAL"}
    assert _codes(d, "SCRM-25") == {"subtier_visibility_unverified": "HIGH", "sprs_below_target": "MEDIUM"}
    for code in ("SCRM-02", "SCRM-04", "SCRM-05", "SCRM-06", "SCRM-07", "SCRM-23", "SCRM-24"):
        assert m[code]["risk_grade"] == "FAIL", code
    for code in ("SCRM-12", "SCRM-14", "SCRM-15", "SCRM-17", "SCRM-18", "SCRM-21", "SCRM-25"):
        assert m[code]["risk_grade"] == "WARN", code
    for code in ("SCRM-01", "SCRM-03", "SCRM-08", "SCRM-09", "SCRM-10", "SCRM-11", "SCRM-13", "SCRM-16",
                 "SCRM-19", "SCRM-20", "SCRM-22"):
        assert m[code]["risk_grade"] == "PASS", code
    assert m["SCRM-02"]["compliance_score"] == 75.0
    assert m["SCRM-12"]["compliance_score"] == 88.0
    assert m["SCRM-18"]["compliance_score"] == 78.0
    assert m["SCRM-19"]["compliance_score"] == 95.0
    assert m["SCRM-23"]["compliance_score"] == 0.0
    assert m["SCRM-25"]["compliance_score"] == 83.0
    sev = [f["severity"] for f in d["findings"]]
    assert sev == sorted(sev, key={"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}.get)


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, supplier_tier="Cloud-Subprocessor")
    assert d["filters"]["supplier_tier"] == "cloud_subprocessor"
    assert [x["sub_code"] for x in d["suppliers"]] == ["SCRM-22"]
    d = _get(client, supplier_tier="managed_service")
    assert [x["sub_code"] for x in d["suppliers"]] == ["SCRM-24"]
    d = _get(client, status="offboarding")
    assert d["filters"]["status"] == "offboarding" and [x["sub_code"] for x in d["suppliers"]] == ["SCRM-22"]
    d = _get(client, status="SUSPENDED")
    assert [x["sub_code"] for x in d["suppliers"]] == ["SCRM-21"]
    d = _get(client, cui_only="1")
    assert d["filters"]["cui_only"] is True
    assert d["summary"]["total_suppliers"] == 21
    assert all(x["handles_cui"] for x in d["suppliers"])
    d = _get(client, cui_only="0")
    assert d["summary"]["total_suppliers"] == 25
    d = _get(client, flowdown_gap_only="true")
    assert d["filters"]["flowdown_gap_only"] is True
    assert sorted(x["sub_code"] for x in d["suppliers"]) == ["SCRM-02", "SCRM-23"]
    assert {f["sub_code"] for f in d["findings"]} <= {"SCRM-02", "SCRM-23"}
    d = _get(client, foci_only="1")
    assert d["filters"]["foci_only"] is True
    assert sorted(x["sub_code"] for x in d["suppliers"]) == ["SCRM-05", "SCRM-23", "SCRM-24"]
    d = _get(client, contract_id=7474)
    assert d["filters"]["contract_id"] == 7474
    assert [x["sub_code"] for x in d["suppliers"]] == ["SCRM-22"]
    d = _get(client, supplier_tier="bogus", status="bogus", contract_id="abc")
    assert d["summary"]["total_suppliers"] == 25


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
        assert body.startswith("# Executive Supply-Chain SCRM")
        for h in ("## Summary", "## Suppliers", "## Findings", "## Prioritized Remediation", "## Standards References"):
            assert h in body
        assert "SCRM-02" in body and "missing_dfars_7012_flowdown" in body
        assert "NIST SP 800-161 Rev. 1" in body and "NDAA Section 889 Part B" in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "offboarding"})
    assert "missing_dfars_7012_flowdown" not in r.text and "SCRM-22" in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v740", ROOT / "scripts" / "seed_full_demo.py")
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
        mod.seed_740_scrm_subcontractor_flowdown_demo(s, 1, {})
    s.db.commit()
    s.db.row_factory = sqlite3.Row
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_scrm_subcontractor_flowdowns ORDER BY sub_code").fetchall()]
    s.db.close()
    return td, rows


def test_demo_seed_six_suppliers_grades_and_idempotent(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    main_src = inspect.getsource(mod.main)
    assert "seed_740_scrm_subcontractor_flowdown_demo(s, org, A)" in main_src
    assert main_src.index("seed_640_insider_threat_vetting_demo(s, org, A)") < main_src.index("seed_740_scrm_subcontractor_flowdown_demo(s, org, A)")
    assert BANNED not in inspect.getsource(mod.seed_740_scrm_subcontractor_flowdown_demo).lower()
    td, rows = _seed_demo_db(mod, runs=2)
    with td:
        assert len(rows) == 6
        for r in rows:
            assert BANNED not in " ".join(str(x) for x in r.values()).lower()

    with conn() as c:
        _reset(c)
        for row in rows:
            cols = [k for k in row if k != "id"]
            c.execute("INSERT INTO k_scrm_subcontractor_flowdowns(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(row[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    m = {x["supplier_name"]: x for x in d["suppliers"]}
    assert d["summary"]["total_suppliers"] == 6
    assert m["Apex Avionics Subsystems"]["risk_grade"] == "FAIL"
    assert m["Apex Avionics Subsystems"]["dfars_7012_flowdown_signed"] == 0
    assert m["Apex Avionics Subsystems"]["sprs_score"] == 64
    assert {"missing_dfars_7012_flowdown", "sprs_missing_or_below_floor"} <= set(m["Apex Avionics Subsystems"]["finding_codes"])
    assert m["Pacific Microelectronics"]["risk_grade"] == "FAIL"
    assert m["Pacific Microelectronics"]["foci_risk_flag"] == 1
    assert m["Pacific Microelectronics"]["ndaa_889_rep_current"] == 0
    assert {"foci_supply_chain_risk", "ndaa_889_rep_not_current"} <= set(m["Pacific Microelectronics"]["finding_codes"])
    assert m["Meridian Cloud Subprocessor"]["risk_grade"] == "WARN"
    assert m["Meridian Cloud Subprocessor"]["subtier_visibility_verified"] == 0
    assert m["Meridian Cloud Subprocessor"]["sprs_age_days"] == 1460
    assert {"subtier_visibility_unverified", "sprs_assessment_stale"} <= set(m["Meridian Cloud Subprocessor"]["finding_codes"])
    assert m["Summit Precision Machining"]["risk_grade"] == "WARN"
    assert m["Summit Precision Machining"]["single_source_critical"] == 1
    assert m["Summit Precision Machining"]["open_scrm_poam_count"] == 2
    assert {"single_source_open_scrm_poam", "open_scrm_poam_items", "single_source_concentration"} <= set(m["Summit Precision Machining"]["finding_codes"])
    assert m["Vanguard Cyber Engineering"]["risk_grade"] == "PASS"
    assert m["Vanguard Cyber Engineering"]["finding_codes"] == []
    assert m["Ironclad Logistics Group"]["risk_grade"] == "PASS"
    assert m["Ironclad Logistics Group"]["finding_codes"] == []
    s = d["summary"]
    assert (s["pass_count"], s["warn_count"], s["fail_count"]) == (2, 2, 2)
    assert s["overall_grade"] == "FAIL"


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("SCRM_FLOWDOWN_SCHEMA = "):]
    assert BANNED not in txt.lower()
    assert BANNED not in (ROOT / "tests/test_v740_scrm_subcontractor_flowdown_audit.py").read_text().lower()
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_740_scrm_subcontractor_flowdown_demo"):seed_src.index("def main(argv=None):")]
    assert BANNED not in seed_src.lower()
    assert "scrm-subcontractor-flowdown-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
