"""Tests for v7.70 Enterprise & Federal Technical Debt, Legacy End-of-Support (EoS) Application Retirement & FITARA / OMB A-11 Modernization Capital-Planning Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v770_techdebt_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

URL = "/api/v1/contracts/tech-debt-fitara-modernization-audit"
ROOT = Path(__file__).resolve().parent.parent
BANNED = "c" + "ov"
ALL_CODES = {
    "unsupported_stack_no_security_patches", "eos_passed_no_retirement_plan", "critical_bus_factor_runbook_missing",
    "eos_passed_decommission_pending", "eos_within_180_no_retirement_plan", "excessive_ktlo_ratio",
    "fitara_release_cadence_breach", "bus_factor_one", "runbook_missing", "eos_within_12_months",
}
COLUMNS = (
    "id", "app_code", "app_name", "business_unit", "app_tier", "contract_id", "runtime_stack", "eos_date",
    "security_patches_available", "annual_ktlo_spend_usd", "annual_modernization_spend_usd",
    "estimated_replatform_cost_usd", "projected_annual_savings_usd", "release_cadence_days", "sme_bus_factor",
    "runbook_documented", "retirement_plan_approved", "status", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_apps", "pass_count", "warn_count", "fail_count", "overall_grade", "average_score",
    "total_ktlo_spend_usd", "total_modernization_spend_usd", "portfolio_ktlo_ratio_pct",
    "total_replatform_cost_usd", "total_projected_annual_savings_usd", "eos_overdue_count",
    "unpatched_stack_count", "fitara_cadence_breach_count", "bus_factor_one_count",
    "critical_findings", "high_findings", "medium_findings",
)
REFERENCES = [
    "FITARA \u2014 Federal IT Acquisition Reform Act Incremental Delivery",
    "OMB Circular A-11 Capital Planning & Investment Control (CPIC)",
    "CISA BOD 26-02 / NIST SA-22 Unsupported System Components",
    "Technology Modernization Fund (TMF) Legacy Modernization ROI",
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
    kcontracts.ensure_tech_debt_modernization_table()
    c.execute("DELETE FROM k_tech_debt_modernization_apps")


def _app(c, code, name="Generic Application", **kw):
    row = dict(
        app_code=code, app_name=name, business_unit="Operations", app_tier="internal_ops", contract_id=None,
        runtime_stack="Supported runtime", eos_date=_shift(900), security_patches_available=1,
        annual_ktlo_spend_usd=100000.0, annual_modernization_spend_usd=100000.0,
        estimated_replatform_cost_usd=0.0, projected_annual_savings_usd=0.0, release_cadence_days=30,
        sme_bus_factor=3, runbook_documented=1, retirement_plan_approved=0, status="active", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_tech_debt_modernization_apps(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _app(c, "TD-01")
    _app(c, "TD-02", security_patches_available=0)
    _app(c, "TD-03", eos_date=_shift(-10))
    _app(c, "TD-04", app_tier="mission_critical", sme_bus_factor=1, runbook_documented=0)
    _app(c, "TD-05", app_tier="tier1_erp", sme_bus_factor=0, runbook_documented=0)
    _app(c, "TD-06", app_tier="legacy_mainframe", sme_bus_factor=1, runbook_documented=1)
    _app(c, "TD-07", app_tier="public_portal", sme_bus_factor=1, runbook_documented=0)
    _app(c, "TD-08", eos_date=_shift(-30), retirement_plan_approved=1, status="retiring")
    _app(c, "TD-09", eos_date=_shift(180))
    _app(c, "TD-10", eos_date=_shift(0))
    _app(c, "TD-11", eos_date=_shift(100), retirement_plan_approved=1)
    _app(c, "TD-12", eos_date=_shift(181))
    _app(c, "TD-13", eos_date=_shift(365))
    _app(c, "TD-14", eos_date=_shift(366))
    _app(c, "TD-15", annual_ktlo_spend_usd=200000.0, annual_modernization_spend_usd=50000.0)
    _app(c, "TD-16", annual_ktlo_spend_usd=160000.0, annual_modernization_spend_usd=40000.0)
    _app(c, "TD-17", annual_ktlo_spend_usd=790000.0, annual_modernization_spend_usd=210000.0)
    _app(c, "TD-18", annual_ktlo_spend_usd=0.0, annual_modernization_spend_usd=0.0)
    _app(c, "TD-19", release_cadence_days=181)
    _app(c, "TD-20", release_cadence_days=180)
    _app(c, "TD-21", sme_bus_factor=1)
    _app(c, "TD-22", runbook_documented=0)
    _app(c, "TD-23", eos_date=None)
    _app(c, "TD-24", eos_date="not-a-date")
    _app(c, "TD-25", app_tier="analytics_platform", status="modernizing", contract_id=7770,
         estimated_replatform_cost_usd=1200000.0, projected_annual_savings_usd=400000.0)
    _app(c, "TD-26", app_tier="legacy_mainframe", status="decommissioned", estimated_replatform_cost_usd=500000.0,
         projected_annual_savings_usd=0.0)
    _app(c, "TD-27", security_patches_available=0, eos_date=_shift(-5), app_tier="mission_critical",
         sme_bus_factor=1, runbook_documented=0, release_cadence_days=400,
         annual_ktlo_spend_usd=900000.0, annual_modernization_spend_usd=100000.0)


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d, code):
    return {f["code"]: f["severity"] for f in d["findings"] if f["app_code"] == code}


def test_empty_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_tech_debt_modernization_apps")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    assert s["total_apps"] == 0
    assert s["average_score"] == 100.0
    assert s["overall_grade"] == "PASS"
    assert s["pass_count"] == s["warn_count"] == s["fail_count"] == 0
    assert s["total_ktlo_spend_usd"] == 0 and s["portfolio_ktlo_ratio_pct"] == 0.0
    assert d["apps"] == [] and d["findings"] == [] and d["prioritized_remediation"] == []
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_tech_debt_modernization_apps)").fetchall()}
    assert cols == set(COLUMNS)


def test_json_structure_calculations_and_scoring(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    for k in ("generated_at", "as_of_date", "filters", "summary", "apps", "findings",
              "prioritized_remediation", "calculation_notes", "standards_references"):
        assert k in d, k
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert set(d["filters"]) == {"app_tier", "status", "eos_only", "high_ktlo_only", "contract_id"}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    m = {x["app_code"]: x for x in d["apps"]}
    assert s["total_apps"] == 27
    assert s["pass_count"] + s["warn_count"] + s["fail_count"] == 27
    assert s["average_score"] == round(sum(x["modernization_score"] for x in d["apps"]) / 27, 1)
    assert s["overall_grade"] == "FAIL"
    assert m["TD-01"]["days_to_eos"] == 900
    assert m["TD-03"]["days_to_eos"] == -10
    assert m["TD-23"]["days_to_eos"] is None and m["TD-23"]["eos_date"] is None
    assert m["TD-24"]["days_to_eos"] is None
    assert m["TD-01"]["total_it_spend_usd"] == 200000.0
    assert m["TD-01"]["ktlo_ratio_pct"] == 50.0
    assert m["TD-15"]["ktlo_ratio_pct"] == 80.0
    assert m["TD-18"]["ktlo_ratio_pct"] == 0.0
    assert m["TD-01"]["payback_months"] is None
    assert m["TD-25"]["payback_months"] == 36.0
    assert m["TD-26"]["payback_months"] is None
    assert s["total_ktlo_spend_usd"] == round(sum(x["annual_ktlo_spend_usd"] for x in d["apps"]), 2)
    assert s["total_modernization_spend_usd"] == round(sum(x["annual_modernization_spend_usd"] for x in d["apps"]), 2)
    tot = s["total_ktlo_spend_usd"] + s["total_modernization_spend_usd"]
    assert s["portfolio_ktlo_ratio_pct"] == round(s["total_ktlo_spend_usd"] / tot * 100.0, 2)
    assert s["total_replatform_cost_usd"] == 1700000.0
    assert s["total_projected_annual_savings_usd"] == 400000.0
    assert s["eos_overdue_count"] == sum(1 for x in d["apps"] if x["days_to_eos"] is not None and x["days_to_eos"] < 0) == 3
    assert s["unpatched_stack_count"] == 2
    assert s["fitara_cadence_breach_count"] == 2
    assert s["bus_factor_one_count"] == 6
    assert {f["code"] for f in d["findings"]} == ALL_CODES
    assert d["prioritized_remediation"] and d["prioritized_remediation"][0]["severity"] == "CRITICAL"
    assert [x["priority"] for x in d["prioritized_remediation"]] == list(range(1, len(d["prioritized_remediation"]) + 1))
    assert [x["citation"] for x in d["standards_references"]] == REFERENCES


def test_finding_severities_and_grades(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    m = {x["app_code"]: x for x in d["apps"]}
    assert _codes(d, "TD-01") == {}
    assert _codes(d, "TD-02") == {"unsupported_stack_no_security_patches": "CRITICAL"}
    assert _codes(d, "TD-03") == {"eos_passed_no_retirement_plan": "CRITICAL"}
    assert _codes(d, "TD-04") == {"critical_bus_factor_runbook_missing": "CRITICAL", "bus_factor_one": "MEDIUM", "runbook_missing": "MEDIUM"}
    assert _codes(d, "TD-05") == {"critical_bus_factor_runbook_missing": "CRITICAL", "bus_factor_one": "MEDIUM", "runbook_missing": "MEDIUM"}
    assert _codes(d, "TD-06") == {"bus_factor_one": "MEDIUM"}
    assert _codes(d, "TD-07") == {"bus_factor_one": "MEDIUM", "runbook_missing": "MEDIUM"}
    assert _codes(d, "TD-08") == {"eos_passed_decommission_pending": "HIGH"}
    assert _codes(d, "TD-09") == {"eos_within_180_no_retirement_plan": "HIGH"}
    assert _codes(d, "TD-10") == {"eos_within_180_no_retirement_plan": "HIGH"}
    assert _codes(d, "TD-11") == {}
    assert _codes(d, "TD-12") == {"eos_within_12_months": "MEDIUM"}
    assert _codes(d, "TD-13") == {"eos_within_12_months": "MEDIUM"}
    assert _codes(d, "TD-14") == {}
    assert _codes(d, "TD-15") == {"excessive_ktlo_ratio": "HIGH"}
    assert _codes(d, "TD-16") == {}
    assert _codes(d, "TD-17") == {}
    assert _codes(d, "TD-18") == {}
    assert _codes(d, "TD-19") == {"fitara_release_cadence_breach": "HIGH"}
    assert _codes(d, "TD-20") == {}
    assert _codes(d, "TD-21") == {"bus_factor_one": "MEDIUM"}
    assert _codes(d, "TD-22") == {"runbook_missing": "MEDIUM"}
    assert _codes(d, "TD-23") == {}
    assert _codes(d, "TD-24") == {}
    assert _codes(d, "TD-27") == {
        "unsupported_stack_no_security_patches": "CRITICAL", "eos_passed_no_retirement_plan": "CRITICAL",
        "critical_bus_factor_runbook_missing": "CRITICAL", "excessive_ktlo_ratio": "HIGH",
        "fitara_release_cadence_breach": "HIGH", "bus_factor_one": "MEDIUM", "runbook_missing": "MEDIUM",
    }
    for code in ("TD-02", "TD-03", "TD-04", "TD-05", "TD-27"):
        assert m[code]["risk_grade"] == "FAIL", code
    for code in ("TD-08", "TD-09", "TD-10", "TD-15", "TD-19"):
        assert m[code]["risk_grade"] == "WARN", code
    for code in ("TD-01", "TD-06", "TD-07", "TD-11", "TD-12", "TD-13", "TD-14", "TD-16", "TD-17", "TD-18",
                 "TD-20", "TD-21", "TD-22", "TD-23", "TD-24", "TD-25", "TD-26"):
        assert m[code]["risk_grade"] == "PASS", code
    assert m["TD-02"]["modernization_score"] == 75.0
    assert m["TD-04"]["modernization_score"] == 65.0
    assert m["TD-07"]["modernization_score"] == 90.0
    assert m["TD-08"]["modernization_score"] == 88.0
    assert m["TD-27"]["modernization_score"] == 0.0
    sev = [f["severity"] for f in d["findings"]]
    assert sev == sorted(sev, key={"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}.get)


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, app_tier="Analytics-Platform")
    assert d["filters"]["app_tier"] == "analytics_platform"
    assert [x["app_code"] for x in d["apps"]] == ["TD-25"]
    d = _get(client, app_tier="legacy_mainframe")
    assert sorted(x["app_code"] for x in d["apps"]) == ["TD-06", "TD-26"]
    d = _get(client, status="retiring")
    assert d["filters"]["status"] == "retiring" and [x["app_code"] for x in d["apps"]] == ["TD-08"]
    d = _get(client, status="DECOMMISSIONED")
    assert [x["app_code"] for x in d["apps"]] == ["TD-26"]
    d = _get(client, eos_only="1")
    assert d["filters"]["eos_only"] is True
    expected = sorted(x["app_code"] for x in d["apps"] if x["days_to_eos"] is not None and x["days_to_eos"] <= 365)
    assert sorted(x["app_code"] for x in d["apps"]) == expected
    assert {"TD-03", "TD-08", "TD-09", "TD-10", "TD-12", "TD-13", "TD-27"} <= set(expected)
    assert "TD-14" not in expected and "TD-23" not in expected
    d = _get(client, eos_only="0")
    assert d["summary"]["total_apps"] == 27
    d = _get(client, high_ktlo_only="true")
    assert d["filters"]["high_ktlo_only"] is True
    assert sorted(x["app_code"] for x in d["apps"]) == ["TD-15", "TD-27"]
    assert {f["app_code"] for f in d["findings"]} <= {"TD-15", "TD-27"}
    d = _get(client, contract_id=7770)
    assert d["filters"]["contract_id"] == 7770
    assert [x["app_code"] for x in d["apps"]] == ["TD-25"]
    d = _get(client, app_tier="bogus", status="bogus", contract_id="abc")
    assert d["summary"]["total_apps"] == 27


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
        assert body.startswith("# Executive Technical Debt")
        for h in ("## Summary", "## Applications", "## Findings", "## Prioritized Remediation", "## Standards References"):
            assert h in body
        assert "TD-02" in body and "unsupported_stack_no_security_patches" in body
        assert "FITARA" in body and "OMB Circular A-11" in body and "Technology Modernization Fund" in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "retiring"})
    assert "unsupported_stack_no_security_patches" not in r.text and "TD-08" in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v770", ROOT / "scripts" / "seed_full_demo.py")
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
        mod.seed_770_tech_debt_fitara_modernization_demo(s, 1, {})
    s.db.commit()
    s.db.row_factory = sqlite3.Row
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_tech_debt_modernization_apps ORDER BY app_code").fetchall()]
    s.db.close()
    return td, rows


def test_demo_seed_six_apps_grades_and_idempotent(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    main_src = inspect.getsource(mod.main)
    assert "seed_770_tech_debt_fitara_modernization_demo(s, org, A)" in main_src
    assert main_src.index("seed_740_scrm_subcontractor_flowdown_demo(s, org, A)") < main_src.index("seed_770_tech_debt_fitara_modernization_demo(s, org, A)")
    assert BANNED not in inspect.getsource(mod.seed_770_tech_debt_fitara_modernization_demo).lower()
    td, rows = _seed_demo_db(mod, runs=2)
    with td:
        assert len(rows) == 6
        for r in rows:
            assert BANNED not in " ".join(str(x) for x in r.values()).lower()

    with conn() as c:
        _reset(c)
        for row in rows:
            cols = [k for k in row if k != "id"]
            c.execute("INSERT INTO k_tech_debt_modernization_apps(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(row[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    m = {x["app_name"]: x for x in d["apps"]}
    assert d["summary"]["total_apps"] == 6
    mf = m["Legacy Claims Mainframe"]
    assert mf["risk_grade"] == "FAIL"
    assert mf["days_to_eos"] == -420 and mf["ktlo_ratio_pct"] == 92.0
    assert mf["security_patches_available"] == 0 and mf["sme_bus_factor"] == 1 and mf["runbook_documented"] == 0
    assert {"unsupported_stack_no_security_patches", "eos_passed_no_retirement_plan", "critical_bus_factor_runbook_missing",
            "excessive_ktlo_ratio"} <= set(mf["finding_codes"])
    erp = m["Heritage Payroll ERP"]
    assert erp["risk_grade"] == "FAIL"
    assert erp["days_to_eos"] == -90 and erp["release_cadence_days"] == 240
    assert {"unsupported_stack_no_security_patches", "eos_passed_no_retirement_plan", "fitara_release_cadence_breach"} <= set(erp["finding_codes"])
    portal = m["Citizen Licensing Portal"]
    assert portal["risk_grade"] == "WARN"
    assert portal["days_to_eos"] == 120 and portal["ktlo_ratio_pct"] == 84.0
    assert {"eos_within_180_no_retirement_plan", "excessive_ktlo_ratio"} <= set(portal["finding_codes"])
    disp = m["Field Dispatch Engine"]
    assert disp["risk_grade"] == "WARN"
    assert disp["release_cadence_days"] == 210 and disp["sme_bus_factor"] == 1
    assert {"fitara_release_cadence_breach", "bus_factor_one"} <= set(disp["finding_codes"])
    assert m["Modern Cloud Grants Platform"]["risk_grade"] == "PASS"
    assert m["Modern Cloud Grants Platform"]["finding_codes"] == []
    assert m["Enterprise Telemetry Hub"]["risk_grade"] == "PASS"
    assert m["Enterprise Telemetry Hub"]["finding_codes"] == []
    assert m["Enterprise Telemetry Hub"]["days_to_eos"] is None
    s = d["summary"]
    assert (s["pass_count"], s["warn_count"], s["fail_count"]) == (2, 2, 2)
    assert s["overall_grade"] == "FAIL"
    assert s["eos_overdue_count"] == 2 and s["unpatched_stack_count"] == 2


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("TECH_DEBT_SCHEMA = "):]
    assert BANNED not in txt.lower()
    assert BANNED not in (ROOT / "tests/test_v770_tech_debt_fitara_modernization_audit.py").read_text().lower()
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_770_tech_debt_fitara_modernization_demo"):seed_src.index("def main(argv=None):")]
    assert BANNED not in seed_src.lower()
    assert "tech-debt-fitara-modernization-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
