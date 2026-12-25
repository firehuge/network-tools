"""Tests for v9.40 Enterprise & Federal Cloud Exit-Strategy, DORA Article 28/30 ICT Portability, Vendor Lock-In & Egress Cost-Shock Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v940_cloud_exit_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

URL = "/api/v1/contracts/cloud-exit-portability-audit"
ROOT = Path(__file__).resolve().parent.parent
BANNED = "c" + "ov"
COLUMNS = (
    "id", "plan_code", "workload_name", "business_unit", "provider_category", "contract_id", "exit_plan_documented",
    "last_exit_drill_date", "data_export_open_format", "iac_portable_pct", "proprietary_lockin_pct", "stored_data_tb",
    "estimated_egress_cost_usd", "contractual_transition_days", "estimated_migration_days", "egress_waiver_clause_present",
    "status", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_plans", "pass_count", "warn_count", "fail_count", "overall_grade", "average_score",
    "missing_exit_plan_count", "proprietary_export_count", "transition_deficit_count", "stale_drill_count",
    "high_lockin_count", "avg_proprietary_lockin_pct", "avg_iac_portable_pct", "total_stored_data_tb",
    "total_estimated_egress_cost_usd", "unhedged_egress_exposure_usd",
    "critical_findings", "high_findings", "medium_findings",
)
REFERENCES = [
    "EU Digital Operational Resilience Act (DORA) Articles 28 & 30 ICT Exit Strategies",
    "EU Data Act Chapter VI Cloud Switching & Egress Fee Elimination",
    "US Federal Cloud Smart Strategy & OMB M-19-21 Portability Guidance",
    "Federal Reserve / OCC / FDIC Interagency Third-Party Risk Management (TPRM) Exit Planning",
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
    kcontracts.ensure_cloud_exit_portability_table()
    c.execute("DELETE FROM k_cloud_exit_portability_plans")


def _plan(c, code, name="Generic Workload", **kw):
    row = dict(
        plan_code=code, workload_name=name, business_unit="Operations", provider_category="hyperscaler_iaas",
        contract_id=None, exit_plan_documented=1, last_exit_drill_date=_shift(-100), data_export_open_format=1,
        iac_portable_pct=90.0, proprietary_lockin_pct=20.0, stored_data_tb=10.0, estimated_egress_cost_usd=10000.0,
        contractual_transition_days=180, estimated_migration_days=90, egress_waiver_clause_present=1,
        status="active", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_cloud_exit_portability_plans(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _plan(c, "P-01")
    _plan(c, "P-02", exit_plan_documented=0)
    _plan(c, "P-03", data_export_open_format=0)
    _plan(c, "P-04", estimated_migration_days=200, contractual_transition_days=120)
    _plan(c, "P-05", last_exit_drill_date=None)
    _plan(c, "P-06", last_exit_drill_date="not-a-date")
    _plan(c, "P-07", last_exit_drill_date=_shift(-366))
    _plan(c, "P-08", last_exit_drill_date=_shift(-365))
    _plan(c, "P-09", last_exit_drill_date=_shift(-271))
    _plan(c, "P-10", last_exit_drill_date=_shift(-270))
    _plan(c, "P-11", last_exit_drill_date=_shift(10))
    _plan(c, "P-12", proprietary_lockin_pct=60.0)
    _plan(c, "P-13", proprietary_lockin_pct=59.9)
    _plan(c, "P-14", proprietary_lockin_pct=40.0)
    _plan(c, "P-15", proprietary_lockin_pct=39.9)
    _plan(c, "P-16", iac_portable_pct=69.9)
    _plan(c, "P-17", iac_portable_pct=70.0)
    _plan(c, "P-18", estimated_egress_cost_usd=250000.0, egress_waiver_clause_present=0)
    _plan(c, "P-19", estimated_egress_cost_usd=250000.0, egress_waiver_clause_present=1)
    _plan(c, "P-20", estimated_egress_cost_usd=249999.0, egress_waiver_clause_present=0)
    _plan(c, "P-21", contractual_transition_days=89, estimated_migration_days=60)
    _plan(c, "P-22", contractual_transition_days=90, estimated_migration_days=60)
    _plan(c, "P-23", iac_portable_pct=140.0, proprietary_lockin_pct=-5.0, stored_data_tb=-3.0,
          estimated_egress_cost_usd=-10.0, contractual_transition_days=-4, estimated_migration_days=-9)
    _plan(c, "P-24", provider_category="identity_idp", status="certified", contract_id=9940)
    _plan(c, "P-25", provider_category="managed_paas_db", status="at_risk", contract_id=9941, last_exit_drill_date=_shift(-410))
    _plan(c, "P-26", provider_category="security_siem", status="remediating", proprietary_lockin_pct=75.0)


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d, code):
    return {f["code"]: f["severity"] for f in d["findings"] if f["plan_code"] == code}


def test_empty_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_cloud_exit_portability_plans")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    assert s["total_plans"] == 0
    assert s["average_score"] == 100.0
    assert s["overall_grade"] == "PASS"
    assert s["pass_count"] == s["warn_count"] == s["fail_count"] == 0
    assert s["avg_proprietary_lockin_pct"] == 0.0 and s["unhedged_egress_exposure_usd"] == 0
    assert d["plans"] == [] and d["findings"] == [] and d["prioritized_remediation"] == []
    for k in SUMMARY_KEYS:
        assert k in s, k
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_cloud_exit_portability_plans)").fetchall()}
    assert cols == set(COLUMNS)


def test_json_structure_calculations_and_scoring(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    for k in ("generated_at", "as_of_date", "filters", "summary", "plans", "findings",
              "prioritized_remediation", "calculation_notes", "standards_references"):
        assert k in d, k
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert set(d["filters"]) == {"provider_category", "status", "lockin_high_only", "untested_exit_only", "contract_id"}
    assert [x["citation"] for x in d["standards_references"]] == REFERENCES
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    m = {x["plan_code"]: x for x in d["plans"]}
    n = len(d["plans"])
    assert s["total_plans"] == n == 26
    assert s["pass_count"] + s["warn_count"] + s["fail_count"] == n
    assert s["average_score"] == round(sum(x["exit_readiness_score"] for x in d["plans"]) / n, 1)
    assert s["total_stored_data_tb"] == round(sum(x["stored_data_tb"] for x in d["plans"]), 2)
    assert s["total_estimated_egress_cost_usd"] == round(sum(x["estimated_egress_cost_usd"] for x in d["plans"]), 2)
    assert s["unhedged_egress_exposure_usd"] == round(sum(x["estimated_egress_cost_usd"] for x in d["plans"] if not x["egress_waiver_clause_present"]), 2)
    assert s["avg_proprietary_lockin_pct"] == round(sum(x["proprietary_lockin_pct"] for x in d["plans"]) / n, 2)
    assert s["avg_iac_portable_pct"] == round(sum(x["iac_portable_pct"] for x in d["plans"]) / n, 2)
    assert s["overall_grade"] == "FAIL"

    assert m["P-01"]["risk_grade"] == "PASS" and m["P-01"]["exit_readiness_score"] == 100.0
    assert m["P-04"]["transition_window_deficit_days"] == 80
    assert m["P-05"]["days_since_exit_drill"] is None and m["P-06"]["days_since_exit_drill"] is None
    assert m["P-07"]["days_since_exit_drill"] == 366 and m["P-11"]["days_since_exit_drill"] == 0
    c23 = m["P-23"]
    assert c23["iac_portable_pct"] == 100.0 and c23["proprietary_lockin_pct"] == 0.0
    assert c23["stored_data_tb"] == 0.0 and c23["estimated_egress_cost_usd"] == 0.0
    assert c23["contractual_transition_days"] == 0 and c23["estimated_migration_days"] == 0
    assert c23["transition_window_deficit_days"] == 0
    for x in d["plans"]:
        exp = round(max(0.0, 100.0 - 25.0 * x["critical_findings"] - 12.0 * x["high_findings"] - 5.0 * x["medium_findings"]), 1)
        assert x["exit_readiness_score"] == exp, x["plan_code"]


def test_finding_severities_and_grades(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    m = {x["plan_code"]: x for x in d["plans"]}
    assert _codes(d, "P-02") == {"exit_plan_not_documented": "CRITICAL"}
    assert _codes(d, "P-03") == {"proprietary_export_format": "CRITICAL"}
    assert _codes(d, "P-04") == {"transition_window_deficit": "CRITICAL"}
    for code in ("P-02", "P-03", "P-04"):
        assert m[code]["risk_grade"] == "FAIL" and m[code]["exit_readiness_score"] == 75.0
    for code in ("P-05", "P-06", "P-07"):
        assert _codes(d, code) == {"exit_drill_missing_or_stale": "HIGH"}, code
        assert m[code]["risk_grade"] == "WARN" and m[code]["exit_readiness_score"] == 88.0
    assert _codes(d, "P-08") == {"exit_drill_renewal_approaching": "MEDIUM"}
    assert _codes(d, "P-09") == {"exit_drill_renewal_approaching": "MEDIUM"}
    assert _codes(d, "P-10") == {} and _codes(d, "P-11") == {}
    assert m["P-08"]["risk_grade"] == "PASS" and m["P-08"]["exit_readiness_score"] == 95.0
    assert _codes(d, "P-12") == {"high_proprietary_lockin": "HIGH"}
    assert _codes(d, "P-13") == {"moderate_proprietary_lockin": "MEDIUM"}
    assert _codes(d, "P-14") == {"moderate_proprietary_lockin": "MEDIUM"}
    assert _codes(d, "P-15") == {}
    assert _codes(d, "P-16") == {"low_iac_portability": "HIGH"}
    assert _codes(d, "P-17") == {}
    assert _codes(d, "P-18") == {"unhedged_egress_cost_shock": "HIGH"}
    assert _codes(d, "P-19") == {} and _codes(d, "P-20") == {}
    assert _codes(d, "P-21") == {"short_contractual_transition_window": "MEDIUM"}
    assert _codes(d, "P-22") == {}
    assert _codes(d, "P-23") == {"short_contractual_transition_window": "MEDIUM"}
    s = d["summary"]
    assert s["critical_findings"] == sum(1 for f in d["findings"] if f["severity"] == "CRITICAL") == 3
    assert s["missing_exit_plan_count"] == 1 and s["proprietary_export_count"] == 1
    assert s["transition_deficit_count"] == 1
    assert s["stale_drill_count"] == sum(1 for x in d["plans"] if x["exit_drill_stale"]) == 4
    assert s["high_lockin_count"] == 2
    pri = [x["priority"] for x in d["prioritized_remediation"]]
    assert pri == list(range(1, len(pri) + 1))
    sev = [{"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}[x["severity"]] for x in d["prioritized_remediation"]]
    assert sev == sorted(sev)


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, provider_category="Identity-IDP")
    assert d["filters"]["provider_category"] == "identity_idp"
    assert [x["plan_code"] for x in d["plans"]] == ["P-24"]
    d = _get(client, provider_category="managed_paas_db")
    assert [x["plan_code"] for x in d["plans"]] == ["P-25"]
    d = _get(client, status="certified")
    assert d["filters"]["status"] == "certified" and [x["plan_code"] for x in d["plans"]] == ["P-24"]
    d = _get(client, status="AT-RISK")
    assert [x["plan_code"] for x in d["plans"]] == ["P-25"]
    d = _get(client, lockin_high_only="1")
    assert d["filters"]["lockin_high_only"] is True
    assert sorted(x["plan_code"] for x in d["plans"]) == ["P-12", "P-26"]
    assert {f["plan_code"] for f in d["findings"]} <= {"P-12", "P-26"}
    d = _get(client, lockin_high_only="0")
    assert d["summary"]["total_plans"] == 26
    d = _get(client, untested_exit_only="true")
    assert d["filters"]["untested_exit_only"] is True
    assert sorted(x["plan_code"] for x in d["plans"]) == ["P-05", "P-06", "P-07", "P-25"]
    d = _get(client, contract_id=9940)
    assert d["filters"]["contract_id"] == 9940
    assert [x["plan_code"] for x in d["plans"]] == ["P-24"]
    d = _get(client, provider_category="bogus", status="bogus", contract_id="abc")
    assert d["summary"]["total_plans"] == 26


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
        assert body.startswith("# Executive Cloud Exit-Strategy")
        for h in ("## Summary", "## Plans", "## Findings", "## Prioritized Remediation", "## Standards References"):
            assert h in body
        assert "P-02" in body and "exit_plan_not_documented" in body
        assert "DORA" in body and "EU Data Act" in body and "Cloud Smart" in body and "TPRM" in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "certified"})
    assert "exit_plan_not_documented" not in r.text and "P-24" in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v940", ROOT / "scripts" / "seed_full_demo.py")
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
        mod.seed_940_cloud_exit_portability_demo(s, 1, {})
    s.db.commit()
    s.db.row_factory = sqlite3.Row
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_cloud_exit_portability_plans ORDER BY plan_code").fetchall()]
    s.db.close()
    return td, rows


def test_demo_seed_six_plans_grades_and_idempotent(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    main_src = inspect.getsource(mod.main)
    assert "seed_940_cloud_exit_portability_demo(s, org, A)" in main_src
    assert main_src.index("seed_910_gsa_prc_mfc_pricing_demo(s, org, A)") < main_src.index("seed_940_cloud_exit_portability_demo(s, org, A)")
    assert BANNED not in inspect.getsource(mod.seed_940_cloud_exit_portability_demo).lower()
    td, rows = _seed_demo_db(mod, runs=2)
    with td:
        assert len(rows) == 6
        for r in rows:
            assert BANNED not in " ".join(str(x) for x in r.values()).lower()

    with conn() as c:
        _reset(c)
        for row in rows:
            cols = [k for k in row if k != "id"]
            c.execute("INSERT INTO k_cloud_exit_portability_plans(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(row[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    m = {x["workload_name"]: x for x in d["plans"]}
    wh = m["Legacy Proprietary Analytics Warehouse"]
    assert wh["risk_grade"] == "FAIL"
    assert wh["exit_plan_documented"] == 0 and wh["data_export_open_format"] == 0
    assert wh["proprietary_lockin_pct"] == 78.0 and wh["estimated_egress_cost_usd"] == 420000.0
    assert wh["estimated_migration_days"] == 180 and wh["contractual_transition_days"] == 60
    assert wh["transition_window_deficit_days"] == 120 and wh["egress_waiver_clause_present"] == 0
    assert {"exit_plan_not_documented", "proprietary_export_format", "transition_window_deficit",
            "high_proprietary_lockin", "unhedged_egress_cost_shock"} <= set(wh["finding_codes"])
    erp = m["Monolithic Cloud ERP Suite"]
    assert erp["risk_grade"] == "FAIL"
    assert erp["transition_window_deficit_days"] == 120 and erp["days_since_exit_drill"] == 450
    assert erp["proprietary_lockin_pct"] == 68.0
    assert set(erp["finding_codes"]) == {"transition_window_deficit", "exit_drill_missing_or_stale", "high_proprietary_lockin"}
    siem = m["Enterprise SIEM & Log Lake"]
    assert siem["risk_grade"] == "WARN"
    assert siem["estimated_egress_cost_usd"] == 310000.0 and siem["proprietary_lockin_pct"] == 62.0
    assert set(siem["finding_codes"]) == {"high_proprietary_lockin", "unhedged_egress_cost_shock"}
    paas = m["Managed PaaS Database Cluster"]
    assert paas["risk_grade"] == "WARN"
    assert paas["days_since_exit_drill"] == 410 and paas["iac_portable_pct"] == 55.0
    assert set(paas["finding_codes"]) == {"exit_drill_missing_or_stale", "low_iac_portability"}
    for name in ("Containerized Sovereign Cloud App Mesh", "Open-Format Identity Federation Platform"):
        x = m[name]
        assert x["risk_grade"] == "PASS" and x["finding_codes"] == [], name
        assert x["exit_plan_documented"] == 1 and x["data_export_open_format"] == 1
        assert x["iac_portable_pct"] >= 90.0 and x["egress_waiver_clause_present"] == 1
        assert x["transition_window_deficit_days"] == 0 and x["days_since_exit_drill"] <= 270
    s = d["summary"]
    assert (s["pass_count"], s["warn_count"], s["fail_count"]) == (2, 2, 2)
    assert s["overall_grade"] == "FAIL"
    assert s["missing_exit_plan_count"] == 1 and s["proprietary_export_count"] == 1
    assert s["transition_deficit_count"] == 2 and s["stale_drill_count"] == 2 and s["high_lockin_count"] == 3
    assert s["unhedged_egress_exposure_usd"] == 730000.0


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("CLOUD_EXIT_SCHEMA = "):]
    assert BANNED not in txt.lower()
    assert BANNED not in (ROOT / "tests/test_v940_cloud_exit_portability_audit.py").read_text().lower()
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_940_cloud_exit_portability_demo"):seed_src.index("def main(argv=None):")]
    assert BANNED not in seed_src.lower()
    assert "cloud-exit-portability-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
