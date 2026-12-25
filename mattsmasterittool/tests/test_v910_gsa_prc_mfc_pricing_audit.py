"""Tests for v9.10 Enterprise & GovCon GSA MAS Price Reductions Clause (GSAR 552.238-81 / PRC), Most-Favored-Customer (MFC), IFF (0.75%) & TDR Commercial Sales Practice Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v910_gsa_prc_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

URL = "/api/v1/contracts/gsa-prc-mfc-pricing-audit"
ROOT = Path(__file__).resolve().parent.parent
BANNED = "c" + "ov"
ALL_CODES = {
    "prc_triggered", "iff_remittance_delinquent_over_30d", "iff_remitted_below_statutory_rate",
    "catalog_out_of_sync", "csp_certification_missing_or_stale", "iff_remittance_past_due_1_to_30d",
    "gsa_net_discount_trails_boa", "epa_mod_pending_over_90d", "csp_recertification_approaching",
    "prc_headroom_within_1pct",
}
COLUMNS = (
    "id", "schedule_code", "schedule_name", "business_unit", "vehicle_type", "contract_id", "tdr_enrolled",
    "gsa_net_discount_pct", "boa_tracking_discount_pct", "max_commercial_discount_pct", "annual_schedule_sales_usd",
    "iff_remitted_pct", "iff_days_past_due", "csp_last_certified_date", "gsa_advantage_catalog_synced",
    "epa_mod_pending_days", "status", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_schedules", "pass_count", "warn_count", "fail_count", "overall_grade", "average_score",
    "prc_breach_count", "iff_delinquent_count", "catalog_out_of_sync_count", "stale_csp_count", "tdr_enrolled_count",
    "total_annual_schedule_sales_usd", "total_estimated_prc_clawback_usd", "total_expected_iff_usd",
    "critical_findings", "high_findings", "medium_findings",
)
REFERENCES = [
    "GSAR 552.238-81 Price Reductions Clause (PRC) & Basis of Award Monitoring",
    "GSAR 552.238-80 Industrial Funding Fee (0.75% IFF) & Quarterly Sales Reporting",
    "GSA Transactional Data Reporting (TDR) & Commercial Sales Practice (CSP-1) Governance",
    "False Claims Act (31 U.S.C. 3729) Pricing Integrity & Commercial MFN Guardrails",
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
    kcontracts.ensure_gsa_prc_pricing_table()
    c.execute("DELETE FROM k_gsa_prc_pricing_schedules")


def _sched(c, code, name="Generic Schedule", **kw):
    row = dict(
        schedule_code=code, schedule_name=name, business_unit="Operations", vehicle_type="gsa_mas_it",
        contract_id=None, tdr_enrolled=0, gsa_net_discount_pct=18.0, boa_tracking_discount_pct=15.0,
        max_commercial_discount_pct=10.0, annual_schedule_sales_usd=1000000.0, iff_remitted_pct=0.75,
        iff_days_past_due=0, csp_last_certified_date=_shift(-100), gsa_advantage_catalog_synced=1,
        epa_mod_pending_days=0, status="active", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_gsa_prc_pricing_schedules(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _sched(c, "S-01")
    _sched(c, "S-02", max_commercial_discount_pct=22.0, annual_schedule_sales_usd=12000000.0)
    _sched(c, "S-03", max_commercial_discount_pct=22.0, tdr_enrolled=1)
    _sched(c, "S-04", iff_days_past_due=31)
    _sched(c, "S-05", iff_days_past_due=30)
    _sched(c, "S-06", iff_days_past_due=1)
    _sched(c, "S-07", iff_remitted_pct=0.74)
    _sched(c, "S-08", iff_remitted_pct=0.5, vehicle_type="nasa_sewp", iff_days_past_due=60)
    _sched(c, "S-09", gsa_advantage_catalog_synced=0)
    _sched(c, "S-10", csp_last_certified_date=None)
    _sched(c, "S-11", csp_last_certified_date="not-a-date")
    _sched(c, "S-12", csp_last_certified_date=_shift(-366))
    _sched(c, "S-13", csp_last_certified_date=_shift(-365))
    _sched(c, "S-14", csp_last_certified_date=_shift(-271))
    _sched(c, "S-15", csp_last_certified_date=_shift(-270))
    _sched(c, "S-16", csp_last_certified_date=_shift(-500), tdr_enrolled=1)
    _sched(c, "S-17", gsa_net_discount_pct=14.9)
    _sched(c, "S-18", epa_mod_pending_days=91)
    _sched(c, "S-19", epa_mod_pending_days=90)
    _sched(c, "S-20", max_commercial_discount_pct=14.0)
    _sched(c, "S-21", max_commercial_discount_pct=14.0, tdr_enrolled=1)
    _sched(c, "S-22", max_commercial_discount_pct=15.0)
    _sched(c, "S-23", max_commercial_discount_pct=13.9)
    _sched(c, "S-24", gsa_net_discount_pct=140.0, boa_tracking_discount_pct=-5.0, max_commercial_discount_pct=250.0,
           annual_schedule_sales_usd=-100.0, iff_days_past_due=-4, epa_mod_pending_days=-9, iff_remitted_pct=-1.0)
    _sched(c, "S-25", vehicle_type="commercial_mfn", status="certified", contract_id=9910)
    _sched(c, "S-26", vehicle_type="gsa_mas_prof_svcs", status="audit_hold", contract_id=9911, iff_days_past_due=45,
           iff_remitted_pct=0.5)
    _sched(c, "S-27", vehicle_type="cloud_marketplace", status="remediating")
    _sched(c, "S-28", vehicle_type="state_cooperative", max_commercial_discount_pct=20.0, gsa_advantage_catalog_synced=0,
           csp_last_certified_date=_shift(-400), gsa_net_discount_pct=10.0, epa_mod_pending_days=120)


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d, code):
    return {f["code"]: f["severity"] for f in d["findings"] if f["schedule_code"] == code}


def test_empty_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_gsa_prc_pricing_schedules")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    assert s["total_schedules"] == 0
    assert s["average_score"] == 100.0
    assert s["overall_grade"] == "PASS"
    assert s["pass_count"] == s["warn_count"] == s["fail_count"] == 0
    assert s["total_estimated_prc_clawback_usd"] == 0 and s["total_expected_iff_usd"] == 0
    assert d["schedules"] == [] and d["findings"] == [] and d["prioritized_remediation"] == []
    for k in SUMMARY_KEYS:
        assert k in s, k
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_gsa_prc_pricing_schedules)").fetchall()}
    assert cols == set(COLUMNS)


def test_json_structure_calculations_and_scoring(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    for k in ("generated_at", "as_of_date", "filters", "summary", "schedules", "findings",
              "prioritized_remediation", "calculation_notes", "standards_references"):
        assert k in d, k
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert set(d["filters"]) == {"vehicle_type", "status", "prc_breach_only", "iff_delinquent_only", "contract_id"}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    m = {x["schedule_code"]: x for x in d["schedules"]}
    n = len(d["schedules"])
    assert s["total_schedules"] == n == 28
    assert s["pass_count"] + s["warn_count"] + s["fail_count"] == n
    assert s["average_score"] == round(sum(x["pricing_compliance_score"] for x in d["schedules"]) / n, 1)
    assert s["total_annual_schedule_sales_usd"] == round(sum(x["annual_schedule_sales_usd"] for x in d["schedules"]), 2)
    assert s["total_estimated_prc_clawback_usd"] == round(sum(x["estimated_prc_clawback_usd"] for x in d["schedules"]), 2)
    assert s["total_expected_iff_usd"] == round(sum(x["expected_iff_usd"] for x in d["schedules"]), 2)
    assert s["prc_breach_count"] == sum(1 for x in d["schedules"] if x["prc_triggered"])
    assert s["tdr_enrolled_count"] == sum(1 for x in d["schedules"] if x["tdr_enrolled"]) == 3
    assert s["overall_grade"] == "FAIL"

    s2 = m["S-02"]
    assert s2["discount_overage_pct"] == 7.0 and s2["prc_triggered"] is True
    assert s2["estimated_prc_clawback_usd"] == 840000.0
    assert s2["expected_iff_usd"] == 90000.0
    s3 = m["S-03"]
    assert s3["discount_overage_pct"] == 7.0 and s3["prc_triggered"] is False and s3["estimated_prc_clawback_usd"] == 0.0
    assert m["S-01"]["discount_overage_pct"] == 0.0 and m["S-01"]["discount_headroom_pct"] == 5.0
    assert m["S-01"]["days_since_csp_cert"] == 100
    assert m["S-08"]["expected_iff_usd"] == 0.0
    assert m["S-10"]["days_since_csp_cert"] is None and m["S-10"]["csp_last_certified_date"] is None
    assert m["S-11"]["days_since_csp_cert"] is None
    z = m["S-24"]
    assert z["gsa_net_discount_pct"] == 100.0 and z["boa_tracking_discount_pct"] == 0.0 and z["max_commercial_discount_pct"] == 100.0
    assert z["annual_schedule_sales_usd"] == 0.0 and z["iff_days_past_due"] == 0 and z["epa_mod_pending_days"] == 0
    assert z["iff_remitted_pct"] == 0.0
    assert {f["code"] for f in d["findings"]} == ALL_CODES
    assert d["prioritized_remediation"] and d["prioritized_remediation"][0]["severity"] == "CRITICAL"
    assert [x["priority"] for x in d["prioritized_remediation"]] == list(range(1, len(d["prioritized_remediation"]) + 1))
    assert [x["citation"] for x in d["standards_references"]] == REFERENCES


def test_finding_severities_and_grades(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    m = {x["schedule_code"]: x for x in d["schedules"]}
    assert _codes(d, "S-01") == {}
    assert _codes(d, "S-02") == {"prc_triggered": "CRITICAL"}
    assert _codes(d, "S-03") == {}
    assert _codes(d, "S-04") == {"iff_remittance_delinquent_over_30d": "CRITICAL"}
    assert _codes(d, "S-05") == {"iff_remittance_past_due_1_to_30d": "HIGH"}
    assert _codes(d, "S-06") == {"iff_remittance_past_due_1_to_30d": "HIGH"}
    assert _codes(d, "S-07") == {"iff_remitted_below_statutory_rate": "CRITICAL"}
    assert _codes(d, "S-08") == {}
    assert _codes(d, "S-09") == {"catalog_out_of_sync": "HIGH"}
    for code in ("S-10", "S-11", "S-12"):
        assert _codes(d, code) == {"csp_certification_missing_or_stale": "HIGH"}, code
    assert _codes(d, "S-13") == {"csp_recertification_approaching": "MEDIUM"}
    assert _codes(d, "S-14") == {"csp_recertification_approaching": "MEDIUM"}
    assert _codes(d, "S-15") == {}
    assert _codes(d, "S-16") == {}
    assert _codes(d, "S-17") == {"gsa_net_discount_trails_boa": "HIGH"}
    assert _codes(d, "S-18") == {"epa_mod_pending_over_90d": "MEDIUM"}
    assert _codes(d, "S-19") == {}
    assert _codes(d, "S-20") == {"prc_headroom_within_1pct": "MEDIUM"}
    assert _codes(d, "S-21") == {}
    assert _codes(d, "S-22") == {"prc_headroom_within_1pct": "MEDIUM"}
    assert _codes(d, "S-23") == {}
    assert _codes(d, "S-24") == {"prc_triggered": "CRITICAL", "iff_remitted_below_statutory_rate": "CRITICAL"}
    assert _codes(d, "S-26") == {"iff_remittance_delinquent_over_30d": "CRITICAL", "iff_remitted_below_statutory_rate": "CRITICAL"}
    assert _codes(d, "S-28") == {
        "prc_triggered": "CRITICAL", "catalog_out_of_sync": "HIGH", "csp_certification_missing_or_stale": "HIGH",
        "gsa_net_discount_trails_boa": "HIGH", "epa_mod_pending_over_90d": "MEDIUM",
    }
    for code in ("S-02", "S-04", "S-07", "S-24", "S-26", "S-28"):
        assert m[code]["risk_grade"] == "FAIL", code
    for code in ("S-05", "S-06", "S-09", "S-10", "S-11", "S-12", "S-17"):
        assert m[code]["risk_grade"] == "WARN", code
    for code in ("S-01", "S-03", "S-08", "S-13", "S-14", "S-15", "S-16", "S-18", "S-19", "S-20", "S-21", "S-22",
                 "S-23", "S-25", "S-27"):
        assert m[code]["risk_grade"] == "PASS", code
    assert m["S-02"]["pricing_compliance_score"] == 75.0
    assert m["S-09"]["pricing_compliance_score"] == 88.0
    assert m["S-18"]["pricing_compliance_score"] == 95.0
    assert m["S-26"]["pricing_compliance_score"] == 50.0
    assert m["S-28"]["pricing_compliance_score"] == 34.0
    sev = [f["severity"] for f in d["findings"]]
    assert sev == sorted(sev, key={"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}.get)


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, vehicle_type="NASA-SEWP")
    assert d["filters"]["vehicle_type"] == "nasa_sewp"
    assert [x["schedule_code"] for x in d["schedules"]] == ["S-08"]
    d = _get(client, vehicle_type="gsa_mas_prof_svcs")
    assert [x["schedule_code"] for x in d["schedules"]] == ["S-26"]
    d = _get(client, status="certified")
    assert d["filters"]["status"] == "certified" and [x["schedule_code"] for x in d["schedules"]] == ["S-25"]
    d = _get(client, status="AUDIT-HOLD")
    assert [x["schedule_code"] for x in d["schedules"]] == ["S-26"]
    d = _get(client, prc_breach_only="1")
    assert d["filters"]["prc_breach_only"] is True
    assert sorted(x["schedule_code"] for x in d["schedules"]) == ["S-02", "S-24", "S-28"]
    assert {f["schedule_code"] for f in d["findings"]} <= {"S-02", "S-24", "S-28"}
    d = _get(client, prc_breach_only="0")
    assert d["summary"]["total_schedules"] == 28
    d = _get(client, iff_delinquent_only="true")
    assert d["filters"]["iff_delinquent_only"] is True
    assert sorted(x["schedule_code"] for x in d["schedules"]) == ["S-04", "S-05", "S-06", "S-26"]
    d = _get(client, contract_id=9910)
    assert d["filters"]["contract_id"] == 9910
    assert [x["schedule_code"] for x in d["schedules"]] == ["S-25"]
    d = _get(client, vehicle_type="bogus", status="bogus", contract_id="abc")
    assert d["summary"]["total_schedules"] == 28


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
        assert body.startswith("# Executive GSA MAS Price Reductions Clause")
        for h in ("## Summary", "## Schedules", "## Findings", "## Prioritized Remediation", "## Standards References"):
            assert h in body
        assert "S-02" in body and "prc_triggered" in body
        assert "GSAR 552.238-81" in body and "GSAR 552.238-80" in body and "False Claims Act" in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "certified"})
    assert "prc_triggered" not in r.text and "S-25" in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v910", ROOT / "scripts" / "seed_full_demo.py")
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
        mod.seed_910_gsa_prc_mfc_pricing_demo(s, 1, {})
    s.db.commit()
    s.db.row_factory = sqlite3.Row
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_gsa_prc_pricing_schedules ORDER BY schedule_code").fetchall()]
    s.db.close()
    return td, rows


def test_demo_seed_six_schedules_grades_and_idempotent(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    main_src = inspect.getsource(mod.main)
    assert "seed_910_gsa_prc_mfc_pricing_demo(s, org, A)" in main_src
    assert main_src.index("seed_810_zero_trust_m2209_governance_demo(s, org, A)") < main_src.index("seed_910_gsa_prc_mfc_pricing_demo(s, org, A)")
    assert BANNED not in inspect.getsource(mod.seed_910_gsa_prc_mfc_pricing_demo).lower()
    td, rows = _seed_demo_db(mod, runs=2)
    with td:
        assert len(rows) == 6
        for r in rows:
            assert BANNED not in " ".join(str(x) for x in r.values()).lower()

    with conn() as c:
        _reset(c)
        for row in rows:
            cols = [k for k in row if k != "id"]
            c.execute("INSERT INTO k_gsa_prc_pricing_schedules(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(row[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    m = {x["schedule_name"]: x for x in d["schedules"]}
    sw = m["Enterprise IT Software MAS Schedule"]
    assert sw["risk_grade"] == "FAIL"
    assert sw["max_commercial_discount_pct"] == 22.0 and sw["boa_tracking_discount_pct"] == 15.0
    assert sw["discount_overage_pct"] == 7.0 and sw["prc_triggered"] is True
    assert sw["annual_schedule_sales_usd"] == 12000000.0 and sw["estimated_prc_clawback_usd"] == 840000.0
    assert sw["gsa_advantage_catalog_synced"] == 0 and sw["days_since_csp_cert"] == 400
    assert {"prc_triggered", "catalog_out_of_sync", "csp_certification_missing_or_stale"} <= set(sw["finding_codes"])
    cyber = m["Federal Cyber Advisory MAS Schedule"]
    assert cyber["risk_grade"] == "FAIL"
    assert cyber["iff_days_past_due"] == 45 and cyber["iff_remitted_pct"] == 0.5
    assert {"iff_remittance_delinquent_over_30d", "iff_remitted_below_statutory_rate"} <= set(cyber["finding_codes"])
    mkt = m["Cloud Marketplace Reseller Schedule"]
    assert mkt["risk_grade"] == "WARN"
    assert mkt["gsa_advantage_catalog_synced"] == 0 and mkt["epa_mod_pending_days"] == 110
    assert set(mkt["finding_codes"]) == {"catalog_out_of_sync", "epa_mod_pending_over_90d"}
    mfn = m["Commercial Strategic MFN Program"]
    assert mfn["risk_grade"] == "WARN"
    assert mfn["days_since_csp_cert"] == 400 and mfn["discount_headroom_pct"] == 0.5
    assert set(mfn["finding_codes"]) == {"csp_certification_missing_or_stale", "prc_headroom_within_1pct"}
    for name in ("TDR-Enrolled Cloud SaaS MAS Schedule", "NASA SEWP Hardware Catalog"):
        x = m[name]
        assert x["risk_grade"] == "PASS" and x["finding_codes"] == [], name
        assert x["gsa_advantage_catalog_synced"] == 1 and x["iff_days_past_due"] == 0
    assert m["TDR-Enrolled Cloud SaaS MAS Schedule"]["tdr_enrolled"] == 1
    s = d["summary"]
    assert (s["pass_count"], s["warn_count"], s["fail_count"]) == (2, 2, 2)
    assert s["overall_grade"] == "FAIL"
    assert s["prc_breach_count"] == 1 and s["iff_delinquent_count"] == 1
    assert s["catalog_out_of_sync_count"] == 2 and s["stale_csp_count"] == 2 and s["tdr_enrolled_count"] == 1
    assert s["total_estimated_prc_clawback_usd"] == 840000.0


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("GSA_PRC_SCHEMA = "):]
    assert BANNED not in txt.lower()
    assert BANNED not in (ROOT / "tests/test_v910_gsa_prc_mfc_pricing_audit.py").read_text().lower()
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_910_gsa_prc_mfc_pricing_demo"):seed_src.index("def main(argv=None):")]
    assert BANNED not in seed_src.lower()
    assert "gsa-prc-mfc-pricing-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
