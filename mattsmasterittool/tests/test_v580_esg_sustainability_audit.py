"""Tests for v5.80 Enterprise & Federal Sustainability, GHG Carbon Accounting (Scope 1/2/3), CSRD/ISSB & FAR Part 23 EPEAT Green-IT Procurement Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v580_esg_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

URL = "/api/v1/contracts/esg-sustainability-audit"
ROOT = Path(__file__).resolve().parent.parent
BANNED = "c" + "ov"
ALL_CODES = {
    "far23_epeat_below_95", "far23_ewaste_uncertified", "emissions_exceed_target_over_20pct",
    "scope3_not_tracked", "assurance_missing_or_overdue", "datacenter_pue_above_1_5", "emissions_exceed_target",
    "renewable_energy_below_50pct", "supplier_disclosure_below_60pct", "datacenter_pue_above_1_35",
}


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
    kcontracts.ensure_esg_sustainability_table()
    c.execute("DELETE FROM k_esg_sustainability_records")


def _prog(c, code, name, **kw):
    row = dict(
        org_id=1, contract_id=None, program_code=code, program_name=name, business_unit="Demo Unit", contract_ref="",
        reporting_regime="ENTERPRISE_VOLUNTARY", reporting_year=2026,
        scope1_tco2e=100.0, scope2_tco2e=400.0, scope3_tco2e=300.0, scope3_tracked=1, emission_target_tco2e=1000.0,
        renewable_energy_pct=70.0, datacenter_pue=1.25, epeat_compliant_pct=98.0, far23_clause_applicable=0,
        third_party_assured=1, assurance_due_date=_shift(120), supplier_disclosure_pct=80.0, ewaste_certified_disposal=1,
        sustainability_owner="Sustainability Lead", notes="",
        updated_ts=dt.datetime.now().replace(microsecond=0).isoformat(),
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_esg_sustainability_records(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _prog(c, "ES-01", "Clean Federal Cloud", reporting_regime="EO_14057_FEDERAL", far23_clause_applicable=1)
    _prog(c, "ES-02", "FAR 23 EPEAT 78", far23_clause_applicable=1, epeat_compliant_pct=78.0)
    _prog(c, "ES-03", "FAR 23 Uncertified E-Waste", far23_clause_applicable=1, ewaste_certified_disposal=0)
    _prog(c, "ES-04", "Emissions 28 Percent Over", scope1_tco2e=300.0, scope2_tco2e=700.0, scope3_tco2e=280.0)
    _prog(c, "ES-05", "CSRD No Scope 3", reporting_regime="CSRD_ESRS_E1", scope3_tracked=0)
    _prog(c, "ES-06", "ISSB Unassured", reporting_regime="ISSB_IFRS_S2", third_party_assured=0)
    _prog(c, "ES-07", "SEC Assurance Overdue", reporting_regime="SEC_CLIMATE", assurance_due_date=_shift(-1))
    _prog(c, "ES-08", "Assurance Due Today", reporting_regime="SEC_CLIMATE", assurance_due_date=_shift(0))
    _prog(c, "ES-09", "Voluntary Unassured", third_party_assured=0, assurance_due_date=_shift(-30), scope3_tracked=0)
    _prog(c, "ES-10", "PUE 1.72", datacenter_pue=1.72)
    _prog(c, "ES-11", "Emissions 10 Percent Over", scope1_tco2e=100.0, scope2_tco2e=500.0, scope3_tco2e=500.0)
    _prog(c, "ES-12", "Emissions Exactly 20 Percent Over", scope1_tco2e=200.0, scope2_tco2e=600.0, scope3_tco2e=400.0)
    _prog(c, "ES-13", "Low Renewable", renewable_energy_pct=34.0)
    _prog(c, "ES-14", "Low Supplier Disclosure", supplier_disclosure_pct=42.0)
    _prog(c, "ES-15", "PUE 1.42", datacenter_pue=1.42)
    _prog(c, "ES-16", "PUE 1.50", datacenter_pue=1.50)
    _prog(c, "ES-17", "PUE 1.35", datacenter_pue=1.35)
    _prog(c, "ES-18", "Non-FAR Low EPEAT Uncertified", epeat_compliant_pct=60.0, ewaste_certified_disposal=0)
    _prog(c, "ES-19", "Clean Contract Program", reporting_regime="SEC_CLIMATE", contract_id=4343)
    _prog(c, "ES-20", "FAR 23 EPEAT Exactly 95", far23_clause_applicable=1, epeat_compliant_pct=95.0)


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d, code):
    return {f["code"]: f["severity"] for f in d["findings"] if f["program_code"] == code}


def test_json_structure_scoring_and_scope(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    for k in ("generated_at", "as_of_date", "contract_id_filter", "reporting_regime_filter", "status_filter",
              "far23_only_filter", "summary", "by_reporting_regime", "programs", "findings", "remediation_plan", "references"):
        assert k in d, k
    assert d["as_of_date"] == dt.date.today().isoformat()
    s = d["summary"]
    assert s["total_programs"] == 20
    assert s["far23_programs"] == 4
    assert s["far23_epeat_gaps"] == 1
    assert s["pue_breaches"] == 1
    assert s["missing_scope3_tracking"] == 2
    assert s["unassured_or_overdue_disclosures"] == 2
    assert s["uncertified_ewaste_flags"] == 2
    progs = {p["program_code"]: p for p in d["programs"]}
    assert s["total_scope1_tco2e"] == round(sum(p["scope1_tco2e"] for p in d["programs"]), 2)
    assert s["total_tco2e"] == round(s["total_scope1_tco2e"] + s["total_scope2_tco2e"] + s["total_scope3_tco2e"], 2)
    assert s["average_renewable_energy_pct"] == round(sum(p["renewable_energy_pct"] for p in d["programs"]) / 20, 1)
    assert progs["ES-01"]["compliance_score"] == 100.0 and progs["ES-01"]["risk_grade"] == "PASS"
    assert progs["ES-02"]["compliance_score"] == 75.0 and progs["ES-02"]["risk_grade"] == "FAIL"
    assert progs["ES-11"]["compliance_score"] == 88.0 and progs["ES-11"]["risk_grade"] == "WARN"
    assert progs["ES-13"]["compliance_score"] == 95.0 and progs["ES-13"]["risk_grade"] == "WARN"
    assert all(0.0 <= p["compliance_score"] <= 100.0 for p in d["programs"])
    assert s["overall_sustainability_score"] == round(sum(p["compliance_score"] for p in d["programs"]) / 20, 1)
    assert s["programs_passing"] + s["programs_warning"] + s["programs_failing"] == 20
    assert s["risk_grade"] == "FAIL"
    assert {f["code"] for f in d["findings"]} <= ALL_CODES
    assert d["remediation_plan"] and d["remediation_plan"][0]["severity"] == "CRITICAL"
    assert [x["priority"] for x in d["remediation_plan"]] == list(range(1, len(d["remediation_plan"]) + 1))
    cites = " ".join(x["citation"] for x in d["references"])
    for want in ("FAR Part 23", "EPEAT", "14057", "GHG Protocol", "CSRD", "ISSB"):
        assert want in cites


def test_critical_high_medium_findings(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "ES-01") == {}
    assert _codes(d, "ES-02") == {"far23_epeat_below_95": "CRITICAL"}
    assert _codes(d, "ES-03") == {"far23_ewaste_uncertified": "CRITICAL"}
    assert _codes(d, "ES-04") == {"emissions_exceed_target_over_20pct": "CRITICAL"}
    assert _codes(d, "ES-05") == {"scope3_not_tracked": "HIGH"}
    assert _codes(d, "ES-06") == {"assurance_missing_or_overdue": "HIGH"}
    assert _codes(d, "ES-07") == {"assurance_missing_or_overdue": "HIGH"}
    assert _codes(d, "ES-08") == {}
    assert _codes(d, "ES-09") == {}
    assert _codes(d, "ES-10") == {"datacenter_pue_above_1_5": "HIGH"}
    assert _codes(d, "ES-11") == {"emissions_exceed_target": "HIGH"}
    assert _codes(d, "ES-12") == {"emissions_exceed_target": "HIGH"}
    assert _codes(d, "ES-13") == {"renewable_energy_below_50pct": "MEDIUM"}
    assert _codes(d, "ES-14") == {"supplier_disclosure_below_60pct": "MEDIUM"}
    assert _codes(d, "ES-15") == {"datacenter_pue_above_1_35": "MEDIUM"}
    assert _codes(d, "ES-16") == {"datacenter_pue_above_1_35": "MEDIUM"}
    assert _codes(d, "ES-17") == {}
    assert _codes(d, "ES-18") == {}
    assert _codes(d, "ES-20") == {}
    sev = [f["severity"] for f in d["findings"]]
    assert sev == sorted(sev, key={"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}.get)


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, reporting_regime="csrd-esrs-e1")
    assert d["reporting_regime_filter"] == "CSRD_ESRS_E1"
    assert [p["program_code"] for p in d["programs"]] == ["ES-05"]
    d = _get(client, status="fail")
    assert d["status_filter"] == "FAIL" and d["programs"]
    assert all(p["risk_grade"] == "FAIL" for p in d["programs"])
    assert {f["program_code"] for f in d["findings"]} <= {p["program_code"] for p in d["programs"]}
    d = _get(client, status="PASS")
    assert d["programs"] and all(p["risk_grade"] == "PASS" for p in d["programs"]) and d["findings"] == []
    d = _get(client, status="WARN")
    assert d["programs"] and all(p["risk_grade"] == "WARN" for p in d["programs"])
    d = _get(client, far23_only="1")
    assert d["far23_only_filter"] is True
    assert sorted(p["program_code"] for p in d["programs"]) == ["ES-01", "ES-02", "ES-03", "ES-20"]
    d = _get(client, far23_only="0")
    assert d["summary"]["total_programs"] == 20
    d = _get(client, contract_id=4343)
    assert [p["program_code"] for p in d["programs"]] == ["ES-19"]
    d = _get(client, reporting_regime="bogus", status="bogus")
    assert d["summary"]["total_programs"] == 20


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
        assert body.startswith("# Executive Sustainability")
        for h in ("## Summary", "## By Reporting Regime", "## Sustainability Programs", "## Findings", "## Remediation Checklist", "## References"):
            assert h in body
        assert "ES-02" in body and "far23_epeat_below_95" in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "PASS"})
    assert "far23_epeat_below_95" not in r.text


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v580", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_demo_seed_idempotent_and_scrubbed(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    src_main = inspect.getsource(mod.main)
    assert "seed_580_esg_sustainability_demo(s, org, A)" in src_main
    assert src_main.index("seed_580_esg_sustainability_demo(s, org, A)") > src_main.index("seed_390_bcp_coop_resilience_demo(s, org, A)")
    src = inspect.getsource(mod.seed_580_esg_sustainability_demo)
    assert BANNED not in src.lower()
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "demo.db")
        c = sqlite3.connect(db)
        c.execute("CREATE TABLE fin_customer_contracts (id INTEGER PRIMARY KEY, name TEXT)")
        c.executemany("INSERT INTO fin_customer_contracts(id, name) VALUES(?, ?)", [(1, "Demo A"), (2, "Demo B")])
        c.commit()
        c.close()
        s = mod.Seeder(db)
        mod.seed_580_esg_sustainability_demo(s, 1, {})
        mod.seed_580_esg_sustainability_demo(s, 1, {})
        s.db.commit()
        rows = s.db.execute("SELECT program_code, program_name, notes FROM k_esg_sustainability_records ORDER BY program_code").fetchall()
        assert len(rows) == 6
        names = {r[1] for r in rows}
        assert names == {
            "Federal Cloud Modernization Program", "Defense Depot IT Refresh Program",
            "EU Enterprise SaaS Operations", "Global Colocation Data Center",
            "North America Corporate Campus", "Financial Services Cloud Fleet",
        }
        for r in rows:
            assert BANNED not in " ".join(str(x) for x in r).lower()
        s.db.close()

    with conn() as c:
        _reset(c)
        cols = [r[1] for r in c.execute("PRAGMA table_info(k_esg_sustainability_records)").fetchall()]
    for col in ("id", "org_id", "contract_id", "program_code", "program_name", "business_unit", "contract_ref", "reporting_regime",
                "reporting_year", "scope1_tco2e", "scope2_tco2e", "scope3_tco2e", "scope3_tracked", "emission_target_tco2e",
                "renewable_energy_pct", "datacenter_pue", "epeat_compliant_pct", "far23_clause_applicable", "third_party_assured",
                "assurance_due_date", "supplier_disclosure_pct", "ewaste_certified_disposal", "sustainability_owner", "notes", "updated_ts"):
        assert col in cols, col


def test_demo_seed_grades(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    with conn() as c:
        _reset(c)
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "demo.db")
        c = sqlite3.connect(db)
        c.execute("CREATE TABLE fin_customer_contracts (id INTEGER PRIMARY KEY, name TEXT)")
        c.executemany("INSERT INTO fin_customer_contracts(id, name) VALUES(?, ?)", [(1, "Demo A"), (2, "Demo B")])
        c.commit()
        c.close()
        s = mod.Seeder(db)
        mod.seed_580_esg_sustainability_demo(s, 1, {})
        s.db.commit()
        s.db.row_factory = sqlite3.Row
        seeded = [dict(r) for r in s.db.execute("SELECT * FROM k_esg_sustainability_records").fetchall()]
        s.db.close()
    with conn() as c:
        for row in seeded:
            row.pop("id", None)
            cols = list(row)
            c.execute("INSERT INTO k_esg_sustainability_records(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(row[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    grades = {p["program_name"]: p["risk_grade"] for p in d["programs"]}
    assert grades["Federal Cloud Modernization Program"] == "PASS"
    assert grades["Financial Services Cloud Fleet"] == "PASS"
    assert grades["Defense Depot IT Refresh Program"] == "FAIL"
    assert grades["Global Colocation Data Center"] == "FAIL"
    assert grades["EU Enterprise SaaS Operations"] == "WARN"
    assert grades["North America Corporate Campus"] == "WARN"
    codes = {p["program_name"]: set(p["finding_codes"]) for p in d["programs"]}
    assert codes["Defense Depot IT Refresh Program"] == {"far23_epeat_below_95", "far23_ewaste_uncertified"}
    assert codes["EU Enterprise SaaS Operations"] == {"scope3_not_tracked", "assurance_missing_or_overdue"}
    assert codes["Global Colocation Data Center"] == {"emissions_exceed_target_over_20pct", "datacenter_pue_above_1_5"}
    assert codes["North America Corporate Campus"] == {"renewable_energy_below_50pct", "supplier_disclosure_below_60pct"}


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("ESG_SUSTAINABILITY_SCHEMA = "):]
    assert BANNED not in txt.lower()
    assert BANNED not in (ROOT / "tests/test_v580_esg_sustainability_audit.py").read_text().lower()
