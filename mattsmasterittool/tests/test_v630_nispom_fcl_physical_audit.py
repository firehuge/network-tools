"""Tests for v6.30 Enterprise & GovCon Physical Security, NISPOM (32 CFR Part 117) Facility Clearance (FCL), ICD 705 SCIF & Badge-Access Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v630_nispom_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

URL = "/api/v1/contracts/nispom-fcl-physical-audit"
ROOT = Path(__file__).resolve().parent.parent
BANNED = "c" + "ov"
ALL_CODES = {
    "fcl_suspended_or_unsatisfactory", "terminated_badge_not_revoked_24h", "icd705_accreditation_expired",
    "ul2050_alarm_cert_missing", "dcsa_sva_marginal", "fso_or_kmp_vetting_incomplete", "unescorted_visitor_exceptions",
    "icd705_accreditation_expiring_60d", "badge_reconciliation_overdue", "nsa_epl_media_destruction_unverified",
    "annual_security_briefing_below_95", "dcsa_sva_older_than_12_months",
}
COLUMNS = (
    "id", "facility_code", "facility_name", "cage_code", "facility_type", "clearance_level", "contract_id", "fcl_status",
    "fso_certified", "kmp_vetted_complete", "last_dcsa_sva_date", "dcsa_sva_rating", "ul2050_alarm_certified",
    "icd705_accreditation_expiry", "last_badge_reconciliation_date", "terminated_badge_overdue_count",
    "unescorted_visitor_exceptions", "nsa_epl_media_destruction_verified", "annual_security_briefing_pct", "status",
    "notes", "created_at", "updated_at",
)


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
    kcontracts.ensure_nispom_fcl_facility_table()
    c.execute("DELETE FROM k_nispom_fcl_facilities")


def _fac(c, code, name="Generic Facility", **kw):
    row = dict(
        facility_code=code, facility_name=name, cage_code="1AAA1", facility_type="hq_fcl_campus",
        clearance_level="secret", contract_id=None, fcl_status="active", fso_certified=1, kmp_vetted_complete=1,
        last_dcsa_sva_date=_shift(-100), dcsa_sva_rating="satisfactory", ul2050_alarm_certified=1,
        icd705_accreditation_expiry=None, last_badge_reconciliation_date=_shift(-30),
        terminated_badge_overdue_count=0, unescorted_visitor_exceptions=0, nsa_epl_media_destruction_verified=1,
        annual_security_briefing_pct=100.0, status="active", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_nispom_fcl_facilities(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _fac(c, "FAC-01")
    _fac(c, "FAC-02", fcl_status="suspended")
    _fac(c, "FAC-03", fcl_status="invalidation_pending")
    _fac(c, "FAC-04", dcsa_sva_rating="unsatisfactory")
    _fac(c, "FAC-05", terminated_badge_overdue_count=3)
    _fac(c, "FAC-06", facility_type="scif_annex", clearance_level="top_secret_sci", icd705_accreditation_expiry=_shift(-1))
    _fac(c, "FAC-07", ul2050_alarm_certified=0)
    _fac(c, "FAC-08", facility_type="commercial_ops", clearance_level="unclassified_dc", ul2050_alarm_certified=0)
    _fac(c, "FAC-09", dcsa_sva_rating="marginal")
    _fac(c, "FAC-10", fso_certified=0)
    _fac(c, "FAC-11", kmp_vetted_complete=0)
    _fac(c, "FAC-12", unescorted_visitor_exceptions=2)
    _fac(c, "FAC-13", icd705_accreditation_expiry=_shift(60))
    _fac(c, "FAC-14", icd705_accreditation_expiry=_shift(0))
    _fac(c, "FAC-15", icd705_accreditation_expiry=_shift(61))
    _fac(c, "FAC-16", last_badge_reconciliation_date=_shift(-91))
    _fac(c, "FAC-17", last_badge_reconciliation_date=None)
    _fac(c, "FAC-18", last_badge_reconciliation_date=_shift(-90))
    _fac(c, "FAC-19", nsa_epl_media_destruction_verified=0)
    _fac(c, "FAC-20", annual_security_briefing_pct=94.9)
    _fac(c, "FAC-21", annual_security_briefing_pct=95.0)
    _fac(c, "FAC-22", last_dcsa_sva_date=_shift(-366))
    _fac(c, "FAC-23", last_dcsa_sva_date=_shift(-365))
    _fac(c, "FAC-24", last_dcsa_sva_date=None)
    _fac(c, "FAC-25", facility_type="field_office", clearance_level="confidential", status="remediation", contract_id=6363)
    _fac(c, "FAC-26", facility_type="datacenter", status="decommissioned", icd705_accreditation_expiry="not-a-date",
         last_badge_reconciliation_date="bad")


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d, code):
    return {f["code"]: f["severity"] for f in d["findings"] if f["facility_code"] == code}


def test_empty_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_nispom_fcl_facilities")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    assert s["total_facilities"] == 0
    assert s["average_score"] == 100.0
    assert s["overall_grade"] == "PASS"
    assert s["pass_count"] == s["warn_count"] == s["fail_count"] == 0
    assert d["facilities"] == [] and d["findings"] == [] and d["prioritized_remediation"] == []
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_nispom_fcl_facilities)").fetchall()}
    assert cols == set(COLUMNS)


def test_json_structure_calculations_and_scoring(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    for k in ("generated_at", "as_of_date", "filters", "summary", "facilities", "findings",
              "prioritized_remediation", "standards_references", "calculation_notes"):
        assert k in d, k
    assert d["as_of_date"] == dt.date.today().isoformat()
    s = d["summary"]
    for k in ("total_facilities", "pass_count", "warn_count", "fail_count", "overall_grade", "average_score",
              "fcl_at_risk_count", "terminated_badge_overdue_total", "unescorted_visitor_exceptions_total",
              "expired_or_expiring_scif_count", "badge_reconciliation_overdue_count", "average_briefing_pct"):
        assert k in s, k
    m = {x["facility_code"]: x for x in d["facilities"]}
    assert s["total_facilities"] == 26
    assert s["pass_count"] + s["warn_count"] + s["fail_count"] == 26
    assert s["average_score"] == round(sum(x["compliance_score"] for x in d["facilities"]) / 26, 1)
    assert s["overall_grade"] == "FAIL"
    assert m["FAC-01"]["days_since_sva"] == 100
    assert m["FAC-01"]["days_since_badge_reconciliation"] == 30
    assert m["FAC-01"]["days_to_icd705_expiry"] is None
    assert m["FAC-06"]["days_to_icd705_expiry"] == -1
    assert m["FAC-13"]["days_to_icd705_expiry"] == 60
    assert m["FAC-16"]["days_since_badge_reconciliation"] == 91
    assert m["FAC-17"]["days_since_badge_reconciliation"] is None
    assert m["FAC-24"]["days_since_sva"] is None
    assert m["FAC-26"]["days_to_icd705_expiry"] is None
    assert s["fcl_at_risk_count"] == 3
    assert s["terminated_badge_overdue_total"] == 3
    assert s["unescorted_visitor_exceptions_total"] == 2
    assert s["expired_or_expiring_scif_count"] == 3
    assert s["badge_reconciliation_overdue_count"] == 3
    assert {f["code"] for f in d["findings"]} <= ALL_CODES
    assert d["prioritized_remediation"] and d["prioritized_remediation"][0]["severity"] == "CRITICAL"
    assert [x["priority"] for x in d["prioritized_remediation"]] == list(range(1, len(d["prioritized_remediation"]) + 1))
    cites = [x["citation"] for x in d["standards_references"]]
    assert cites == [
        "32 CFR Part 117 NISPOM Facility Clearance & Safeguarding",
        "ICD 705 Sensitive Compartmented Information Facilities (SCIF)",
        "ISO/IEC 27001 Annex A.7 Physical Security Controls",
        "SOC 2 CC6.4 Physical Access Restrictions",
    ]


def test_finding_severities_and_grades(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    m = {x["facility_code"]: x for x in d["facilities"]}
    assert _codes(d, "FAC-01") == {}
    assert _codes(d, "FAC-02") == {"fcl_suspended_or_unsatisfactory": "CRITICAL"}
    assert _codes(d, "FAC-03") == {"fcl_suspended_or_unsatisfactory": "CRITICAL"}
    assert _codes(d, "FAC-04") == {"fcl_suspended_or_unsatisfactory": "CRITICAL"}
    assert _codes(d, "FAC-05") == {"terminated_badge_not_revoked_24h": "CRITICAL"}
    assert _codes(d, "FAC-06") == {"icd705_accreditation_expired": "CRITICAL"}
    assert _codes(d, "FAC-07") == {"ul2050_alarm_cert_missing": "CRITICAL"}
    assert _codes(d, "FAC-08") == {}
    assert _codes(d, "FAC-09") == {"dcsa_sva_marginal": "HIGH"}
    assert _codes(d, "FAC-10") == {"fso_or_kmp_vetting_incomplete": "HIGH"}
    assert _codes(d, "FAC-11") == {"fso_or_kmp_vetting_incomplete": "HIGH"}
    assert _codes(d, "FAC-12") == {"unescorted_visitor_exceptions": "HIGH"}
    assert _codes(d, "FAC-13") == {"icd705_accreditation_expiring_60d": "HIGH"}
    assert _codes(d, "FAC-14") == {"icd705_accreditation_expiring_60d": "HIGH"}
    assert _codes(d, "FAC-15") == {}
    assert _codes(d, "FAC-16") == {"badge_reconciliation_overdue": "HIGH"}
    assert _codes(d, "FAC-17") == {"badge_reconciliation_overdue": "HIGH"}
    assert _codes(d, "FAC-18") == {}
    assert _codes(d, "FAC-19") == {"nsa_epl_media_destruction_unverified": "MEDIUM"}
    assert _codes(d, "FAC-20") == {"annual_security_briefing_below_95": "MEDIUM"}
    assert _codes(d, "FAC-21") == {}
    assert _codes(d, "FAC-22") == {"dcsa_sva_older_than_12_months": "MEDIUM"}
    assert _codes(d, "FAC-23") == {}
    assert _codes(d, "FAC-24") == {}
    assert _codes(d, "FAC-26") == {"badge_reconciliation_overdue": "HIGH"}
    for code in ("FAC-02", "FAC-03", "FAC-04", "FAC-05", "FAC-06", "FAC-07"):
        assert m[code]["risk_grade"] == "FAIL" and m[code]["compliance_score"] == 75.0, code
    for code in ("FAC-09", "FAC-10", "FAC-11", "FAC-12", "FAC-13", "FAC-14", "FAC-16", "FAC-17", "FAC-26"):
        assert m[code]["risk_grade"] == "WARN" and m[code]["compliance_score"] == 88.0, code
    for code in ("FAC-19", "FAC-20", "FAC-22"):
        assert m[code]["risk_grade"] == "PASS" and m[code]["compliance_score"] == 95.0, code
    assert m["FAC-01"]["risk_grade"] == "PASS" and m["FAC-01"]["compliance_score"] == 100.0
    sev = [f["severity"] for f in d["findings"]]
    assert sev == sorted(sev, key={"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}.get)


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, facility_type="SCIF-Annex")
    assert d["filters"]["facility_type"] == "scif_annex"
    assert [x["facility_code"] for x in d["facilities"]] == ["FAC-06"]
    d = _get(client, clearance_level="confidential")
    assert [x["facility_code"] for x in d["facilities"]] == ["FAC-25"]
    d = _get(client, status="DECOMMISSIONED")
    assert d["status_filter"] == "decommissioned" and [x["facility_code"] for x in d["facilities"]] == ["FAC-26"]
    d = _get(client, status="remediation")
    assert [x["facility_code"] for x in d["facilities"]] == ["FAC-25"]
    d = _get(client, fcl_risk_only="1")
    assert d["filters"]["fcl_risk_only"] is True
    assert sorted(x["facility_code"] for x in d["facilities"]) == ["FAC-02", "FAC-03", "FAC-04"]
    assert {f["facility_code"] for f in d["findings"]} <= {"FAC-02", "FAC-03", "FAC-04"}
    d = _get(client, fcl_risk_only="true")
    assert len(d["facilities"]) == 3
    d = _get(client, fcl_risk_only="0")
    assert d["summary"]["total_facilities"] == 26
    d = _get(client, badge_exception_only="true")
    assert d["filters"]["badge_exception_only"] is True
    assert sorted(x["facility_code"] for x in d["facilities"]) == ["FAC-05", "FAC-12", "FAC-16", "FAC-17", "FAC-26"]
    d = _get(client, contract_id=6363)
    assert d["filters"]["contract_id"] == 6363
    assert [x["facility_code"] for x in d["facilities"]] == ["FAC-25"]
    d = _get(client, facility_type="bogus", clearance_level="bogus", status="bogus", contract_id="abc")
    assert d["summary"]["total_facilities"] == 26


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
        assert body.startswith("# Executive Physical Security, NISPOM")
        for h in ("## Summary", "## Facilities", "## Findings", "## Prioritized Remediation", "## Standards References"):
            assert h in body
        assert "FAC-06" in body and "icd705_accreditation_expired" in body
        assert "32 CFR Part 117" in body and "SOC 2 CC6.4" in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "facility_type": "scif_annex"})
    assert "terminated_badge_not_revoked_24h" not in r.text and "FAC-06" in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v630", ROOT / "scripts" / "seed_full_demo.py")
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
        mod.seed_630_nispom_fcl_physical_demo(s, 1, {})
    s.db.commit()
    s.db.row_factory = sqlite3.Row
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_nispom_fcl_facilities ORDER BY facility_code").fetchall()]
    s.db.close()
    return td, rows


def test_demo_seed_six_facilities_grades_and_idempotent(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    main_src = inspect.getsource(mod.main)
    assert "seed_630_nispom_fcl_physical_demo(s, org, A)" in main_src
    assert main_src.index("seed_600_cyber_insurance_liability_demo(s, org, A)") < main_src.index("seed_630_nispom_fcl_physical_demo(s, org, A)")
    assert BANNED not in inspect.getsource(mod.seed_630_nispom_fcl_physical_demo).lower()
    td, rows = _seed_demo_db(mod, runs=2)
    with td:
        assert len(rows) == 6
        assert {r["facility_type"] for r in rows} == set(kcontracts.NISPOM_FACILITY_TYPES)
        for r in rows:
            assert BANNED not in " ".join(str(x) for x in r.values()).lower()

    with conn() as c:
        _reset(c)
        for row in rows:
            cols = [k for k in row if k != "id"]
            c.execute("INSERT INTO k_nispom_fcl_facilities(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(row[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    m = {x["facility_name"]: x for x in d["facilities"]}
    assert m["Mission SCIF Annex"]["risk_grade"] == "FAIL"
    assert _codes(d, m["Mission SCIF Annex"]["facility_code"]) == {
        "icd705_accreditation_expired": "CRITICAL", "terminated_badge_not_revoked_24h": "CRITICAL",
    }
    assert m["Classified Integration Lab"]["risk_grade"] == "FAIL"
    assert _codes(d, m["Classified Integration Lab"]["facility_code"]) == {
        "ul2050_alarm_cert_missing": "CRITICAL", "dcsa_sva_marginal": "HIGH",
    }
    assert m["Regional Data Center West"]["risk_grade"] == "WARN"
    assert _codes(d, m["Regional Data Center West"]["facility_code"]) == {
        "badge_reconciliation_overdue": "HIGH", "unescorted_visitor_exceptions": "HIGH",
    }
    assert m["Contractor Field Office"]["risk_grade"] == "WARN"
    assert _codes(d, m["Contractor Field Office"]["facility_code"]) == {
        "fso_or_kmp_vetting_incomplete": "HIGH", "annual_security_briefing_below_95": "MEDIUM",
    }
    assert m["Headquarters FCL Campus"]["risk_grade"] == "PASS"
    assert m["Commercial Operations Center"]["risk_grade"] == "PASS"
    s = d["summary"]
    assert (s["pass_count"], s["warn_count"], s["fail_count"]) == (2, 2, 2)
    assert s["overall_grade"] == "FAIL"


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("NISPOM_FCL_FACILITY_SCHEMA = "):]
    assert BANNED not in txt.lower()
    assert BANNED not in (ROOT / "tests/test_v630_nispom_fcl_physical_audit.py").read_text().lower()
    assert "nispom-fcl-physical-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
