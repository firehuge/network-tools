"""Tests for v9.20 Enterprise & Federal Records Management, NARA M-23-07 / 36 CFR 1236, SEC 17a-4 WORM Retention & FOIA / DSR Response SLA Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v920_nara_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

URL = "/api/v1/contracts/nara-foia-records-governance-audit"
ROOT = Path(__file__).resolve().parent.parent
BANNED = "c" + "ov"
COLUMNS = (
    "id", "schedule_code", "repository_name", "business_unit", "regime_type", "contract_id", "electronic_managed_pct",
    "worm_immutable_enabled", "retention_years", "required_retention_years", "metadata_schema_compliant",
    "legal_hold_override_verified", "overdue_disposition_items", "open_foia_dsr_requests", "overdue_foia_dsr_requests",
    "avg_response_days", "last_audit_date", "status", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_schedules", "pass_count", "warn_count", "fail_count", "overall_grade", "average_score",
    "avg_electronic_managed_pct", "worm_gap_count", "retention_shortfall_count", "legal_hold_unverified_count",
    "total_open_foia_dsr", "total_overdue_foia_dsr", "total_overdue_disposition_items",
    "critical_findings", "high_findings", "medium_findings",
)
REFERENCES = [
    "OMB / NARA M-23-07 Transition to Electronic Records Mandate",
    "36 CFR Part 1236 Electronic Records Management & NARA Capstone GRS 6.1",
    "Freedom of Information Act (5 U.S.C. 552) 20-Business-Day Response SLA",
    "SEC Rule 17a-4(f) / FINRA 4511 WORM Immutability & FAR 4.703 Contractor Records Retention",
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
    kcontracts.ensure_nara_foia_records_table()
    c.execute("DELETE FROM k_nara_foia_record_schedules")


def _sched(c, code, name="Generic Repository", **kw):
    row = dict(
        schedule_code=code, repository_name=name, business_unit="Records Management", regime_type="contract_files_far4703",
        contract_id=None, electronic_managed_pct=100.0, worm_immutable_enabled=1, retention_years=7,
        required_retention_years=7, metadata_schema_compliant=1, legal_hold_override_verified=1,
        overdue_disposition_items=0, open_foia_dsr_requests=0, overdue_foia_dsr_requests=0, avg_response_days=10.0,
        last_audit_date=_shift(-30), status="active", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_nara_foia_record_schedules(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _sched(c, "R-01")
    _sched(c, "R-02", retention_years=5, required_retention_years=7)
    _sched(c, "R-03", regime_type="nara_m2307_federal", worm_immutable_enabled=0)
    _sched(c, "R-04", regime_type="sec_17a4_worm", worm_immutable_enabled=0)
    _sched(c, "R-05", regime_type="nara_capstone_email", worm_immutable_enabled=0)
    _sched(c, "R-06", legal_hold_override_verified=0)
    _sched(c, "R-07", overdue_foia_dsr_requests=5)
    _sched(c, "R-08", overdue_foia_dsr_requests=4)
    _sched(c, "R-09", overdue_foia_dsr_requests=1)
    _sched(c, "R-10", electronic_managed_pct=94.9)
    _sched(c, "R-11", electronic_managed_pct=95.0)
    _sched(c, "R-12", metadata_schema_compliant=0)
    _sched(c, "R-13", avg_response_days=20.1)
    _sched(c, "R-14", avg_response_days=20.0)
    _sched(c, "R-15", overdue_disposition_items=1001)
    _sched(c, "R-16", overdue_disposition_items=1000)
    _sched(c, "R-17", last_audit_date=_shift(-366))
    _sched(c, "R-18", last_audit_date=_shift(-365))
    _sched(c, "R-19", last_audit_date=None)
    _sched(c, "R-20", last_audit_date="not-a-date")
    _sched(c, "R-21", regime_type="hipaa_clinical_records", worm_immutable_enabled=0)
    _sched(c, "R-22", regime_type="gdpr_dsr_enterprise", worm_immutable_enabled=0)
    _sched(c, "R-23", regime_type="GDPR-DSR-Enterprise", status="Certified", contract_id=9920)
    _sched(c, "R-24", electronic_managed_pct=140.0, overdue_disposition_items=-5, retention_years=-2,
           required_retention_years=-1, avg_response_days=-3.0, open_foia_dsr_requests=-4, overdue_foia_dsr_requests=-2)
    _sched(c, "R-25", electronic_managed_pct=-10.0)
    _sched(c, "R-26", retention_years=6, required_retention_years=7, regime_type="nara_m2307_federal",
           worm_immutable_enabled=0, legal_hold_override_verified=0, overdue_foia_dsr_requests=9,
           electronic_managed_pct=50.0, metadata_schema_compliant=0, avg_response_days=40.0,
           overdue_disposition_items=5000, last_audit_date=None, status="at_risk")


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d, code):
    return {f["code"]: f["severity"] for f in d["findings"] if f["schedule_code"] == code}


def test_table_schema_columns():
    kcontracts.ensure_nara_foia_records_table()
    with conn() as c:
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_nara_foia_record_schedules)").fetchall())
    assert cols == COLUMNS


def test_empty_state(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
    d = _get(TestClient(fastapi_app))
    assert d["schedules"] == [] and d["findings"] == [] and d["prioritized_remediation"] == []
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s
    assert s["total_schedules"] == 0 and s["overall_grade"] == "PASS" and s["average_score"] == 100.0
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert [x["citation"] for x in d["standards_references"]] == REFERENCES
    assert d["filters"] == {"regime_type": None, "status": None, "overdue_foia_only": False, "worm_gap_only": False, "contract_id": None}


def test_finding_rules_scoring_and_clamps(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    m = {x["schedule_code"]: x for x in d["schedules"]}
    assert len(m) == 26
    assert m["R-01"]["risk_grade"] == "PASS" and m["R-01"]["records_compliance_score"] == 100.0
    assert _codes(d, "R-02") == {"retention_period_below_minimum": "CRITICAL"}
    assert m["R-02"]["retention_shortfall_years"] == 2 and m["R-02"]["risk_grade"] == "FAIL"
    for code in ("R-03", "R-04", "R-05"):
        assert _codes(d, code) == {"worm_immutability_disabled_regulated": "CRITICAL"}
        assert m[code]["risk_grade"] == "FAIL"
    assert _codes(d, "R-06") == {"legal_hold_override_unverified": "CRITICAL"}
    assert _codes(d, "R-07") == {"foia_dsr_backlog_severe": "CRITICAL"}
    assert _codes(d, "R-08") == {"foia_dsr_requests_overdue": "HIGH"}
    assert _codes(d, "R-09") == {"foia_dsr_requests_overdue": "HIGH"}
    assert m["R-08"]["records_compliance_score"] == 88.0 and m["R-08"]["risk_grade"] == "WARN"
    assert _codes(d, "R-10") == {"electronic_records_below_threshold": "HIGH"}
    assert _codes(d, "R-11") == {}
    assert _codes(d, "R-12") == {"transfer_metadata_schema_missing": "HIGH"}
    assert _codes(d, "R-13") == {"avg_response_time_exceeds_target": "HIGH"}
    assert _codes(d, "R-14") == {}
    assert _codes(d, "R-15") == {"over_retention_backlog_elevated": "MEDIUM"}
    assert m["R-15"]["records_compliance_score"] == 95.0 and m["R-15"]["risk_grade"] == "PASS"
    assert _codes(d, "R-16") == {}
    assert _codes(d, "R-17") == {"records_audit_missing_or_stale": "MEDIUM"}
    assert m["R-17"]["days_since_audit"] == 366
    assert _codes(d, "R-18") == {} and m["R-18"]["days_since_audit"] == 365
    for code in ("R-19", "R-20"):
        assert _codes(d, code) == {"records_audit_missing_or_stale": "MEDIUM"}
        assert m[code]["days_since_audit"] is None
    for code in ("R-21", "R-22"):
        assert _codes(d, code) == {"worm_immutability_disabled_commercial": "MEDIUM"}
    assert m["R-23"]["regime_type"] == "gdpr_dsr_enterprise" and m["R-23"]["status"] == "certified"
    x = m["R-24"]
    assert x["electronic_managed_pct"] == 100.0 and x["overdue_disposition_items"] == 0
    assert x["retention_years"] == 0 and x["required_retention_years"] == 0 and x["retention_shortfall_years"] == 0
    assert x["avg_response_days"] == 0.0 and x["open_foia_dsr_requests"] == 0 and x["overdue_foia_dsr_requests"] == 0
    assert x["risk_grade"] == "PASS"
    assert m["R-25"]["electronic_managed_pct"] == 0.0
    assert _codes(d, "R-25") == {"electronic_records_below_threshold": "HIGH"}
    worst = m["R-26"]
    assert worst["critical_findings"] == 4 and worst["high_findings"] == 3 and worst["medium_findings"] == 2
    assert worst["records_compliance_score"] == 0.0 and worst["risk_grade"] == "FAIL"

    s = d["summary"]
    assert s["total_schedules"] == 26
    assert s["pass_count"] + s["warn_count"] + s["fail_count"] == 26
    assert s["average_score"] == round(sum(x["records_compliance_score"] for x in d["schedules"]) / 26, 1)
    assert s["overall_grade"] == "FAIL"
    assert s["worm_gap_count"] == 6
    assert s["retention_shortfall_count"] == 2
    assert s["legal_hold_unverified_count"] == 2
    assert s["critical_findings"] == sum(1 for f in d["findings"] if f["severity"] == "CRITICAL")
    sev = [f["severity"] for f in d["findings"]]
    assert sev == sorted(sev, key={"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}.get)
    pri = d["prioritized_remediation"]
    assert [x["priority"] for x in pri] == list(range(1, len(pri) + 1))
    assert pri[0]["severity"] == "CRITICAL"


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, regime_type="SEC-17a4-WORM")
    assert d["filters"]["regime_type"] == "sec_17a4_worm"
    assert [x["schedule_code"] for x in d["schedules"]] == ["R-04"]
    d = _get(client, regime_type="gdpr_dsr_enterprise")
    assert sorted(x["schedule_code"] for x in d["schedules"]) == ["R-22", "R-23"]
    d = _get(client, status="at_risk")
    assert [x["schedule_code"] for x in d["schedules"]] == ["R-26"]
    d = _get(client, status="certified")
    assert [x["schedule_code"] for x in d["schedules"]] == ["R-23"]
    d = _get(client, overdue_foia_only="1")
    assert d["filters"]["overdue_foia_only"] is True
    assert sorted(x["schedule_code"] for x in d["schedules"]) == ["R-07", "R-08", "R-09", "R-26"]
    assert {f["schedule_code"] for f in d["findings"]} <= {x["schedule_code"] for x in d["schedules"]}
    d = _get(client, overdue_foia_only="0")
    assert d["summary"]["total_schedules"] == 26
    d = _get(client, worm_gap_only="true")
    assert d["filters"]["worm_gap_only"] is True
    assert sorted(x["schedule_code"] for x in d["schedules"]) == ["R-03", "R-04", "R-05", "R-21", "R-22", "R-26"]
    d = _get(client, contract_id=9920)
    assert d["filters"]["contract_id"] == 9920
    assert [x["schedule_code"] for x in d["schedules"]] == ["R-23"]
    d = _get(client, regime_type="bogus", status="bogus", contract_id="abc")
    assert d["summary"]["total_schedules"] == 26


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
        assert body.startswith("# Executive Records Management")
        for h in ("## Summary", "## Schedules", "## Findings", "## Prioritized Remediation", "## Standards References"):
            assert h in body
        assert "R-02" in body and "retention_period_below_minimum" in body
        for ref in REFERENCES:
            assert ref in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "certified"})
    assert "retention_period_below_minimum" not in r.text and "R-23" in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def test_scope_checked(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        _reset(c)
    _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v920", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_demo_seed_six_schedules_grades_and_idempotent(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    main_src = inspect.getsource(mod.main)
    assert "seed_920_nara_foia_records_governance_demo(s, org, A)" in main_src
    assert main_src.index("seed_880_section508_vpat_accessibility_demo(s, org, A)") < main_src.index("seed_920_nara_foia_records_governance_demo(s, org, A)")
    assert main_src.index("seed_910_gsa_prc_mfc_pricing_demo(s, org, A)") < main_src.index("seed_920_nara_foia_records_governance_demo(s, org, A)")
    assert BANNED not in inspect.getsource(mod.seed_920_nara_foia_records_governance_demo).lower()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE fin_customer_contracts (id INTEGER PRIMARY KEY, name TEXT)")
    c.executemany("INSERT INTO fin_customer_contracts(id, name) VALUES(?, ?)", [(1, "Demo A"), (2, "Demo B")])
    c.commit()
    c.close()
    s = mod.Seeder(db)
    for _ in range(2):
        mod.seed_920_nara_foia_records_governance_demo(s, 1, {})
    s.db.commit()
    s.db.row_factory = sqlite3.Row
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_nara_foia_record_schedules ORDER BY schedule_code").fetchall()]
    s.db.close()
    with td:
        assert len(rows) == 6
        for r in rows:
            assert BANNED not in " ".join(str(x) for x in r.values()).lower()

    with conn() as c:
        _reset(c)
        for row in rows:
            cols = [k for k in row if k != "id"]
            c.execute("INSERT INTO k_nara_foia_record_schedules(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(row[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    m = {x["repository_name"]: x for x in d["schedules"]}
    legacy = m["Legacy Agency Case-File Archive"]
    assert legacy["risk_grade"] == "FAIL" and legacy["regime_type"] == "nara_m2307_federal"
    assert legacy["electronic_managed_pct"] == 68.0 and legacy["worm_immutable_enabled"] == 0
    assert legacy["retention_years"] == 5 and legacy["required_retention_years"] == 7 and legacy["retention_shortfall_years"] == 2
    assert legacy["overdue_foia_dsr_requests"] == 7
    assert {"retention_period_below_minimum", "worm_immutability_disabled_regulated", "foia_dsr_backlog_severe",
            "electronic_records_below_threshold"} <= set(legacy["finding_codes"])
    broker = m["Broker-Dealer Trade Archive"]
    assert broker["risk_grade"] == "FAIL" and broker["regime_type"] == "sec_17a4_worm"
    assert broker["worm_immutable_enabled"] == 0 and broker["legal_hold_override_verified"] == 0
    assert broker["overdue_disposition_items"] == 2500
    assert {"worm_immutability_disabled_regulated", "legal_hold_override_unverified", "over_retention_backlog_elevated"} <= set(broker["finding_codes"])
    cap = m["Executive Capstone Email Vault"]
    assert cap["risk_grade"] == "WARN" and cap["overdue_foia_dsr_requests"] == 3
    assert cap["avg_response_days"] == 24.5 and cap["metadata_schema_compliant"] == 0
    assert set(cap["finding_codes"]) == {"foia_dsr_requests_overdue", "avg_response_time_exceeds_target", "transfer_metadata_schema_missing"}
    dsr = m["Enterprise Customer DSR Portal"]
    assert dsr["risk_grade"] == "WARN" and dsr["electronic_managed_pct"] == 92.0
    assert dsr["overdue_disposition_items"] == 1800 and dsr["days_since_audit"] == 400
    assert set(dsr["finding_codes"]) == {"electronic_records_below_threshold", "over_retention_backlog_elevated", "records_audit_missing_or_stale"}
    for name in ("Federal Contract File Repository FAR 4.703", "Clinical HIPAA Records Vault"):
        x = m[name]
        assert x["risk_grade"] == "PASS" and x["finding_codes"] == []
        assert x["electronic_managed_pct"] == 100.0 and x["worm_immutable_enabled"] == 1
        assert x["legal_hold_override_verified"] == 1 and x["overdue_foia_dsr_requests"] == 0
        assert x["days_since_audit"] < 365
    s = d["summary"]
    assert (s["pass_count"], s["warn_count"], s["fail_count"]) == (2, 2, 2)
    assert s["overall_grade"] == "FAIL"
    assert s["worm_gap_count"] == 2 and s["retention_shortfall_count"] == 1
    assert s["total_overdue_foia_dsr"] == 10 and s["total_overdue_disposition_items"] == 120 + 2500 + 40 + 1800 + 25


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("NARA_FOIA_SCHEMA = "):]
    assert BANNED not in txt.lower()
    assert BANNED not in (ROOT / "tests/test_v920_nara_foia_records_governance_audit.py").read_text().lower()
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_920_nara_foia_records_governance_demo"):seed_src.index("def main(argv=None):")]
    assert BANNED not in seed_src.lower()
    assert "nara-foia-records-governance-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
