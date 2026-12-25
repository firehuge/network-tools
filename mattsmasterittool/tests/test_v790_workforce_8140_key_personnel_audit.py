"""Tests for v7.90 Enterprise & GovCon DoD 8140 / NICE Cyber-Workforce Certification Compliance & Contract Key Personnel Bench Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v790_wf8_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

URL = "/api/v1/contracts/workforce-8140-key-personnel-audit"
ROOT = Path(__file__).resolve().parent.parent
BANNED = "c" + "ov"
ALL_CODES = {
    "required_cert_not_held", "required_cert_expired", "key_personnel_substitution_unapproved",
    "cert_expiring_within_60_days", "key_personnel_zero_backup_bench", "cpe_deficit_near_renewal",
    "cert_expiring_within_120_days", "cpe_credits_behind_target", "work_role_zero_backup_bench",
}
COLUMNS = (
    "id", "assignment_code", "role_title", "personnel_handle", "work_role_code", "proficiency_level", "contract_id",
    "is_key_personnel", "co_substitution_approved", "required_cert_name", "cert_held", "cert_expiry_date",
    "cpe_credits_completed", "cpe_credits_required", "backup_bench_count", "monthly_billable_value_usd", "status",
    "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_assignments", "pass_count", "warn_count", "fail_count", "overall_grade", "average_score",
    "key_personnel_count", "unapproved_key_sub_count", "expired_or_missing_cert_count", "expiring_60d_count",
    "zero_bench_count", "total_monthly_billable_usd", "monthly_revenue_at_risk_usd",
    "critical_findings", "high_findings", "medium_findings",
)
REFERENCES = [
    "DoD Directive 8140.01 / DoDM 8140.03 Cyberspace Workforce Qualification & Management",
    "NIST SP 800-181r1 NICE Workforce Framework for Cybersecurity",
    "FAR / Agency Key-Personnel Substitution & Notice Clauses",
    "DCAA Labor Qualification & Unallowable Billing Prevention",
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
    kcontracts.ensure_workforce_8140_assignment_table()
    c.execute("DELETE FROM k_workforce_8140_assignments")


def _asg(c, code, title="Generic Cyber Role", **kw):
    row = dict(
        assignment_code=code, role_title=title, personnel_handle="ENG-9000", work_role_code="DCWF-511",
        proficiency_level="intermediate", contract_id=None, is_key_personnel=0, co_substitution_approved=1,
        required_cert_name="Security+", cert_held=1, cert_expiry_date=_shift(300), cpe_credits_completed=40,
        cpe_credits_required=40, backup_bench_count=2, monthly_billable_value_usd=10000.0, status="active", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_workforce_8140_assignments(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _asg(c, "WF-01")
    _asg(c, "WF-02", cert_held=0)
    _asg(c, "WF-03", cert_expiry_date=_shift(-1))
    _asg(c, "WF-04", is_key_personnel=1, status="vacant", co_substitution_approved=0)
    _asg(c, "WF-05", is_key_personnel=1, status="substitution_pending", co_substitution_approved=0)
    _asg(c, "WF-06", is_key_personnel=1, status="vacant", co_substitution_approved=1)
    _asg(c, "WF-07", is_key_personnel=0, status="vacant", co_substitution_approved=0)
    _asg(c, "WF-08", cert_expiry_date=_shift(0))
    _asg(c, "WF-09", cert_expiry_date=_shift(60))
    _asg(c, "WF-10", cert_expiry_date=_shift(61))
    _asg(c, "WF-11", cert_expiry_date=_shift(120))
    _asg(c, "WF-12", cert_expiry_date=_shift(121))
    _asg(c, "WF-13", cert_expiry_date=None)
    _asg(c, "WF-14", cert_expiry_date="not-a-date")
    _asg(c, "WF-15", is_key_personnel=1, backup_bench_count=0)
    _asg(c, "WF-16", is_key_personnel=0, backup_bench_count=0)
    _asg(c, "WF-17", cpe_credits_completed=30, cert_expiry_date=_shift(90))
    _asg(c, "WF-18", cpe_credits_completed=30, cert_expiry_date=_shift(91))
    _asg(c, "WF-19", cpe_credits_completed=30, cert_expiry_date=_shift(-5))
    _asg(c, "WF-20", cpe_credits_completed=30, cert_expiry_date=None)
    _asg(c, "WF-21", proficiency_level="advanced", status="transitioning", contract_id=7979, monthly_billable_value_usd=-500.0)
    _asg(c, "WF-22", proficiency_level="iam_iii", is_key_personnel=1, cert_held=0, monthly_billable_value_usd=12345.678)
    _asg(c, "WF-23", proficiency_level="iat_iii")
    _asg(c, "WF-24", proficiency_level="basic", cpe_credits_completed=10, cpe_credits_required=40, backup_bench_count=0,
         cert_expiry_date=_shift(100))
    _asg(c, "WF-25", proficiency_level="iat_ii", is_key_personnel=1, status="substitution_pending", co_substitution_approved=1)


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d, code):
    return {f["code"]: f["severity"] for f in d["findings"] if f["assignment_code"] == code}


def test_empty_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_workforce_8140_assignments")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    assert s["total_assignments"] == 0
    assert s["average_score"] == 100.0
    assert s["overall_grade"] == "PASS"
    assert s["pass_count"] == s["warn_count"] == s["fail_count"] == 0
    assert s["monthly_revenue_at_risk_usd"] == 0.0
    assert d["assignments"] == [] and d["findings"] == [] and d["prioritized_remediation"] == []
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_workforce_8140_assignments)").fetchall()}
    assert cols == set(COLUMNS)


def test_json_structure_and_summary(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    for k in ("generated_at", "as_of_date", "filters", "summary", "assignments", "findings",
              "prioritized_remediation", "calculation_notes", "standards_references"):
        assert k in d, k
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert set(d["filters"]) == {"proficiency_level", "status", "key_personnel_only", "noncompliant_only", "contract_id"}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_assignments"] == 25
    assert s["pass_count"] + s["warn_count"] + s["fail_count"] == 25
    assert s["average_score"] == round(sum(x["readiness_score"] for x in d["assignments"]) / 25, 1)
    assert s["overall_grade"] == "FAIL"
    assert s["key_personnel_count"] == sum(1 for x in d["assignments"] if x["is_key_personnel"])
    assert s["unapproved_key_sub_count"] == 2
    assert s["zero_bench_count"] == 3
    assert s["critical_findings"] == sum(1 for f in d["findings"] if f["severity"] == "CRITICAL")
    assert s["high_findings"] == sum(1 for f in d["findings"] if f["severity"] == "HIGH")
    assert s["medium_findings"] == sum(1 for f in d["findings"] if f["severity"] == "MEDIUM")
    assert s["monthly_revenue_at_risk_usd"] == round(sum(x["revenue_at_risk_usd"] for x in d["assignments"]), 2)
    assert s["total_monthly_billable_usd"] == round(sum(x["monthly_billable_value_usd"] for x in d["assignments"]), 2)
    assert {f["code"] for f in d["findings"]} == ALL_CODES
    assert d["prioritized_remediation"] and d["prioritized_remediation"][0]["severity"] == "CRITICAL"
    assert [x["priority"] for x in d["prioritized_remediation"]] == list(range(1, len(d["prioritized_remediation"]) + 1))
    assert [x["citation"] for x in d["standards_references"]] == REFERENCES
    m = {x["assignment_code"]: x for x in d["assignments"]}
    assert m["WF-01"]["days_to_cert_expiry"] == 300 and m["WF-01"]["risk_grade"] == "PASS"
    assert m["WF-13"]["days_to_cert_expiry"] is None and m["WF-14"]["days_to_cert_expiry"] is None
    assert m["WF-21"]["monthly_billable_value_usd"] == 0.0


def test_finding_rules_and_grades(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    m = {x["assignment_code"]: x for x in d["assignments"]}
    assert _codes(d, "WF-02") == {"required_cert_not_held": "CRITICAL"}
    assert _codes(d, "WF-03") == {"required_cert_expired": "CRITICAL"}
    assert _codes(d, "WF-04") == {"key_personnel_substitution_unapproved": "CRITICAL"}
    assert _codes(d, "WF-05") == {"key_personnel_substitution_unapproved": "CRITICAL"}
    assert _codes(d, "WF-06") == {} and _codes(d, "WF-07") == {}
    assert _codes(d, "WF-08") == {"cert_expiring_within_60_days": "HIGH"}
    assert _codes(d, "WF-09") == {"cert_expiring_within_60_days": "HIGH"}
    assert _codes(d, "WF-10") == {"cert_expiring_within_120_days": "MEDIUM"}
    assert _codes(d, "WF-11") == {"cert_expiring_within_120_days": "MEDIUM"}
    assert _codes(d, "WF-12") == {}
    assert _codes(d, "WF-15") == {"key_personnel_zero_backup_bench": "HIGH"}
    assert _codes(d, "WF-16") == {"work_role_zero_backup_bench": "MEDIUM"}
    assert _codes(d, "WF-17") == {"cpe_deficit_near_renewal": "HIGH", "cert_expiring_within_120_days": "MEDIUM"}
    assert _codes(d, "WF-18") == {"cpe_credits_behind_target": "MEDIUM", "cert_expiring_within_120_days": "MEDIUM"}
    assert _codes(d, "WF-19") == {"required_cert_expired": "CRITICAL", "cpe_credits_behind_target": "MEDIUM"}
    assert _codes(d, "WF-20") == {"cpe_credits_behind_target": "MEDIUM"}
    assert _codes(d, "WF-25") == {}
    assert m["WF-02"]["risk_grade"] == "FAIL" and m["WF-02"]["readiness_score"] == 75.0
    assert m["WF-02"]["revenue_at_risk_usd"] == 10000.0
    assert m["WF-08"]["risk_grade"] == "WARN" and m["WF-08"]["readiness_score"] == 88.0
    assert m["WF-08"]["revenue_at_risk_usd"] == 0.0
    assert m["WF-10"]["risk_grade"] == "PASS" and m["WF-10"]["readiness_score"] == 95.0
    assert m["WF-17"]["cpe_deficit"] == 10 and m["WF-17"]["risk_grade"] == "WARN"
    assert m["WF-22"]["revenue_at_risk_usd"] == 12345.68
    assert m["WF-24"]["risk_grade"] == "PASS" and m["WF-24"]["medium_findings"] == 3


def test_score_floor_at_zero(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _asg(c, "WF-FLOOR", cert_held=0, cert_expiry_date=_shift(-30), is_key_personnel=1, status="vacant",
             co_substitution_approved=0, backup_bench_count=0, cpe_credits_completed=0)
    d = _get(TestClient(fastapi_app))
    x = d["assignments"][0]
    assert x["critical_findings"] == 3 and x["high_findings"] == 1 and x["medium_findings"] == 1
    assert x["readiness_score"] == 8.0 and x["risk_grade"] == "FAIL"


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, proficiency_level="IAM-III")
    assert d["filters"]["proficiency_level"] == "iam_iii"
    assert [x["assignment_code"] for x in d["assignments"]] == ["WF-22"]
    d = _get(client, proficiency_level="iat ii")
    assert [x["assignment_code"] for x in d["assignments"]] == ["WF-25"]
    d = _get(client, status="VACANT")
    assert sorted(x["assignment_code"] for x in d["assignments"]) == ["WF-04", "WF-06", "WF-07"]
    d = _get(client, status="substitution_pending")
    assert sorted(x["assignment_code"] for x in d["assignments"]) == ["WF-05", "WF-25"]
    d = _get(client, key_personnel_only="1")
    assert d["filters"]["key_personnel_only"] is True
    assert all(x["is_key_personnel"] for x in d["assignments"]) and len(d["assignments"]) == 6
    d = _get(client, key_personnel_only="true")
    assert len(d["assignments"]) == 6
    d = _get(client, key_personnel_only="0")
    assert d["summary"]["total_assignments"] == 25
    d = _get(client, noncompliant_only="true")
    assert d["filters"]["noncompliant_only"] is True
    assert d["assignments"] and all(x["risk_grade"] != "PASS" for x in d["assignments"])
    codes = {x["assignment_code"] for x in d["assignments"]}
    assert {"WF-02", "WF-03", "WF-08", "WF-15"} <= codes and "WF-01" not in codes and "WF-10" not in codes
    assert {f["assignment_code"] for f in d["findings"]} <= codes
    d = _get(client, contract_id=7979)
    assert d["filters"]["contract_id"] == 7979
    assert [x["assignment_code"] for x in d["assignments"]] == ["WF-21"]
    d = _get(client, proficiency_level="bogus", status="bogus", contract_id="abc")
    assert d["summary"]["total_assignments"] == 25
    assert d["filters"]["proficiency_level"] is None and d["filters"]["contract_id"] is None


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
        assert body.startswith("# Executive DoD 8140")
        for h in ("## Summary", "## Assignments", "## Findings", "## Prioritized Remediation", "## Standards References"):
            assert h in body
        assert "WF-02" in body and "required_cert_not_held" in body
        assert "NIST SP 800-181r1" in body and "DCAA Labor Qualification" in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "contract_id": 7979})
    assert "required_cert_not_held" not in r.text and "WF-21" in r.text
    r = client.get(URL, params={"format": "json"})
    assert r.headers["content-type"].startswith("application/json")


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v790", ROOT / "scripts" / "seed_full_demo.py")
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
        mod.seed_790_workforce_8140_key_personnel_demo(s, 1, {})
    s.db.commit()
    s.db.row_factory = sqlite3.Row
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_workforce_8140_assignments ORDER BY assignment_code").fetchall()]
    s.db.close()
    return td, rows


def test_demo_seed_six_assignments_grades_and_idempotent(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    main_src = inspect.getsource(mod.main)
    assert "seed_790_workforce_8140_key_personnel_demo(s, org, A)" in main_src
    assert main_src.index("seed_750_sovereign_cloud_il5_boundary_demo(s, org, A)") < main_src.index("seed_790_workforce_8140_key_personnel_demo(s, org, A)")
    assert BANNED not in inspect.getsource(mod.seed_790_workforce_8140_key_personnel_demo).lower()
    td, rows = _seed_demo_db(mod, runs=2)
    with td:
        assert len(rows) == 6
        for r in rows:
            assert BANNED not in " ".join(str(x) for x in r.values()).lower()
            assert r["personnel_handle"].startswith("ENG-")

    with conn() as c:
        _reset(c)
        for row in rows:
            cols = [k for k in row if k != "id"]
            c.execute("INSERT INTO k_workforce_8140_assignments(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(row[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    m = {x["role_title"]: x for x in d["assignments"]}
    assert d["summary"]["total_assignments"] == 6
    a = m["Lead Information System Security Manager"]
    assert a["risk_grade"] == "FAIL" and a["is_key_personnel"] == 1 and a["days_to_cert_expiry"] == -15 and a["backup_bench_count"] == 0
    assert {"required_cert_expired", "key_personnel_zero_backup_bench"} <= set(a["finding_codes"])
    b = m["Principal Cloud Security Architect"]
    assert b["risk_grade"] == "FAIL" and b["status"] == "substitution_pending" and b["co_substitution_approved"] == 0 and b["cert_held"] == 0
    assert {"required_cert_not_held", "key_personnel_substitution_unapproved"} <= set(b["finding_codes"])
    e = m["SOC Incident Response Lead"]
    assert e["risk_grade"] == "WARN" and e["days_to_cert_expiry"] == 45 and e["cpe_deficit"] == 12
    assert {"cert_expiring_within_60_days", "cpe_deficit_near_renewal"} <= set(e["finding_codes"])
    z = m["Zero Trust Network Engineer"]
    assert z["risk_grade"] == "WARN" and z["backup_bench_count"] == 0 and z["days_to_cert_expiry"] == 90
    assert {"key_personnel_zero_backup_bench", "cert_expiring_within_120_days"} <= set(z["finding_codes"])
    assert m["Senior DevSecOps Cyber Engineer"]["risk_grade"] == "PASS"
    assert m["Senior DevSecOps Cyber Engineer"]["finding_codes"] == []
    assert m["Enterprise IAM Operations Lead"]["risk_grade"] == "PASS"
    assert m["Enterprise IAM Operations Lead"]["finding_codes"] == []
    s = d["summary"]
    assert (s["pass_count"], s["warn_count"], s["fail_count"]) == (2, 2, 2)
    assert s["overall_grade"] == "FAIL"
    assert s["key_personnel_count"] == 4
    assert s["unapproved_key_sub_count"] == 1
    assert s["expired_or_missing_cert_count"] == 2
    assert s["expiring_60d_count"] == 1
    assert s["zero_bench_count"] == 2
    assert s["monthly_revenue_at_risk_usd"] == round(28500.0 + 31200.0, 2)


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("WORKFORCE_8140_SCHEMA = "):]
    assert BANNED not in txt.lower()
    assert BANNED not in (ROOT / "tests/test_v790_workforce_8140_key_personnel_audit.py").read_text().lower()
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_790_workforce_8140_key_personnel_demo"):seed_src.index("def main(argv=None):")]
    assert BANNED not in seed_src.lower()
    assert "workforce-8140-key-personnel-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    spec_src = (ROOT / "app/p4/apispec.py").read_text()
    i = spec_src.index('("GET", "/api/v1/contracts/workforce-8140-key-personnel-audit"): dict(')
    assert BANNED not in spec_src[i:spec_src.index("\n", spec_src.index("desc=", i))].lower()
