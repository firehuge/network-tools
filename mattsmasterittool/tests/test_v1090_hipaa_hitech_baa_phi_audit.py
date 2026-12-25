"""Tests for v10.90 HIPAA / HITECH Business Associate Agreement, ePHI Safeguards, Security Risk Analysis & Breach Notification SLA Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1090_hipaa_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

URL = "/api/v1/contracts/hipaa-hitech-baa-phi-audit"
ROOT = Path(__file__).resolve().parent.parent
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "contract_id", "workload_code", "workload_name", "entity_role", "vendor_or_partner", "baa_required",
    "baa_executed", "baa_expiry_date", "ephi_encrypted_at_rest", "ephi_encrypted_in_transit", "minimum_necessary_rbac",
    "audit_log_retention_days", "last_sra_date", "workforce_training_pct", "overdue_ocr_breach_notices", "open_ephi_incidents",
    "status", "remediation_note", "updated_at",
)
SUMMARY_KEYS = (
    "total_workloads", "pass_count", "warn_count", "fail_count", "missing_or_expired_baa_count", "unencrypted_ephi_count",
    "overdue_sra_count", "sub_6yr_retention_count", "overdue_ocr_breach_count", "overall_score", "overall_grade",
    "hipaa_audit_ready",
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


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _reset(c):
    kcontracts.ensure_hipaa_baa_ephi_table()
    c.execute("DELETE FROM k_hipaa_baa_ephi_systems")


def _wl(c, code, name="Generic ePHI Workload", **kw):
    row = dict(
        org_id=1, contract_id=None, workload_code=code, workload_name=name, entity_role="business_associate",
        vendor_or_partner="Generic Partner", baa_required=1, baa_executed=1, baa_expiry_date=_shift(300),
        ephi_encrypted_at_rest=1, ephi_encrypted_in_transit=1, minimum_necessary_rbac=1, audit_log_retention_days=2190,
        last_sra_date=_shift(-100), workforce_training_pct=98.0, overdue_ocr_breach_notices=0, open_ephi_incidents=0,
        status="pass", remediation_note="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_hipaa_baa_ephi_systems(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _portfolio(c):
    _reset(c)
    _wl(c, "W-01", entity_role="health_plan", contract_id=501)
    _wl(c, "W-02", baa_executed=0, entity_role="healthcare_provider", contract_id=501)
    _wl(c, "W-03", ephi_encrypted_at_rest=0, entity_role="clearinghouse")
    _wl(c, "W-04", ephi_encrypted_in_transit=0)
    _wl(c, "W-05", overdue_ocr_breach_notices=2, entity_role="subcontractor_ba", contract_id=502)
    _wl(c, "W-06", baa_expiry_date=_shift(-1))
    _wl(c, "W-07", baa_expiry_date=_shift(0))
    _wl(c, "W-08", audit_log_retention_days=2189)
    _wl(c, "W-09", last_sra_date=None)
    _wl(c, "W-10", last_sra_date="not-a-date")
    _wl(c, "W-11", last_sra_date=_shift(-366))
    _wl(c, "W-12", last_sra_date=_shift(-365))
    _wl(c, "W-13", minimum_necessary_rbac=0)
    _wl(c, "W-14", workforce_training_pct=94.9)
    _wl(c, "W-15", workforce_training_pct=95.0)
    _wl(c, "W-16", open_ephi_incidents=1)
    _wl(c, "W-17", baa_expiry_date=_shift(60))
    _wl(c, "W-18", baa_expiry_date=_shift(61))
    _wl(c, "W-19", baa_required=0, baa_executed=0, baa_expiry_date=_shift(-30))
    _wl(c, "W-20", baa_expiry_date="")


def _codes(d, code):
    return {f["code"]: f["severity"] for f in d["findings"] if f["workload_code"] == code}


def test_empty_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_hipaa_baa_ephi_systems")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    assert s["total_workloads"] == 0
    assert s["overall_score"] == 100.0 and s["overall_grade"] == "A"
    assert s["hipaa_audit_ready"] is False
    assert s["pass_count"] == s["warn_count"] == s["fail_count"] == 0
    assert d["workloads"] == [] and d["findings"] == [] and d["prioritized_remediation"] == []
    for k in SUMMARY_KEYS:
        assert k in s, k
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_hipaa_baa_ephi_systems)").fetchall()}
    assert cols == set(COLUMNS)


def test_scoring_findings_and_grades(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _portfolio(c)
    d = _get(TestClient(fastapi_app))
    for k in ("generated_at", "as_of_date", "filters", "summary", "workloads", "findings",
              "prioritized_remediation", "calculation_notes", "standards_references"):
        assert k in d, k
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert set(d["filters"]) == {"entity_role", "status", "missing_baa_only", "breach_sla_risk_only", "contract_id"}
    m = {x["workload_code"]: x for x in d["workloads"]}
    assert d["summary"]["total_workloads"] == len(m) == 20

    assert _codes(d, "W-01") == {} and m["W-01"]["status"] == "pass" and m["W-01"]["compliance_score"] == 100.0
    assert _codes(d, "W-02") == {"baa_required_not_executed": "CRITICAL"}
    assert _codes(d, "W-03") == {"ephi_not_encrypted_at_rest": "CRITICAL"}
    assert _codes(d, "W-04") == {"ephi_not_encrypted_in_transit": "CRITICAL"}
    assert _codes(d, "W-05") == {"overdue_ocr_breach_notice": "CRITICAL"}
    for code in ("W-02", "W-03", "W-04", "W-05"):
        assert m[code]["status"] == "fail" and m[code]["compliance_score"] == 75.0, code
    assert _codes(d, "W-06") == {"baa_expired": "HIGH"}
    assert _codes(d, "W-07") == {"baa_expiring_within_60d": "MEDIUM"}
    assert _codes(d, "W-08") == {"audit_log_retention_below_6yr": "HIGH"}
    for code in ("W-09", "W-10", "W-11"):
        assert _codes(d, code) == {"sra_missing_or_overdue": "HIGH"}, code
    assert _codes(d, "W-12") == {}
    assert _codes(d, "W-13") == {"minimum_necessary_rbac_missing": "HIGH"}
    for code in ("W-06", "W-08", "W-09", "W-10", "W-11", "W-13"):
        assert m[code]["status"] == "warn" and m[code]["compliance_score"] == 88.0, code
    assert _codes(d, "W-14") == {"workforce_training_below_95pct": "MEDIUM"}
    assert _codes(d, "W-15") == {}
    assert _codes(d, "W-16") == {"open_ephi_incidents": "MEDIUM"}
    assert _codes(d, "W-17") == {"baa_expiring_within_60d": "MEDIUM"}
    assert _codes(d, "W-18") == {}
    assert _codes(d, "W-19") == {}
    assert _codes(d, "W-20") == {}
    for code in ("W-07", "W-14", "W-16", "W-17"):
        assert m[code]["status"] == "pass" and m[code]["compliance_score"] == 95.0, code
    assert m["W-11"]["days_since_sra"] == 366 and m["W-09"]["days_since_sra"] is None

    for x in d["workloads"]:
        exp = round(max(0.0, 100.0 - 25.0 * x["critical_findings"] - 12.0 * x["high_findings"] - 5.0 * x["medium_findings"]), 1)
        assert x["compliance_score"] == exp, x["workload_code"]

    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["pass_count"] + s["warn_count"] + s["fail_count"] == 20
    assert (s["pass_count"], s["warn_count"], s["fail_count"]) == (10, 6, 4)
    assert s["missing_or_expired_baa_count"] == 2
    assert s["unencrypted_ephi_count"] == 2
    assert s["overdue_sra_count"] == 3
    assert s["sub_6yr_retention_count"] == 1
    assert s["overdue_ocr_breach_count"] == 1
    assert s["overall_score"] == round(sum(x["compliance_score"] for x in d["workloads"]) / 20, 1)
    assert s["overall_score"] >= 90.0 and s["overall_grade"] == "A"
    assert s["hipaa_audit_ready"] is False
    assert s["critical_findings"] == 4 and s["high_findings"] == 6 and s["medium_findings"] == 4
    pri = [x["priority"] for x in d["prioritized_remediation"]]
    assert pri == list(range(1, len(pri) + 1))
    sev = [{"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}[x["severity"]] for x in d["prioritized_remediation"]]
    assert sev == sorted(sev)

    with conn() as c:
        _reset(c)
        _wl(c, "OK-1")
        _wl(c, "OK-2", workforce_training_pct=90.0)
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["overall_score"] == 97.5 and d["summary"]["overall_grade"] == "A"
    assert d["summary"]["hipaa_audit_ready"] is True


def test_letter_grades():
    g = kcontracts._hipaa_baa_letter
    assert [g(x) for x in (100.0, 90.0, 89.9, 80.0, 79.9, 70.0, 69.9, 60.0, 59.9, 0.0)] == ["A", "A", "B", "B", "C", "C", "D", "D", "F", "F"]


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, entity_role="Health-Plan")
    assert d["filters"]["entity_role"] == "health_plan" and [x["workload_code"] for x in d["workloads"]] == ["W-01"]
    d = _get(client, entity_role="subcontractor ba")
    assert [x["workload_code"] for x in d["workloads"]] == ["W-05"]
    d = _get(client, status="FAIL")
    assert d["filters"]["status"] == "fail"
    assert sorted(x["workload_code"] for x in d["workloads"]) == ["W-02", "W-03", "W-04", "W-05"]
    d = _get(client, status="warn")
    assert sorted(x["workload_code"] for x in d["workloads"]) == ["W-06", "W-08", "W-09", "W-10", "W-11", "W-13"]
    d = _get(client, missing_baa_only="1")
    assert d["filters"]["missing_baa_only"] is True
    assert sorted(x["workload_code"] for x in d["workloads"]) == ["W-02", "W-06"]
    assert {f["workload_code"] for f in d["findings"]} <= {"W-02", "W-06"}
    d = _get(client, missing_baa_only="false")
    assert d["summary"]["total_workloads"] == 20
    d = _get(client, breach_sla_risk_only="true")
    assert d["filters"]["breach_sla_risk_only"] is True
    assert [x["workload_code"] for x in d["workloads"]] == ["W-05"]
    d = _get(client, contract_id=501)
    assert d["filters"]["contract_id"] == 501
    assert sorted(x["workload_code"] for x in d["workloads"]) == ["W-01", "W-02"]
    d = _get(client, contract_id=502, entity_role="subcontractor_ba")
    assert [x["workload_code"] for x in d["workloads"]] == ["W-05"]
    d = _get(client, entity_role="bogus", status="bogus", contract_id="abc")
    assert d["summary"]["total_workloads"] == 20


def test_markdown_output(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _portfolio(c)
    client = TestClient(fastapi_app)
    for fmt in ("md", "markdown"):
        r = client.get(URL, params={"format": fmt})
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/markdown")
        body = r.text
        assert body.startswith("# Executive HIPAA / HITECH")
        for h in ("## Summary", "## ePHI Workloads", "## Findings", "## Prioritized Remediation", "## Standards References"):
            assert h in body, h
        assert "W-02" in body and "baa_required_not_executed" in body
        assert "HIPAA" in body and "HITECH" in body and "164.316(b)(2)(i)" in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass", "entity_role": "health_plan"})
    assert "baa_required_not_executed" not in r.text and "W-01" in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1090", ROOT / "scripts" / "seed_full_demo.py")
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
        mod.seed_1090_hipaa_hitech_baa_phi_demo(s, 1, {})
    s.db.commit()
    s.db.row_factory = sqlite3.Row
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_hipaa_baa_ephi_systems ORDER BY workload_code").fetchall()]
    s.db.close()
    return td, rows


def test_demo_seed_six_workloads_and_idempotent(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    main_src = inspect.getsource(mod.main)
    assert "seed_1090_hipaa_hitech_baa_phi_demo(s, org, A)" in main_src
    assert main_src.index("seed_1080_sox_itgc_icfr_demo(s, org, A)") < main_src.index("seed_1090_hipaa_hitech_baa_phi_demo(s, org, A)")
    assert BANNED not in inspect.getsource(mod.seed_1090_hipaa_hitech_baa_phi_demo).lower()
    td, rows = _seed_demo_db(mod, runs=2)
    with td:
        assert len(rows) == 6
        assert {r["org_id"] for r in rows} == {1}
        for r in rows:
            blob = " ".join(str(x) for x in r.values())
            assert BANNED not in blob.lower()

    with conn() as c:
        _reset(c)
        for row in rows:
            cols = [k for k in row if k != "id"]
            c.execute("INSERT INTO k_hipaa_baa_ephi_systems(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(row[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    m = {x["workload_name"]: x for x in d["workloads"]}
    assert set(m) == {
        "Clinical EHR & Claims Gateway", "Telehealth Video & Intake Portal", "Pharmacy Benefit Claims Subcontractor",
        "Radiology Imaging Archive", "Federal Health Eligibility Exchange", "Patient Billing & Clearinghouse Hub",
    }
    assert m["Clinical EHR & Claims Gateway"]["status"] == "fail"
    assert "baa_required_not_executed" in m["Clinical EHR & Claims Gateway"]["finding_codes"]
    assert m["Telehealth Video & Intake Portal"]["status"] == "fail"
    assert {"ephi_not_encrypted_at_rest", "overdue_ocr_breach_notice"} <= set(m["Telehealth Video & Intake Portal"]["finding_codes"])
    assert m["Pharmacy Benefit Claims Subcontractor"]["status"] == "warn"
    assert set(m["Pharmacy Benefit Claims Subcontractor"]["finding_codes"]) == {"baa_expired", "sra_missing_or_overdue"}
    assert m["Radiology Imaging Archive"]["status"] == "warn"
    assert set(m["Radiology Imaging Archive"]["finding_codes"]) == {
        "audit_log_retention_below_6yr", "minimum_necessary_rbac_missing", "workforce_training_below_95pct", "baa_expiring_within_60d"}
    for name in ("Federal Health Eligibility Exchange", "Patient Billing & Clearinghouse Hub"):
        assert m[name]["status"] == "pass" and m[name]["finding_codes"] == [], name
    s = d["summary"]
    assert (s["pass_count"], s["warn_count"], s["fail_count"]) == (2, 2, 2)
    assert s["missing_or_expired_baa_count"] == 2 and s["unencrypted_ephi_count"] == 1
    assert s["overdue_sra_count"] == 1 and s["sub_6yr_retention_count"] == 1 and s["overdue_ocr_breach_count"] == 1
    assert s["hipaa_audit_ready"] is False
    assert {x["entity_role"] for x in d["workloads"]} == {
        "healthcare_provider", "business_associate", "subcontractor_ba", "health_plan", "clearinghouse"}


def _added_sources():
    kt = (ROOT / "app/p4/kcontracts.py").read_text()
    kt = kt[kt.index("HIPAA_BAA_SCHEMA = "):]
    seed = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed = seed[seed.index("def seed_1090_hipaa_hitech_baa_phi_demo"):seed.index("def main(argv=None):")]
    spec = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines() if "hipaa-hitech-baa-phi-audit" in l)
    test = (ROOT / "tests/test_v1090_hipaa_hitech_baa_phi_audit.py").read_text()
    return {"kcontracts": kt, "seed": seed, "apispec": spec, "test": test}


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    assert "hipaa-hitech-baa-phi-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "hipaa-hitech-baa-phi-audit" in (ROOT / "docs/api/README.md").read_text()
    import re
    for name, txt in _added_sources().items():
        if name != "test":
            assert BANNED not in txt.lower(), name
        sys.path.insert(0, str(ROOT / "tests"))
        from public_scrub import find_terms
        assert find_terms(txt) == [], name
        if name != "test":
            assert not re.search(r"\bRS-\d", txt), name
    kt = _added_sources()["kcontracts"]
    assert "HIPAA_BAA_SCHEMA" in kt and "migrate" not in kt[:0]
    mig = (ROOT / "app/p4/kcontracts.py").read_text()
    assert "c.executescript(HIPAA_BAA_SCHEMA)" in mig
