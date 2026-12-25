"""Tests for v6.40 Enterprise & GovCon Insider Threat Program, Trusted Workforce 2.0 Continuous Vetting (SEAD 3/4) & Privileged Offboarding Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v640_itv_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

URL = "/api/v1/contracts/insider-threat-vetting-audit"
ROOT = Path(__file__).resolve().parent.parent
BANNED = "c" + "ov"
ALL_CODES = {
    "offboarding_revocation_sla_breach", "itpso_not_appointed", "breakglass_sessions_unreviewed",
    "cv_enrollment_below_critical_floor", "sead3_reports_overdue", "pam_session_recording_below_95",
    "dlp_high_alert_backlog_or_triage_sla", "cv_enrollment_below_target", "annual_itp_training_below_95",
    "self_inspection_overdue", "dlp_high_alerts_open",
}
COLUMNS = (
    "id", "program_code", "unit_name", "program_tier", "contract_id", "itpso_appointed",
    "total_cleared_or_priv_staff", "cv_enrolled_count", "pam_session_recorded_pct", "breakglass_unreviewed_count",
    "sead3_overdue_reports", "offboarding_revocation_sla_breaches", "dlp_high_alerts_open", "dlp_triage_sla_hours",
    "annual_itp_training_pct", "last_self_inspection_date", "status", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_programs", "pass_count", "warn_count", "fail_count", "overall_grade", "average_score",
    "total_cleared_or_priv_staff", "total_cv_enrolled", "fleet_cv_enrollment_pct", "offboarding_breaches_total",
    "breakglass_unreviewed_total", "sead3_overdue_total", "dlp_high_alerts_total", "missing_itpso_count",
)
REFERENCES = [
    "32 CFR Part 117.12 NISPOM Insider Threat Program",
    "EO 13587 Structural Reforms to Improve the Security of Classified Networks",
    "SEAD 3 & SEAD 4 Reporting Requirements and Adjudicative Guidelines",
    "NIST SP 800-53 PS-3 / PS-4 / AC-6 Personnel Security & Least Privilege",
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
    kcontracts.ensure_insider_threat_program_table()
    c.execute("DELETE FROM k_insider_threat_programs")


def _prog(c, code, unit="Generic Business Unit", **kw):
    row = dict(
        program_code=code, unit_name=unit, program_tier="enterprise_it", contract_id=None, itpso_appointed=1,
        total_cleared_or_priv_staff=100, cv_enrolled_count=100, pam_session_recorded_pct=100.0,
        breakglass_unreviewed_count=0, sead3_overdue_reports=0, offboarding_revocation_sla_breaches=0,
        dlp_high_alerts_open=0, dlp_triage_sla_hours=8.0, annual_itp_training_pct=100.0,
        last_self_inspection_date=_shift(-100), status="active", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_insider_threat_programs(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _prog(c, "ITV-01")
    _prog(c, "ITV-02", offboarding_revocation_sla_breaches=1)
    _prog(c, "ITV-03", itpso_appointed=0)
    _prog(c, "ITV-04", breakglass_unreviewed_count=2)
    _prog(c, "ITV-05", cv_enrolled_count=84)
    _prog(c, "ITV-06", cv_enrolled_count=85)
    _prog(c, "ITV-07", cv_enrolled_count=97)
    _prog(c, "ITV-08", cv_enrolled_count=98)
    _prog(c, "ITV-09", total_cleared_or_priv_staff=0, cv_enrolled_count=0)
    _prog(c, "ITV-10", sead3_overdue_reports=2)
    _prog(c, "ITV-11", pam_session_recorded_pct=94.9)
    _prog(c, "ITV-12", pam_session_recorded_pct=95.0)
    _prog(c, "ITV-13", dlp_high_alerts_open=3)
    _prog(c, "ITV-14", dlp_triage_sla_hours=24.5)
    _prog(c, "ITV-15", dlp_triage_sla_hours=24.0)
    _prog(c, "ITV-16", dlp_high_alerts_open=2)
    _prog(c, "ITV-17", dlp_high_alerts_open=1, dlp_triage_sla_hours=30.0)
    _prog(c, "ITV-18", annual_itp_training_pct=94.0)
    _prog(c, "ITV-19", last_self_inspection_date=None)
    _prog(c, "ITV-20", last_self_inspection_date="not-a-date")
    _prog(c, "ITV-21", last_self_inspection_date=_shift(-366))
    _prog(c, "ITV-22", last_self_inspection_date=_shift(-365))
    _prog(c, "ITV-23", program_tier="cloud_ops", status="archived", contract_id=8181)
    _prog(c, "ITV-24", program_tier="cleared_defense", status="escalated", offboarding_revocation_sla_breaches=2,
          itpso_appointed=0, breakglass_unreviewed_count=1, cv_enrolled_count=50)
    _prog(c, "ITV-25", program_tier="finance_erp", status="remediation", annual_itp_training_pct=90.0,
          last_self_inspection_date=_shift(-400), dlp_high_alerts_open=1)
    _prog(c, "ITV-26", program_tier="rd_engineering", cv_enrolled_count=90, dlp_triage_sla_hours=26.0)


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d, code):
    return {f["code"]: f["severity"] for f in d["findings"] if f["program_code"] == code}


def test_empty_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_insider_threat_programs")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    assert s["total_programs"] == 0
    assert s["average_score"] == 100.0
    assert s["overall_grade"] == "PASS"
    assert s["fleet_cv_enrollment_pct"] == 100.0
    assert s["pass_count"] == s["warn_count"] == s["fail_count"] == 0
    assert d["programs"] == [] and d["findings"] == [] and d["prioritized_remediation"] == []
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_insider_threat_programs)").fetchall()}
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
    assert set(d["filters"]) == {"program_tier", "status", "sla_breach_only", "vetting_gap_only", "contract_id"}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    m = {x["program_code"]: x for x in d["programs"]}
    assert s["total_programs"] == 26
    assert s["pass_count"] + s["warn_count"] + s["fail_count"] == 26
    assert s["average_score"] == round(sum(x["compliance_score"] for x in d["programs"]) / 26, 1)
    assert s["overall_grade"] == "FAIL"
    assert m["ITV-01"]["cv_enrollment_pct"] == 100.0
    assert m["ITV-01"]["days_since_self_inspection"] == 100
    assert m["ITV-05"]["cv_enrollment_pct"] == 84.0
    assert m["ITV-09"]["cv_enrollment_pct"] == 100.0
    assert m["ITV-19"]["days_since_self_inspection"] is None
    assert m["ITV-20"]["days_since_self_inspection"] is None
    assert m["ITV-21"]["days_since_self_inspection"] == 366
    assert m["ITV-22"]["days_since_self_inspection"] == 365
    assert s["total_cleared_or_priv_staff"] == sum(x["total_cleared_or_priv_staff"] for x in d["programs"])
    assert s["total_cv_enrolled"] == sum(x["cv_enrolled_count"] for x in d["programs"])
    assert s["fleet_cv_enrollment_pct"] == round(s["total_cv_enrolled"] / s["total_cleared_or_priv_staff"] * 100.0, 2)
    assert s["offboarding_breaches_total"] == 3
    assert s["breakglass_unreviewed_total"] == 3
    assert s["sead3_overdue_total"] == 2
    assert s["dlp_high_alerts_total"] == 7
    assert s["missing_itpso_count"] == 2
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
    assert _codes(d, "ITV-01") == {}
    assert _codes(d, "ITV-02") == {"offboarding_revocation_sla_breach": "CRITICAL"}
    assert _codes(d, "ITV-03") == {"itpso_not_appointed": "CRITICAL"}
    assert _codes(d, "ITV-04") == {"breakglass_sessions_unreviewed": "CRITICAL"}
    assert _codes(d, "ITV-05") == {"cv_enrollment_below_critical_floor": "CRITICAL"}
    assert _codes(d, "ITV-06") == {"cv_enrollment_below_target": "HIGH"}
    assert _codes(d, "ITV-07") == {"cv_enrollment_below_target": "HIGH"}
    assert _codes(d, "ITV-08") == {}
    assert _codes(d, "ITV-09") == {}
    assert _codes(d, "ITV-10") == {"sead3_reports_overdue": "HIGH"}
    assert _codes(d, "ITV-11") == {"pam_session_recording_below_95": "HIGH"}
    assert _codes(d, "ITV-12") == {}
    assert _codes(d, "ITV-13") == {"dlp_high_alert_backlog_or_triage_sla": "HIGH"}
    assert _codes(d, "ITV-14") == {"dlp_high_alert_backlog_or_triage_sla": "HIGH"}
    assert _codes(d, "ITV-15") == {}
    assert _codes(d, "ITV-16") == {"dlp_high_alerts_open": "MEDIUM"}
    assert _codes(d, "ITV-17") == {"dlp_high_alert_backlog_or_triage_sla": "HIGH", "dlp_high_alerts_open": "MEDIUM"}
    assert _codes(d, "ITV-18") == {"annual_itp_training_below_95": "MEDIUM"}
    assert _codes(d, "ITV-19") == {"self_inspection_overdue": "MEDIUM"}
    assert _codes(d, "ITV-20") == {"self_inspection_overdue": "MEDIUM"}
    assert _codes(d, "ITV-21") == {"self_inspection_overdue": "MEDIUM"}
    assert _codes(d, "ITV-22") == {}
    assert _codes(d, "ITV-23") == {}
    assert _codes(d, "ITV-24") == {
        "offboarding_revocation_sla_breach": "CRITICAL", "itpso_not_appointed": "CRITICAL",
        "breakglass_sessions_unreviewed": "CRITICAL", "cv_enrollment_below_critical_floor": "CRITICAL",
    }
    assert _codes(d, "ITV-25") == {
        "annual_itp_training_below_95": "MEDIUM", "self_inspection_overdue": "MEDIUM", "dlp_high_alerts_open": "MEDIUM",
    }
    assert _codes(d, "ITV-26") == {"cv_enrollment_below_target": "HIGH", "dlp_high_alert_backlog_or_triage_sla": "HIGH"}
    for code in ("ITV-02", "ITV-03", "ITV-04", "ITV-05", "ITV-24"):
        assert m[code]["risk_grade"] == "FAIL", code
    for code in ("ITV-06", "ITV-07", "ITV-10", "ITV-11", "ITV-13", "ITV-14", "ITV-17", "ITV-26"):
        assert m[code]["risk_grade"] == "WARN", code
    # Three medium findings score 85 with no high finding, so the grade stays PASS per the scoring rule (WARN only if score < 85 or any high).
    for code in ("ITV-01", "ITV-08", "ITV-09", "ITV-12", "ITV-15", "ITV-16", "ITV-18", "ITV-19", "ITV-20",
                 "ITV-21", "ITV-22", "ITV-23", "ITV-25"):
        assert m[code]["risk_grade"] == "PASS", code
    assert m["ITV-02"]["compliance_score"] == 75.0
    assert m["ITV-06"]["compliance_score"] == 88.0
    assert m["ITV-18"]["compliance_score"] == 95.0
    assert m["ITV-24"]["compliance_score"] == 0.0
    assert m["ITV-25"]["compliance_score"] == 85.0
    assert m["ITV-26"]["compliance_score"] == 76.0
    sev = [f["severity"] for f in d["findings"]]
    assert sev == sorted(sev, key={"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}.get)


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, program_tier="Cloud-Ops")
    assert d["filters"]["program_tier"] == "cloud_ops"
    assert [x["program_code"] for x in d["programs"]] == ["ITV-23"]
    d = _get(client, program_tier="rd_engineering")
    assert [x["program_code"] for x in d["programs"]] == ["ITV-26"]
    d = _get(client, status="archived")
    assert d["filters"]["status"] == "archived" and [x["program_code"] for x in d["programs"]] == ["ITV-23"]
    d = _get(client, status="ESCALATED")
    assert [x["program_code"] for x in d["programs"]] == ["ITV-24"]
    d = _get(client, sla_breach_only="1")
    assert d["filters"]["sla_breach_only"] is True
    assert sorted(x["program_code"] for x in d["programs"]) == ["ITV-02", "ITV-14", "ITV-17", "ITV-24", "ITV-26"]
    assert {f["program_code"] for f in d["findings"]} <= {"ITV-02", "ITV-14", "ITV-17", "ITV-24", "ITV-26"}
    d = _get(client, sla_breach_only="true")
    assert len(d["programs"]) == 5
    d = _get(client, sla_breach_only="0")
    assert d["summary"]["total_programs"] == 26
    d = _get(client, vetting_gap_only="true")
    assert d["filters"]["vetting_gap_only"] is True
    assert sorted(x["program_code"] for x in d["programs"]) == ["ITV-05", "ITV-06", "ITV-07", "ITV-24", "ITV-26"]
    d = _get(client, contract_id=8181)
    assert d["filters"]["contract_id"] == 8181
    assert [x["program_code"] for x in d["programs"]] == ["ITV-23"]
    d = _get(client, program_tier="bogus", status="bogus", contract_id="abc")
    assert d["summary"]["total_programs"] == 26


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
        assert body.startswith("# Executive Insider Threat Program")
        for h in ("## Summary", "## Programs", "## Findings", "## Prioritized Remediation", "## Standards References"):
            assert h in body
        assert "ITV-02" in body and "offboarding_revocation_sla_breach" in body
        assert "32 CFR Part 117.12" in body and "SEAD 3 & SEAD 4" in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "archived"})
    assert "offboarding_revocation_sla_breach" not in r.text and "ITV-23" in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v640", ROOT / "scripts" / "seed_full_demo.py")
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
        mod.seed_640_insider_threat_vetting_demo(s, 1, {})
    s.db.commit()
    s.db.row_factory = sqlite3.Row
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_insider_threat_programs ORDER BY program_code").fetchall()]
    s.db.close()
    return td, rows


def test_demo_seed_six_programs_grades_and_idempotent(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    main_src = inspect.getsource(mod.main)
    assert "seed_640_insider_threat_vetting_demo(s, org, A)" in main_src
    assert main_src.index("seed_610_sbom_eo14028_assurance_demo(s, org, A)") < main_src.index("seed_640_insider_threat_vetting_demo(s, org, A)")
    assert BANNED not in inspect.getsource(mod.seed_640_insider_threat_vetting_demo).lower()
    td, rows = _seed_demo_db(mod, runs=2)
    with td:
        assert len(rows) == 6
        for r in rows:
            assert BANNED not in " ".join(str(x) for x in r.values()).lower()

    with conn() as c:
        _reset(c)
        for row in rows:
            cols = [k for k in row if k != "id"]
            c.execute("INSERT INTO k_insider_threat_programs(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(row[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    m = {x["unit_name"]: x for x in d["programs"]}
    assert d["summary"]["total_programs"] == 6
    assert m["Cleared Defense Systems"]["risk_grade"] == "FAIL"
    assert m["Cleared Defense Systems"]["offboarding_revocation_sla_breaches"] == 2
    assert m["Cleared Defense Systems"]["breakglass_unreviewed_count"] == 3
    assert {"offboarding_revocation_sla_breach", "breakglass_sessions_unreviewed"} <= set(m["Cleared Defense Systems"]["finding_codes"])
    assert m["R&D Engineering Lab"]["risk_grade"] == "FAIL"
    assert m["R&D Engineering Lab"]["cv_enrollment_pct"] == 72.0
    assert m["R&D Engineering Lab"]["itpso_appointed"] == 0
    assert {"cv_enrollment_below_critical_floor", "itpso_not_appointed"} <= set(m["R&D Engineering Lab"]["finding_codes"])
    assert m["Enterprise Finance ERP"]["risk_grade"] == "WARN"
    assert m["Enterprise Finance ERP"]["sead3_overdue_reports"] == 4
    assert m["Enterprise Finance ERP"]["pam_session_recorded_pct"] == 89.0
    assert {"sead3_reports_overdue", "pam_session_recording_below_95"} <= set(m["Enterprise Finance ERP"]["finding_codes"])
    assert m["Critical Infra Grid Ops"]["risk_grade"] == "WARN"
    assert m["Critical Infra Grid Ops"]["dlp_high_alerts_open"] == 4
    assert m["Critical Infra Grid Ops"]["dlp_triage_sla_hours"] == 32.0
    assert "dlp_high_alert_backlog_or_triage_sla" in m["Critical Infra Grid Ops"]["finding_codes"]
    assert m["Cloud Platform Ops"]["risk_grade"] == "PASS"
    assert m["Cloud Platform Ops"]["finding_codes"] == []
    assert m["Corporate IT Security"]["risk_grade"] == "PASS"
    assert m["Corporate IT Security"]["finding_codes"] == []
    s = d["summary"]
    assert (s["pass_count"], s["warn_count"], s["fail_count"]) == (2, 2, 2)
    assert s["overall_grade"] == "FAIL"


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("INSIDER_THREAT_SCHEMA = "):]
    assert BANNED not in txt.lower()
    assert BANNED not in (ROOT / "tests/test_v640_insider_threat_vetting_audit.py").read_text().lower()
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_640_insider_threat_vetting_demo"):seed_src.index("def main(argv=None):")]
    assert BANNED not in seed_src.lower()
    assert "insider-threat-vetting-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
