"""Tests for v23.00 Enterprise GovCon Facility Security Clearance (FCL / NISPOM 32 CFR Part 117 / DCSA DISS), Personnel Clearance Reinvestigation, Continuous Vetting & SCIF Safeguarding Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2300_nispom_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-nispom-fcl-dcsa-clearance-scif-audit"
TABLE = "k_govcon_nispom_facilities"
COLUMNS = (
    "id", "org_id", "facility_code", "cage_code", "facility_name", "fcl_level", "safeguarding_authorized",
    "cleared_personnel_count", "overdue_reinvestigations", "cv_enrolled_pct", "dcsa_sva_rating",
    "dcsa_last_audit_date", "fso_certified", "insider_threat_program_ok", "kmp_list_current",
    "scif_accreditation_current", "unreported_foreign_travel_incidents", "self_inspection_completed",
    "notes", "created_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_facilities", "cleared_facilities", "compliant_facilities", "at_risk_facilities",
    "total_cleared_personnel", "total_overdue_reinvestigations", "safeguarding_facilities",
    "lapsed_scif_facilities", "unsatisfactory_sva_facilities", "total_unreported_foreign_travel",
    "critical_findings", "high_findings", "medium_findings", "total_findings", "nispom_readiness_score",
)
FRAMEWORKS = [
    "32 CFR Part 117 NISPOM Facility Security Clearance (FCL)",
    "DCSA Security Vulnerability Assessment (SVA) & NISS Reporting",
    "SEAD 3 Foreign Travel/Contact & DISS Continuous Vetting (CV)",
    "ICD 705 SCIF / Closed-Area Classified Safeguarding",
]
SEED_CODES = ["FCL-01", "FCL-02", "FCL-03", "FCL-04", "FCL-05", "FCL-06"]
SEV_RANK = {"critical": 0, "high": 1, "medium": 2}


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ago(n):
    return (dt.date.today() - dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_govcon_nispom_facilities_table()
    c.execute("DELETE FROM k_govcon_nispom_facilities")


def _fac(c, code, **kw):
    row = dict(
        org_id=1, facility_code=code, cage_code="1DM" + code[-2:], facility_name="Generic Facility " + code,
        fcl_level="top_secret", safeguarding_authorized=1, cleared_personnel_count=120,
        overdue_reinvestigations=0, cv_enrolled_pct=99.0, dcsa_sva_rating="superior",
        dcsa_last_audit_date=_ago(200), fso_certified=1, insider_threat_program_ok=1, kmp_list_current=1,
        scif_accreditation_current=1, unreported_foreign_travel_incidents=0, self_inspection_completed=1, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(f for f in d["facilities"] if f["facility_code"] == code)


def _codes(d, facility_code=None):
    return {f["code"] for f in d["findings"] if facility_code is None or f["facility_code"] == facility_code}


def _sev(d, code):
    return {f["severity"] for f in d["findings"] if f["code"] == code}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2300_nispom", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_empty_org_returns_zero_facilities_and_score_100(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code in (401, 403)
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_govcon_nispom_facilities_table()
        c.execute("DROP TABLE IF EXISTS k_govcon_nispom_facilities")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert d["generated_at"] and d["org_id"] == 1
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_facilities"] == 0 and s["total_findings"] == 0
    assert s["compliant_facilities"] == 0 and s["at_risk_facilities"] == 0 and s["cleared_facilities"] == 0
    assert s["nispom_readiness_score"] == 100
    assert d["facilities"] == [] and d["findings"] == []
    assert d["frameworks"] == FRAMEWORKS
    with conn() as c:
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_nispom_facilities)").fetchall())
    assert cols == COLUMNS
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\ndef ")]
    assert "ensure_govcon_nispom_facilities_table()" in mig
    assert ("GET", URL) in apispec.SINGLE_OBJECTS


def test_compliant_top_secret_facility(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _fac(c, "OK-01", cleared_personnel_count=300)
        _fac(c, "OK-02", fcl_level="Secret", dcsa_sva_rating="Commendable", dcsa_last_audit_date=_ago(730),
             cv_enrolled_pct=95.0, cleared_personnel_count=50)
        _fac(c, "OK-03", fcl_level="unclassified", safeguarding_authorized=0, cleared_personnel_count=0,
             dcsa_sva_rating="unsatisfactory", dcsa_last_audit_date="", fso_certified=0,
             insider_threat_program_ok=0, kmp_list_current=0, self_inspection_completed=0)
    d = _get(TestClient(fastapi_app))
    s = d["summary"]
    assert s["total_facilities"] == 3 and s["compliant_facilities"] == 3 and s["at_risk_facilities"] == 0
    assert s["cleared_facilities"] == 2
    assert s["total_findings"] == 0 and d["findings"] == []
    assert s["total_cleared_personnel"] == 350 and s["safeguarding_facilities"] == 2
    assert s["nispom_readiness_score"] == 100
    f = _one(d, "OK-01")
    assert f["status"] == "compliant" and f["finding_count"] == 0
    assert _one(d, "OK-02")["fcl_level"] == "secret" and _one(d, "OK-02")["status"] == "compliant"
    assert _one(d, "OK-03")["status"] == "compliant"


def test_unsatisfactory_dcsa_sva_is_critical(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _fac(c, "SV-01", dcsa_sva_rating="Unsatisfactory")
        _fac(c, "SV-02", dcsa_sva_rating="satisfactory")
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "SV-01") == {"DCSA_SVA_UNSATISFACTORY"}
    assert _codes(d, "SV-02") == set()
    assert _sev(d, "DCSA_SVA_UNSATISFACTORY") == {"critical"}
    f = d["findings"][0]
    assert set(f) == {"code", "severity", "facility_code", "facility_name", "message", "remediation"}
    assert f["facility_name"] == "Generic Facility SV-01" and f["remediation"]
    s = d["summary"]
    assert s["unsatisfactory_sva_facilities"] == 1 and s["critical_findings"] == 1
    assert s["compliant_facilities"] == 1 and s["at_risk_facilities"] == 1
    assert s["nispom_readiness_score"] == 82
    assert _one(d, "SV-01")["status"] == "at_risk"


def test_lapsed_scif_accreditation_is_critical_only_when_safeguarding(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _fac(c, "SC-01", safeguarding_authorized=1, scif_accreditation_current=0)
        _fac(c, "SC-02", safeguarding_authorized=0, scif_accreditation_current=0)
        _fac(c, "SC-03", safeguarding_authorized=1, scif_accreditation_current=1)
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "SC-01") == {"SCIF_SAFEGUARDING_ACCREDITATION_LAPSED"}
    assert _codes(d, "SC-02") == set() and _codes(d, "SC-03") == set()
    assert _sev(d, "SCIF_SAFEGUARDING_ACCREDITATION_LAPSED") == {"critical"}
    s = d["summary"]
    assert s["safeguarding_facilities"] == 2 and s["lapsed_scif_facilities"] == 1
    assert s["critical_findings"] == 1 and s["total_findings"] == 1
    assert s["nispom_readiness_score"] == 82


def test_insider_threat_program_noncompliant_is_critical(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _fac(c, "IT-01", insider_threat_program_ok=0, fcl_level="confidential")
        _fac(c, "IT-02", insider_threat_program_ok=1)
        _fac(c, "IT-03", insider_threat_program_ok=0, fcl_level="unclassified", cleared_personnel_count=0)
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "IT-01") == {"INSIDER_THREAT_PROGRAM_NONCOMPLIANT"}
    assert _codes(d, "IT-02") == set() and _codes(d, "IT-03") == set()
    assert _sev(d, "INSIDER_THREAT_PROGRAM_NONCOMPLIANT") == {"critical"}
    s = d["summary"]
    assert s["critical_findings"] == 1 and s["at_risk_facilities"] == 1
    assert s["nispom_readiness_score"] == 82


def test_high_findings_fso_reinvestigations_foreign_travel_and_kmp(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _fac(c, "FS-01", fso_certified=0)
        _fac(c, "FS-02", fso_certified=0, fcl_level="unclassified", cleared_personnel_count=0)
        _fac(c, "PR-01", overdue_reinvestigations=4)
        _fac(c, "FT-01", unreported_foreign_travel_incidents=2)
        _fac(c, "KM-01", kmp_list_current=0, fcl_level="secret")
        _fac(c, "KM-02", kmp_list_current=0, fcl_level="unclassified", cleared_personnel_count=0)
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "FS-01") == {"FSO_CERTIFICATION_MISSING"}
    assert _codes(d, "FS-02") == set()
    assert _codes(d, "PR-01") == {"PCL_REINVESTIGATIONS_OVERDUE"}
    assert _codes(d, "FT-01") == {"UNREPORTED_FOREIGN_TRAVEL_VIOLATION"}
    assert _codes(d, "KM-01") == {"KMP_CHANGE_CONDITIONS_STALE"}
    assert _codes(d, "KM-02") == set()
    for code in ("FSO_CERTIFICATION_MISSING", "PCL_REINVESTIGATIONS_OVERDUE", "UNREPORTED_FOREIGN_TRAVEL_VIOLATION",
                 "KMP_CHANGE_CONDITIONS_STALE"):
        assert _sev(d, code) == {"high"}, code
    s = d["summary"]
    assert s["total_overdue_reinvestigations"] == 4 and s["total_unreported_foreign_travel"] == 2
    assert s["critical_findings"] == 0 and s["high_findings"] == 4 and s["medium_findings"] == 0
    assert s["total_findings"] == 4 and s["at_risk_facilities"] == 4 and s["compliant_facilities"] == 2
    assert s["nispom_readiness_score"] == 60
    keys = [(SEV_RANK[f["severity"]], f["facility_code"]) for f in d["findings"]]
    assert keys == sorted(keys)


def test_medium_findings_continuous_vetting_and_self_inspection(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _fac(c, "CV-01", cv_enrolled_pct=94.9)
        _fac(c, "CV-02", cv_enrolled_pct=95.0)
        _fac(c, "CV-03", cv_enrolled_pct=40.0, cleared_personnel_count=0)
        _fac(c, "SI-01", self_inspection_completed=0)
        _fac(c, "SI-02", self_inspection_completed=0, fcl_level="unclassified", cleared_personnel_count=0)
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "CV-01") == {"CONTINUOUS_VETTING_GAP"}
    assert _codes(d, "CV-02") == set() and _codes(d, "CV-03") == set()
    assert _codes(d, "SI-01") == {"ANNUAL_SELF_INSPECTION_OVERDUE"}
    assert _codes(d, "SI-02") == set()
    assert _sev(d, "CONTINUOUS_VETTING_GAP") == {"medium"}
    assert _sev(d, "ANNUAL_SELF_INSPECTION_OVERDUE") == {"medium"}
    s = d["summary"]
    assert s["medium_findings"] == 2 and s["total_findings"] == 2
    assert s["at_risk_facilities"] == 2 and s["compliant_facilities"] == 3
    assert s["nispom_readiness_score"] == 90


def test_marginal_or_stale_dcsa_sva_is_medium(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _fac(c, "MG-01", dcsa_sva_rating="Marginal")
        _fac(c, "MG-02", dcsa_last_audit_date=_ago(731))
        _fac(c, "MG-03", dcsa_last_audit_date=_ago(730))
        _fac(c, "MG-04", dcsa_last_audit_date="")
        _fac(c, "MG-05", dcsa_last_audit_date="03/01/2020")
        _fac(c, "MG-06", dcsa_sva_rating="marginal", fcl_level="unclassified", cleared_personnel_count=0,
             dcsa_last_audit_date="")
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "MG-01") == {"DCSA_SVA_MARGINAL_OR_STALE"}
    assert _codes(d, "MG-02") == {"DCSA_SVA_MARGINAL_OR_STALE"}
    assert _codes(d, "MG-03") == set()
    assert _codes(d, "MG-04") == {"DCSA_SVA_MARGINAL_OR_STALE"}
    assert _codes(d, "MG-05") == set()
    assert _codes(d, "MG-06") == set()
    assert _sev(d, "DCSA_SVA_MARGINAL_OR_STALE") == {"medium"}
    s = d["summary"]
    assert s["medium_findings"] == 3 and s["total_findings"] == 3
    assert s["nispom_readiness_score"] == 85


def test_multi_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _fac(c, "ORG1-01")
        _fac(c, "ORG2-01", org_id=2, dcsa_sva_rating="unsatisfactory")
        _fac(c, "ORG2-02", org_id=2, insider_threat_program_ok=0)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [f["facility_code"] for f in d1["facilities"]] == ["ORG1-01"]
    assert d1["org_id"] == 1 and d1["findings"] == [] and d1["summary"]["total_facilities"] == 1
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(f["facility_code"] for f in d2["facilities"]) == ["ORG2-01", "ORG2-02"]
    assert d2["org_id"] == 2 and all(f["org_id"] == 2 for f in d2["facilities"])
    assert {f["facility_code"] for f in d2["findings"]} == {"ORG2-01", "ORG2-02"}
    assert d2["summary"]["critical_findings"] == 2 and d2["summary"]["nispom_readiness_score"] == 64
    _auth(monkeypatch, org=3)
    d3 = _get(TestClient(fastapi_app))
    assert d3["facilities"] == [] and d3["summary"]["nispom_readiness_score"] == 100


def test_demo_seed_idempotent_and_live_api(monkeypatch):
    mod = _load_seed()
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "seed.db")
        sqlite3.connect(db).close()
        s = mod.Seeder(db)
        mod.seed_2300_govcon_nispom_facilities_demo(s, 1, {})
        first = s.db.execute("SELECT COUNT(*) FROM k_govcon_nispom_facilities").fetchone()[0]
        mod.seed_2300_govcon_nispom_facilities_demo(s, 1, {})
        s.db.commit()
        rows = [dict(r) for r in s.db.execute("SELECT * FROM k_govcon_nispom_facilities ORDER BY facility_code").fetchall()]
        s.db.close()
    assert first == 6 and len(rows) == 6
    assert [r["facility_code"] for r in rows] == SEED_CODES
    names = " ".join(r["facility_name"] for r in rows)
    for city in ("Colorado Springs", "Huntsville", "San Diego", "Boston", "Denver", "Austin"):
        assert city in names, city
    with conn() as c:
        _reset(c)
        for r in rows:
            c.execute(INSERT_SQL, tuple(r[k] for k in INSERT_COLS))
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    sm = d["summary"]
    assert sm["total_facilities"] == 6
    assert _codes(d, "FCL-01") == set() and _codes(d, "FCL-02") == set()
    assert _codes(d, "FCL-03") == {"DCSA_SVA_UNSATISFACTORY", "SCIF_SAFEGUARDING_ACCREDITATION_LAPSED",
                                   "INSIDER_THREAT_PROGRAM_NONCOMPLIANT"}
    assert _codes(d, "FCL-04") == {"FSO_CERTIFICATION_MISSING", "PCL_REINVESTIGATIONS_OVERDUE",
                                   "UNREPORTED_FOREIGN_TRAVEL_VIOLATION", "KMP_CHANGE_CONDITIONS_STALE"}
    assert _codes(d, "FCL-05") == {"CONTINUOUS_VETTING_GAP", "ANNUAL_SELF_INSPECTION_OVERDUE"}
    assert _codes(d, "FCL-06") == {"DCSA_SVA_MARGINAL_OR_STALE"}
    assert sm["cleared_facilities"] == 6
    assert sm["compliant_facilities"] == 2 and sm["at_risk_facilities"] == 4
    assert sm["total_cleared_personnel"] == 420 + 260 + 510 + 185 + 96 + 140
    assert sm["total_overdue_reinvestigations"] == 7
    assert sm["safeguarding_facilities"] == 4 and sm["lapsed_scif_facilities"] == 1
    assert sm["unsatisfactory_sva_facilities"] == 1 and sm["total_unreported_foreign_travel"] == 3
    assert sm["critical_findings"] == 3 and sm["high_findings"] == 4 and sm["medium_findings"] == 3
    assert sm["total_findings"] == len(d["findings"]) == 10
    assert sm["nispom_readiness_score"] == max(0, 100 - 54 - 40 - 15)
    assert _one(d, "FCL-01")["status"] == "compliant" and _one(d, "FCL-03")["status"] == "at_risk"
    keys = [(SEV_RANK[f["severity"]], f["facility_code"]) for f in d["findings"]]
    assert keys == sorted(keys)
    assert d["frameworks"] == FRAMEWORKS
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "seed_2300_govcon_nispom_facilities_demo(s, org, A)" in src
