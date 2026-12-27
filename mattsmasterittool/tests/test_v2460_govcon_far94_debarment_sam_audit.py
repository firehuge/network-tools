"""Tests for v24.60 Enterprise GovCon Suspension, Debarment & SAM.gov Exclusions (FAR Subpart 9.4 / FAR 52.209-5 / FAR 52.209-6) Responsibility & Subcontractor Screening Auditor."""
import datetime as dt
import importlib.util
import os
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2460_debar_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-far94-debarment-sam-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_debarment_sam_checks"
COLUMNS = (
    "id", "org_id", "check_code", "entity_name", "uei_code", "cage_code", "entity_role", "contract_value_usd",
    "sam_registration_active", "sam_renewal_due_date", "active_exclusion_hit", "far52209_5_cert_current",
    "tax_felony_cert_current", "subtier_screening_verified", "co_waiver_on_file",
    "compliance_owner", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_entities", "compliant_count", "at_risk_count", "non_compliant_count", "prime_entity_count",
    "subcontractor_over_35k_count", "teaming_partner_count", "key_vendor_count", "exclusion_hit_count",
    "inactive_sam_count", "renewal_overdue_count", "cert_gap_count", "total_contract_value_usd",
    "at_risk_contract_value_usd", "overall_readiness_pct", "overall_status", "far_clauses",
)
SEED_CODES = ["SAM-01", "SAM-02", "SAM-03", "SAM-04", "SAM-05", "SAM-06"]


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ahead(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_govcon_debarment_sam_checks_table()
    c.execute("DELETE FROM k_govcon_debarment_sam_checks")


def _check(c, code, **kw):
    row = dict(
        org_id=1, check_code=code, entity_name="Generic Entity " + code, uei_code="DEMOUEI" + code[-5:],
        cage_code="D9Z99", entity_role="PRIME_ENTITY", contract_value_usd=1000000.0, sam_registration_active=1,
        sam_renewal_due_date=_ahead(200), active_exclusion_hit=0, far52209_5_cert_current=1,
        tax_felony_cert_current=1, subtier_screening_verified=1, co_waiver_on_file=0,
        compliance_owner="Generic Responsibility Screening Lead", notes="", updated_at="2026-12-01 00:00:00",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["checks"] if p["check_code"] == code)


def _codes(p):
    return {f["code"] for f in p["findings"]}


def _seed_demo_rows():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2460_debar", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_debarment_sam_checks(s, 1, {})


def test_empty_org_returns_zero_entities(monkeypatch):
    with conn() as c:
        _reset(c)
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_debarment_sam_checks)").fetchall())
        assert cols == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_debarment_sam_checks)").fetchall()]
        assert "ux_k_govcon_debarment_sam_checks_org_code" in idx
        _check(c, "UNIQ-01")
        try:
            _check(c, "UNIQ-01")
            dup = False
        except Exception:
            dup = True
        assert dup
        _check(c, "UNIQ-01", org_id=2)
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]
    assert d["checks"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    assert sm["total_entities"] == 0 and sm["overall_readiness_pct"] == 100.0
    assert sm["overall_status"] == "compliant"
    assert sm["total_contract_value_usd"] == 0 and sm["at_risk_contract_value_usd"] == 0
    assert sm["prime_entity_count"] == 0 and sm["key_vendor_count"] == 0
    assert sm["exclusion_hit_count"] == 0 and sm["inactive_sam_count"] == 0
    assert sm["renewal_overdue_count"] == 0 and sm["cert_gap_count"] == 0
    refs = " ".join(sm["far_clauses"])
    assert "FAR Subpart 9.4" in refs and "FAR 52.209-5" in refs
    assert "FAR 52.209-6" in refs and "FAR 52.209-11" in refs
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_seeded_demo_rollup_math(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()  # idempotent
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert [p["check_code"] for p in d["checks"]] == SEED_CODES
    sm = d["summary"]
    assert sm["total_entities"] == 6
    assert _codes(_one(d, "SAM-01")) == set() and _codes(_one(d, "SAM-02")) == set()
    assert _one(d, "SAM-01")["entity_role"] == "PRIME_ENTITY"
    assert _one(d, "SAM-02")["entity_role"] == "TEAMING_PARTNER"
    c3 = _one(d, "SAM-03")
    assert _codes(c3) == {"active_sam_exclusion_hit"} and c3["entity_role"] == "SUBCONTRACTOR_OVER_35K"
    assert c3["active_exclusion_hit"] == 1 and c3["co_waiver_on_file"] == 0
    assert c3["risk_score"] == 50 and c3["compliance_status"] == "non_compliant"
    assert c3["findings"][0]["severity"] == "critical"
    c4 = _one(d, "SAM-04")
    assert _codes(c4) == {"sam_registration_inactive", "far52209_5_responsibility_cert_missing"}
    assert c4["entity_role"] == "KEY_VENDOR"
    assert c4["risk_score"] == 65 and c4["compliance_status"] == "non_compliant"
    c5 = _one(d, "SAM-05")
    assert _codes(c5) == {"tax_felony_attestation_missing", "subtier_exclusion_screening_missing"}
    assert c5["entity_role"] == "SUBCONTRACTOR_OVER_35K"
    assert c5["risk_score"] == 55 and c5["compliance_status"] == "non_compliant"
    c6 = _one(d, "SAM-06")
    assert _codes(c6) == {"sam_renewal_due_soon"} and c6["days_until_sam_renewal_due"] == 30
    assert c6["risk_score"] == 10 and c6["compliance_status"] == "at_risk"
    assert _one(d, "SAM-01")["compliance_status"] == "compliant" and _one(d, "SAM-01")["risk_score"] == 0
    assert sm["compliant_count"] == 2 and sm["at_risk_count"] == 1 and sm["non_compliant_count"] == 3
    assert sm["prime_entity_count"] == 1 and sm["subcontractor_over_35k_count"] == 2
    assert sm["teaming_partner_count"] == 2 and sm["key_vendor_count"] == 1
    assert sm["exclusion_hit_count"] == 1 and sm["inactive_sam_count"] == 1
    assert sm["renewal_overdue_count"] == 0 and sm["cert_gap_count"] == 2
    assert sm["total_contract_value_usd"] == 13375000.00
    assert sm["at_risk_contract_value_usd"] == 2475000.00
    assert sm["overall_readiness_pct"] == round((100 + 100 + 50 + 35 + 45 + 90) / 6, 1)
    assert sm["overall_status"] == "non_compliant"
    assert len(d["findings"]) == 6
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "        seed_govcon_debarment_sam_checks(s, org, A)\n" in src
    assert "        seed_govcon_ctip_compliance_plans(s, org, A)\n" in src


def test_entity_role_and_status_filters(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    client = TestClient(fastapi_app)
    d = _get(client, entity_role="subcontractor_over_35k")
    assert [p["check_code"] for p in d["checks"]] == ["SAM-03", "SAM-05"]
    assert d["filters"]["entity_role"] == "SUBCONTRACTOR_OVER_35K" and d["summary"]["subcontractor_over_35k_count"] == 2
    d = _get(client, entity_role="TEAMING-PARTNER")
    assert [p["check_code"] for p in d["checks"]] == ["SAM-02", "SAM-06"]
    d = _get(client, entity_role="prime entity")
    assert [p["check_code"] for p in d["checks"]] == ["SAM-01"]
    d = _get(client, entity_role="KEY_VENDOR")
    assert [p["check_code"] for p in d["checks"]] == ["SAM-04"]
    d = _get(client, status="non_compliant")
    assert [p["check_code"] for p in d["checks"]] == ["SAM-03", "SAM-04", "SAM-05"]
    assert d["summary"]["total_entities"] == 3 and d["summary"]["non_compliant_count"] == 3
    d = _get(client, status="at-risk")
    assert [p["check_code"] for p in d["checks"]] == ["SAM-06"]
    assert d["summary"]["overall_status"] == "at_risk"
    d = _get(client, status="compliant")
    assert [p["check_code"] for p in d["checks"]] == ["SAM-01", "SAM-02"]
    d = _get(client, entity_role="TEAMING_PARTNER", status="at_risk")
    assert [p["check_code"] for p in d["checks"]] == ["SAM-06"]
    d = _get(client, entity_role="bogus", status="bogus")
    assert d["summary"]["total_entities"] == 6 and d["filters"] == {"entity_role": None, "status": None}


def test_active_exclusion_hit_vs_co_waiver(monkeypatch):
    with conn() as c:
        _reset(c)
        _check(c, "EXCL-PRIME", entity_role="PRIME_ENTITY", active_exclusion_hit=1, co_waiver_on_file=0)
        _check(c, "EXCL-SUB", entity_role="SUBCONTRACTOR_OVER_35K", active_exclusion_hit=1, co_waiver_on_file=0)
        _check(c, "EXCL-WAIVED", entity_role="KEY_VENDOR", active_exclusion_hit=1, co_waiver_on_file=1)
        _check(c, "EXCL-NONE", active_exclusion_hit=0, co_waiver_on_file=0)
        _check(c, "WAIVER-ONLY", active_exclusion_hit=0, co_waiver_on_file=1)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("EXCL-PRIME", "EXCL-SUB"):
        x = _one(d, code)
        assert _codes(x) == {"active_sam_exclusion_hit"}, code
        assert x["compliance_status"] == "non_compliant" and x["risk_score"] == 50, code
        assert x["findings"][0]["clause_ref"].startswith("FAR Subpart 9.4")
    for code in ("EXCL-WAIVED", "EXCL-NONE", "WAIVER-ONLY"):
        x = _one(d, code)
        assert _codes(x) == set() and x["compliance_status"] == "compliant", code
    assert _one(d, "EXCL-WAIVED")["active_exclusion_hit"] == 1 and _one(d, "EXCL-WAIVED")["co_waiver_on_file"] == 1
    assert d["summary"]["exclusion_hit_count"] == 2
    assert d["summary"]["non_compliant_count"] == 2 and d["summary"]["compliant_count"] == 3


def test_inactive_sam_registration(monkeypatch):
    with conn() as c:
        _reset(c)
        _check(c, "INACTIVE-PRIME", sam_registration_active=0)
        _check(c, "INACTIVE-TEAM", entity_role="TEAMING_PARTNER", sam_registration_active=0)
        _check(c, "ACTIVE-OK", sam_registration_active=1)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("INACTIVE-PRIME", "INACTIVE-TEAM"):
        x = _one(d, code)
        assert _codes(x) == {"sam_registration_inactive"}, code
        assert x["compliance_status"] == "non_compliant" and x["risk_score"] == 35, code
    assert _codes(_one(d, "ACTIVE-OK")) == set()
    assert d["summary"]["inactive_sam_count"] == 2
    assert d["summary"]["non_compliant_count"] == 2 and d["summary"]["compliant_count"] == 1


def test_renewal_overdue_vs_due_soon(monkeypatch):
    with conn() as c:
        _reset(c)
        _check(c, "REN-OVERDUE", sam_renewal_due_date=_ahead(-1))
        _check(c, "REN-TODAY", sam_renewal_due_date=_ahead(0))
        _check(c, "REN-45", sam_renewal_due_date=_ahead(45))
        _check(c, "REN-46", sam_renewal_due_date=_ahead(46))
        _check(c, "REN-NONE", sam_renewal_due_date=None)
        _check(c, "REN-BAD", sam_renewal_due_date="not-a-date")
        _check(c, "REN-FAR-PAST", entity_role="KEY_VENDOR", sam_renewal_due_date=_ahead(-90))
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code, days in (("REN-OVERDUE", -1), ("REN-FAR-PAST", -90)):
        x = _one(d, code)
        assert _codes(x) == {"sam_renewal_overdue"}, code
        assert x["days_until_sam_renewal_due"] == days
        assert x["compliance_status"] == "non_compliant" and x["risk_score"] == 30, code
    for code, days in (("REN-TODAY", 0), ("REN-45", 45)):
        x = _one(d, code)
        assert _codes(x) == {"sam_renewal_due_soon"}, code
        assert x["days_until_sam_renewal_due"] == days
        assert x["compliance_status"] == "at_risk" and x["risk_score"] == 10, code
    for code in ("REN-46", "REN-NONE", "REN-BAD"):
        x = _one(d, code)
        assert _codes(x) == set() and x["compliance_status"] == "compliant", code
    assert _one(d, "REN-NONE")["days_until_sam_renewal_due"] is None
    assert d["summary"]["renewal_overdue_count"] == 2
    assert d["summary"]["non_compliant_count"] == 2 and d["summary"]["at_risk_count"] == 2
    assert d["summary"]["compliant_count"] == 3


def test_responsibility_and_tax_felony_cert_gaps(monkeypatch):
    with conn() as c:
        _reset(c)
        _check(c, "CERT-RESP", far52209_5_cert_current=0)
        _check(c, "CERT-TAX", entity_role="KEY_VENDOR", tax_felony_cert_current=0)
        _check(c, "CERT-BOTH", entity_role="TEAMING_PARTNER", far52209_5_cert_current=0, tax_felony_cert_current=0)
        _check(c, "CERT-OK")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    x = _one(d, "CERT-RESP")
    assert _codes(x) == {"far52209_5_responsibility_cert_missing"}
    assert x["compliance_status"] == "non_compliant" and x["risk_score"] == 30
    assert x["findings"][0]["clause_ref"].startswith("FAR 52.209-5")
    x = _one(d, "CERT-TAX")
    assert _codes(x) == {"tax_felony_attestation_missing"}
    assert x["compliance_status"] == "non_compliant" and x["risk_score"] == 30
    assert x["findings"][0]["clause_ref"].startswith("FAR 52.209-11")
    x = _one(d, "CERT-BOTH")
    assert _codes(x) == {"far52209_5_responsibility_cert_missing", "tax_felony_attestation_missing"}
    assert x["risk_score"] == 60 and x["compliance_status"] == "non_compliant"
    assert _codes(_one(d, "CERT-OK")) == set()
    assert d["summary"]["cert_gap_count"] == 3
    assert d["summary"]["non_compliant_count"] == 3 and d["summary"]["compliant_count"] == 1


def test_subtier_screening_gap(monkeypatch):
    with conn() as c:
        _reset(c)
        _check(c, "SUBT-PRIME", entity_role="PRIME_ENTITY", subtier_screening_verified=0)
        _check(c, "SUBT-SUB", entity_role="SUBCONTRACTOR_OVER_35K", subtier_screening_verified=0)
        _check(c, "SUBT-TEAM", entity_role="TEAMING_PARTNER", subtier_screening_verified=0)
        _check(c, "SUBT-VENDOR", entity_role="KEY_VENDOR", subtier_screening_verified=0)
        _check(c, "SUBT-OK", entity_role="SUBCONTRACTOR_OVER_35K", subtier_screening_verified=1)
        _check(c, "SUBT-SOON", entity_role="PRIME_ENTITY", subtier_screening_verified=0, sam_renewal_due_date=_ahead(20))
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("SUBT-PRIME", "SUBT-SUB"):
        x = _one(d, code)
        assert _codes(x) == {"subtier_exclusion_screening_missing"}, code
        assert x["compliance_status"] == "non_compliant" and x["risk_score"] == 25, code
        assert x["findings"][0]["clause_ref"].startswith("FAR 52.209-6")
    for code in ("SUBT-TEAM", "SUBT-VENDOR", "SUBT-OK"):
        assert _codes(_one(d, code)) == set(), code
    x = _one(d, "SUBT-SOON")
    assert _codes(x) == {"subtier_exclusion_screening_missing", "sam_renewal_due_soon"}
    assert x["compliance_status"] == "non_compliant" and x["risk_score"] == 35
    assert d["summary"]["non_compliant_count"] == 3 and d["summary"]["compliant_count"] == 3


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _check(c, "ORG1-01", contract_value_usd=100.0)
        _check(c, "ORG2-01", org_id=2, contract_value_usd=5000.0)
        _check(c, "ORG2-02", org_id=2, contract_value_usd=2500.0, active_exclusion_hit=1)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [p["check_code"] for p in d1["checks"]] == ["ORG1-01"] and d1["org_id"] == 1
    assert d1["summary"]["total_contract_value_usd"] == 100.0
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(p["check_code"] for p in d2["checks"]) == ["ORG2-01", "ORG2-02"]
    assert all(p["org_id"] == 2 for p in d2["checks"])
    assert d2["summary"]["total_contract_value_usd"] == 7500.0
    assert d2["summary"]["at_risk_contract_value_usd"] == 2500.0
    assert d2["summary"]["exclusion_hit_count"] == 1
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["checks"] == []
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["checks"] == []


def test_api_spec_presence():
    assert KEY in apispec.PUBLIC
    assert apispec.PUBLIC[KEY]["scope"] == "compliance:read"
    assert KEY in apispec._EXTRA_TREES
    assert KEY in apispec.SINGLE_OBJECTS
    src = (ROOT / "app/p4/apispec.py").read_text()
    assert src.count("SINGLE_OBJECTS = ") == 1
    spec = (ROOT / "docs/api/openapi-v1.json").read_text()
    assert URL in spec
