"""Tests for v23.20 Enterprise GovCon Export-Control (ITAR 22 CFR 120-130 / EAR 15 CFR 730-774), TAA/MLA License & Technology Control Plan (TCP) Compliance Auditor."""
import datetime as dt
import importlib.util
import os
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2320_export_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/kcontracts/export-control-itar-ear-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_export_control_programs"
COLUMNS = (
    "id", "org_id", "program_code", "program_name", "regime", "classification_code", "classification_verified",
    "ddtc_registration_active", "ddtc_expiry_date", "license_type", "license_number", "license_expiry_date",
    "tcp_approved", "tcp_last_review_date", "foreign_national_screening_passed", "deemed_export_controls_active",
    "badge_and_data_enclave_enforced", "open_vsd_count", "export_officer", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_programs", "compliant_count", "at_risk_count", "non_compliant_count", "itar_count", "ear_count",
    "dual_count", "ddtc_issue_count", "license_expiry_issue_count", "tcp_issue_count", "deemed_export_gap_count",
    "open_vsd_total", "overall_readiness_pct", "overall_status", "regulatory_refs",
)
SEED_CODES = ["EXP-01", "EXP-02", "EXP-03", "EXP-04", "EXP-05", "EXP-06"]


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ago(n):
    return (dt.date.today() - dt.timedelta(days=n)).isoformat()


def _ahead(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_govcon_export_control_programs_table()
    c.execute("DELETE FROM k_govcon_export_control_programs")


def _prog(c, code, **kw):
    row = dict(
        org_id=1, program_code=code, program_name="Generic Program " + code, regime="ITAR",
        classification_code="USML-Cat-XI", classification_verified=1, ddtc_registration_active=1,
        ddtc_expiry_date=_ahead(300), license_type="TAA", license_number="DEMO-" + code, license_expiry_date=_ahead(400),
        tcp_approved=1, tcp_last_review_date=_ago(100), foreign_national_screening_passed=1,
        deemed_export_controls_active=1, badge_and_data_enclave_enforced=1, open_vsd_count=0,
        export_officer="Generic Export Officer", notes="", updated_at="2026-12-01 00:00:00",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["programs"] if p["program_code"] == code)


def _codes(p):
    return {f["code"] for f in p["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2320_export", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_export_control_programs(s, 1, {})
    return mod


def test_table_schema_and_unique_index():
    with conn() as c:
        _reset(c)
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_export_control_programs)").fetchall())
        assert cols == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_export_control_programs)").fetchall()]
        assert "ux_k_govcon_export_control_programs_org_code" in idx
        _prog(c, "UNIQ-01")
        try:
            _prog(c, "UNIQ-01")
            dup = False
        except Exception:
            dup = True
        assert dup
        _prog(c, "UNIQ-01", org_id=2)


def test_empty_org_returns_zero_programs(monkeypatch):
    with conn() as c:
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]
    assert d["programs"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    assert sm["total_programs"] == 0 and sm["overall_readiness_pct"] == 100.0
    assert sm["overall_status"] == "compliant" and sm["open_vsd_total"] == 0
    refs = " ".join(sm["regulatory_refs"])
    assert "22 CFR 120-130 (ITAR)" in refs and "15 CFR 730-774 (EAR)" in refs
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_seeded_demo_rollup_math(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()  # idempotent
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert [p["program_code"] for p in d["programs"]] == SEED_CODES
    sm = d["summary"]
    assert sm["total_programs"] == 6
    assert _codes(_one(d, "EXP-01")) == set() and _codes(_one(d, "EXP-02")) == set()
    assert _codes(_one(d, "EXP-03")) == {"license_expiring_soon", "tcp_missing_or_stale"}
    assert _codes(_one(d, "EXP-04")) == {"classification_unverified", "ddtc_expired"}
    assert _codes(_one(d, "EXP-05")) == {"deemed_export_gap"}
    assert _codes(_one(d, "EXP-06")) == {"has_open_vsd"}
    assert _one(d, "EXP-01")["compliance_status"] == "compliant"
    assert _one(d, "EXP-02")["compliance_status"] == "compliant"
    assert _one(d, "EXP-03")["compliance_status"] == "at_risk"
    assert _one(d, "EXP-04")["compliance_status"] == "non_compliant"
    assert _one(d, "EXP-05")["compliance_status"] == "non_compliant"
    assert _one(d, "EXP-06")["compliance_status"] == "at_risk"
    assert _one(d, "EXP-03")["risk_score"] == 25
    assert _one(d, "EXP-04")["risk_score"] == 55
    assert _one(d, "EXP-05")["risk_score"] == 25
    assert _one(d, "EXP-06")["risk_score"] == 15
    assert sm["compliant_count"] == 2 and sm["at_risk_count"] == 2 and sm["non_compliant_count"] == 2
    assert sm["itar_count"] == 3 and sm["ear_count"] == 2 and sm["dual_count"] == 1
    assert sm["ddtc_issue_count"] == 1 and sm["license_expiry_issue_count"] == 1
    assert sm["tcp_issue_count"] == 1 and sm["deemed_export_gap_count"] == 1
    assert sm["open_vsd_total"] == 1
    assert sm["overall_readiness_pct"] == round((100 + 100 + 75 + 45 + 75 + 85) / 6, 1)
    assert sm["overall_status"] == "non_compliant"
    assert len(d["findings"]) == 6
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "seed_govcon_export_control_programs(s, org, A)" in src


def test_regime_and_status_filters(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    client = TestClient(fastapi_app)
    d = _get(client, regime="ear")
    assert [p["program_code"] for p in d["programs"]] == ["EXP-02", "EXP-06"]
    assert d["filters"]["regime"] == "EAR" and d["summary"]["ear_count"] == 2
    d = _get(client, regime="DUAL")
    assert [p["program_code"] for p in d["programs"]] == ["EXP-05"]
    d = _get(client, status="non_compliant")
    assert [p["program_code"] for p in d["programs"]] == ["EXP-04", "EXP-05"]
    assert d["summary"]["total_programs"] == 2 and d["summary"]["non_compliant_count"] == 2
    d = _get(client, regime="ITAR", status="compliant")
    assert [p["program_code"] for p in d["programs"]] == ["EXP-01"]
    d = _get(client, regime="bogus", status="bogus")
    assert d["summary"]["total_programs"] == 6 and d["filters"] == {"regime": None, "status": None}


def test_ddtc_expiry_only_for_itar_and_dual(monkeypatch):
    with conn() as c:
        _reset(c)
        _prog(c, "DDTC-EXP", ddtc_expiry_date=_ago(1))
        _prog(c, "DDTC-SOON", ddtc_expiry_date=_ahead(60))
        _prog(c, "DDTC-EDGE", ddtc_expiry_date=_ahead(61))
        _prog(c, "DDTC-TODAY", ddtc_expiry_date=_ahead(0))
        _prog(c, "DDTC-OFF", ddtc_registration_active=0)
        _prog(c, "DDTC-DUAL", regime="DUAL", ddtc_expiry_date=_ago(10))
        _prog(c, "DDTC-EAR", regime="EAR", classification_code="ECCN-3A001", ddtc_expiry_date=_ago(10),
              ddtc_registration_active=0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _codes(_one(d, "DDTC-EXP")) == {"ddtc_expired"}
    assert _one(d, "DDTC-EXP")["compliance_status"] == "non_compliant"
    assert _codes(_one(d, "DDTC-SOON")) == {"ddtc_expiring_soon"}
    assert _one(d, "DDTC-SOON")["compliance_status"] == "at_risk"
    assert _codes(_one(d, "DDTC-EDGE")) == set()
    assert _codes(_one(d, "DDTC-TODAY")) == {"ddtc_expiring_soon"}
    assert _codes(_one(d, "DDTC-OFF")) == {"ddtc_expired"}
    assert _codes(_one(d, "DDTC-DUAL")) == {"ddtc_expired"}
    assert _codes(_one(d, "DDTC-EAR")) == set()
    assert _one(d, "DDTC-EXP")["days_to_ddtc_expiry"] == -1
    assert d["summary"]["ddtc_issue_count"] == 5


def test_license_expiry_taa_mla(monkeypatch):
    with conn() as c:
        _reset(c)
        _prog(c, "LIC-TAA", license_expiry_date=_ago(3))
        _prog(c, "LIC-MLA", license_type="MLA", license_expiry_date=_ahead(45))
        _prog(c, "LIC-OK", license_type="DSP-5", license_expiry_date=_ahead(61))
        _prog(c, "LIC-NONE", license_type="EXEMPTION", license_expiry_date=None)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _codes(_one(d, "LIC-TAA")) == {"license_expired"}
    assert _one(d, "LIC-TAA")["compliance_status"] == "non_compliant" and _one(d, "LIC-TAA")["risk_score"] == 30
    assert _codes(_one(d, "LIC-MLA")) == {"license_expiring_soon"}
    assert _one(d, "LIC-MLA")["compliance_status"] == "at_risk" and _one(d, "LIC-MLA")["risk_score"] == 10
    assert _codes(_one(d, "LIC-OK")) == set() and _codes(_one(d, "LIC-NONE")) == set()
    assert d["summary"]["license_expiry_issue_count"] == 2


def test_tcp_missing_or_stale(monkeypatch):
    with conn() as c:
        _reset(c)
        _prog(c, "TCP-UNAPP", tcp_approved=0)
        _prog(c, "TCP-STALE", tcp_last_review_date=_ago(366))
        _prog(c, "TCP-EDGE", tcp_last_review_date=_ago(365))
        _prog(c, "TCP-NODATE", tcp_last_review_date=None)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("TCP-UNAPP", "TCP-STALE", "TCP-NODATE"):
        assert _codes(_one(d, code)) == {"tcp_missing_or_stale"}, code
        assert _one(d, code)["compliance_status"] == "at_risk"
    assert _codes(_one(d, "TCP-EDGE")) == set()
    assert d["summary"]["tcp_issue_count"] == 3


def test_deemed_export_enclave_classification_and_vsd(monkeypatch):
    with conn() as c:
        _reset(c)
        _prog(c, "GAP-FN", foreign_national_screening_passed=0)
        _prog(c, "GAP-DE", deemed_export_controls_active=0)
        _prog(c, "GAP-ENC", badge_and_data_enclave_enforced=0)
        _prog(c, "CLS-UNVER", classification_verified=0)
        _prog(c, "VSD-OPEN", open_vsd_count=2)
        _prog(c, "ALL-BAD", tcp_approved=0, open_vsd_count=3, license_expiry_date=_ahead(10),
              ddtc_expiry_date=_ahead(10))
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("GAP-FN", "GAP-DE", "GAP-ENC"):
        assert _codes(_one(d, code)) == {"deemed_export_gap"}, code
        assert _one(d, code)["compliance_status"] == "non_compliant"
    assert _codes(_one(d, "CLS-UNVER")) == {"classification_unverified"}
    assert _one(d, "CLS-UNVER")["compliance_status"] == "non_compliant"
    assert _codes(_one(d, "VSD-OPEN")) == {"has_open_vsd"}
    assert _one(d, "VSD-OPEN")["compliance_status"] == "at_risk"
    bad = _one(d, "ALL-BAD")
    assert _codes(bad) == {"tcp_missing_or_stale", "has_open_vsd", "license_expiring_soon", "ddtc_expiring_soon"}
    assert bad["risk_score"] == 50 and bad["compliance_status"] == "at_risk"
    sm = d["summary"]
    assert sm["deemed_export_gap_count"] == 3 and sm["open_vsd_total"] == 5


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _prog(c, "ORG1-01")
        _prog(c, "ORG2-01", org_id=2, ddtc_expiry_date=_ago(5))
        _prog(c, "ORG2-02", org_id=2, open_vsd_count=4)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [p["program_code"] for p in d1["programs"]] == ["ORG1-01"] and d1["org_id"] == 1
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(p["program_code"] for p in d2["programs"]) == ["ORG2-01", "ORG2-02"]
    assert all(p["org_id"] == 2 for p in d2["programs"])
    assert d2["summary"]["non_compliant_count"] == 1 and d2["summary"]["open_vsd_total"] == 4
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["programs"] == []
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["programs"] == []


def test_api_spec_presence():
    assert KEY in apispec.PUBLIC
    assert apispec.PUBLIC[KEY]["scope"] == "compliance:read"
    assert KEY in apispec._EXTRA_TREES
    assert KEY in apispec.SINGLE_OBJECTS
    src = (ROOT / "app/p4/apispec.py").read_text()
    assert src.count("SINGLE_OBJECTS = ") == 1
    spec = (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "/api/v1/kcontracts/export-control-itar-ear-audit" in spec
