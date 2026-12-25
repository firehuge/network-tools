"""Tests for v23.90 Enterprise GovCon Truth in Negotiations Act (TINA / Truthful Cost or Pricing Data / FAR 15.403-4 / FAR 52.215-10) Certified Cost & Pricing Data & Defective-Pricing Risk Auditor."""
import datetime as dt
import importlib.util
import os
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2390_tina_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-tina-far15-pricing-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_tina_pricing_submissions"
COLUMNS = (
    "id", "org_id", "submission_code", "contract_or_mod", "program_name", "proposed_value_usd", "exemption_type",
    "exemption_documented", "ccpd_package_submitted", "handshake_date", "cert_signed_date",
    "sweep_completed_before_handshake", "subcontractor_tina_flowdown_ok", "open_dcaa_defective_pricing_audit",
    "estimated_price_reduction_usd", "pricing_director", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_submissions", "compliant_count", "at_risk_count", "non_compliant_count", "tina_subject_count",
    "exempt_count", "ccpd_gap_count", "sweep_gap_count", "flowdown_gap_count", "open_defective_pricing_count",
    "total_proposed_value_usd", "total_estimated_price_reduction_usd", "overall_readiness_pct", "overall_status",
    "far_clauses",
)
SEED_CODES = ["TIN-01", "TIN-02", "TIN-03", "TIN-04", "TIN-05", "TIN-06"]
SEED_VALUES = {"TIN-01": 14850000.00, "TIN-02": 6250000.00, "TIN-03": 3875000.00, "TIN-04": 9120000.00,
               "TIN-05": 2740000.00, "TIN-06": 22650000.00}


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
    kcontracts.ensure_govcon_tina_pricing_submissions_table()
    c.execute("DELETE FROM k_govcon_tina_pricing_submissions")


def _sub(c, code, **kw):
    row = dict(
        org_id=1, submission_code=code, contract_or_mod="DEMO-CTR-" + code, program_name="Generic Program " + code,
        proposed_value_usd=5000000.0, exemption_type="NONE", exemption_documented=1, ccpd_package_submitted=1,
        handshake_date=_ago(30), cert_signed_date=_ago(28), sweep_completed_before_handshake=1,
        subcontractor_tina_flowdown_ok=1, open_dcaa_defective_pricing_audit=0, estimated_price_reduction_usd=0.0,
        pricing_director="Generic Pricing Director", notes="", updated_at="2026-12-01 00:00:00",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(s for s in d["submissions"] if s["submission_code"] == code)


def _codes(s):
    return {f["code"] for f in s["findings"]}


def _seed_demo_rows():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2390_tina", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_tina_pricing_submissions(s, 1, {})


def test_table_schema_and_unique_index():
    with conn() as c:
        _reset(c)
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_tina_pricing_submissions)").fetchall())
        assert cols == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_tina_pricing_submissions)").fetchall()]
        assert "ux_k_govcon_tina_pricing_submissions_org_code" in idx
        _sub(c, "UNIQ-01")
        try:
            _sub(c, "UNIQ-01")
            dup = False
        except Exception:
            dup = True
        assert dup
        _sub(c, "UNIQ-01", org_id=2)


def test_empty_org_returns_zero_submissions(monkeypatch):
    with conn() as c:
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]
    assert d["submissions"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    assert sm["total_submissions"] == 0 and sm["overall_readiness_pct"] == 100.0
    assert sm["overall_status"] == "compliant" and sm["total_proposed_value_usd"] == 0
    assert sm["total_estimated_price_reduction_usd"] == 0 and sm["ccpd_gap_count"] == 0
    assert sm["tina_subject_count"] == 0 and sm["exempt_count"] == 0 and sm["open_defective_pricing_count"] == 0
    refs = " ".join(sm["far_clauses"])
    assert "FAR 15.403-4 (TINA)" in refs and "FAR 52.215-10" in refs and "FAR 52.215-12" in refs
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_seeded_demo_rollup_math(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()  # idempotent
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert [s["submission_code"] for s in d["submissions"]] == SEED_CODES
    sm = d["summary"]
    assert sm["total_submissions"] == 6
    assert _codes(_one(d, "TIN-01")) == set() and _codes(_one(d, "TIN-02")) == set()
    assert _one(d, "TIN-01")["tina_applies"] is True and _one(d, "TIN-02")["tina_applies"] is False
    assert _one(d, "TIN-02")["exemption_type"] == "COMMERCIAL_ITEM"
    assert _codes(_one(d, "TIN-03")) == {"certificate_signing_delayed"}
    assert _one(d, "TIN-03")["days_handshake_to_certificate"] == 12
    assert _codes(_one(d, "TIN-04")) == {"sweep_incomplete_at_handshake", "subcontractor_tina_flowdown_missing"}
    assert _codes(_one(d, "TIN-05")) == {"exemption_undocumented"}
    assert _codes(_one(d, "TIN-06")) == {"open_dcaa_defective_pricing"}
    assert _one(d, "TIN-06")["estimated_price_reduction_usd"] == 610000.00
    assert _one(d, "TIN-01")["compliance_status"] == "compliant"
    assert _one(d, "TIN-02")["compliance_status"] == "compliant"
    assert _one(d, "TIN-03")["compliance_status"] == "at_risk"
    for code in ("TIN-04", "TIN-05", "TIN-06"):
        assert _one(d, code)["compliance_status"] == "non_compliant", code
    assert _one(d, "TIN-01")["risk_score"] == 0
    assert _one(d, "TIN-03")["risk_score"] == 15
    assert _one(d, "TIN-04")["risk_score"] == 60
    assert _one(d, "TIN-05")["risk_score"] == 35
    assert _one(d, "TIN-06")["risk_score"] == 40
    assert sm["compliant_count"] == 2 and sm["at_risk_count"] == 1 and sm["non_compliant_count"] == 3
    assert sm["tina_subject_count"] == 4 and sm["exempt_count"] == 2
    assert sm["ccpd_gap_count"] == 0 and sm["sweep_gap_count"] == 1 and sm["flowdown_gap_count"] == 1
    assert sm["open_defective_pricing_count"] == 1
    assert sm["total_proposed_value_usd"] == round(sum(SEED_VALUES.values()), 2)
    assert sm["total_estimated_price_reduction_usd"] == 610000.00
    assert sm["overall_readiness_pct"] == round((100 + 100 + 85 + 40 + 65 + 60) / 6, 1)
    assert sm["overall_status"] == "non_compliant"
    assert len(d["findings"]) == 5
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "seed_govcon_tina_pricing_submissions(s, org, A)" in src
    assert "        seed_govcon_tina_pricing_submissions(s, org, A)\n" in src


def test_exemption_and_status_filters(monkeypatch):
    with conn() as c:
        _reset(c)
        _sub(c, "EX-WAIVER", exemption_type="WAIVER")
        _sub(c, "EX-COMP", exemption_type="ADEQUATE_COMPETITION")
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    client = TestClient(fastapi_app)
    d = _get(client, exemption="none")
    assert [s["submission_code"] for s in d["submissions"]] == ["TIN-01", "TIN-03", "TIN-04", "TIN-06"]
    assert d["filters"]["exemption"] == "NONE" and d["summary"]["tina_subject_count"] == 4
    d = _get(client, exemption="COMMERCIAL_ITEM")
    assert [s["submission_code"] for s in d["submissions"]] == ["TIN-02", "TIN-05"]
    assert d["summary"]["exempt_count"] == 2
    d = _get(client, exemption="waiver")
    assert [s["submission_code"] for s in d["submissions"]] == ["EX-WAIVER"]
    d = _get(client, exemption="adequate-competition")
    assert [s["submission_code"] for s in d["submissions"]] == ["EX-COMP"]
    d = _get(client, status="non_compliant")
    assert [s["submission_code"] for s in d["submissions"]] == ["TIN-04", "TIN-05", "TIN-06"]
    assert d["summary"]["total_submissions"] == 3 and d["summary"]["non_compliant_count"] == 3
    d = _get(client, exemption="NONE", status="compliant")
    assert [s["submission_code"] for s in d["submissions"]] == ["TIN-01"]
    d = _get(client, status="at-risk")
    assert [s["submission_code"] for s in d["submissions"]] == ["TIN-03"]
    d = _get(client, exemption="bogus", status="bogus")
    assert d["summary"]["total_submissions"] == 8 and d["filters"] == {"exemption": None, "status": None}


def test_missing_ccpd_package_and_threshold(monkeypatch):
    with conn() as c:
        _reset(c)
        _sub(c, "CCPD-MISSING", ccpd_package_submitted=0)
        _sub(c, "CCPD-AT-THRESHOLD", proposed_value_usd=2000000.0, ccpd_package_submitted=0)
        _sub(c, "CCPD-BELOW", proposed_value_usd=1999999.99, ccpd_package_submitted=0, cert_signed_date=None,
             sweep_completed_before_handshake=0, subcontractor_tina_flowdown_ok=0)
        _sub(c, "CCPD-EXEMPT", exemption_type="WAIVER", ccpd_package_submitted=0)
        _sub(c, "CCPD-OK")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    miss = _one(d, "CCPD-MISSING")
    assert _codes(miss) == {"ccpd_package_missing"}
    assert miss["compliance_status"] == "non_compliant" and miss["risk_score"] == 40
    assert _codes(_one(d, "CCPD-AT-THRESHOLD")) == {"ccpd_package_missing"}
    below = _one(d, "CCPD-BELOW")
    assert _codes(below) == set() and below["tina_applies"] is False
    assert _codes(_one(d, "CCPD-EXEMPT")) == set()
    assert _codes(_one(d, "CCPD-OK")) == set()
    assert d["summary"]["ccpd_gap_count"] == 2


def test_unsigned_and_delayed_certificate(monkeypatch):
    with conn() as c:
        _reset(c)
        _sub(c, "CERT-UNSIGNED", cert_signed_date=None)
        _sub(c, "CERT-BLANK", cert_signed_date="")
        _sub(c, "CERT-INVALID", cert_signed_date="not-a-date")
        _sub(c, "CERT-6D", handshake_date=_ago(30), cert_signed_date=_ago(24))
        _sub(c, "CERT-5D", handshake_date=_ago(30), cert_signed_date=_ago(25))
        _sub(c, "CERT-NO-HANDSHAKE", handshake_date=None, cert_signed_date=_ago(2))
        _sub(c, "CERT-EXEMPT-UNSIGNED", exemption_type="ADEQUATE_COMPETITION", cert_signed_date=None)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("CERT-UNSIGNED", "CERT-BLANK", "CERT-INVALID"):
        s = _one(d, code)
        assert _codes(s) == {"certificate_unsigned"}, code
        assert s["compliance_status"] == "non_compliant" and s["risk_score"] == 35, code
    late = _one(d, "CERT-6D")
    assert _codes(late) == {"certificate_signing_delayed"}
    assert late["days_handshake_to_certificate"] == 6
    assert late["compliance_status"] == "at_risk" and late["risk_score"] == 15
    assert _codes(_one(d, "CERT-5D")) == set()
    assert _one(d, "CERT-5D")["days_handshake_to_certificate"] == 5
    assert _codes(_one(d, "CERT-NO-HANDSHAKE")) == set()
    assert _codes(_one(d, "CERT-EXEMPT-UNSIGNED")) == set()


def test_incomplete_sweep_and_missing_flowdown(monkeypatch):
    with conn() as c:
        _reset(c)
        _sub(c, "SWEEP-GAP", sweep_completed_before_handshake=0)
        _sub(c, "FLOW-GAP", subcontractor_tina_flowdown_ok=0)
        _sub(c, "SWEEP-FLOW-EXEMPT", exemption_type="WAIVER", sweep_completed_before_handshake=0,
             subcontractor_tina_flowdown_ok=0)
        _sub(c, "SWEEP-OK")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    sw = _one(d, "SWEEP-GAP")
    assert _codes(sw) == {"sweep_incomplete_at_handshake"}
    assert sw["compliance_status"] == "non_compliant" and sw["risk_score"] == 30
    fl = _one(d, "FLOW-GAP")
    assert _codes(fl) == {"subcontractor_tina_flowdown_missing"}
    assert fl["compliance_status"] == "non_compliant" and fl["risk_score"] == 30
    assert any("FAR 52.215-12" in f["clause_ref"] for f in fl["findings"])
    assert _codes(_one(d, "SWEEP-FLOW-EXEMPT")) == set()
    assert _codes(_one(d, "SWEEP-OK")) == set()
    sm = d["summary"]
    assert sm["sweep_gap_count"] == 1 and sm["flowdown_gap_count"] == 1


def test_undocumented_exemption_and_open_defective_pricing(monkeypatch):
    with conn() as c:
        _reset(c)
        _sub(c, "EXDOC-WAIVER", exemption_type="WAIVER", exemption_documented=0)
        _sub(c, "EXDOC-COMP", exemption_type="ADEQUATE_COMPETITION", exemption_documented=0)
        _sub(c, "EXDOC-NONE", exemption_type="NONE", exemption_documented=0)
        _sub(c, "DCAA-01", open_dcaa_defective_pricing_audit=1, estimated_price_reduction_usd=610000.0)
        _sub(c, "DCAA-EXEMPT", exemption_type="COMMERCIAL_ITEM", open_dcaa_defective_pricing_audit=1,
             estimated_price_reduction_usd=125000.5)
        _sub(c, "DCAA-ALL", ccpd_package_submitted=0, cert_signed_date=None, sweep_completed_before_handshake=0,
             subcontractor_tina_flowdown_ok=0, open_dcaa_defective_pricing_audit=1,
             estimated_price_reduction_usd=1000.0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("EXDOC-WAIVER", "EXDOC-COMP"):
        s = _one(d, code)
        assert _codes(s) == {"exemption_undocumented"}, code
        assert s["compliance_status"] == "non_compliant" and s["risk_score"] == 35, code
    assert _codes(_one(d, "EXDOC-NONE")) == set()
    a = _one(d, "DCAA-01")
    assert _codes(a) == {"open_dcaa_defective_pricing"}
    assert a["compliance_status"] == "non_compliant" and a["risk_score"] == 40
    assert _codes(_one(d, "DCAA-EXEMPT")) == {"open_dcaa_defective_pricing"}
    allf = _one(d, "DCAA-ALL")
    assert _codes(allf) == {"ccpd_package_missing", "certificate_unsigned", "sweep_incomplete_at_handshake",
                            "subcontractor_tina_flowdown_missing", "open_dcaa_defective_pricing"}
    assert allf["risk_score"] == 100 and allf["compliance_status"] == "non_compliant"
    sm = d["summary"]
    assert sm["open_defective_pricing_count"] == 3
    assert sm["total_estimated_price_reduction_usd"] == 736000.5


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _sub(c, "ORG1-01")
        _sub(c, "ORG2-01", org_id=2, ccpd_package_submitted=0, estimated_price_reduction_usd=5000.0)
        _sub(c, "ORG2-02", org_id=2, open_dcaa_defective_pricing_audit=1, estimated_price_reduction_usd=2500.0)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [s["submission_code"] for s in d1["submissions"]] == ["ORG1-01"] and d1["org_id"] == 1
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(s["submission_code"] for s in d2["submissions"]) == ["ORG2-01", "ORG2-02"]
    assert all(s["org_id"] == 2 for s in d2["submissions"])
    assert d2["summary"]["non_compliant_count"] == 2 and d2["summary"]["total_estimated_price_reduction_usd"] == 7500.0
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["submissions"] == []
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["submissions"] == []


def test_api_spec_presence():
    assert KEY in apispec.PUBLIC
    assert apispec.PUBLIC[KEY]["scope"] == "compliance:read"
    assert KEY in apispec._EXTRA_TREES
    assert KEY in apispec.SINGLE_OBJECTS
    src = (ROOT / "app/p4/apispec.py").read_text()
    assert src.count("SINGLE_OBJECTS = ") == 1
    spec = (ROOT / "docs/api/openapi-v1.json").read_text()
    assert URL in spec
