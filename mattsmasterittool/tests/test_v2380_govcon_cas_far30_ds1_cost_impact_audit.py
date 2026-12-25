"""Tests for v23.80 Enterprise GovCon Cost Accounting Standards (CAS / FAR Part 30 / 48 CFR 9903) Disclosure Statement (DS-1), Practice-Change & Cost-Impact Compliance Auditor."""
import datetime as dt
import importlib.util
import os
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2380_cas_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-cas-far30-ds1-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_cas_disclosure_units"
COLUMNS = (
    "id", "org_id", "segment_code", "business_segment", "cas_tier", "cas_award_volume_usd", "ds1_submitted",
    "ds1_adequacy_status", "ds1_last_revision_date", "unilateral_change_pending", "gdm_submitted_within_60d",
    "cas_401_402_consistent", "cas_403_418_home_office_ok", "open_dcaa_noncompliance_count",
    "estimated_cost_impact_usd", "cas_controller", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_segments", "compliant_count", "at_risk_count", "non_compliant_count", "full_cas_count",
    "modified_cas_count", "exempt_count", "ds1_gap_count", "gdm_breach_count", "consistency_gap_count",
    "open_dcaa_noncompliance_total", "total_cas_award_volume_usd", "total_estimated_cost_impact_usd",
    "overall_readiness_pct", "overall_status", "far_clauses",
)
SEED_CODES = ["CAS-01", "CAS-02", "CAS-03", "CAS-04", "CAS-05", "CAS-06"]
SEED_VOLUMES = {"CAS-01": 48500000.00, "CAS-02": 12750000.00, "CAS-03": 31200000.00, "CAS-04": 22800000.00,
                "CAS-05": 18600000.00, "CAS-06": 9400000.00}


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
    kcontracts.ensure_govcon_cas_disclosure_units_table()
    c.execute("DELETE FROM k_govcon_cas_disclosure_units")


def _seg(c, code, **kw):
    row = dict(
        org_id=1, segment_code=code, business_segment="Generic Business Segment " + code, cas_tier="FULL",
        cas_award_volume_usd=1000000.0, ds1_submitted=1, ds1_adequacy_status="adequate",
        ds1_last_revision_date=_ago(100), unilateral_change_pending=0, gdm_submitted_within_60d=1,
        cas_401_402_consistent=1, cas_403_418_home_office_ok=1, open_dcaa_noncompliance_count=0,
        estimated_cost_impact_usd=0.0, cas_controller="Generic CAS Controller", notes="",
        updated_at="2026-12-01 00:00:00",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(s for s in d["segments"] if s["segment_code"] == code)


def _codes(s):
    return {f["code"] for f in s["findings"]}


def _seed_demo_rows():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2380_cas", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_cas_disclosure_units(s, 1, {})


def test_table_schema_and_unique_index():
    with conn() as c:
        _reset(c)
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_cas_disclosure_units)").fetchall())
        assert cols == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_cas_disclosure_units)").fetchall()]
        assert "ux_k_govcon_cas_disclosure_units_org_code" in idx
        _seg(c, "UNIQ-01")
        try:
            _seg(c, "UNIQ-01")
            dup = False
        except Exception:
            dup = True
        assert dup
        _seg(c, "UNIQ-01", org_id=2)


def test_empty_org_returns_zero_segments(monkeypatch):
    with conn() as c:
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]
    assert d["segments"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    assert sm["total_segments"] == 0 and sm["overall_readiness_pct"] == 100.0
    assert sm["overall_status"] == "compliant" and sm["total_cas_award_volume_usd"] == 0
    assert sm["total_estimated_cost_impact_usd"] == 0 and sm["ds1_gap_count"] == 0
    assert sm["full_cas_count"] == 0 and sm["modified_cas_count"] == 0 and sm["exempt_count"] == 0
    refs = " ".join(sm["far_clauses"])
    assert "FAR Part 30 (CAS)" in refs and "FAR 52.230-2" in refs and "48 CFR 9903" in refs
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_seeded_demo_rollup_math(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()  # idempotent
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert [s["segment_code"] for s in d["segments"]] == SEED_CODES
    sm = d["summary"]
    assert sm["total_segments"] == 6
    assert _codes(_one(d, "CAS-01")) == set() and _codes(_one(d, "CAS-02")) == set()
    assert _one(d, "CAS-01")["cas_tier"] == "FULL" and _one(d, "CAS-02")["cas_tier"] == "MODIFIED"
    assert _codes(_one(d, "CAS-03")) == {"ds1_pending_review", "ds1_revision_stale"}
    assert _codes(_one(d, "CAS-04")) == {"gdm_60d_deadline_breach"}
    assert _codes(_one(d, "CAS-05")) == {"cas_401_402_inconsistency", "open_dcaa_cas_noncompliance"}
    assert _one(d, "CAS-05")["estimated_cost_impact_usd"] == 425000.00
    assert _one(d, "CAS-05")["open_dcaa_noncompliance_count"] == 2
    assert _codes(_one(d, "CAS-06")) == {"ds1_inadequate", "cas_403_418_allocation_gap"}
    assert _one(d, "CAS-01")["compliance_status"] == "compliant"
    assert _one(d, "CAS-02")["compliance_status"] == "compliant"
    assert _one(d, "CAS-03")["compliance_status"] == "at_risk"
    assert _one(d, "CAS-04")["compliance_status"] == "non_compliant"
    assert _one(d, "CAS-05")["compliance_status"] == "non_compliant"
    assert _one(d, "CAS-06")["compliance_status"] == "non_compliant"
    assert _one(d, "CAS-01")["risk_score"] == 0
    assert _one(d, "CAS-03")["risk_score"] == 30
    assert _one(d, "CAS-04")["risk_score"] == 35
    assert _one(d, "CAS-05")["risk_score"] == 70
    assert _one(d, "CAS-06")["risk_score"] == 65
    assert sm["compliant_count"] == 2 and sm["at_risk_count"] == 1 and sm["non_compliant_count"] == 3
    assert sm["full_cas_count"] == 4 and sm["modified_cas_count"] == 2 and sm["exempt_count"] == 0
    assert sm["ds1_gap_count"] == 2 and sm["gdm_breach_count"] == 1 and sm["consistency_gap_count"] == 2
    assert sm["open_dcaa_noncompliance_total"] == 2
    assert sm["total_cas_award_volume_usd"] == round(sum(SEED_VOLUMES.values()), 2)
    assert sm["total_estimated_cost_impact_usd"] == 425000.00
    assert sm["overall_readiness_pct"] == round((100 + 100 + 70 + 65 + 30 + 35) / 6, 1)
    assert sm["overall_status"] == "non_compliant"
    assert len(d["findings"]) == 7
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "seed_govcon_cas_disclosure_units(s, org, A)" in src


def test_tier_and_status_filters(monkeypatch):
    with conn() as c:
        _reset(c)
        _seg(c, "EX-01", cas_tier="EXEMPT", ds1_submitted=0, ds1_last_revision_date=None)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    client = TestClient(fastapi_app)
    d = _get(client, tier="full")
    assert [s["segment_code"] for s in d["segments"]] == ["CAS-01", "CAS-03", "CAS-04", "CAS-05"]
    assert d["filters"]["tier"] == "FULL" and d["summary"]["full_cas_count"] == 4
    d = _get(client, tier="MODIFIED")
    assert [s["segment_code"] for s in d["segments"]] == ["CAS-02", "CAS-06"]
    d = _get(client, tier="EXEMPT")
    assert [s["segment_code"] for s in d["segments"]] == ["EX-01"]
    assert _codes(_one(d, "EX-01")) == set() and d["summary"]["exempt_count"] == 1
    d = _get(client, status="non_compliant")
    assert [s["segment_code"] for s in d["segments"]] == ["CAS-04", "CAS-05", "CAS-06"]
    assert d["summary"]["total_segments"] == 3 and d["summary"]["non_compliant_count"] == 3
    d = _get(client, tier="FULL", status="compliant")
    assert [s["segment_code"] for s in d["segments"]] == ["CAS-01"]
    d = _get(client, status="at-risk")
    assert [s["segment_code"] for s in d["segments"]] == ["CAS-03"]
    d = _get(client, tier="bogus", status="bogus")
    assert d["summary"]["total_segments"] == 7 and d["filters"] == {"tier": None, "status": None}


def test_missing_inadequate_and_pending_ds1(monkeypatch):
    with conn() as c:
        _reset(c)
        _seg(c, "DS1-MISSING", cas_tier="FULL", ds1_submitted=0)
        _seg(c, "DS1-MISSING-MOD", cas_tier="MODIFIED", ds1_submitted=0)
        _seg(c, "DS1-INADEQUATE", ds1_adequacy_status="inadequate")
        _seg(c, "DS1-PENDING", ds1_adequacy_status="pending")
        _seg(c, "DS1-OK")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    miss = _one(d, "DS1-MISSING")
    assert _codes(miss) == {"ds1_missing"}
    assert miss["compliance_status"] == "non_compliant" and miss["risk_score"] == 40
    assert _codes(_one(d, "DS1-MISSING-MOD")) == set()
    bad = _one(d, "DS1-INADEQUATE")
    assert _codes(bad) == {"ds1_inadequate"}
    assert bad["compliance_status"] == "non_compliant" and bad["risk_score"] == 35
    pend = _one(d, "DS1-PENDING")
    assert _codes(pend) == {"ds1_pending_review"}
    assert pend["compliance_status"] == "at_risk" and pend["risk_score"] == 15
    assert _codes(_one(d, "DS1-OK")) == set()
    assert d["summary"]["ds1_gap_count"] == 3


def test_stale_ds1_revision(monkeypatch):
    with conn() as c:
        _reset(c)
        _seg(c, "REV-731", ds1_last_revision_date=_ago(731))
        _seg(c, "REV-730", ds1_last_revision_date=_ago(730))
        _seg(c, "REV-MISSING", ds1_last_revision_date=None)
        _seg(c, "REV-INVALID", ds1_last_revision_date="not-a-date")
        _seg(c, "REV-BADFMT", ds1_last_revision_date="2026/01/01")
        _seg(c, "REV-MOD-OLD", cas_tier="MODIFIED", ds1_last_revision_date=_ago(2000))
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("REV-731", "REV-MISSING", "REV-INVALID", "REV-BADFMT"):
        s = _one(d, code)
        assert _codes(s) == {"ds1_revision_stale"}, code
        assert s["compliance_status"] == "at_risk" and s["risk_score"] == 15, code
    assert _one(d, "REV-731")["days_since_ds1_revision"] == 731
    assert _codes(_one(d, "REV-730")) == set()
    assert _one(d, "REV-730")["days_since_ds1_revision"] == 730
    assert _codes(_one(d, "REV-MOD-OLD")) == set()
    assert d["summary"]["ds1_gap_count"] == 4


def test_gdm_60d_breach_on_unilateral_change(monkeypatch):
    with conn() as c:
        _reset(c)
        _seg(c, "GDM-BREACH", unilateral_change_pending=1, gdm_submitted_within_60d=0)
        _seg(c, "GDM-OK", unilateral_change_pending=1, gdm_submitted_within_60d=1)
        _seg(c, "GDM-NO-CHANGE", unilateral_change_pending=0, gdm_submitted_within_60d=0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    b = _one(d, "GDM-BREACH")
    assert _codes(b) == {"gdm_60d_deadline_breach"}
    assert b["compliance_status"] == "non_compliant" and b["risk_score"] == 35
    assert _codes(_one(d, "GDM-OK")) == set()
    assert _codes(_one(d, "GDM-NO-CHANGE")) == set()
    assert d["summary"]["gdm_breach_count"] == 1


def test_cas_consistency_and_home_office_gaps(monkeypatch):
    with conn() as c:
        _reset(c)
        _seg(c, "C401", cas_401_402_consistent=0)
        _seg(c, "C403", cas_403_418_home_office_ok=0)
        _seg(c, "C-BOTH", cas_401_402_consistent=0, cas_403_418_home_office_ok=0)
        _seg(c, "C-OK")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    a = _one(d, "C401")
    assert _codes(a) == {"cas_401_402_inconsistency"}
    assert a["compliance_status"] == "non_compliant" and a["risk_score"] == 30
    b = _one(d, "C403")
    assert _codes(b) == {"cas_403_418_allocation_gap"}
    assert b["compliance_status"] == "non_compliant" and b["risk_score"] == 30
    both = _one(d, "C-BOTH")
    assert _codes(both) == {"cas_401_402_inconsistency", "cas_403_418_allocation_gap"}
    assert both["risk_score"] == 60
    assert _codes(_one(d, "C-OK")) == set()
    assert d["summary"]["consistency_gap_count"] == 3


def test_open_dcaa_noncompliance_and_cost_impact(monkeypatch):
    with conn() as c:
        _reset(c)
        _seg(c, "DCAA-01", open_dcaa_noncompliance_count=2, estimated_cost_impact_usd=425000.0)
        _seg(c, "DCAA-02", open_dcaa_noncompliance_count=1, estimated_cost_impact_usd=75000.5)
        _seg(c, "DCAA-00", open_dcaa_noncompliance_count=0, estimated_cost_impact_usd=0.0)
        _seg(c, "DCAA-ALL", ds1_submitted=0, ds1_adequacy_status="inadequate", ds1_last_revision_date=None,
             unilateral_change_pending=1, gdm_submitted_within_60d=0, cas_401_402_consistent=0,
             cas_403_418_home_office_ok=0, open_dcaa_noncompliance_count=3, estimated_cost_impact_usd=1000.0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    a = _one(d, "DCAA-01")
    assert _codes(a) == {"open_dcaa_cas_noncompliance"}
    assert a["compliance_status"] == "non_compliant" and a["risk_score"] == 40
    assert _one(d, "DCAA-02")["risk_score"] == 40
    assert _codes(_one(d, "DCAA-00")) == set()
    allf = _one(d, "DCAA-ALL")
    assert len(_codes(allf)) == 7 and allf["risk_score"] == 100
    assert allf["compliance_status"] == "non_compliant"
    sm = d["summary"]
    assert sm["open_dcaa_noncompliance_total"] == 6
    assert sm["total_estimated_cost_impact_usd"] == 501000.5


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _seg(c, "ORG1-01")
        _seg(c, "ORG2-01", org_id=2, ds1_submitted=0, estimated_cost_impact_usd=5000.0)
        _seg(c, "ORG2-02", org_id=2, open_dcaa_noncompliance_count=1, estimated_cost_impact_usd=2500.0)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [s["segment_code"] for s in d1["segments"]] == ["ORG1-01"] and d1["org_id"] == 1
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(s["segment_code"] for s in d2["segments"]) == ["ORG2-01", "ORG2-02"]
    assert all(s["org_id"] == 2 for s in d2["segments"])
    assert d2["summary"]["non_compliant_count"] == 2 and d2["summary"]["total_estimated_cost_impact_usd"] == 7500.0
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["segments"] == []
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["segments"] == []


def test_api_spec_presence():
    assert KEY in apispec.PUBLIC
    assert apispec.PUBLIC[KEY]["scope"] == "compliance:read"
    assert KEY in apispec._EXTRA_TREES
    assert KEY in apispec.SINGLE_OBJECTS
    src = (ROOT / "app/p4/apispec.py").read_text()
    assert src.count("SINGLE_OBJECTS = ") == 1
    spec = (ROOT / "docs/api/openapi-v1.json").read_text()
    assert URL in spec
