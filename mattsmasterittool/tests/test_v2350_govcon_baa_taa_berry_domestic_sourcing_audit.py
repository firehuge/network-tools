"""Tests for v23.50 Enterprise GovCon Buy American Act (BAA / FAR 52.225-1), Trade Agreements Act (TAA / FAR 52.225-5) & Berry Amendment (DFARS 252.225-7012) Country-of-Origin & Domestic Sourcing Compliance Auditor."""
import datetime as dt
import importlib.util
import os
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2350_sourcing_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-baa-taa-berry-sourcing-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_domestic_sourcing_items"
COLUMNS = (
    "id", "org_id", "item_code", "contract_number", "product_name", "regime", "country_of_origin",
    "taa_designated_country", "domestic_content_pct", "berry_compliant", "bom_origin_cert_on_file",
    "cert_expiry_date", "waiver_approved", "waiver_expiry_date", "contract_value_usd", "supplier_name",
    "sourcing_owner", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_items", "compliant_count", "at_risk_count", "non_compliant_count", "baa_count", "taa_count",
    "berry_count", "taa_breach_count", "baa_shortfall_count", "berry_breach_count", "cert_gap_count",
    "active_waiver_count", "total_contract_value_usd", "at_risk_value_usd", "overall_readiness_pct",
    "overall_status", "far_clauses",
)
SEED_CODES = ["TAA-01", "TAA-02", "TAA-03", "TAA-04", "TAA-05", "TAA-06"]
SEED_VALUES = {"TAA-01": 1850000.00, "TAA-02": 960000.00, "TAA-03": 740000.00, "TAA-04": 520000.00,
               "TAA-05": 1310000.00, "TAA-06": 385000.00}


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
    kcontracts.ensure_govcon_domestic_sourcing_items_table()
    c.execute("DELETE FROM k_govcon_domestic_sourcing_items")


def _item(c, code, **kw):
    row = dict(
        org_id=1, item_code=code, contract_number="DEMO-CONTRACT-" + code, product_name="Generic Product " + code,
        regime="BAA", country_of_origin="US", taa_designated_country=1, domestic_content_pct=80.0,
        berry_compliant=1, bom_origin_cert_on_file=1, cert_expiry_date=_ahead(300), waiver_approved=0,
        waiver_expiry_date=None, contract_value_usd=100000.0, supplier_name="Generic Supplier",
        sourcing_owner="Generic Sourcing Owner", notes="", updated_at="2026-12-01 00:00:00",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["items"] if p["item_code"] == code)


def _codes(p):
    return {f["code"] for f in p["findings"]}


def _seed_demo_rows():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2350_sourcing", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_domestic_sourcing_items(s, 1, {})


def test_table_schema_and_unique_index():
    with conn() as c:
        _reset(c)
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_domestic_sourcing_items)").fetchall())
        assert cols == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_domestic_sourcing_items)").fetchall()]
        assert "ux_k_govcon_domestic_sourcing_items_org_code" in idx
        _item(c, "UNIQ-01")
        try:
            _item(c, "UNIQ-01")
            dup = False
        except Exception:
            dup = True
        assert dup
        _item(c, "UNIQ-01", org_id=2)


def test_empty_org_returns_zero_items(monkeypatch):
    with conn() as c:
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]
    assert d["items"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    assert sm["total_items"] == 0 and sm["overall_readiness_pct"] == 100.0
    assert sm["overall_status"] == "compliant" and sm["total_contract_value_usd"] == 0
    assert sm["at_risk_value_usd"] == 0 and sm["active_waiver_count"] == 0
    refs = " ".join(sm["far_clauses"])
    assert "FAR 52.225-1 (BAA)" in refs and "FAR 52.225-5 (TAA)" in refs and "DFARS 252.225-7012 (Berry)" in refs
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_seeded_demo_rollup_math(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()  # idempotent
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert [p["item_code"] for p in d["items"]] == SEED_CODES
    sm = d["summary"]
    assert sm["total_items"] == 6
    assert _codes(_one(d, "TAA-01")) == set() and _codes(_one(d, "TAA-02")) == set()
    assert _codes(_one(d, "TAA-03")) == {"taa_non_designated_country"}
    assert _codes(_one(d, "TAA-04")) == {"waiver_expiring_soon"}
    assert _codes(_one(d, "TAA-05")) == {"berry_amendment_breach", "bom_origin_cert_missing"}
    assert _codes(_one(d, "TAA-06")) == {"origin_cert_expiring_soon"}
    assert _one(d, "TAA-01")["compliance_status"] == "compliant"
    assert _one(d, "TAA-02")["compliance_status"] == "compliant"
    assert _one(d, "TAA-02")["country_of_origin"] == "TW"
    assert _one(d, "TAA-03")["compliance_status"] == "non_compliant"
    assert _one(d, "TAA-03")["country_of_origin"] == "CN"
    assert _one(d, "TAA-04")["compliance_status"] == "at_risk"
    assert _one(d, "TAA-04")["domestic_content_pct"] == 54.0 and _one(d, "TAA-04")["waiver_active"] == 1
    assert _one(d, "TAA-05")["compliance_status"] == "non_compliant"
    assert _one(d, "TAA-06")["compliance_status"] == "at_risk"
    assert _one(d, "TAA-06")["days_to_cert_expiry"] == 45
    assert _one(d, "TAA-03")["risk_score"] == 40
    assert _one(d, "TAA-04")["risk_score"] == 10
    assert _one(d, "TAA-05")["risk_score"] == 55
    assert _one(d, "TAA-06")["risk_score"] == 10
    assert sm["compliant_count"] == 2 and sm["at_risk_count"] == 2 and sm["non_compliant_count"] == 2
    assert sm["baa_count"] == 2 and sm["taa_count"] == 3 and sm["berry_count"] == 1
    assert sm["taa_breach_count"] == 1 and sm["baa_shortfall_count"] == 0 and sm["berry_breach_count"] == 1
    assert sm["cert_gap_count"] == 1 and sm["active_waiver_count"] == 1
    total = round(sum(SEED_VALUES.values()), 2)
    assert sm["total_contract_value_usd"] == total
    assert sm["at_risk_value_usd"] == round(total - SEED_VALUES["TAA-01"] - SEED_VALUES["TAA-02"], 2)
    assert sm["overall_readiness_pct"] == round((100 + 100 + 60 + 90 + 45 + 90) / 6, 1)
    assert sm["overall_status"] == "non_compliant"
    assert len(d["findings"]) == 5
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "seed_govcon_domestic_sourcing_items(s, org, A)" in src


def test_regime_and_status_filters(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    client = TestClient(fastapi_app)
    d = _get(client, regime="baa")
    assert [p["item_code"] for p in d["items"]] == ["TAA-01", "TAA-04"]
    assert d["filters"]["regime"] == "BAA" and d["summary"]["baa_count"] == 2
    d = _get(client, regime="BERRY")
    assert [p["item_code"] for p in d["items"]] == ["TAA-05"]
    d = _get(client, status="non_compliant")
    assert [p["item_code"] for p in d["items"]] == ["TAA-03", "TAA-05"]
    assert d["summary"]["total_items"] == 2 and d["summary"]["non_compliant_count"] == 2
    d = _get(client, regime="TAA", status="compliant")
    assert [p["item_code"] for p in d["items"]] == ["TAA-02"]
    d = _get(client, status="at-risk")
    assert [p["item_code"] for p in d["items"]] == ["TAA-04", "TAA-06"]
    d = _get(client, regime="bogus", status="bogus")
    assert d["summary"]["total_items"] == 6 and d["filters"] == {"regime": None, "status": None}


def test_taa_non_designated_country_breach(monkeypatch):
    with conn() as c:
        _reset(c)
        _item(c, "TAA-CN", regime="TAA", country_of_origin="CN", taa_designated_country=0, domestic_content_pct=3.0)
        _item(c, "TAA-RU", regime="TAA", country_of_origin="RU", taa_designated_country=0, domestic_content_pct=3.0)
        _item(c, "TAA-DE", regime="TAA", country_of_origin="DE", taa_designated_country=1, domestic_content_pct=3.0)
        _item(c, "BAA-CN", regime="BAA", country_of_origin="CN", taa_designated_country=0, domestic_content_pct=90.0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("TAA-CN", "TAA-RU"):
        p = _one(d, code)
        assert _codes(p) == {"taa_non_designated_country"}, code
        assert p["compliance_status"] == "non_compliant" and p["risk_score"] == 40
    assert _codes(_one(d, "TAA-DE")) == set()
    assert _codes(_one(d, "BAA-CN")) == set()
    assert d["summary"]["taa_breach_count"] == 2


def test_baa_domestic_content_threshold(monkeypatch):
    with conn() as c:
        _reset(c)
        _item(c, "BAA-54", regime="BAA", domestic_content_pct=54.0)
        _item(c, "BAA-649", regime="BAA", domestic_content_pct=64.9)
        _item(c, "BAA-65", regime="BAA", domestic_content_pct=65.0)
        _item(c, "TAA-10", regime="TAA", country_of_origin="JP", domestic_content_pct=10.0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("BAA-54", "BAA-649"):
        p = _one(d, code)
        assert _codes(p) == {"baa_domestic_content_below_threshold"}, code
        assert p["compliance_status"] == "non_compliant" and p["risk_score"] == 35
        assert p["baa_domestic_content_threshold_pct"] == 65.0
    assert _codes(_one(d, "BAA-65")) == set()
    assert _codes(_one(d, "TAA-10")) == set()
    assert d["summary"]["baa_shortfall_count"] == 2


def test_berry_amendment_breach(monkeypatch):
    with conn() as c:
        _reset(c)
        _item(c, "BERRY-BAD", regime="BERRY", berry_compliant=0)
        _item(c, "BERRY-OK", regime="BERRY", berry_compliant=1)
        _item(c, "BAA-BERRYFLAG", regime="BAA", berry_compliant=0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    bad = _one(d, "BERRY-BAD")
    assert _codes(bad) == {"berry_amendment_breach"}
    assert bad["compliance_status"] == "non_compliant" and bad["risk_score"] == 40
    assert _codes(_one(d, "BERRY-OK")) == set()
    assert _codes(_one(d, "BAA-BERRYFLAG")) == set()
    assert d["summary"]["berry_breach_count"] == 1 and d["summary"]["berry_count"] == 2


def test_active_vs_expired_waiver(monkeypatch):
    with conn() as c:
        _reset(c)
        _item(c, "W-ACTIVE", regime="BAA", domestic_content_pct=50.0, waiver_approved=1, waiver_expiry_date=_ahead(120))
        _item(c, "W-TODAY", regime="TAA", country_of_origin="CN", taa_designated_country=0,
              waiver_approved=1, waiver_expiry_date=_ahead(0))
        _item(c, "W-SOON60", regime="BERRY", berry_compliant=0, waiver_approved=1, waiver_expiry_date=_ahead(60))
        _item(c, "W-SOON61", regime="BAA", domestic_content_pct=50.0, waiver_approved=1, waiver_expiry_date=_ahead(61))
        _item(c, "W-EXPIRED", regime="BAA", domestic_content_pct=50.0, waiver_approved=1, waiver_expiry_date=_ago(1))
        _item(c, "W-EXPIRED-TAA", regime="TAA", country_of_origin="CN", taa_designated_country=0,
              waiver_approved=1, waiver_expiry_date=_ago(10))
        _item(c, "W-NOTAPPROVED", regime="BERRY", berry_compliant=0, waiver_approved=0, waiver_expiry_date=_ahead(90))
        _item(c, "W-NODATE", regime="BAA", domestic_content_pct=50.0, waiver_approved=1, waiver_expiry_date=None)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    act = _one(d, "W-ACTIVE")
    assert _codes(act) == set() and act["compliance_status"] == "compliant" and act["waiver_active"] == 1
    today = _one(d, "W-TODAY")
    assert _codes(today) == {"waiver_expiring_soon"} and today["waiver_active"] == 1
    assert today["compliance_status"] == "at_risk"
    soon = _one(d, "W-SOON60")
    assert _codes(soon) == {"waiver_expiring_soon"} and soon["days_to_waiver_expiry"] == 60
    assert _codes(_one(d, "W-SOON61")) == set()
    exp = _one(d, "W-EXPIRED")
    assert _codes(exp) == {"waiver_expired", "baa_domestic_content_below_threshold"}
    assert exp["waiver_active"] == 0 and exp["compliance_status"] == "non_compliant" and exp["risk_score"] == 55
    exp_taa = _one(d, "W-EXPIRED-TAA")
    assert _codes(exp_taa) == {"waiver_expired", "taa_non_designated_country"}
    assert _codes(_one(d, "W-NOTAPPROVED")) == {"berry_amendment_breach"}
    nodate = _one(d, "W-NODATE")
    assert _codes(nodate) == set() and nodate["waiver_active"] == 1
    sm = d["summary"]
    assert sm["active_waiver_count"] == 5
    assert sm["baa_shortfall_count"] == 1 and sm["taa_breach_count"] == 1 and sm["berry_breach_count"] == 1


def test_bom_origin_cert_missing_expired_and_expiring(monkeypatch):
    with conn() as c:
        _reset(c)
        _item(c, "CERT-MISS", bom_origin_cert_on_file=0, cert_expiry_date=None)
        _item(c, "CERT-MISS-OLD", bom_origin_cert_on_file=0, cert_expiry_date=_ago(30))
        _item(c, "CERT-EXP", cert_expiry_date=_ago(1))
        _item(c, "CERT-TODAY", cert_expiry_date=_ahead(0))
        _item(c, "CERT-45", cert_expiry_date=_ahead(45))
        _item(c, "CERT-60", cert_expiry_date=_ahead(60))
        _item(c, "CERT-61", cert_expiry_date=_ahead(61))
        _item(c, "CERT-NONE", cert_expiry_date=None)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("CERT-MISS", "CERT-MISS-OLD"):
        p = _one(d, code)
        assert _codes(p) == {"bom_origin_cert_missing"}, code
        assert p["compliance_status"] == "at_risk" and p["risk_score"] == 15
    exp = _one(d, "CERT-EXP")
    assert _codes(exp) == {"origin_cert_expired"} and exp["compliance_status"] == "at_risk"
    for code in ("CERT-TODAY", "CERT-45", "CERT-60"):
        p = _one(d, code)
        assert _codes(p) == {"origin_cert_expiring_soon"}, code
        assert p["compliance_status"] == "at_risk" and p["risk_score"] == 10
    assert _one(d, "CERT-45")["days_to_cert_expiry"] == 45
    assert _codes(_one(d, "CERT-61")) == set()
    assert _codes(_one(d, "CERT-NONE")) == set()
    assert d["summary"]["cert_gap_count"] == 3


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _item(c, "ORG1-01")
        _item(c, "ORG2-01", org_id=2, regime="TAA", country_of_origin="CN", taa_designated_country=0,
              contract_value_usd=5000.0)
        _item(c, "ORG2-02", org_id=2, regime="BERRY", berry_compliant=0, contract_value_usd=2500.0)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [p["item_code"] for p in d1["items"]] == ["ORG1-01"] and d1["org_id"] == 1
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(p["item_code"] for p in d2["items"]) == ["ORG2-01", "ORG2-02"]
    assert all(p["org_id"] == 2 for p in d2["items"])
    assert d2["summary"]["non_compliant_count"] == 2 and d2["summary"]["at_risk_value_usd"] == 7500.0
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["items"] == []
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["items"] == []


def test_api_spec_presence():
    assert KEY in apispec.PUBLIC
    assert apispec.PUBLIC[KEY]["scope"] == "compliance:read"
    assert KEY in apispec._EXTRA_TREES
    assert KEY in apispec.SINGLE_OBJECTS
    src = (ROOT / "app/p4/apispec.py").read_text()
    assert src.count("SINGLE_OBJECTS = ") == 1
    spec = (ROOT / "docs/api/openapi-v1.json").read_text()
    assert URL in spec
