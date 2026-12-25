"""Tests for v24.20 Enterprise GovCon Intellectual Property, Technical Data Rights (DFARS 252.227-7013 / 7014 / 7017), SBIR Data Rights & Restrictive Markings Auditor."""
import datetime as dt
import importlib.util
import os
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2420_iprights_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-dfars227-ip-rights-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_ip_data_rights_assets"
COLUMNS = (
    "id", "org_id", "asset_code", "contract_number", "ip_asset_name", "asset_type", "asserted_rights_tier",
    "pre_award_assertion_filed", "restrictive_legend_verified", "private_expense_proof_on_file",
    "sbir_protection_expiry_date", "open_gov_rights_challenge", "subcontractor_ip_flowdown_ok",
    "estimated_ip_value_usd", "ip_counsel_owner", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_assets", "compliant_count", "at_risk_count", "non_compliant_count", "tech_data_count",
    "noncomm_sw_count", "comm_sw_count", "sbir_count", "assertion_gap_count", "legend_gap_count",
    "expense_proof_gap_count", "active_challenge_count", "total_ip_value_usd", "at_risk_ip_value_usd",
    "overall_readiness_pct", "overall_status", "dfars_clauses",
)
SEED_CODES = ["IPR-01", "IPR-02", "IPR-03", "IPR-04", "IPR-05", "IPR-06"]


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
    kcontracts.ensure_govcon_ip_data_rights_assets_table()
    c.execute("DELETE FROM k_govcon_ip_data_rights_assets")


def _asset(c, code, **kw):
    row = dict(
        org_id=1, asset_code=code, contract_number="DEMO-CTR-" + code, ip_asset_name="Generic IP Asset " + code,
        asset_type="TECH_DATA", asserted_rights_tier="LIMITED", pre_award_assertion_filed=1,
        restrictive_legend_verified=1, private_expense_proof_on_file=1, sbir_protection_expiry_date=None,
        open_gov_rights_challenge=0, subcontractor_ip_flowdown_ok=1, estimated_ip_value_usd=100000.0,
        ip_counsel_owner="Generic IP Counsel", notes="", updated_at="2026-12-01 00:00:00",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(a for a in d["assets"] if a["asset_code"] == code)


def _codes(a):
    return {f["code"] for f in a["findings"]}


def _seed_demo_rows():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2420_iprights", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_ip_data_rights_assets(s, 1, {})


def test_table_schema_and_unique_index():
    with conn() as c:
        _reset(c)
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_ip_data_rights_assets)").fetchall())
        assert cols == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_ip_data_rights_assets)").fetchall()]
        assert "ux_k_govcon_ip_data_rights_assets_org_code" in idx
        _asset(c, "UNIQ-01")
        try:
            _asset(c, "UNIQ-01")
            dup = False
        except Exception:
            dup = True
        assert dup
        _asset(c, "UNIQ-01", org_id=2)


def test_empty_org_returns_zero_assets(monkeypatch):
    with conn() as c:
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]
    assert d["assets"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    assert sm["total_assets"] == 0 and sm["overall_readiness_pct"] == 100.0
    assert sm["overall_status"] == "compliant"
    assert sm["total_ip_value_usd"] == 0 and sm["at_risk_ip_value_usd"] == 0
    assert sm["tech_data_count"] == 0 and sm["noncomm_sw_count"] == 0
    assert sm["comm_sw_count"] == 0 and sm["sbir_count"] == 0
    assert sm["assertion_gap_count"] == 0 and sm["active_challenge_count"] == 0
    refs = " ".join(sm["dfars_clauses"])
    assert "DFARS 252.227-7013" in refs and "DFARS 252.227-7014" in refs and "DFARS 252.227-7017" in refs
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_seeded_demo_rollup_math(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()  # idempotent
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert [a["asset_code"] for a in d["assets"]] == SEED_CODES
    sm = d["summary"]
    assert sm["total_assets"] == 6
    a1, a2 = _one(d, "IPR-01"), _one(d, "IPR-02")
    assert _codes(a1) == set() and _codes(a2) == set()
    assert a1["asset_type"] == "COMM_SW" and a1["asserted_rights_tier"] == "COMMERCIAL"
    assert a2["asset_type"] == "TECH_DATA" and a2["asserted_rights_tier"] == "LIMITED"
    assert a1["compliance_status"] == "compliant" and a2["compliance_status"] == "compliant"
    assert a1["risk_score"] == 0 and a2["risk_score"] == 0
    a3 = _one(d, "IPR-03")
    assert _codes(a3) == {"pre_award_assertion_missing"}
    assert a3["asset_type"] == "NONCOMM_SW" and a3["compliance_status"] == "non_compliant" and a3["risk_score"] == 35
    a4 = _one(d, "IPR-04")
    assert _codes(a4) == {"restrictive_legend_missing", "private_expense_proof_missing"}
    assert a4["compliance_status"] == "non_compliant" and a4["risk_score"] == 55
    a5 = _one(d, "IPR-05")
    assert _codes(a5) == {"sbir_protection_expiring_soon"}
    assert a5["asset_type"] == "SBIR" and a5["days_until_sbir_protection_expiry"] == 75
    assert a5["compliance_status"] == "at_risk" and a5["risk_score"] == 15
    a6 = _one(d, "IPR-06")
    assert _codes(a6) == {"open_government_rights_challenge"}
    assert a6["asserted_rights_tier"] == "RESTRICTED"
    assert a6["compliance_status"] == "non_compliant" and a6["risk_score"] == 40
    assert sm["compliant_count"] == 2 and sm["at_risk_count"] == 1 and sm["non_compliant_count"] == 3
    assert sm["tech_data_count"] == 2 and sm["noncomm_sw_count"] == 2
    assert sm["comm_sw_count"] == 1 and sm["sbir_count"] == 1
    assert sm["assertion_gap_count"] == 1 and sm["legend_gap_count"] == 1
    assert sm["expense_proof_gap_count"] == 1 and sm["active_challenge_count"] == 1
    assert sm["total_ip_value_usd"] == 4865000.00
    assert sm["at_risk_ip_value_usd"] == 4135000.00
    assert sm["overall_readiness_pct"] == round((100 + 100 + 65 + 45 + 85 + 60) / 6, 1)
    assert sm["overall_status"] == "non_compliant"
    assert len(d["findings"]) == 5
    assert all("clause_ref" in f for f in d["findings"])
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "        seed_govcon_ip_data_rights_assets(s, org, A)\n" in src
    assert "        seed_govcon_contract_closeout_cases(s, org, A)\n" in src


def test_asset_type_and_status_filters(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    client = TestClient(fastapi_app)
    d = _get(client, asset_type="tech_data")
    assert [a["asset_code"] for a in d["assets"]] == ["IPR-02", "IPR-04"]
    assert d["filters"]["asset_type"] == "TECH_DATA" and d["summary"]["tech_data_count"] == 2
    d = _get(client, asset_type="NONCOMM-SW")
    assert [a["asset_code"] for a in d["assets"]] == ["IPR-03", "IPR-06"]
    d = _get(client, asset_type="COMM_SW")
    assert [a["asset_code"] for a in d["assets"]] == ["IPR-01"]
    d = _get(client, asset_type="SBIR")
    assert [a["asset_code"] for a in d["assets"]] == ["IPR-05"]
    assert d["summary"]["overall_status"] == "at_risk"
    d = _get(client, status="non_compliant")
    assert [a["asset_code"] for a in d["assets"]] == ["IPR-03", "IPR-04", "IPR-06"]
    assert d["summary"]["total_assets"] == 3 and d["summary"]["non_compliant_count"] == 3
    d = _get(client, status="at-risk")
    assert [a["asset_code"] for a in d["assets"]] == ["IPR-05"]
    d = _get(client, asset_type="TECH_DATA", status="compliant")
    assert [a["asset_code"] for a in d["assets"]] == ["IPR-02"]
    d = _get(client, asset_type="bogus", status="bogus")
    assert d["summary"]["total_assets"] == 6 and d["filters"] == {"asset_type": None, "status": None}


def test_missing_pre_award_assertion_and_unlimited_tier(monkeypatch):
    with conn() as c:
        _reset(c)
        _asset(c, "ASSERT-LTD", asserted_rights_tier="LIMITED", pre_award_assertion_filed=0)
        _asset(c, "ASSERT-GPR", asserted_rights_tier="GPR", pre_award_assertion_filed=0)
        _asset(c, "ASSERT-COMM", asset_type="COMM_SW", asserted_rights_tier="COMMERCIAL", pre_award_assertion_filed=0)
        _asset(c, "ASSERT-UNL", asserted_rights_tier="UNLIMITED", pre_award_assertion_filed=0,
               restrictive_legend_verified=0)
        _asset(c, "ASSERT-OK")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("ASSERT-LTD", "ASSERT-GPR", "ASSERT-COMM"):
        x = _one(d, code)
        assert _codes(x) == {"pre_award_assertion_missing"}, code
        assert x["compliance_status"] == "non_compliant" and x["risk_score"] == 35, code
        assert x["restricted_rights_tier"] is True
    unl = _one(d, "ASSERT-UNL")
    assert _codes(unl) == set() and unl["restricted_rights_tier"] is False
    assert unl["compliance_status"] == "compliant"
    assert _codes(_one(d, "ASSERT-OK")) == set()
    assert d["summary"]["assertion_gap_count"] == 3


def test_missing_legend_and_private_expense_proof(monkeypatch):
    with conn() as c:
        _reset(c)
        _asset(c, "LEGEND-RST", asset_type="NONCOMM_SW", asserted_rights_tier="RESTRICTED", restrictive_legend_verified=0)
        _asset(c, "LEGEND-UNL", asserted_rights_tier="UNLIMITED", restrictive_legend_verified=0)
        _asset(c, "EXP-LTD", asserted_rights_tier="LIMITED", private_expense_proof_on_file=0)
        _asset(c, "EXP-GPR", asserted_rights_tier="GPR", private_expense_proof_on_file=0)
        _asset(c, "EXP-SBIR", asset_type="SBIR", asserted_rights_tier="SBIR_RIGHTS", private_expense_proof_on_file=0,
               sbir_protection_expiry_date=_ahead(900))
        _asset(c, "EXP-COMM", asset_type="COMM_SW", asserted_rights_tier="COMMERCIAL", private_expense_proof_on_file=0)
        _asset(c, "LEGEND-EXP", restrictive_legend_verified=0, private_expense_proof_on_file=0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    lg = _one(d, "LEGEND-RST")
    assert _codes(lg) == {"restrictive_legend_missing"}
    assert lg["compliance_status"] == "non_compliant" and lg["risk_score"] == 30
    assert _codes(_one(d, "LEGEND-UNL")) == set()
    for code in ("EXP-LTD", "EXP-GPR"):
        x = _one(d, code)
        assert _codes(x) == {"private_expense_proof_missing"}, code
        assert x["compliance_status"] == "non_compliant" and x["risk_score"] == 25, code
    assert _codes(_one(d, "EXP-SBIR")) == set()
    assert _codes(_one(d, "EXP-COMM")) == set()
    both = _one(d, "LEGEND-EXP")
    assert _codes(both) == {"restrictive_legend_missing", "private_expense_proof_missing"}
    assert both["risk_score"] == 55 and both["compliance_status"] == "non_compliant"
    sm = d["summary"]
    assert sm["legend_gap_count"] == 2 and sm["expense_proof_gap_count"] == 3


def test_sbir_expired_vs_expiring_soon(monkeypatch):
    with conn() as c:
        _reset(c)
        _asset(c, "SBIR-EXPIRED", asset_type="SBIR", asserted_rights_tier="SBIR_RIGHTS",
               sbir_protection_expiry_date=_ahead(-1))
        _asset(c, "SBIR-TODAY", asset_type="SBIR", asserted_rights_tier="SBIR_RIGHTS",
               sbir_protection_expiry_date=_ahead(0))
        _asset(c, "SBIR-180", asset_type="SBIR", asserted_rights_tier="SBIR_RIGHTS",
               sbir_protection_expiry_date=_ahead(180))
        _asset(c, "SBIR-181", asset_type="SBIR", asserted_rights_tier="SBIR_RIGHTS",
               sbir_protection_expiry_date=_ahead(181))
        _asset(c, "SBIR-NODATE", asset_type="SBIR", asserted_rights_tier="SBIR_RIGHTS", sbir_protection_expiry_date=None)
        _asset(c, "TD-OLD-DATE", asset_type="TECH_DATA", sbir_protection_expiry_date=_ahead(-400))
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    ex = _one(d, "SBIR-EXPIRED")
    assert _codes(ex) == {"sbir_protection_expired"}
    assert ex["days_until_sbir_protection_expiry"] == -1
    assert ex["compliance_status"] == "non_compliant" and ex["risk_score"] == 35
    for code, days in (("SBIR-TODAY", 0), ("SBIR-180", 180)):
        x = _one(d, code)
        assert _codes(x) == {"sbir_protection_expiring_soon"}, code
        assert x["days_until_sbir_protection_expiry"] == days
        assert x["compliance_status"] == "at_risk" and x["risk_score"] == 15, code
    assert _codes(_one(d, "SBIR-181")) == set()
    nd = _one(d, "SBIR-NODATE")
    assert _codes(nd) == set() and nd["days_until_sbir_protection_expiry"] is None
    assert _codes(_one(d, "TD-OLD-DATE")) == set()


def test_challenge_and_subcontractor_flowdown(monkeypatch):
    with conn() as c:
        _reset(c)
        _asset(c, "CHAL-OPEN", open_gov_rights_challenge=1)
        _asset(c, "FLOW-GAP", subcontractor_ip_flowdown_ok=0)
        _asset(c, "CHAL-FLOW", open_gov_rights_challenge=1, subcontractor_ip_flowdown_ok=0)
        _asset(c, "CLEAN")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    ch = _one(d, "CHAL-OPEN")
    assert _codes(ch) == {"open_government_rights_challenge"}
    assert ch["compliance_status"] == "non_compliant" and ch["risk_score"] == 40
    fl = _one(d, "FLOW-GAP")
    assert _codes(fl) == {"subcontractor_ip_flowdown_missing"}
    assert fl["compliance_status"] == "at_risk" and fl["risk_score"] == 20
    cf = _one(d, "CHAL-FLOW")
    assert _codes(cf) == {"open_government_rights_challenge", "subcontractor_ip_flowdown_missing"}
    assert cf["compliance_status"] == "non_compliant" and cf["risk_score"] == 60
    assert _codes(_one(d, "CLEAN")) == set()
    sm = d["summary"]
    assert sm["active_challenge_count"] == 2
    assert sm["compliant_count"] == 1 and sm["at_risk_count"] == 1 and sm["non_compliant_count"] == 2
    assert sm["overall_status"] == "non_compliant"
    assert sm["total_ip_value_usd"] == 400000.0 and sm["at_risk_ip_value_usd"] == 300000.0


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _asset(c, "ORG1-01")
        _asset(c, "ORG2-01", org_id=2, estimated_ip_value_usd=5000.0)
        _asset(c, "ORG2-02", org_id=2, open_gov_rights_challenge=1, estimated_ip_value_usd=2500.0)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [a["asset_code"] for a in d1["assets"]] == ["ORG1-01"] and d1["org_id"] == 1
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(a["asset_code"] for a in d2["assets"]) == ["ORG2-01", "ORG2-02"]
    assert all(a["org_id"] == 2 for a in d2["assets"])
    assert d2["summary"]["total_ip_value_usd"] == 7500.0
    assert d2["summary"]["active_challenge_count"] == 1
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["assets"] == []
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["assets"] == []


def test_api_spec_presence():
    assert KEY in apispec.PUBLIC
    assert apispec.PUBLIC[KEY]["scope"] == "compliance:read"
    assert KEY in apispec._EXTRA_TREES
    assert KEY in apispec.SINGLE_OBJECTS
    src = (ROOT / "app/p4/apispec.py").read_text()
    assert src.count("SINGLE_OBJECTS = ") == 1
    spec = (ROOT / "docs/api/openapi-v1.json").read_text()
    assert URL in spec
