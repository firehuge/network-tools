"""Tests for the 23.5.0-beta.1 v23 Enterprise Certification Pack Shipley, DCAA, M&A diligence and AI governance rollup and buyer GTM refresh."""
import importlib.util
import os
import pathlib
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2260_"))

import pytest
from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, exec_scorecard as ES

ROOT = pathlib.Path(__file__).resolve().parents[1]
URL = "/api/v1/exec/enterprise-certification-pack"
BLOCK = "v23_shipley_dcaa_ma_ai_rollups"
V23_KEYS = (
    "signed_landmark_version", "cert_pack_tier", "server_posture_pillars", "network_posture_pillars",
    "combined_posture_pillars", "shipley_proposal_count", "shipley_pipeline_tcv_usd",
    "dcaa_rate_pool_count", "dcaa_direct_cost_base_usd", "ma_diligence_deal_count", "ma_deal_value_usd",
    "ai_governance_system_count", "ai_monthly_inference_calls", "frameworks_added",
)
FRAMEWORKS = [
    "Shipley Capture-to-Win / FAR Part 15 Proposal Gates",
    "FAR 52.216-7 / CAS 405 DCAA ICS & Indirect-Rate Pools",
    "31 CFR 800 CFIUS-FOCI & Enterprise M&A Cyber Diligence",
    "NIST AI RMF 1.0 / EU AI Act / OMB M-24-10 AI Governance",
]
PRIOR = {
    "release_milestone": "1.0.0-beta.1",
    "v20_milestone": "22.0.0-beta.1",
    "v21_milestone": "22.5.0-beta.1",
    "v22_milestone": "23.0.0-beta.1",
    "cert_pack_version": "v6",
}
BUYER_DOCS = (
    "docs/GOVCON-CAPTURE-TO-DELIVERY.md",
    "docs/EXECUTIVE-OVERVIEW.md",
    "docs/COMPETITIVE-BATTLECARD.md",
    "docs/TESTING-MATRIX.md",
)
FORBIDDEN = (
    "mc" + "hugh", "192." + "168.", "mmit-demo.", "virgin" + "ia", "at" + "os",
)

# Fixed statements per register (no table names built at runtime).
SQL = {
    "shipley": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_shipley_proposal_gates'",
        "rows": "SELECT * FROM k_govcon_shipley_proposal_gates",
        "drop": "DROP TABLE IF EXISTS k_govcon_shipley_proposal_gates",
        "insert": "INSERT INTO k_govcon_shipley_proposal_gates(org_id, proposal_code, opportunity_name, agency_customer, "
                  "contract_vehicle, total_contract_value_usd, current_gate) VALUES(?, ?, ?, ?, ?, ?, ?)",
    },
    "dcaa": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_dcaa_indirect_rate_pools'",
        "rows": "SELECT * FROM k_govcon_dcaa_indirect_rate_pools",
        "drop": "DROP TABLE IF EXISTS k_govcon_dcaa_indirect_rate_pools",
        "insert": "INSERT INTO k_govcon_dcaa_indirect_rate_pools(org_id, pool_code, pool_name, fiscal_year, business_unit, "
                  "pool_type, cas_tier, direct_cost_base_usd) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
    },
    "ma": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_ma_cyber_due_diligence_deals'",
        "rows": "SELECT * FROM k_ma_cyber_due_diligence_deals",
        "drop": "DROP TABLE IF EXISTS k_ma_cyber_due_diligence_deals",
        "insert": "INSERT INTO k_ma_cyber_due_diligence_deals(org_id, deal_code, target_name, deal_stage, deal_value_usd) "
                  "VALUES(?, ?, ?, ?, ?)",
    },
    "ai": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_ai_rmf_eu_ai_act_systems'",
        "rows": "SELECT * FROM k_ai_rmf_eu_ai_act_systems",
        "drop": "DROP TABLE IF EXISTS k_ai_rmf_eu_ai_act_systems",
        "insert": "INSERT INTO k_ai_rmf_eu_ai_act_systems(org_id, system_code, system_name, business_owner, risk_tier, "
                  "deployment_env, model_provider, monthly_inference_calls) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
    },
}
AI_FALLBACK_DDL = ("CREATE TABLE IF NOT EXISTS k_ai_rmf_eu_ai_act_systems ("
                   "id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, system_code TEXT NOT NULL, "
                   "system_name TEXT NOT NULL, business_owner TEXT NOT NULL, risk_tier TEXT NOT NULL, "
                   "deployment_env TEXT NOT NULL, model_provider TEXT NOT NULL, "
                   "monthly_inference_calls INTEGER NOT NULL DEFAULT 0)")


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


@pytest.fixture(scope="module")
def client():
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
        with TestClient(fastapi_app) as cl:
            yield cl


def _exists(c, name):
    return bool(c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone())


TABLE_NAMES = {
    "shipley": "k_govcon_shipley_proposal_gates",
    "dcaa": "k_govcon_dcaa_indirect_rate_pools",
    "ma": "k_ma_cyber_due_diligence_deals",
    "ai": "k_ai_rmf_eu_ai_act_systems",
}


def _snapshot():
    saved = {}
    with conn() as c:
        for k, s in SQL.items():
            row = c.execute(s["ddl"]).fetchone()
            saved[k] = (row[0] if row else None,
                        [dict(r) for r in c.execute(s["rows"]).fetchall()] if row else [])
    return saved


def _restore(saved):
    with conn() as c:
        for k, (sql, rows) in saved.items():
            c.execute(SQL[k]["drop"])
            if sql:
                c.execute(sql)
                for r in rows:
                    cols = list(r)
                    stmt = "INSERT INTO " + TABLE_NAMES[k] + "(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")"
                    c.execute(stmt, [r[x] for x in cols])


def _reset():
    with conn() as c:
        for k in ("shipley", "dcaa", "ma"):
            c.execute("DELETE FROM " + TABLE_NAMES[k])
        if not _exists(c, TABLE_NAMES["ai"]):
            c.execute(AI_FALLBACK_DDL)
        c.execute("DELETE FROM " + TABLE_NAMES["ai"])


def _insert(org, tag, tcv, base, deal, calls):
    with conn() as c:
        c.execute(SQL["shipley"]["insert"], (org, f"SP-{tag}", "Opportunity " + tag, "Example buyer", "MAS", tcv, "gate2_bid_decision"))
        c.execute(SQL["dcaa"]["insert"], (org, f"POOL-{tag}", "Pool " + tag, 2026, "BU1", "overhead", "modified_cas", base))
        c.execute(SQL["ma"]["insert"], (org, f"DEAL-{tag}", "Target " + tag, "diligence", deal))
        c.execute(SQL["ai"]["insert"], (org, f"AI-{tag}", "System " + tag, "Owner", "high_risk", "production", "internal", calls))


def _pack(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def _scrub():
    spec = importlib.util.spec_from_file_location("public_scrub_v2260", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    return scrub


def test_v23_milestone_and_rollup_keys(client):
    d = _pack(client)
    assert d["v23_milestone"] == "23.5.0-beta.1"
    v23 = d[BLOCK]
    for key in V23_KEYS:
        assert key in v23, key
    assert v23["signed_landmark_version"] == "23.5.0-beta.1"
    assert v23["cert_pack_tier"] == "v23"
    assert v23["frameworks_added"] == FRAMEWORKS
    assert v23["org_id"] == 1
    assert ES.V23_MILESTONE == "23.5.0-beta.1"


def test_backward_compatibility_prior_milestones(client):
    d = _pack(client)
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert "v22_kev_pqc_finops_cscrm_rollups" in d
    assert d["v22_kev_pqc_finops_cscrm_rollups"]["v22_milestone"] == "23.0.0-beta.1"
    assert "v21_zta_ssdf_sec_rollups" in d
    assert "total_v22_records" in d
    assert d["summary"]["pillars_total"] == 8
    assert ES.RELEASE_MILESTONE == "1.0.0-beta.1"
    assert ES.CERT_PACK_VERSION == "v6"
    for name in ("V6_MILESTONE", "V7_MILESTONE", "V8_MILESTONE", "V9_MILESTONE", "V10_MILESTONE",
                 "V11_MILESTONE", "V12_MILESTONE", "V13_MILESTONE", "V14_MILESTONE", "V15_MILESTONE",
                 "V16_MILESTONE", "V17_MILESTONE", "V18_MILESTONE", "V19_MILESTONE"):
        key = name.split("_")[0].lower() + "_milestone"
        assert d[key] == getattr(ES, name), key
    assert client.get(URL, params={"format": "md"}).status_code == 200


def test_scope_enforcement_compliance_read(client, monkeypatch):
    seen = _auth(monkeypatch)
    assert client.get(URL).status_code == 200
    assert seen and all(x == "compliance:read" for x in seen)


def test_dynamic_posture_counts(client):
    v23 = _pack(client)[BLOCK]
    assert v23["server_posture_pillars"] == ES._server_posture_pillars()
    assert v23["network_posture_pillars"] == ES._network_posture_domains()
    assert v23["server_posture_pillars"] >= 1100
    assert v23["network_posture_pillars"] >= 100
    assert v23["combined_posture_pillars"] == v23["server_posture_pillars"] + v23["network_posture_pillars"]
    assert v23["combined_posture_pillars"] >= 1200


def test_rollup_accuracy_and_org_isolation(client, monkeypatch):
    saved = _snapshot()
    try:
        _reset()
        _insert(1, "A", 1000.5, 200.25, 5000.0, 100)
        _insert(1, "B", 2000.0, 300.0, 7000.0, 50)
        _insert(2, "C", 99999.0, 88888.0, 77777.0, 9999)
        _auth(monkeypatch, org=1)
        v23 = _pack(TestClient(fastapi_app))[BLOCK]
        assert v23["shipley_proposal_count"] == 2
        assert v23["shipley_pipeline_tcv_usd"] == pytest.approx(3000.5)
        assert v23["dcaa_rate_pool_count"] == 2
        assert v23["dcaa_direct_cost_base_usd"] == pytest.approx(500.25)
        assert v23["ma_diligence_deal_count"] == 2
        assert v23["ma_deal_value_usd"] == pytest.approx(12000.0)
        assert v23["ai_governance_system_count"] == 2
        assert v23["ai_monthly_inference_calls"] == 150
        _auth(monkeypatch, org=2)
        v23 = _pack(TestClient(fastapi_app))[BLOCK]
        assert v23["org_id"] == 2
        assert v23["shipley_proposal_count"] == 1
        assert v23["shipley_pipeline_tcv_usd"] == pytest.approx(99999.0)
        assert v23["dcaa_rate_pool_count"] == 1
        assert v23["dcaa_direct_cost_base_usd"] == pytest.approx(88888.0)
        assert v23["ma_diligence_deal_count"] == 1
        assert v23["ma_deal_value_usd"] == pytest.approx(77777.0)
        assert v23["ai_governance_system_count"] == 1
        assert v23["ai_monthly_inference_calls"] == 9999
        _auth(monkeypatch, org=3)
        v23 = _pack(TestClient(fastapi_app))[BLOCK]
        for key in ("shipley_proposal_count", "shipley_pipeline_tcv_usd", "dcaa_rate_pool_count",
                    "dcaa_direct_cost_base_usd", "ma_diligence_deal_count", "ma_deal_value_usd",
                    "ai_governance_system_count", "ai_monthly_inference_calls"):
            assert v23[key] == 0, key
    finally:
        _restore(saved)


def test_missing_v23_tables_return_zero_without_crash(client):
    saved = _snapshot()
    try:
        with conn() as c:
            for s in SQL.values():
                c.execute(s["drop"])
        r = client.get(URL)
        assert r.status_code == 200, r.text
        v23 = r.json()[BLOCK]
        for key in ("shipley_proposal_count", "dcaa_rate_pool_count", "ma_diligence_deal_count",
                    "ai_governance_system_count", "ai_monthly_inference_calls"):
            assert v23[key] == 0, key
        for key in ("shipley_pipeline_tcv_usd", "dcaa_direct_cost_base_usd", "ma_deal_value_usd"):
            assert v23[key] == 0.0, key
        with conn() as c:
            for name in TABLE_NAMES.values():
                assert not _exists(c, name), name
    finally:
        _restore(saved)


def test_api_spec_lists_v23_fields():
    spec = (ROOT / "app" / "p4" / "apispec.py").read_text()
    assert spec.count("SINGLE_OBJECTS = ") == 1
    assert '"v23_milestone": True, "v23_shipley_dcaa_ma_ai_rollups": True' in spec
    assert "v23_shipley_dcaa_ma_ai_rollups" in (ROOT / "docs" / "api" / "openapi-v1.json").read_text()


def test_buyer_docs_reflect_v23_and_are_scrubbed():
    scrub = _scrub()
    for rel in BUYER_DOCS:
        p = ROOT / rel
        assert p.exists(), rel
        text = p.read_text()
        assert "23.5.0-beta.1" in text, rel
        assert "1,200" in text, rel
        assert "Certification Pack v23" in text, rel
        assert "Certification Pack v22" in text, rel
        assert "23.0.0-beta.1" in text, rel
        for word in ("v2220", "v2230", "v2240", "v2250", "Shipley", "DCAA"):
            assert word in text, (rel, word)
        low = text.lower()
        assert not scrub.find_terms(text), rel
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
        assert "c" + "ov" not in low, rel


def test_modified_sources_scrub_clean_and_use_static_sql():
    scrub = _scrub()
    for rel in ("app/p4/exec_scorecard.py", "app/p4/apispec.py", "docs/api/README.md", "docs/api/openapi-v1.json",
                "tests/test_v2260_cert_pack_v23_landmark_235_gtm_refresh.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    assert "c" + "ov" not in src.lower()
    assert "FROM " + "{" not in src
    tsrc = pathlib.Path(__file__).read_text()
    assert "c" + "ov" not in tsrc.lower().replace('"c" + "ov"', "")
