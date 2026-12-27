"""v2570 Certification Pack v29 (27.5.0-beta.1) GovCon business systems and supply-chain rollups."""
import importlib.util
import pathlib

import pytest
from fastapi.testclient import TestClient

from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, exec_scorecard as ES

ROOT = pathlib.Path(__file__).resolve().parents[1]
URL = "/api/v1/exec/enterprise-certification-pack"
BLOCK = "v29_los_cpsr_estimating_gsa_sec889_rollups"
PRIOR = {
    "release_milestone": "1.0.0-beta.1",
    "v22_milestone": "23.0.0-beta.1",
    "v23_milestone": "23.5.0-beta.1",
    "v24_milestone": "24.0.0-beta.1",
    "v25_milestone": "24.5.0-beta.1",
    "v26_milestone": "25.5.0-beta.1",
    "v27_milestone": "26.5.0-beta.1",
    "v28_milestone": "27.0.0-beta.1",
    "cert_pack_version": "v6",
}
GROUPS = {
    "far1914_subcontract_limits": ("total_contracts", "compliant_count", "at_risk_count", "non_compliant_count",
                                   "at_risk_contract_value_usd", "readiness_pct"),
    "dfars244_cpsr_purchasing": ("total_files", "compliant_count", "at_risk_count", "non_compliant_count",
                                 "open_car_total", "dfars242_withhold_exposure_usd", "cpsr_approval_readiness_pct"),
    "dfars215_estimating_system": ("total_boes", "compliant_count", "at_risk_count", "non_compliant_count",
                                   "open_deficiency_total", "dfars242_withhold_exposure_usd",
                                   "estimating_system_readiness_pct"),
    "gsa_mas_prc_iff": ("total_schedules", "compliant_count", "at_risk_count", "non_compliant_count",
                        "prc_breach_count", "total_iff_shortfall_usd", "mas_compliance_readiness_pct"),
    "sec889_fascsa_supply_chain": ("total_attestations", "compliant_count", "at_risk_count", "non_compliant_count",
                                   "sec889_part_a_breach_count", "fascsa_hit_count", "at_risk_contract_value_usd",
                                   "supply_chain_readiness_pct"),
}
TOTAL_KEYS = {
    "far1914_subcontract_limits": "total_contracts",
    "dfars244_cpsr_purchasing": "total_files",
    "dfars215_estimating_system": "total_boes",
    "gsa_mas_prc_iff": "total_schedules",
    "sec889_fascsa_supply_chain": "total_attestations",
}
READINESS_KEYS = ("readiness_pct", "cpsr_approval_readiness_pct", "estimating_system_readiness_pct",
                  "mas_compliance_readiness_pct", "supply_chain_readiness_pct")
ENDPOINTS = {
    "far1914_subcontract_limits": "/api/v1/contracts/govcon-far1914-subcontract-limits-audit",
    "dfars244_cpsr_purchasing": "/api/v1/contracts/govcon-dfars244-cpsr-purchasing-audit",
    "dfars215_estimating_system": "/api/v1/contracts/govcon-dfars215-estimating-system-audit",
    "gsa_mas_prc_iff": "/api/v1/contracts/govcon-gsa-mas-prc-iff-audit",
    "sec889_fascsa_supply_chain": "/api/v1/contracts/govcon-sec889-fascsa-supply-chain-audit",
}
SEEDERS = (
    "seed_govcon_far1914_subcontract_limits",
    "seed_govcon_dfars244_cpsr_files",
    "seed_govcon_dfars215_estimating_boes",
    "seed_govcon_gsa_mas_prc_iff_records",
    "seed_govcon_sec889_fascsa_attestations",
)
TABLE_NAMES = {
    "los": "k_govcon_far1914_subcontract_limits",
    "cpsr": "k_govcon_dfars244_cpsr_files",
    "est": "k_govcon_dfars215_estimating_boes",
    "mas": "k_govcon_gsa_mas_prc_iff_records",
    "sec": "k_govcon_sec889_fascsa_attestations",
}
# Fixed statements per register (no table names built at runtime).
SQL = {
    "los": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_far1914_subcontract_limits'",
        "rows": "SELECT * FROM k_govcon_far1914_subcontract_limits",
        "drop": "DROP TABLE IF EXISTS k_govcon_far1914_subcontract_limits",
        "clear": "DELETE FROM k_govcon_far1914_subcontract_limits",
    },
    "cpsr": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_dfars244_cpsr_files'",
        "rows": "SELECT * FROM k_govcon_dfars244_cpsr_files",
        "drop": "DROP TABLE IF EXISTS k_govcon_dfars244_cpsr_files",
        "clear": "DELETE FROM k_govcon_dfars244_cpsr_files",
    },
    "est": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_dfars215_estimating_boes'",
        "rows": "SELECT * FROM k_govcon_dfars215_estimating_boes",
        "drop": "DROP TABLE IF EXISTS k_govcon_dfars215_estimating_boes",
        "clear": "DELETE FROM k_govcon_dfars215_estimating_boes",
    },
    "mas": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_gsa_mas_prc_iff_records'",
        "rows": "SELECT * FROM k_govcon_gsa_mas_prc_iff_records",
        "drop": "DROP TABLE IF EXISTS k_govcon_gsa_mas_prc_iff_records",
        "clear": "DELETE FROM k_govcon_gsa_mas_prc_iff_records",
    },
    "sec": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_sec889_fascsa_attestations'",
        "rows": "SELECT * FROM k_govcon_sec889_fascsa_attestations",
        "drop": "DROP TABLE IF EXISTS k_govcon_sec889_fascsa_attestations",
        "clear": "DELETE FROM k_govcon_sec889_fascsa_attestations",
    },
}
BUYER_DOCS = (
    "docs/GOVCON-CAPTURE-TO-DELIVERY.md",
    "docs/EXECUTIVE-OVERVIEW.md",
    "docs/COMPETITIVE-BATTLECARD.md",
    "docs/TESTING-MATRIX.md",
)
FORBIDDEN = (
    "mc" + "hugh", "192." + "168.", "mmit-" + "demo.", "virgin" + "ia", "at" + "os",
)


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


class _NoCtxClient:
    """Plain client without a lifespan context, so start-up hooks never re-provision dropped registers."""

    def get(self, *a, **kw):
        return TestClient(fastapi_app).get(*a, **kw)


@pytest.fixture(scope="module")
def client():
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
        with TestClient(fastapi_app) as cl:
            yield cl


def _exists(c, name):
    return bool(c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone())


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
                    cols = [x for x in r if x != "id"]
                    stmt = ("INSERT INTO " + TABLE_NAMES[k] + "(" + ", ".join(cols) + ") VALUES("
                            + ", ".join("?" for _ in cols) + ")")
                    c.execute(stmt, [r[x] for x in cols])


def _seed_demo(org):
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2570", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        for name in SEEDERS:
            getattr(mod, name)(s, org, {})


def _clear_all():
    with conn() as c:
        for k, name in TABLE_NAMES.items():
            if _exists(c, name):
                c.execute(SQL[k]["clear"])


def _copy_org1_to(org, limit_one=False):
    """Copy seeded org 1 rows into another organization (one row per register when limit_one)."""
    with conn() as c:
        for k in TABLE_NAMES:
            rows = [dict(r) for r in c.execute(SQL[k]["rows"]).fetchall() if dict(r).get("org_id") == 1]
            if limit_one:
                rows = rows[:1]
            for r in rows:
                cols = [x for x in r if x != "id"]
                vals = [org if x == "org_id" else r[x] for x in cols]
                stmt = ("INSERT INTO " + TABLE_NAMES[k] + "(" + ", ".join(cols) + ") VALUES("
                        + ", ".join("?" for _ in cols) + ")")
                c.execute(stmt, vals)


def _pack(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def _scrub():
    spec = importlib.util.spec_from_file_location("public_scrub_v2570", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    return scrub


def _assert_empty_block(v29):
    for group, keys in GROUPS.items():
        assert group in v29, group
        for key in keys:
            if key in READINESS_KEYS:
                assert v29[group][key] == 100.0, (group, key)
            elif key.endswith("_usd"):
                assert v29[group][key] == 0.0, (group, key)
            else:
                assert v29[group][key] == 0, (group, key)
    s = v29["v29_rollup_summary"]
    assert s["total_records"] == 0 and s["compliant_records"] == 0
    assert s["at_risk_records"] == 0 and s["non_compliant_records"] == 0
    assert s["combined_dfars242_withhold_exposure_usd"] == 0.0
    assert s["combined_iff_shortfall_usd"] == 0.0
    assert s["overall_v29_readiness_pct"] == 100.0


@pytest.fixture
def seeded(client):
    saved = _snapshot()
    _clear_all()
    _seed_demo(1)
    try:
        yield
    finally:
        _restore(saved)


def test_v29_milestone_and_rollup_shape(client):
    d = _pack(client)
    assert d["v29_milestone"] == "27.5.0-beta.1"
    assert ES.V29_MILESTONE == "27.5.0-beta.1"
    v29 = d[BLOCK]
    assert v29["signed_landmark_version"] == "27.5.0-beta.1"
    assert v29["cert_pack_tier"] == "v29"
    for group, keys in GROUPS.items():
        assert isinstance(v29[group], dict), group
        for key in keys:
            assert key in v29[group], (group, key)
        assert v29[group]["audit_endpoint"] == ENDPOINTS[group]
    for key in ("total_records", "compliant_records", "at_risk_records", "non_compliant_records",
                "combined_dfars242_withhold_exposure_usd", "combined_iff_shortfall_usd", "overall_v29_readiness_pct"):
        assert key in v29["v29_rollup_summary"], key
    assert len(v29["frameworks_added"]) == 5
    assert v29["org_id"] == 1


def test_backward_compatibility_prior_milestones(client):
    d = _pack(client)
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert "v28_sam_far31_wawf_protest_lof_rollups" in d
    assert d["v28_sam_far31_wawf_protest_lof_rollups"]["signed_landmark_version"] == "27.0.0-beta.1"
    assert "v27_ip_ethics_ctip_rollups" in d
    assert d["summary"]["pillars_total"] == 8
    assert ES.RELEASE_MILESTONE == "1.0.0-beta.1"
    assert ES.CERT_PACK_VERSION == "v6"
    for name in ("V6_MILESTONE", "V7_MILESTONE", "V8_MILESTONE", "V9_MILESTONE", "V10_MILESTONE",
                 "V11_MILESTONE", "V12_MILESTONE", "V13_MILESTONE", "V14_MILESTONE", "V15_MILESTONE",
                 "V16_MILESTONE", "V17_MILESTONE", "V18_MILESTONE", "V19_MILESTONE", "V20_MILESTONE",
                 "V21_MILESTONE"):
        key = name.split("_")[0].lower() + "_milestone"
        assert d[key] == getattr(ES, name), key
    assert client.get(URL, params={"format": "md"}).status_code == 200


def test_scope_enforcement_compliance_read(client, monkeypatch):
    seen = _auth(monkeypatch, org=1)
    assert _NoCtxClient().get(URL).status_code == 200
    assert "compliance:read" in seen


def test_seeded_far1914_and_cpsr_rollups(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    v29 = _pack(_NoCtxClient())[BLOCK]
    los = v29["far1914_subcontract_limits"]
    assert los["total_contracts"] == 6
    assert (los["compliant_count"], los["at_risk_count"], los["non_compliant_count"]) == (2, 1, 3)
    assert los["at_risk_contract_value_usd"] == pytest.approx(7700000.0)
    assert los["readiness_pct"] == pytest.approx(71.7)
    cpsr = v29["dfars244_cpsr_purchasing"]
    assert cpsr["total_files"] == 6
    assert (cpsr["compliant_count"], cpsr["at_risk_count"], cpsr["non_compliant_count"]) == (2, 1, 3)
    assert cpsr["open_car_total"] == 3
    assert cpsr["dfars242_withhold_exposure_usd"] == pytest.approx(293500.0)
    assert cpsr["cpsr_approval_readiness_pct"] == pytest.approx(33.3)


def test_seeded_estimating_gsa_and_sec889_rollups(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    v29 = _pack(_NoCtxClient())[BLOCK]
    est = v29["dfars215_estimating_system"]
    assert est["total_boes"] == 6
    assert (est["compliant_count"], est["at_risk_count"], est["non_compliant_count"]) == (2, 1, 3)
    assert est["open_deficiency_total"] == 3
    assert est["dfars242_withhold_exposure_usd"] == pytest.approx(600000.0)
    assert est["estimating_system_readiness_pct"] == pytest.approx(33.3)
    mas = v29["gsa_mas_prc_iff"]
    assert mas["total_schedules"] == 6
    assert (mas["compliant_count"], mas["at_risk_count"], mas["non_compliant_count"]) == (2, 1, 3)
    assert mas["prc_breach_count"] == 1
    assert mas["total_iff_shortfall_usd"] == pytest.approx(4500.0)
    assert mas["mas_compliance_readiness_pct"] == pytest.approx(33.3)
    sec = v29["sec889_fascsa_supply_chain"]
    assert sec["total_attestations"] == 6
    assert (sec["compliant_count"], sec["at_risk_count"], sec["non_compliant_count"]) == (2, 1, 3)
    assert sec["sec889_part_a_breach_count"] == 1
    assert sec["fascsa_hit_count"] == 1
    assert sec["at_risk_contract_value_usd"] == pytest.approx(9000000.0)
    assert sec["supply_chain_readiness_pct"] == pytest.approx(33.3)


def test_seeded_combined_v29_rollup_summary(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    s = _pack(_NoCtxClient())[BLOCK]["v29_rollup_summary"]
    assert s["total_records"] == 30
    assert s["compliant_records"] == 10
    assert s["at_risk_records"] == 5
    assert s["non_compliant_records"] == 15
    assert s["combined_dfars242_withhold_exposure_usd"] == pytest.approx(893500.0)
    assert s["combined_iff_shortfall_usd"] == pytest.approx(4500.0)
    assert s["overall_v29_readiness_pct"] == pytest.approx(33.3)


def test_rollups_match_underlying_auditor_endpoints(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    cl = _NoCtxClient()
    v29 = _pack(cl)[BLOCK]
    for group, ep in ENDPOINTS.items():
        r = cl.get(ep)
        assert r.status_code == 200, ep
        summ = r.json()["summary"]
        assert v29[group][TOTAL_KEYS[group]] == summ[TOTAL_KEYS[group]], group
        assert v29[group]["compliant_count"] == summ["compliant_count"], group
        assert v29[group]["non_compliant_count"] == summ["non_compliant_count"], group


def test_multi_org_isolation(seeded, monkeypatch):
    _copy_org1_to(2, limit_one=True)
    _auth(monkeypatch, org=2)
    v29 = _pack(_NoCtxClient())[BLOCK]
    assert v29["org_id"] == 2
    for group, key in TOTAL_KEYS.items():
        assert v29[group][key] == 1, group
    assert v29["v29_rollup_summary"]["total_records"] == 5
    _auth(monkeypatch, org=1)
    v29 = _pack(_NoCtxClient())[BLOCK]
    assert v29["org_id"] == 1
    assert v29["v29_rollup_summary"]["total_records"] == 30
    assert v29["v29_rollup_summary"]["combined_dfars242_withhold_exposure_usd"] == pytest.approx(893500.0)


def test_empty_org_returns_zero_records_and_full_readiness(seeded, monkeypatch):
    _auth(monkeypatch, org=3)
    v29 = _pack(_NoCtxClient())[BLOCK]
    assert v29["org_id"] == 3
    _assert_empty_block(v29)


def test_no_org_token_is_strictly_scoped(seeded, monkeypatch):
    _auth(monkeypatch, org=None)
    v29 = _pack(_NoCtxClient())[BLOCK]
    assert v29["org_id"] is None
    _assert_empty_block(v29)
    direct = ES.v29_los_cpsr_estimating_gsa_sec889_rollups("not-a-number")
    _assert_empty_block(direct)


def test_missing_v29_tables_return_zero_without_creating_them(client):
    saved = _snapshot()
    try:
        with conn() as c:
            for s in SQL.values():
                c.execute(s["drop"])
        r = _NoCtxClient().get(URL)
        assert r.status_code == 200, r.text
        _assert_empty_block(r.json()[BLOCK])
        with conn() as c:
            for name in TABLE_NAMES.values():
                assert not _exists(c, name), name
    finally:
        _restore(saved)


def test_api_spec_lists_v29_fields_and_bundled_endpoints():
    spec = (ROOT / "app" / "p4" / "apispec.py").read_text()
    assert spec.count("SINGLE_OBJECTS = ") == 1
    assert '"v29_milestone": True, "v29_los_cpsr_estimating_gsa_sec889_rollups": True' in spec
    assert '"v28_milestone": True, "v28_sam_far31_wawf_protest_lof_rollups": True' in spec
    single = [ln for ln in spec.splitlines() if ln.startswith("SINGLE_OBJECTS = ")][0]
    openapi = (ROOT / "docs" / "api" / "openapi-v1.json").read_text()
    assert "v29_los_cpsr_estimating_gsa_sec889_rollups" in openapi
    assert "v28_sam_far31_wawf_protest_lof_rollups" in openapi
    readme = (ROOT / "docs" / "api" / "README.md").read_text()
    assert "v29_los_cpsr_estimating_gsa_sec889_rollups" in readme and "v29_milestone" in readme
    for ep in ENDPOINTS.values():
        assert f"('GET', '{ep}')" in single, ep
        assert f'"{ep}"' in openapi, ep


def test_buyer_docs_reflect_v29():
    scrub = _scrub()
    for rel in BUYER_DOCS:
        p = ROOT / rel
        assert p.exists(), rel
        text = p.read_text()
        assert "27.5.0-beta.1" in text, rel
        assert "Certification Pack v29" in text, rel
        assert "Certification Pack v28" in text, rel
        for word in ("v2520", "v2530", "v2540", "v2550", "v2560", "v2570"):
            assert word in text, (rel, word)
        assert not scrub.find_terms(text), rel
        low = text.lower()
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
    battle = (ROOT / "docs" / "COMPETITIVE-BATTLECARD.md").read_text()
    assert "DFARS 252.242-7005" in battle and "False Claims Act" in battle and "3-day notice" in battle
    matrix = (ROOT / "docs" / "TESTING-MATRIX.md").read_text()
    for tag in ("(10/10)", "(14/14)"):
        assert tag in matrix


def test_master_backlog_exists_with_ga_exit_checklist():
    p = ROOT / "docs" / "BACKLOG.md"
    assert p.exists()
    text = p.read_text()
    for needle in ("Current Release Baseline", "Active Engineering Wave", "v1.0 GA Hard Exit Checklist",
                   "On Hold / Deferred", "26.9.0-beta.1", "27.0.0-beta.1", "27.5.0-beta.1",
                   "Certification Pack v29", "SAM.gov", "USAspending", "eCFR", "Federal Register",
                   "CISA KEV", "NVD", "EPSS", "1.6.0-beta.1", "test_api_contract.py", "Bandit",
                   "test_public_scrub.py", "Ed25519", "CMMC 2.0", "NIST SP 800-171 Rev 3", "FedRAMP 20x",
                   "OSCAL", "B-77", "B-79", "Discord", "/settings/webauthn", "Resumes"):
        assert needle in text, needle
    scrub = _scrub()
    assert not scrub.find_terms(text)
    low = text.lower()
    for bad in FORBIDDEN + ("c" + "ov", "at" + "o", "vi" + "ta"):
        assert bad not in low, bad


def test_modified_sources_scrub_clean_and_use_static_sql():
    scrub = _scrub()
    for rel in ("app/p4/exec_scorecard.py", "app/p4/apispec.py", "docs/api/README.md", "docs/api/openapi-v1.json",
                "tests/test_v2570_cert_pack_v29_rollups.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    start = src.index("V29_MILESTONE = ")
    end = src.index("def build_enterprise_certification_pack(")
    block = src[start:end].lower()
    for bad in ("c" + "ov", "at" + "o", "vi" + "ta"):
        assert bad not in block, bad
    assert "FROM " + "{" not in src[start:end]
