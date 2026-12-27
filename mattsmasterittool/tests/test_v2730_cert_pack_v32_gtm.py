"""v2730 Certification Pack v32 (28.1.0-beta.1) Shipley capture gate / color-team, bid protest / OCI / Key Personnel and EIA-748 EVM rollups."""
import importlib.util
import pathlib

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, exec_scorecard as ES

ROOT = pathlib.Path(__file__).resolve().parents[1]
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
URL = "/api/v1/exec/enterprise-certification-pack"
BLOCK = "v32_capture_protest_evm_rollups"
PRIOR = {
    "release_milestone": "1.0.0-beta.1",
    "v28_milestone": "27.0.0-beta.1",
    "v29_milestone": "27.5.0-beta.1",
    "v30_milestone": "27.6.0-beta.1",
    "v31_milestone": "27.7.0-beta.1",
    "cert_pack_version": "v6",
}
GROUPS = {
    "capture_gate_color_teams": ("total_pursuits", "compliant_count", "at_risk_count", "non_compliant_count",
                                 "ready_count", "blocked_count", "total_pipeline_tcv_usd", "pwin_weighted_tcv_usd",
                                 "at_risk_or_blocked_tcv_usd", "capture_readiness_pct"),
    "protest_oci_key_personnel": ("total_programs", "compliant_count", "at_risk_count", "non_compliant_count",
                                  "total_contract_value_usd", "at_risk_contract_value_usd",
                                  "protest_oci_readiness_pct"),
    "eia748_evm_programs": ("total_programs", "compliant_count", "at_risk_count", "non_compliant_count",
                            "total_bac_usd", "total_eac_usd", "portfolio_vac_usd", "portfolio_cpi", "portfolio_spi",
                            "at_risk_or_non_compliant_bac_usd", "evm_readiness_pct"),
}
# Rollup key -> underlying auditor summary key (capture ready / blocked map onto compliant / non-compliant).
SOURCE_KEYS = {
    "capture_gate_color_teams": {"compliant_count": "ready_count", "non_compliant_count": "blocked_count"},
    "protest_oci_key_personnel": {},
    "eia748_evm_programs": {},
}
TOTAL_KEYS = {
    "capture_gate_color_teams": "total_pursuits",
    "protest_oci_key_personnel": "total_programs",
    "eia748_evm_programs": "total_programs",
}
ENDPOINTS = {
    "capture_gate_color_teams": "/api/v1/contracts/govcon-capture-gate-color-team-audit",
    "protest_oci_key_personnel": "/api/v1/contracts/govcon-protest-oci-key-personnel-audit",
    "eia748_evm_programs": "/api/v1/contracts/govcon-eia748-evm-audit",
}
SEEDERS = (
    "seed_govcon_capture_gate_color_teams",
    "seed_govcon_protest_oci_key_personnel",
    "seed_govcon_eia748_evm_programs",
)
TABLE_NAMES = {
    "cap": "k_govcon_capture_gate_color_teams",
    "pok": "k_govcon_protest_oci_key_personnel",
    "evm": "k_govcon_eia748_evm_programs",
}
# Fixed statements per register (no table names built at runtime).
SQL = {
    "cap": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_capture_gate_color_teams'",
        "rows": "SELECT * FROM k_govcon_capture_gate_color_teams",
        "drop": "DROP TABLE IF EXISTS k_govcon_capture_gate_color_teams",
        "clear": "DELETE FROM k_govcon_capture_gate_color_teams",
    },
    "pok": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_protest_oci_key_personnel'",
        "rows": "SELECT * FROM k_govcon_protest_oci_key_personnel",
        "drop": "DROP TABLE IF EXISTS k_govcon_protest_oci_key_personnel",
        "clear": "DELETE FROM k_govcon_protest_oci_key_personnel",
    },
    "evm": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_eia748_evm_programs'",
        "rows": "SELECT * FROM k_govcon_eia748_evm_programs",
        "drop": "DROP TABLE IF EXISTS k_govcon_eia748_evm_programs",
        "clear": "DELETE FROM k_govcon_eia748_evm_programs",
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
BANNED_SUBSTRINGS = ("c" + "ov", "at" + "o", "vi" + "ta", "indic" + "ator", "regulat" + "ory", "mandat" + "ory",
                     "oper" + "ator", "labor" + "atory", "alloc" + "ator", "valid" + "ator", "statut" + "ory",
                     "separ" + "ators", "viol" + "ator")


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


def _insert(c, k, rows, org=None):
    for r in rows:
        cols = [x for x in r if x != "id"]
        vals = [org if (org is not None and x == "org_id") else r[x] for x in cols]
        stmt = ("INSERT INTO " + TABLE_NAMES[k] + "(" + ", ".join(cols) + ") VALUES("
                + ", ".join("?" for _ in cols) + ")")
        c.execute(stmt, vals)


def _restore(saved):
    with conn() as c:
        for k, (sql, rows) in saved.items():
            c.execute(SQL[k]["drop"])
            if sql:
                c.execute(sql)
                _insert(c, k, rows)


def _seed_demo(org):
    if not SEED_PATH.exists():
        pytest.skip("scripts/seed_full_demo.py is not part of this tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2730", SEED_PATH)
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
            _insert(c, k, rows, org=org)


def _pack(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def _scrub():
    spec = importlib.util.spec_from_file_location("public_scrub_v2730", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    return scrub


def _assert_empty_block(v32):
    cap = v32["capture_gate_color_teams"]
    assert cap["total_pursuits"] == 0 and cap["compliant_count"] == 0
    assert cap["at_risk_count"] == 0 and cap["non_compliant_count"] == 0
    assert cap["ready_count"] == 0 and cap["blocked_count"] == 0
    assert cap["total_pipeline_tcv_usd"] == 0.0 and cap["pwin_weighted_tcv_usd"] == 0.0
    assert cap["at_risk_or_blocked_tcv_usd"] == 0.0
    assert cap["capture_readiness_pct"] == 100.0
    pok = v32["protest_oci_key_personnel"]
    assert pok["total_programs"] == 0 and pok["compliant_count"] == 0
    assert pok["at_risk_count"] == 0 and pok["non_compliant_count"] == 0
    assert pok["total_contract_value_usd"] == 0.0 and pok["at_risk_contract_value_usd"] == 0.0
    assert pok["protest_oci_readiness_pct"] == 100.0
    evm = v32["eia748_evm_programs"]
    assert evm["total_programs"] == 0 and evm["compliant_count"] == 0
    assert evm["at_risk_count"] == 0 and evm["non_compliant_count"] == 0
    assert evm["total_bac_usd"] == 0.0 and evm["total_eac_usd"] == 0.0 and evm["portfolio_vac_usd"] == 0.0
    assert evm["portfolio_cpi"] == 1.0 and evm["portfolio_spi"] == 1.0
    assert evm["at_risk_or_non_compliant_bac_usd"] == 0.0
    assert evm["evm_readiness_pct"] == 100.0
    s = v32["v32_summary"]
    assert s["total_records"] == 0 and s["compliant_records"] == 0
    assert s["at_risk_records"] == 0 and s["non_compliant_records"] == 0
    assert s["combined_at_risk_usd"] == 0.0
    assert s["overall_readiness_pct"] == 100.0


@pytest.fixture
def seeded(client):
    saved = _snapshot()
    _clear_all()
    _seed_demo(1)
    try:
        yield
    finally:
        _restore(saved)


def test_v32_milestone_and_rollup_shape(client):
    d = _pack(client)
    assert d["v32_milestone"] == "28.1.0-beta.1"
    assert ES.V32_MILESTONE == "28.1.0-beta.1"
    v32 = d[BLOCK]
    assert v32["signed_landmark_version"] == "28.1.0-beta.1"
    assert v32["cert_pack_tier"] == "v32"
    for group, keys in GROUPS.items():
        assert isinstance(v32[group], dict), group
        for key in keys:
            assert key in v32[group], (group, key)
        assert v32[group]["audit_endpoint"] == ENDPOINTS[group]
        assert isinstance(v32[group]["register_present"], bool)
    for key in ("total_records", "compliant_records", "at_risk_records", "non_compliant_records",
                "combined_at_risk_usd", "overall_readiness_pct"):
        assert key in v32["v32_summary"], key
    assert len(v32["frameworks_added"]) == 3
    assert v32["org_id"] == 1


def test_backward_compatibility_prior_milestones(client):
    d = _pack(client)
    assert d["release_milestone"] == "1.0.0-beta.1"
    assert d["v31_milestone"] == "27.7.0-beta.1"
    assert d["cert_pack_version"] == "v6"
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert "v31_samgov_sbom_sca_itar_rollups" in d
    assert d["v31_samgov_sbom_sca_itar_rollups"]["signed_landmark_version"] == "27.7.0-beta.1"
    assert "v30_federal_feeds_mmas_cmmc2_fedramp20x_rollups" in d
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


def test_auth_failure_is_rejected(client, monkeypatch):
    def deny(req, scope):
        raise HTTPException(status_code=401, detail="unauthorized")

    monkeypatch.setattr(apiq, "authenticate", deny)
    assert _NoCtxClient().get(URL).status_code == 401


def test_seeded_capture_gate_color_teams_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    cap = _pack(_NoCtxClient())[BLOCK]["capture_gate_color_teams"]
    assert cap["total_pursuits"] == 6
    assert (cap["compliant_count"], cap["at_risk_count"], cap["non_compliant_count"]) == (2, 1, 3)
    assert (cap["ready_count"], cap["blocked_count"]) == (2, 3)
    assert cap["total_pipeline_tcv_usd"] == pytest.approx(550000000.0)
    assert cap["pwin_weighted_tcv_usd"] == pytest.approx(322250000.0)
    assert cap["at_risk_or_blocked_tcv_usd"] == pytest.approx(365000000.0)
    assert cap["capture_readiness_pct"] == pytest.approx(33.3)
    assert cap["register_present"] is True


def test_seeded_protest_oci_key_personnel_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    pok = _pack(_NoCtxClient())[BLOCK]["protest_oci_key_personnel"]
    assert pok["total_programs"] == 6
    assert (pok["compliant_count"], pok["at_risk_count"], pok["non_compliant_count"]) == (2, 1, 3)
    assert pok["total_contract_value_usd"] == pytest.approx(430000000.0)
    assert pok["at_risk_contract_value_usd"] == pytest.approx(303000000.0)
    assert pok["protest_oci_readiness_pct"] == pytest.approx(33.3)


def test_seeded_eia748_evm_programs_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    evm = _pack(_NoCtxClient())[BLOCK]["eia748_evm_programs"]
    assert evm["total_programs"] == 6
    assert (evm["compliant_count"], evm["at_risk_count"], evm["non_compliant_count"]) == (2, 1, 3)
    assert evm["total_bac_usd"] == pytest.approx(600000000.0)
    assert evm["total_eac_usd"] == pytest.approx(630000000.0)
    assert evm["portfolio_vac_usd"] == pytest.approx(-30000000.0)
    assert evm["portfolio_cpi"] == pytest.approx(0.944)
    assert evm["portfolio_spi"] == pytest.approx(0.942)
    assert evm["at_risk_or_non_compliant_bac_usd"] == pytest.approx(405000000.0)
    assert evm["evm_readiness_pct"] == pytest.approx(33.3)


def test_seeded_combined_v32_summary(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    v32 = _pack(_NoCtxClient())[BLOCK]
    s = v32["v32_summary"]
    assert s["total_records"] == 18
    assert s["compliant_records"] == 6
    assert s["at_risk_records"] == 3
    assert s["non_compliant_records"] == 9
    assert s["combined_at_risk_usd"] == pytest.approx(1073000000.0)
    assert s["overall_readiness_pct"] == pytest.approx(33.3)
    assert s["combined_at_risk_usd"] == pytest.approx(
        v32["capture_gate_color_teams"]["at_risk_or_blocked_tcv_usd"]
        + v32["protest_oci_key_personnel"]["at_risk_contract_value_usd"]
        + v32["eia748_evm_programs"]["at_risk_or_non_compliant_bac_usd"])
    assert s["compliant_records"] + s["at_risk_records"] + s["non_compliant_records"] == s["total_records"]


def test_rollups_match_underlying_auditor_endpoints(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    cl = _NoCtxClient()
    v32 = _pack(cl)[BLOCK]
    for group, ep in ENDPOINTS.items():
        r = cl.get(ep)
        assert r.status_code == 200, ep
        summ = r.json()["summary"]
        for key in GROUPS[group]:
            assert v32[group][key] == pytest.approx(summ[SOURCE_KEYS[group].get(key, key)]), (group, key)


def test_multi_org_isolation(seeded, monkeypatch):
    _copy_org1_to(2, limit_one=True)
    _auth(monkeypatch, org=2)
    v32 = _pack(_NoCtxClient())[BLOCK]
    assert v32["org_id"] == 2
    for group, key in TOTAL_KEYS.items():
        assert v32[group][key] == 1, group
    assert v32["v32_summary"]["total_records"] == 3
    _auth(monkeypatch, org=1)
    v32 = _pack(_NoCtxClient())[BLOCK]
    assert v32["org_id"] == 1
    assert v32["v32_summary"]["total_records"] == 18
    assert v32["v32_summary"]["combined_at_risk_usd"] == pytest.approx(1073000000.0)


def test_multi_org_full_copy_matches_source_org(seeded, monkeypatch):
    _copy_org1_to(4)
    _auth(monkeypatch, org=4)
    v32 = _pack(_NoCtxClient())[BLOCK]
    assert v32["org_id"] == 4
    assert v32["v32_summary"]["total_records"] == 18
    assert v32["v32_summary"]["non_compliant_records"] == 9
    assert v32["v32_summary"]["overall_readiness_pct"] == pytest.approx(33.3)


def test_empty_org_returns_zero_records_and_full_readiness(seeded, monkeypatch):
    _auth(monkeypatch, org=3)
    v32 = _pack(_NoCtxClient())[BLOCK]
    assert v32["org_id"] == 3
    _assert_empty_block(v32)


def test_no_org_token_is_strictly_scoped(seeded, monkeypatch):
    _auth(monkeypatch, org=None)
    v32 = _pack(_NoCtxClient())[BLOCK]
    assert v32["org_id"] is None
    _assert_empty_block(v32)
    for bad in ("not-a-number", True):
        direct = ES.v32_capture_protest_evm_rollups(bad)
        assert direct["org_id"] is None
        _assert_empty_block(direct)


def test_missing_v32_tables_return_zero_without_creating_them(client):
    saved = _snapshot()
    try:
        with conn() as c:
            for s in SQL.values():
                c.execute(s["drop"])
        r = _NoCtxClient().get(URL)
        assert r.status_code == 200, r.text
        v32 = r.json()[BLOCK]
        _assert_empty_block(v32)
        for group in GROUPS:
            assert v32[group]["register_present"] is False, group
        with conn() as c:
            for name in TABLE_NAMES.values():
                assert not _exists(c, name), name
    finally:
        _restore(saved)


def test_api_spec_lists_v32_fields_and_bundled_endpoints():
    spec = (ROOT / "app" / "p4" / "apispec.py").read_text()
    assert spec.count("SINGLE_OBJECTS = ") == 1
    assert '"v32_milestone": True, "v32_capture_protest_evm_rollups": True' in spec
    assert '"v31_milestone": True, "v31_samgov_sbom_sca_itar_rollups": True' in spec
    assert "28.1.0-beta.1 v32 milestone with live v32_capture_protest_evm_rollups" in spec
    single = [ln for ln in spec.splitlines() if ln.startswith("SINGLE_OBJECTS = ")][0]
    openapi = (ROOT / "docs" / "api" / "openapi-v1.json").read_text()
    assert "v32_capture_protest_evm_rollups" in openapi
    assert "v31_samgov_sbom_sca_itar_rollups" in openapi
    readme = (ROOT / "docs" / "api" / "README.md").read_text()
    assert "v32_capture_protest_evm_rollups" in readme and "v32_milestone" in readme
    for ep in ENDPOINTS.values():
        assert f"('GET', '{ep}')" in single, ep
        assert f'"{ep}"' in openapi, ep


def test_buyer_docs_reflect_v32_landmark_and_g2_wave():
    scrub = _scrub()
    for rel in BUYER_DOCS:
        text = (ROOT / rel).read_text()
        assert "Certification Pack v32" in text, rel
        assert "28.0.0-beta.1" in text, rel
        assert "v2730" in text, rel
        assert "v32" in text, rel
        assert "GA Gate G2" in text, rel
        assert not scrub.find_terms(text), rel
        low = text.lower()
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
    for rel in BUYER_DOCS[:3]:
        assert "1,012" in (ROOT / rel).read_text(), rel
    matrix = (ROOT / "docs" / "TESTING-MATRIX.md").read_text()
    for tag in ("tests/test_v2670_cert_pack_v31.py", "tests/test_v2730_cert_pack_v32_gtm.py"):
        assert tag in matrix


def test_master_backlog_exists_with_v32_milestone_references():
    p = ROOT / "docs" / "BACKLOG.md"
    assert p.exists()
    text = p.read_text()
    for needle in ("Current Release Baseline", "Active Engineering Wave", "v1.0 GA Hard Exit Checklist",
                   "On Hold / Deferred", "27.7.0-beta.1", "28.0.0-beta.1", "28.1.0-beta.1", "1,012",
                   "Certification Pack v31", "Certification Pack v32", "v32_capture_protest_evm_rollups",
                   "v32_summary", "v2680", "v2690", "v2700", "v2710", "v2720", "v2730", "GA Gate G2",
                   "cmppack.py", "evidencepkg.py", "main_p3.py", "AWS / Azure / GCP", "Paused / held",
                   "Remaining free-work swarm", "B-77", "B-79"):
        assert needle in text, needle
    assert "Certification Pack v32 rollup once the next GovCon wave lands. **Queued**" not in text
    scrub = _scrub()
    assert not scrub.find_terms(text)
    low = text.lower()
    for bad in FORBIDDEN + BANNED_SUBSTRINGS:
        assert bad not in low, bad


def test_modified_sources_scrub_clean_and_use_static_sql():
    scrub = _scrub()
    for rel in ("app/p4/exec_scorecard.py", "app/p4/apispec.py", "docs/api/README.md", "docs/api/openapi-v1.json",
                "tests/test_v2730_cert_pack_v32_gtm.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    start = src.index("V32_MILESTONE = ")
    end = src.index("def build_enterprise_certification_pack(")
    block = src[start:end].lower()
    for bad in BANNED_SUBSTRINGS:
        assert bad not in block, bad
    assert "FROM " + "{" not in src[start:end]
    assert "no" + "sec" not in src[start:end]
    test_src = pathlib.Path(__file__).read_text().lower()
    assert "v32_milestone" in test_src
