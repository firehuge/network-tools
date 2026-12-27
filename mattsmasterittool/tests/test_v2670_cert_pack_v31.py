"""v2670 Certification Pack v31 (27.7.0-beta.1) SAM.gov screening, SBOM / SSDF, SCA / DBA wage and ITAR / EAR rollups."""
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
BLOCK = "v31_samgov_sbom_sca_itar_rollups"
PRIOR = {
    "release_milestone": "1.0.0-beta.1",
    "v27_milestone": "26.5.0-beta.1",
    "v28_milestone": "27.0.0-beta.1",
    "v29_milestone": "27.5.0-beta.1",
    "v30_milestone": "27.6.0-beta.1",
    "cert_pack_version": "v6",
}
GROUPS = {
    "samgov_exclusion_screening": ("total_vendors", "compliant_count", "at_risk_count", "non_compliant_count",
                                   "active_exclusion_hits", "total_subcontract_value_usd",
                                   "blocked_or_at_risk_value_usd", "samgov_screening_readiness_pct"),
    "eo14028_sbom_ssdf": ("total_products", "compliant_count", "at_risk_count", "non_compliant_count",
                          "open_kev_cve_total", "open_critical_nvd_cve_total", "avg_ssdf_practice_pct",
                          "total_contract_value_usd", "at_risk_contract_value_usd", "sbom_ssdf_readiness_pct"),
    "sca_dba_wage_determination": ("total_contracts", "compliant_count", "at_risk_count", "non_compliant_count",
                                   "total_labor_headcount", "total_annual_labor_value_usd",
                                   "total_back_wage_liability_usd", "total_unclaimed_price_adj_usd",
                                   "sca_dba_readiness_pct"),
    "itar_ear_export_control": ("total_programs", "compliant_count", "at_risk_count", "non_compliant_count",
                                "ddtc_lapsed_count", "unlicensed_deemed_export_total", "open_vsd_total",
                                "total_contract_value_usd", "at_risk_contract_value_usd",
                                "export_control_readiness_pct"),
}
TOTAL_KEYS = {
    "samgov_exclusion_screening": "total_vendors",
    "eo14028_sbom_ssdf": "total_products",
    "sca_dba_wage_determination": "total_contracts",
    "itar_ear_export_control": "total_programs",
}
ENDPOINTS = {
    "samgov_exclusion_screening": "/api/v1/contracts/govcon-samgov-exclusion-screening-audit",
    "eo14028_sbom_ssdf": "/api/v1/contracts/govcon-eo14028-sbom-ssdf-audit",
    "sca_dba_wage_determination": "/api/v1/contracts/govcon-sca-dba-wage-determination-audit",
    "itar_ear_export_control": "/api/v1/contracts/govcon-itar-ear-export-control-audit",
}
SEEDERS = (
    "seed_govcon_samgov_vendor_screenings",
    "seed_govcon_eo14028_sbom_attestations",
    "seed_govcon_sca_dba_wage_audits",
    "seed_govcon_itar_ear_export_programs",
)
TABLE_NAMES = {
    "sam": "k_govcon_samgov_vendor_screenings",
    "sbom": "k_govcon_eo14028_sbom_attestations",
    "wage": "k_govcon_sca_dba_wage_audits",
    "exp": "k_govcon_itar_ear_export_programs",
}
# Fixed statements per register (no table names built at runtime).
SQL = {
    "sam": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_samgov_vendor_screenings'",
        "rows": "SELECT * FROM k_govcon_samgov_vendor_screenings",
        "drop": "DROP TABLE IF EXISTS k_govcon_samgov_vendor_screenings",
        "clear": "DELETE FROM k_govcon_samgov_vendor_screenings",
    },
    "sbom": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_eo14028_sbom_attestations'",
        "rows": "SELECT * FROM k_govcon_eo14028_sbom_attestations",
        "drop": "DROP TABLE IF EXISTS k_govcon_eo14028_sbom_attestations",
        "clear": "DELETE FROM k_govcon_eo14028_sbom_attestations",
    },
    "wage": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_sca_dba_wage_audits'",
        "rows": "SELECT * FROM k_govcon_sca_dba_wage_audits",
        "drop": "DROP TABLE IF EXISTS k_govcon_sca_dba_wage_audits",
        "clear": "DELETE FROM k_govcon_sca_dba_wage_audits",
    },
    "exp": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_itar_ear_export_programs'",
        "rows": "SELECT * FROM k_govcon_itar_ear_export_programs",
        "drop": "DROP TABLE IF EXISTS k_govcon_itar_ear_export_programs",
        "clear": "DELETE FROM k_govcon_itar_ear_export_programs",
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2670", SEED_PATH)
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
    spec = importlib.util.spec_from_file_location("public_scrub_v2670", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    return scrub


def _assert_empty_block(v31):
    sam = v31["samgov_exclusion_screening"]
    assert sam["total_vendors"] == 0 and sam["compliant_count"] == 0
    assert sam["at_risk_count"] == 0 and sam["non_compliant_count"] == 0
    assert sam["active_exclusion_hits"] == 0
    assert sam["total_subcontract_value_usd"] == 0.0 and sam["blocked_or_at_risk_value_usd"] == 0.0
    assert sam["samgov_screening_readiness_pct"] == 100.0
    sb = v31["eo14028_sbom_ssdf"]
    assert sb["total_products"] == 0 and sb["compliant_count"] == 0
    assert sb["at_risk_count"] == 0 and sb["non_compliant_count"] == 0
    assert sb["open_kev_cve_total"] == 0 and sb["open_critical_nvd_cve_total"] == 0
    assert sb["avg_ssdf_practice_pct"] == 100.0
    assert sb["total_contract_value_usd"] == 0.0 and sb["at_risk_contract_value_usd"] == 0.0
    assert sb["sbom_ssdf_readiness_pct"] == 100.0
    wg = v31["sca_dba_wage_determination"]
    assert wg["total_contracts"] == 0 and wg["compliant_count"] == 0
    assert wg["at_risk_count"] == 0 and wg["non_compliant_count"] == 0
    assert wg["total_labor_headcount"] == 0
    assert wg["total_annual_labor_value_usd"] == 0.0
    assert wg["total_back_wage_liability_usd"] == 0.0 and wg["total_unclaimed_price_adj_usd"] == 0.0
    assert wg["sca_dba_readiness_pct"] == 100.0
    ex = v31["itar_ear_export_control"]
    assert ex["total_programs"] == 0 and ex["compliant_count"] == 0
    assert ex["at_risk_count"] == 0 and ex["non_compliant_count"] == 0
    assert ex["ddtc_lapsed_count"] == 0 and ex["unlicensed_deemed_export_total"] == 0 and ex["open_vsd_total"] == 0
    assert ex["total_contract_value_usd"] == 0.0 and ex["at_risk_contract_value_usd"] == 0.0
    assert ex["export_control_readiness_pct"] == 100.0
    c = v31["combined"]
    assert c["total_v31_records"] == 0 and c["total_at_risk_or_non_compliant_records"] == 0
    assert c["combined_back_wage_and_price_adj_usd"] == 0.0 and c["combined_at_risk_portfolio_usd"] == 0.0
    assert c["v31_pack_readiness_pct"] == 100.0


@pytest.fixture
def seeded(client):
    saved = _snapshot()
    _clear_all()
    _seed_demo(1)
    try:
        yield
    finally:
        _restore(saved)


def test_v31_milestone_and_rollup_shape(client):
    d = _pack(client)
    assert d["v31_milestone"] == "27.7.0-beta.1"
    assert ES.V31_MILESTONE == "27.7.0-beta.1"
    v31 = d[BLOCK]
    assert v31["signed_landmark_version"] == "27.7.0-beta.1"
    assert v31["cert_pack_tier"] == "v31"
    for group, keys in GROUPS.items():
        assert isinstance(v31[group], dict), group
        for key in keys:
            assert key in v31[group], (group, key)
        assert v31[group]["audit_endpoint"] == ENDPOINTS[group]
        assert isinstance(v31[group]["register_present"], bool)
    for key in ("total_v31_records", "total_at_risk_or_non_compliant_records",
                "combined_back_wage_and_price_adj_usd", "combined_at_risk_portfolio_usd", "v31_pack_readiness_pct"):
        assert key in v31["combined"], key
    assert len(v31["frameworks_added"]) == 4
    assert v31["org_id"] == 1


def test_backward_compatibility_prior_milestones(client):
    d = _pack(client)
    assert d["release_milestone"] == "1.0.0-beta.1"
    assert d["v29_milestone"] == "27.5.0-beta.1"
    assert d["v30_milestone"] == "27.6.0-beta.1"
    assert d["cert_pack_version"] == "v6"
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert "v30_federal_feeds_mmas_cmmc2_fedramp20x_rollups" in d
    assert d["v30_federal_feeds_mmas_cmmc2_fedramp20x_rollups"]["signed_landmark_version"] == "27.6.0-beta.1"
    assert "v29_los_cpsr_estimating_gsa_sec889_rollups" in d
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


def test_seeded_samgov_exclusion_screening_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    sam = _pack(_NoCtxClient())[BLOCK]["samgov_exclusion_screening"]
    assert sam["total_vendors"] == 6
    assert (sam["compliant_count"], sam["at_risk_count"], sam["non_compliant_count"]) == (2, 1, 3)
    assert sam["active_exclusion_hits"] == 1
    assert sam["total_subcontract_value_usd"] == pytest.approx(8420000.0)
    assert sam["blocked_or_at_risk_value_usd"] == pytest.approx(5170000.0)
    assert sam["samgov_screening_readiness_pct"] == pytest.approx(33.3)
    assert sam["register_present"] is True


def test_seeded_eo14028_sbom_ssdf_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    sb = _pack(_NoCtxClient())[BLOCK]["eo14028_sbom_ssdf"]
    assert sb["total_products"] == 6
    assert (sb["compliant_count"], sb["at_risk_count"], sb["non_compliant_count"]) == (2, 1, 3)
    assert sb["open_kev_cve_total"] == 2
    assert sb["open_critical_nvd_cve_total"] == 5
    assert sb["avg_ssdf_practice_pct"] == pytest.approx(91.67)
    assert sb["total_contract_value_usd"] == pytest.approx(34600000.0)
    assert sb["at_risk_contract_value_usd"] == pytest.approx(24000000.0)
    assert sb["sbom_ssdf_readiness_pct"] == pytest.approx(33.3)


def test_seeded_sca_dba_wage_determination_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    wg = _pack(_NoCtxClient())[BLOCK]["sca_dba_wage_determination"]
    assert wg["total_contracts"] == 6
    assert (wg["compliant_count"], wg["at_risk_count"], wg["non_compliant_count"]) == (2, 1, 3)
    assert wg["total_labor_headcount"] == 328
    assert wg["total_annual_labor_value_usd"] == pytest.approx(40700000.0)
    assert wg["total_back_wage_liability_usd"] == pytest.approx(480000.0)
    assert wg["total_unclaimed_price_adj_usd"] == pytest.approx(295000.0)
    assert wg["sca_dba_readiness_pct"] == pytest.approx(33.3)


def test_seeded_itar_ear_export_control_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    ex = _pack(_NoCtxClient())[BLOCK]["itar_ear_export_control"]
    assert ex["total_programs"] == 6
    assert (ex["compliant_count"], ex["at_risk_count"], ex["non_compliant_count"]) == (2, 1, 3)
    assert ex["ddtc_lapsed_count"] == 1
    assert ex["unlicensed_deemed_export_total"] == 2
    assert ex["open_vsd_total"] == 1
    assert ex["total_contract_value_usd"] == pytest.approx(64500000.0)
    assert ex["at_risk_contract_value_usd"] == pytest.approx(43800000.0)
    assert ex["export_control_readiness_pct"] == pytest.approx(33.3)


def test_seeded_combined_v31_block(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    v31 = _pack(_NoCtxClient())[BLOCK]
    c = v31["combined"]
    assert c["total_v31_records"] == 24
    assert c["total_at_risk_or_non_compliant_records"] == 16
    assert c["combined_back_wage_and_price_adj_usd"] == pytest.approx(775000.0)
    assert c["combined_at_risk_portfolio_usd"] == pytest.approx(72970000.0)
    assert c["v31_pack_readiness_pct"] == pytest.approx(33.3)
    assert c["combined_at_risk_portfolio_usd"] == pytest.approx(
        v31["samgov_exclusion_screening"]["blocked_or_at_risk_value_usd"]
        + v31["eo14028_sbom_ssdf"]["at_risk_contract_value_usd"]
        + v31["itar_ear_export_control"]["at_risk_contract_value_usd"])
    assert c["combined_back_wage_and_price_adj_usd"] == pytest.approx(
        v31["sca_dba_wage_determination"]["total_back_wage_liability_usd"]
        + v31["sca_dba_wage_determination"]["total_unclaimed_price_adj_usd"])


def test_rollups_match_underlying_auditor_endpoints(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    cl = _NoCtxClient()
    v31 = _pack(cl)[BLOCK]
    for group, ep in ENDPOINTS.items():
        r = cl.get(ep)
        assert r.status_code == 200, ep
        summ = r.json()["summary"]
        for key in GROUPS[group]:
            assert v31[group][key] == pytest.approx(summ[key]), (group, key)


def test_multi_org_isolation(seeded, monkeypatch):
    _copy_org1_to(2, limit_one=True)
    _auth(monkeypatch, org=2)
    v31 = _pack(_NoCtxClient())[BLOCK]
    assert v31["org_id"] == 2
    for group, key in TOTAL_KEYS.items():
        assert v31[group][key] == 1, group
    assert v31["combined"]["total_v31_records"] == 4
    _auth(monkeypatch, org=1)
    v31 = _pack(_NoCtxClient())[BLOCK]
    assert v31["org_id"] == 1
    assert v31["combined"]["total_v31_records"] == 24
    assert v31["combined"]["combined_back_wage_and_price_adj_usd"] == pytest.approx(775000.0)
    assert v31["combined"]["combined_at_risk_portfolio_usd"] == pytest.approx(72970000.0)


def test_multi_org_full_copy_matches_source_org(seeded, monkeypatch):
    _copy_org1_to(4)
    _auth(monkeypatch, org=4)
    v31 = _pack(_NoCtxClient())[BLOCK]
    assert v31["org_id"] == 4
    assert v31["combined"]["total_v31_records"] == 24
    assert v31["combined"]["total_at_risk_or_non_compliant_records"] == 16
    assert v31["combined"]["v31_pack_readiness_pct"] == pytest.approx(33.3)


def test_empty_org_returns_zero_records_and_full_readiness(seeded, monkeypatch):
    _auth(monkeypatch, org=3)
    v31 = _pack(_NoCtxClient())[BLOCK]
    assert v31["org_id"] == 3
    _assert_empty_block(v31)


def test_no_org_token_is_strictly_scoped(seeded, monkeypatch):
    _auth(monkeypatch, org=None)
    v31 = _pack(_NoCtxClient())[BLOCK]
    assert v31["org_id"] is None
    _assert_empty_block(v31)
    for bad in ("not-a-number", True):
        direct = ES.v31_samgov_sbom_sca_itar_rollups(bad)
        assert direct["org_id"] is None
        _assert_empty_block(direct)


def test_missing_v31_tables_return_zero_without_creating_them(client):
    saved = _snapshot()
    try:
        with conn() as c:
            for s in SQL.values():
                c.execute(s["drop"])
        r = _NoCtxClient().get(URL)
        assert r.status_code == 200, r.text
        v31 = r.json()[BLOCK]
        _assert_empty_block(v31)
        for group in GROUPS:
            assert v31[group]["register_present"] is False, group
        with conn() as c:
            for name in TABLE_NAMES.values():
                assert not _exists(c, name), name
    finally:
        _restore(saved)


def test_api_spec_lists_v31_fields_and_bundled_endpoints():
    spec = (ROOT / "app" / "p4" / "apispec.py").read_text()
    assert spec.count("SINGLE_OBJECTS = ") == 1
    assert '"v31_milestone": True, "v31_samgov_sbom_sca_itar_rollups": True' in spec
    assert '"v30_milestone": True, "v30_federal_feeds_mmas_cmmc2_fedramp20x_rollups": True' in spec
    assert "27.7.0-beta.1 v31 milestone with live v31_samgov_sbom_sca_itar_rollups" in spec
    single = [ln for ln in spec.splitlines() if ln.startswith("SINGLE_OBJECTS = ")][0]
    openapi = (ROOT / "docs" / "api" / "openapi-v1.json").read_text()
    assert "v31_samgov_sbom_sca_itar_rollups" in openapi
    assert "v30_federal_feeds_mmas_cmmc2_fedramp20x_rollups" in openapi
    readme = (ROOT / "docs" / "api" / "README.md").read_text()
    assert "v31_samgov_sbom_sca_itar_rollups" in readme and "v31_milestone" in readme
    for ep in ENDPOINTS.values():
        assert f"('GET', '{ep}')" in single, ep
        assert f'"{ep}"' in openapi, ep


def test_buyer_docs_reflect_v31():
    scrub = _scrub()
    for rel in BUYER_DOCS:
        text = (ROOT / rel).read_text()
        assert "Certification Pack v31" in text, rel
        assert "27.7.0-beta.1" in text, rel
        assert "v2670" in text, rel
        assert "SAM.gov" in text, rel
        assert "ITAR" in text, rel
        assert not scrub.find_terms(text), rel
        low = text.lower()
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
    matrix = (ROOT / "docs" / "TESTING-MATRIX.md").read_text()
    for tag in ("tests/test_v2620_cert_pack_v30.py", "tests/test_v2670_cert_pack_v31.py"):
        assert tag in matrix


def test_master_backlog_exists_with_v31_milestone_references():
    p = ROOT / "docs" / "BACKLOG.md"
    assert p.exists()
    text = p.read_text()
    for needle in ("Current Release Baseline", "Active Engineering Wave", "v1.0 GA Hard Exit Checklist",
                   "On Hold / Deferred", "27.6.0-beta.1", "27.7.0-beta.1", "Certification Pack v30",
                   "Certification Pack v31", "v31_samgov_sbom_sca_itar_rollups", "v2630", "v2640", "v2650",
                   "v2660", "v2670", "live SAM.gov HTTP 200", "live NVD 2.0 HTTP 200", "SAM.gov", "NVD 2.0",
                   "SCA / DBA", "ITAR / EAR", "AWS / Azure / GCP", "Paused / held", "Remaining free-work swarm",
                   "B-77", "B-79"):
        assert needle in text, needle
    assert "Certification Pack v31 rollup once the next GovCon wave lands. **Queued**" not in text
    scrub = _scrub()
    assert not scrub.find_terms(text)
    low = text.lower()
    for bad in FORBIDDEN + BANNED_SUBSTRINGS:
        assert bad not in low, bad


def test_modified_sources_scrub_clean_and_use_static_sql():
    scrub = _scrub()
    for rel in ("app/p4/exec_scorecard.py", "app/p4/apispec.py", "docs/api/README.md", "docs/api/openapi-v1.json",
                "tests/test_v2670_cert_pack_v31.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    start = src.index("V31_MILESTONE = ")
    end = src.index("def build_enterprise_certification_pack(")
    block = src[start:end].lower()
    for bad in BANNED_SUBSTRINGS:
        assert bad not in block, bad
    assert "FROM " + "{" not in src[start:end]
    test_src = pathlib.Path(__file__).read_text().lower()
    assert "v31_milestone" in test_src
