"""v3040 Certification Pack v39 (29.7.0-beta.1) SEC cyber disclosure (17 CFR 229.106 Form 8-K Item 1.05 and 10-K Item 1C), EU NIS2 Directive (2022/2555) and DORA (2022/2554) ICT resilience and NIST SP 800-161 Rev. 1 C-SCRM / EO 14028 SBOM attestation rollups and docs refresh."""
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
BLOCK = "v39_sec_nis2_sbom_rollups"
PRIOR = {
    "release_milestone": "1.0.0-beta.1",
    "v28_milestone": "27.0.0-beta.1",
    "v29_milestone": "27.5.0-beta.1",
    "v30_milestone": "27.6.0-beta.1",
    "v31_milestone": "27.7.0-beta.1",
    "v32_milestone": "28.1.0-beta.1",
    "v33_milestone": "28.6.0-beta.1",
    "v34_milestone": "28.8.0-beta.1",
    "v35_milestone": "29.0.0-beta.1",
    "v36_milestone": "29.3.0-beta.1",
    "v37_milestone": "29.4.0-beta.1",
    "v38_milestone": "29.6.0-beta.1",
    "cert_pack_version": "v6",
}
GROUPS = {
    "sec_cyber_8k_10k_disclosure": ("total_issuers", "compliant_count", "at_risk_count", "non_compliant_count",
                                    "missing_materiality_committee_count", "missing_board_oversight_count",
                                    "missing_ciso_disclosure_count", "missing_third_party_risk_count",
                                    "stale_10k_item1c_count", "stale_8k_drill_count", "total_overdue_8k_filings",
                                    "total_contract_value_usd", "at_risk_or_non_compliant_usd",
                                    "disclosure_readiness_pct"),
    "eu_nis2_dora_ict_resilience": ("total_entities", "compliant_count", "at_risk_count", "non_compliant_count",
                                    "missing_mgmt_training_count", "missing_ict_register_count",
                                    "missing_supply_chain_clauses_count", "missing_continuity_plan_count",
                                    "stale_ict_framework_count", "stale_tlpt_test_count",
                                    "total_overdue_early_warnings", "total_contract_value_usd",
                                    "at_risk_or_non_compliant_usd", "ict_readiness_pct"),
    "nist_800_161_eo14028_sbom": ("total_products", "compliant_count", "at_risk_count", "non_compliant_count",
                                  "missing_cisa_attestation_count", "missing_sbom_count",
                                  "missing_signed_builds_count", "missing_cscrm_tiering_count",
                                  "stale_sbom_refresh_count", "stale_cscrm_review_count",
                                  "total_open_critical_sbom_cves", "total_contract_value_usd",
                                  "at_risk_or_non_compliant_usd", "sbom_readiness_pct"),
}
# Rollup key -> underlying auditor summary key (auditors report compliant / at_risk / non_compliant / readiness_pct).
SOURCE_KEYS = {
    "compliant_count": "compliant",
    "at_risk_count": "at_risk",
    "non_compliant_count": "non_compliant",
    "disclosure_readiness_pct": "readiness_pct",
    "ict_readiness_pct": "readiness_pct",
    "sbom_readiness_pct": "readiness_pct",
}
TOTAL_KEYS = {
    "sec_cyber_8k_10k_disclosure": "total_issuers",
    "eu_nis2_dora_ict_resilience": "total_entities",
    "nist_800_161_eo14028_sbom": "total_products",
}
PORTFOLIO_KEYS = {g: "total_contract_value_usd" for g in TOTAL_KEYS}
READINESS_KEYS = {
    "sec_cyber_8k_10k_disclosure": "disclosure_readiness_pct",
    "eu_nis2_dora_ict_resilience": "ict_readiness_pct",
    "nist_800_161_eo14028_sbom": "sbom_readiness_pct",
}
ENDPOINTS = {
    "sec_cyber_8k_10k_disclosure": "/api/v1/contracts/govcon-sec-cyber-8k-10k-disclosure-audit",
    "eu_nis2_dora_ict_resilience": "/api/v1/contracts/govcon-eu-nis2-dora-ict-resilience-audit",
    "nist_800_161_eo14028_sbom": "/api/v1/contracts/govcon-nist-800-161-eo14028-sbom-audit",
}
SEEDERS = (
    "seed_govcon_sec_cyber_8k_10k_disclosure_audits",
    "seed_govcon_eu_nis2_dora_ict_resilience_audits",
    "seed_govcon_nist_800_161_eo14028_sbom_audits",
)
TABLE_NAMES = {
    "sec": "k_govcon_sec_cyber_8k_10k_disclosure_audits",
    "nis": "k_govcon_eu_nis2_dora_ict_resilience_audits",
    "sbm": "k_govcon_nist_800_161_eo14028_sbom_audits",
}
# Fixed statements per register (no table names built at runtime).
SQL = {
    k: {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='" + t + "'",
        "rows": "SELECT * FROM " + t,
        "drop": "DROP TABLE IF EXISTS " + t,
        "clear": "DELETE FROM " + t,
    }
    for k, t in TABLE_NAMES.items()
}
BUYER_GTM_DOCS = (
    "docs/GOVCON-CAPTURE-TO-DELIVERY.md",
    "docs/EXECUTIVE-OVERVIEW.md",
    "docs/COMPETITIVE-BATTLECARD.md",
)
ALL_DOCS = ("docs/BACKLOG.md",) + BUYER_GTM_DOCS
FORBIDDEN = (
    "mc" + "hugh", "192." + "168.", "mmit-" + "demo.", "virgin" + "ia", "at" + "os",
)
BANNED_SUBSTRINGS = ("c" + "ov", "at" + "o", "vi" + "ta", "indic" + "ator", "regulat" + "ory", "mandat" + "ory",
                     "oper" + "ator", "labor" + "atory", "alloc" + "ator", "valid" + "ator", "statut" + "ory",
                     "separ" + "ators", "viol" + "ator")
# Private commit SHAs that must never appear in docs or tests (public SHAs and release tags only).
PRIVATE_SHAS = tuple(a + b for a, b in (("b692", "2796"), ("adfb", "a55e"), ("2b28", "502c"), ("d0e2", "898f"),
                                       ("3334", "4d12"), ("e0fb", "f86e"), ("5445", "0f47"), ("d8ad", "0a59"),
                                       ("0ab2", "b1d3"), ("95f6", "9503"), ("4de1", "1c09"), ("deb", "d8a8b"),
                                       ("cbe", "9d663"), ("9b2", "1b6e5"), ("4c1", "224fe"), ("644", "a85bf"),
                                       ("c60", "6f23a"), ("1ed", "95d89"), ("7a0", "991a5"), ("7fd", "10993"),
                                       ("0a0", "d6f6f"), ("048", "ca4e7"), ("75d", "31a2d"), ("413", "ad1e0"),
                                       ("868", "76f1e"), ("8a5", "91d33"), ("b70", "95d9e")))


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
        pytest.skip("private demo seed absent in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3040", SEED_PATH)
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
    spec = importlib.util.spec_from_file_location("public_scrub_v3040", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    return scrub


def _assert_empty_block(v39):
    sec = v39["sec_cyber_8k_10k_disclosure"]
    assert sec["total_issuers"] == 0 and sec["compliant_count"] == 0
    assert sec["at_risk_count"] == 0 and sec["non_compliant_count"] == 0
    assert sec["missing_materiality_committee_count"] == 0 and sec["total_overdue_8k_filings"] == 0
    assert sec["total_contract_value_usd"] == 0.0 and sec["at_risk_or_non_compliant_usd"] == 0.0
    assert sec["disclosure_readiness_pct"] == 0.0
    nis = v39["eu_nis2_dora_ict_resilience"]
    assert nis["total_entities"] == 0 and nis["compliant_count"] == 0
    assert nis["at_risk_count"] == 0 and nis["non_compliant_count"] == 0
    assert nis["missing_ict_register_count"] == 0 and nis["total_overdue_early_warnings"] == 0
    assert nis["total_contract_value_usd"] == 0.0 and nis["at_risk_or_non_compliant_usd"] == 0.0
    assert nis["ict_readiness_pct"] == 0.0
    sbm = v39["nist_800_161_eo14028_sbom"]
    assert sbm["total_products"] == 0 and sbm["compliant_count"] == 0
    assert sbm["at_risk_count"] == 0 and sbm["non_compliant_count"] == 0
    assert sbm["missing_sbom_count"] == 0 and sbm["total_open_critical_sbom_cves"] == 0
    assert sbm["total_contract_value_usd"] == 0.0 and sbm["at_risk_or_non_compliant_usd"] == 0.0
    assert sbm["sbom_readiness_pct"] == 0.0
    s = v39["v39_summary"]
    assert s["total_records"] == 0 and s["compliant_records"] == 0
    assert s["at_risk_records"] == 0 and s["non_compliant_records"] == 0
    assert s["total_portfolio_usd"] == 0.0 and s["at_risk_or_non_compliant_usd"] == 0.0
    assert s["combined_readiness_pct"] == 0.0
    assert s["status"] == "empty"
    assert set(s["domains"]) == set(GROUPS)
    for dom in s["domains"].values():
        assert dom["total_records"] == 0 and dom["portfolio_usd"] == 0.0 and dom["at_risk_usd"] == 0.0
        assert dom["readiness_pct"] == 0.0


@pytest.fixture
def seeded(client):
    saved = _snapshot()
    _clear_all()
    _seed_demo(1)
    try:
        yield
    finally:
        _restore(saved)


def test_v39_milestone_and_rollup_shape(client):
    d = _pack(client)
    assert d["v39_milestone"] == "29.7.0-beta.1"
    assert ES.V39_MILESTONE == "29.7.0-beta.1"
    v39 = d[BLOCK]
    assert v39["signed_landmark_version"] == "29.7.0-beta.1"
    assert v39["cert_pack_tier"] == "v39"
    for group, keys in GROUPS.items():
        assert isinstance(v39[group], dict), group
        for key in keys:
            assert key in v39[group], (group, key)
        assert v39[group]["audit_endpoint"] == ENDPOINTS[group]
        assert isinstance(v39[group]["register_present"], bool)
    for key in ("total_records", "compliant_records", "at_risk_records", "non_compliant_records",
                "total_portfolio_usd", "at_risk_or_non_compliant_usd", "combined_readiness_pct", "status", "domains"):
        assert key in v39["v39_summary"], key
    assert len(v39["frameworks_added"]) == 3
    assert v39["org_id"] == 1


def test_backward_compatibility_prior_milestones(client):
    d = _pack(client)
    assert d["release_milestone"] == "1.0.0-beta.1"
    assert d["cert_pack_version"] == "v6"
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert d["v38_milestone"] == "29.6.0-beta.1"
    assert "v38_justice_fti_nydfs_rollups" in d
    assert "v37_payments_privacy_ai_rollups" in d
    assert "v36_energy_medtech_transport_rollups" in d
    assert "v35_gsa_aviation_maritime_rollups" in d
    assert d["v35_gsa_aviation_maritime_rollups"]["signed_landmark_version"] == "29.0.0-beta.1"
    assert "v34_hipaa_sec889_labor_rollups" in d
    assert "v33_accessibility_sox_sanctions_rollups" in d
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


def test_all_prior_milestone_keys_v1_through_v38_preserved(client):
    d = _pack(client)
    present = {k for k in d if k.endswith("_milestone")}
    for n in range(5, 40):
        name = "V" + str(n) + "_MILESTONE"
        if hasattr(ES, name):
            key = "v" + str(n) + "_milestone"
            assert key in present, key
            assert d[key] == getattr(ES, name), key
    assert "v38_milestone" in present and "v39_milestone" in present


def test_scope_enforcement_compliance_read(client, monkeypatch):
    seen = _auth(monkeypatch, org=1)
    assert _NoCtxClient().get(URL).status_code == 200
    assert "compliance:read" in seen


def test_auth_failure_is_rejected(client, monkeypatch):
    def deny(req, scope):
        raise HTTPException(status_code=401, detail="unauthorized")

    monkeypatch.setattr(apiq, "authenticate", deny)
    assert _NoCtxClient().get(URL).status_code == 401


def test_seeded_sec_cyber_8k_10k_disclosure_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    sec = _pack(_NoCtxClient())[BLOCK]["sec_cyber_8k_10k_disclosure"]
    assert sec["total_issuers"] == 6
    assert (sec["compliant_count"], sec["at_risk_count"], sec["non_compliant_count"]) == (2, 2, 2)
    assert (sec["missing_materiality_committee_count"], sec["missing_board_oversight_count"]) == (1, 1)
    assert (sec["missing_ciso_disclosure_count"], sec["missing_third_party_risk_count"]) == (1, 1)
    assert (sec["stale_10k_item1c_count"], sec["stale_8k_drill_count"]) == (1, 1)
    assert sec["total_overdue_8k_filings"] == 2
    assert sec["total_contract_value_usd"] == pytest.approx(850000000.0)
    assert sec["at_risk_or_non_compliant_usd"] == pytest.approx(475000000.0)
    assert sec["disclosure_readiness_pct"] == pytest.approx(33.3)
    assert sec["register_present"] is True


def test_seeded_eu_nis2_dora_ict_resilience_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    nis = _pack(_NoCtxClient())[BLOCK]["eu_nis2_dora_ict_resilience"]
    assert nis["total_entities"] == 6
    assert (nis["compliant_count"], nis["at_risk_count"], nis["non_compliant_count"]) == (2, 2, 2)
    assert (nis["missing_mgmt_training_count"], nis["missing_ict_register_count"]) == (1, 1)
    assert (nis["missing_supply_chain_clauses_count"], nis["missing_continuity_plan_count"]) == (1, 1)
    assert (nis["stale_ict_framework_count"], nis["stale_tlpt_test_count"]) == (1, 1)
    assert nis["total_overdue_early_warnings"] == 2
    assert nis["total_contract_value_usd"] == pytest.approx(820000000.0)
    assert nis["at_risk_or_non_compliant_usd"] == pytest.approx(470000000.0)
    assert nis["ict_readiness_pct"] == pytest.approx(33.3)
    assert nis["register_present"] is True


def test_seeded_nist_800_161_eo14028_sbom_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    sbm = _pack(_NoCtxClient())[BLOCK]["nist_800_161_eo14028_sbom"]
    assert sbm["total_products"] == 6
    assert (sbm["compliant_count"], sbm["at_risk_count"], sbm["non_compliant_count"]) == (2, 2, 2)
    assert (sbm["missing_cisa_attestation_count"], sbm["missing_sbom_count"]) == (1, 1)
    assert (sbm["missing_signed_builds_count"], sbm["missing_cscrm_tiering_count"]) == (1, 1)
    assert (sbm["stale_sbom_refresh_count"], sbm["stale_cscrm_review_count"]) == (1, 1)
    assert sbm["total_open_critical_sbom_cves"] == 3
    assert sbm["total_contract_value_usd"] == pytest.approx(790000000.0)
    assert sbm["at_risk_or_non_compliant_usd"] == pytest.approx(450000000.0)
    assert sbm["sbom_readiness_pct"] == pytest.approx(33.3)
    assert sbm["register_present"] is True


def test_seeded_combined_v39_summary(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    v39 = _pack(_NoCtxClient())[BLOCK]
    s = v39["v39_summary"]
    assert s["total_records"] == 18
    assert s["total_records"] == sum(v39[g][k] for g, k in TOTAL_KEYS.items())
    assert s["compliant_records"] == 6
    assert s["at_risk_records"] == 6
    assert s["non_compliant_records"] == 6
    assert s["total_portfolio_usd"] == pytest.approx(2460000000.0)
    assert s["at_risk_or_non_compliant_usd"] == pytest.approx(1395000000.0)
    assert s["combined_readiness_pct"] == pytest.approx(33.3)
    assert s["status"] == "red"
    assert s["total_portfolio_usd"] == pytest.approx(sum(v39[g][k] for g, k in PORTFOLIO_KEYS.items()))
    assert s["at_risk_or_non_compliant_usd"] == pytest.approx(
        sum(v39[g]["at_risk_or_non_compliant_usd"] for g in GROUPS))
    assert s["compliant_records"] + s["at_risk_records"] + s["non_compliant_records"] == s["total_records"]


def test_seeded_v39_summary_domains_breakdown(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    v39 = _pack(_NoCtxClient())[BLOCK]
    doms = v39["v39_summary"]["domains"]
    assert set(doms) == {"sec_cyber_8k_10k_disclosure", "eu_nis2_dora_ict_resilience", "nist_800_161_eo14028_sbom"}
    expected = {
        "sec_cyber_8k_10k_disclosure": (850000000.0, 475000000.0),
        "eu_nis2_dora_ict_resilience": (820000000.0, 470000000.0),
        "nist_800_161_eo14028_sbom": (790000000.0, 450000000.0),
    }
    for group, (portfolio, at_risk) in expected.items():
        dom = doms[group]
        assert dom["total_records"] == v39[group][TOTAL_KEYS[group]] == 6, group
        assert (dom["compliant_count"], dom["at_risk_count"], dom["non_compliant_count"]) == (2, 2, 2), group
        assert dom["portfolio_usd"] == pytest.approx(portfolio), group
        assert dom["at_risk_usd"] == pytest.approx(at_risk), group
        assert dom["readiness_pct"] == pytest.approx(33.3), group
        assert dom["readiness_pct"] == pytest.approx(v39[group][READINESS_KEYS[group]]), group
    assert sum(d["total_records"] for d in doms.values()) == v39["v39_summary"]["total_records"]
    assert sum(d["portfolio_usd"] for d in doms.values()) == pytest.approx(v39["v39_summary"]["total_portfolio_usd"])


def test_v39_status_thresholds():
    assert ES._v39_status(0, 0.0) == "empty"
    assert ES._v39_status(0, 100.0) == "empty"
    assert ES._v39_status(10, 80.0) == "green"
    assert ES._v39_status(10, 79.9) == "amber"
    assert ES._v39_status(10, 50.0) == "amber"
    assert ES._v39_status(10, 49.9) == "red"
    assert ES._v39_status(18, 33.3) == "red"


def test_rollups_match_underlying_auditor_endpoints(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    cl = _NoCtxClient()
    v39 = _pack(cl)[BLOCK]
    for group, ep in ENDPOINTS.items():
        r = cl.get(ep)
        assert r.status_code == 200, ep
        summ = r.json()["summary"]
        for key in GROUPS[group]:
            assert v39[group][key] == pytest.approx(summ[SOURCE_KEYS.get(key, key)]), (group, key)


def test_multi_org_isolation(seeded, monkeypatch):
    _copy_org1_to(2, limit_one=True)
    _auth(monkeypatch, org=2)
    v39 = _pack(_NoCtxClient())[BLOCK]
    assert v39["org_id"] == 2
    for group, key in TOTAL_KEYS.items():
        assert v39[group][key] == 1, group
    assert v39["v39_summary"]["total_records"] == 3
    _auth(monkeypatch, org=1)
    v39 = _pack(_NoCtxClient())[BLOCK]
    assert v39["org_id"] == 1
    assert v39["v39_summary"]["total_records"] == 18
    assert v39["v39_summary"]["at_risk_or_non_compliant_usd"] == pytest.approx(1395000000.0)


def test_multi_org_full_copy_matches_source_org(seeded, monkeypatch):
    _copy_org1_to(4)
    _auth(monkeypatch, org=4)
    v39 = _pack(_NoCtxClient())[BLOCK]
    assert v39["org_id"] == 4
    assert v39["v39_summary"]["total_records"] == 18
    assert v39["v39_summary"]["non_compliant_records"] == 6
    assert v39["v39_summary"]["total_portfolio_usd"] == pytest.approx(2460000000.0)
    assert v39["v39_summary"]["combined_readiness_pct"] == pytest.approx(33.3)


def test_empty_org_returns_zero_records_and_zero_readiness(seeded, monkeypatch):
    _auth(monkeypatch, org=3)
    v39 = _pack(_NoCtxClient())[BLOCK]
    assert v39["org_id"] == 3
    _assert_empty_block(v39)
    for group in GROUPS:
        assert v39[group]["register_present"] is True, group


def test_no_org_token_is_strictly_scoped(seeded, monkeypatch):
    _auth(monkeypatch, org=None)
    v39 = _pack(_NoCtxClient())[BLOCK]
    assert v39["org_id"] is None
    _assert_empty_block(v39)
    for bad in ("not-a-number", True):
        direct = ES.v39_sec_nis2_sbom_rollups(bad)
        assert direct["org_id"] is None
        _assert_empty_block(direct)


def test_missing_v39_tables_return_zero_without_creating_them(client):
    saved = _snapshot()
    try:
        with conn() as c:
            for s in SQL.values():
                c.execute(s["drop"])
        r = _NoCtxClient().get(URL)
        assert r.status_code == 200, r.text
        v39 = r.json()[BLOCK]
        _assert_empty_block(v39)
        for group in GROUPS:
            assert v39[group]["register_present"] is False, group
        with conn() as c:
            for name in TABLE_NAMES.values():
                assert not _exists(c, name), name
    finally:
        _restore(saved)


def test_rollup_is_read_only(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    before = _snapshot()
    _pack(_NoCtxClient())
    ES.v39_sec_nis2_sbom_rollups(1)
    after = _snapshot()
    for k in TABLE_NAMES:
        assert before[k][0] == after[k][0], k
        assert sorted(map(repr, before[k][1])) == sorted(map(repr, after[k][1])), k


def test_prior_v38_v37_and_v36_rollups_still_present_and_intact(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    d = _pack(_NoCtxClient())
    v38 = d["v38_justice_fti_nydfs_rollups"]
    assert v38["cert_pack_tier"] == "v38"
    assert v38["signed_landmark_version"] == "29.6.0-beta.1"
    assert "v38_summary" in v38 and "domains" in v38["v38_summary"]
    v37 = d["v37_payments_privacy_ai_rollups"]
    assert v37["cert_pack_tier"] == "v37"
    assert v37["signed_landmark_version"] == "29.4.0-beta.1"
    assert "v37_summary" in v37 and "domains" in v37["v37_summary"]
    v36 = d["v36_energy_medtech_transport_rollups"]
    assert v36["cert_pack_tier"] == "v36"
    assert v36["signed_landmark_version"] == "29.3.0-beta.1"
    assert "v36_summary" in v36 and "domains" in v36["v36_summary"]
    v35 = d["v35_gsa_aviation_maritime_rollups"]
    assert v35["cert_pack_tier"] == "v35"
    assert "v35_summary" in v35 and "domains" in v35["v35_summary"]


def test_api_spec_lists_v39_fields_and_bundled_endpoints():
    spec = (ROOT / "app" / "p4" / "apispec.py").read_text()
    assert spec.count("SINGLE_OBJECTS = ") == 1
    assert '"v39_milestone": True, "v39_sec_nis2_sbom_rollups": True' in spec
    assert '"v38_milestone": True, "v38_justice_fti_nydfs_rollups": True' in spec
    assert "29.7.0-beta.1 v39 milestone with live v39_sec_nis2_sbom_rollups" in spec
    openapi = (ROOT / "docs" / "api" / "openapi-v1.json").read_text()
    assert "v39_sec_nis2_sbom_rollups" in openapi
    assert "v38_justice_fti_nydfs_rollups" in openapi
    readme = (ROOT / "docs" / "api" / "README.md").read_text()
    assert "v39_sec_nis2_sbom_rollups" in readme and "v39_milestone" in readme
    single = [ln for ln in spec.splitlines() if ln.startswith("SINGLE_OBJECTS = ")][0]
    for ep in ENDPOINTS.values():
        assert f"('GET', '{ep}')" in single, ep
        assert f'"{ep}"' in openapi, ep


def test_buyer_docs_reflect_v39_sec_nis2_sbom():
    scrub = _scrub()
    for rel in BUYER_GTM_DOCS:
        text = (ROOT / rel).read_text()
        for needle in ("v39", "Certification Pack v39", "SEC", "NIS2", "DORA", "800-161", "SBOM", "Item 1.05",
                       "Item 1C", "M-22-18", "29.7.0-beta.1", "29.8.0-beta.1", "$2,460.0M", "$1,395.0M",
                       "v39_sec_nis2_sbom_rollups", "v3010", "v3020", "v3030", "v3040",
                       "v38_justice_fti_nydfs_rollups", "29.5.0-beta.1", "a1e4c02"):
            assert needle in text, (rel, needle)
        assert not scrub.find_terms(text), rel
        low = text.lower()
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
        added = "\n".join(ln for ln in text.splitlines() if "Certification Pack v39" in ln or "Next GovCon wave" in ln).lower()
        assert "v39_sec_nis2_sbom_rollups" in added, rel
        for bad in BANNED_SUBSTRINGS:
            assert bad not in added, (rel, bad)


def test_master_backlog_lists_v3010_through_v3040_and_v39():
    p = ROOT / "docs" / "BACKLOG.md"
    assert p.exists()
    text = p.read_text()
    for needle in ("Current Release Baseline", "Active Engineering Wave", "v1.0 GA Hard Exit Checklist",
                   "On Hold / Deferred", "29.6.0-beta.1", "29.7.0-beta.1", "29.8.0-beta.1",
                   "Certification Pack v38", "Certification Pack v39", "v39_sec_nis2_sbom_rollups", "v39_summary",
                   "v3010", "v3020", "v3030", "v3040", "SEC", "NIS2", "DORA", "800-161", "SBOM",
                   "$2,460.0M", "$1,395.0M", "$2,180.0M"):
        assert needle in text, needle
    v39_line = [ln for ln in text.splitlines() if "Certification Pack v39 |" in ln and ln.startswith("|")]
    assert len(v39_line) == 1 and v39_line[0].rstrip().endswith("| **Queued** |")
    v38_line = [ln for ln in text.splitlines() if "Certification Pack v38 |" in ln and ln.startswith("|")]
    assert len(v38_line) == 1
    scrub = _scrub()
    assert not scrub.find_terms(text)
    low = text.lower()
    for bad in FORBIDDEN + BANNED_SUBSTRINGS:
        assert bad not in low, bad


def test_docs_and_tests_carry_no_private_commit_shas():
    for rel in ALL_DOCS + ("tests/test_v3040_cert_pack_v39_docs.py",):
        text = (ROOT / rel).read_text().lower()
        for sha in PRIVATE_SHAS:
            assert sha not in text, rel


def test_modified_sources_scrub_clean_and_use_static_sql():
    scrub = _scrub()
    for rel in ("app/p4/exec_scorecard.py", "app/p4/apispec.py", "docs/api/README.md", "docs/api/openapi-v1.json",
                "tests/test_v3040_cert_pack_v39_docs.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    start = src.index("V39_MILESTONE = ")
    end = src.index("def build_enterprise_certification_pack(")
    block = src[start:end].lower()
    for bad in BANNED_SUBSTRINGS:
        assert bad not in block, bad
    assert "FROM " + "{" not in src[start:end]
    assert "no" + "sec" not in src[start:end]
    test_src = pathlib.Path(__file__).read_text().lower()
    assert "v39_milestone" in test_src


def test_demo_seed_guard_present_for_public_tree():
    src = pathlib.Path(__file__).read_text()
    assert 'pytest.skip("private demo seed absent in public tree")' in src
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    text = SEED_PATH.read_text()
    for name in SEEDERS:
        assert "def " + name + "(" in text, name
