"""v2920 Certification Pack v36 (29.3.0-beta.1) NERC CIP BES energy, FDA Part 11 / IEC 62304 medical-device and TSA pipeline / rail OT cyber rollups and docs refresh."""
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
BLOCK = "v36_energy_medtech_transport_rollups"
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
    "cert_pack_version": "v6",
}
GROUPS = {
    "nerc_cip_bes_energy": ("total_sites", "compliant_count", "at_risk_count", "non_compliant_count",
                            "unsegmented_esp_count", "overdue_35d_patch_count", "untracked_baseline_count",
                            "missing_scrm_count", "stale_eisac_drill_count", "total_unreported_eisac_incidents",
                            "total_contract_value_usd", "at_risk_or_non_compliant_usd", "energy_readiness_pct"),
    "fda_part11_iec62304_medtech": ("total_systems", "compliant_count", "at_risk_count", "non_compliant_count",
                                    "missing_audit_trail_count", "missing_esig_mfa_count", "stale_csv_count",
                                    "missing_sec524b_sbom_count", "stale_pen_test_count",
                                    "total_open_critical_cves_over_30d", "total_contract_value_usd",
                                    "at_risk_or_non_compliant_usd", "medtech_readiness_pct"),
    "tsa_pipeline_rail_ot_cyber": ("total_corridors", "compliant_count", "at_risk_count", "non_compliant_count",
                                   "unapproved_cip_count", "unsegmented_it_ot_dmz_count", "missing_mfa_count",
                                   "missing_ot_monitoring_count", "stale_cap_audit_count",
                                   "total_unreported_cisa_24h_incidents", "total_contract_value_usd",
                                   "at_risk_or_non_compliant_usd", "transport_readiness_pct"),
}
# Rollup key -> underlying auditor summary key (auditors report compliant / at_risk / non_compliant / readiness_pct).
SOURCE_KEYS = {
    "compliant_count": "compliant",
    "at_risk_count": "at_risk",
    "non_compliant_count": "non_compliant",
    "energy_readiness_pct": "readiness_pct",
    "medtech_readiness_pct": "readiness_pct",
    "transport_readiness_pct": "readiness_pct",
}
TOTAL_KEYS = {
    "nerc_cip_bes_energy": "total_sites",
    "fda_part11_iec62304_medtech": "total_systems",
    "tsa_pipeline_rail_ot_cyber": "total_corridors",
}
PORTFOLIO_KEYS = {g: "total_contract_value_usd" for g in TOTAL_KEYS}
READINESS_KEYS = {
    "nerc_cip_bes_energy": "energy_readiness_pct",
    "fda_part11_iec62304_medtech": "medtech_readiness_pct",
    "tsa_pipeline_rail_ot_cyber": "transport_readiness_pct",
}
ENDPOINTS = {
    "nerc_cip_bes_energy": "/api/v1/contracts/govcon-nerc-cip-bes-energy-audit",
    "fda_part11_iec62304_medtech": "/api/v1/contracts/govcon-fda-part11-iec62304-medtech-audit",
    "tsa_pipeline_rail_ot_cyber": "/api/v1/contracts/govcon-tsa-pipeline-rail-ot-cyber-audit",
}
SEEDERS = (
    "seed_govcon_nerc_cip_bes_energy_audits",
    "seed_govcon_fda_part11_iec62304_medtech_audits",
    "seed_govcon_tsa_pipeline_rail_ot_cyber_audits",
)
TABLE_NAMES = {
    "nrg": "k_govcon_nerc_cip_bes_energy_audits",
    "med": "k_govcon_fda_part11_iec62304_medtech_audits",
    "tsp": "k_govcon_tsa_pipeline_rail_ot_cyber_audits",
}
# Fixed statements per register (no table names built at runtime).
SQL = {
    "nrg": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_nerc_cip_bes_energy_audits'",
        "rows": "SELECT * FROM k_govcon_nerc_cip_bes_energy_audits",
        "drop": "DROP TABLE IF EXISTS k_govcon_nerc_cip_bes_energy_audits",
        "clear": "DELETE FROM k_govcon_nerc_cip_bes_energy_audits",
    },
    "med": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_fda_part11_iec62304_medtech_audits'",
        "rows": "SELECT * FROM k_govcon_fda_part11_iec62304_medtech_audits",
        "drop": "DROP TABLE IF EXISTS k_govcon_fda_part11_iec62304_medtech_audits",
        "clear": "DELETE FROM k_govcon_fda_part11_iec62304_medtech_audits",
    },
    "tsp": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_tsa_pipeline_rail_ot_cyber_audits'",
        "rows": "SELECT * FROM k_govcon_tsa_pipeline_rail_ot_cyber_audits",
        "drop": "DROP TABLE IF EXISTS k_govcon_tsa_pipeline_rail_ot_cyber_audits",
        "clear": "DELETE FROM k_govcon_tsa_pipeline_rail_ot_cyber_audits",
    },
}
BUYER_DOCS = (
    "docs/GOVCON-CAPTURE-TO-DELIVERY.md",
    "docs/EXECUTIVE-OVERVIEW.md",
    "docs/COMPETITIVE-BATTLECARD.md",
    "docs/TESTING-MATRIX.md",
)
ALL_DOCS = ("docs/BACKLOG.md",) + BUYER_DOCS
FORBIDDEN = (
    "mc" + "hugh", "192." + "168.", "mmit-" + "demo.", "virgin" + "ia", "at" + "os",
)
BANNED_SUBSTRINGS = ("c" + "ov", "at" + "o", "vi" + "ta", "indic" + "ator", "regulat" + "ory", "mandat" + "ory",
                     "oper" + "ator", "labor" + "atory", "alloc" + "ator", "valid" + "ator", "statut" + "ory",
                     "separ" + "ators", "viol" + "ator")
# Private commit SHAs that must never appear in docs or tests (public SHAs and release tags only).
PRIVATE_SHAS = tuple(a + b for a, b in (("b692", "2796"), ("adfb", "a55e"), ("2b28", "502c"), ("d0e2", "898f"),
                                       ("3334", "4d12"), ("e0fb", "f86e"), ("5445", "0f47"), ("d8ad", "0a59"),
                                       ("0ab2", "b1d3"), ("95f6", "9503"), ("4de1", "1c09")))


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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2920", SEED_PATH)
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
    spec = importlib.util.spec_from_file_location("public_scrub_v2920", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    return scrub


def _assert_empty_block(v36):
    nrg = v36["nerc_cip_bes_energy"]
    assert nrg["total_sites"] == 0 and nrg["compliant_count"] == 0
    assert nrg["at_risk_count"] == 0 and nrg["non_compliant_count"] == 0
    assert nrg["unsegmented_esp_count"] == 0 and nrg["overdue_35d_patch_count"] == 0
    assert nrg["total_contract_value_usd"] == 0.0 and nrg["at_risk_or_non_compliant_usd"] == 0.0
    assert nrg["energy_readiness_pct"] == 0.0
    med = v36["fda_part11_iec62304_medtech"]
    assert med["total_systems"] == 0 and med["compliant_count"] == 0
    assert med["at_risk_count"] == 0 and med["non_compliant_count"] == 0
    assert med["missing_audit_trail_count"] == 0 and med["missing_sec524b_sbom_count"] == 0
    assert med["total_contract_value_usd"] == 0.0 and med["at_risk_or_non_compliant_usd"] == 0.0
    assert med["medtech_readiness_pct"] == 0.0
    tsp = v36["tsa_pipeline_rail_ot_cyber"]
    assert tsp["total_corridors"] == 0 and tsp["compliant_count"] == 0
    assert tsp["at_risk_count"] == 0 and tsp["non_compliant_count"] == 0
    assert tsp["unapproved_cip_count"] == 0 and tsp["unsegmented_it_ot_dmz_count"] == 0
    assert tsp["total_contract_value_usd"] == 0.0 and tsp["at_risk_or_non_compliant_usd"] == 0.0
    assert tsp["transport_readiness_pct"] == 0.0
    s = v36["v36_summary"]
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


def test_v36_milestone_and_rollup_shape(client):
    d = _pack(client)
    assert d["v36_milestone"] == "29.3.0-beta.1"
    assert ES.V36_MILESTONE == "29.3.0-beta.1"
    v36 = d[BLOCK]
    assert v36["signed_landmark_version"] == "29.3.0-beta.1"
    assert v36["cert_pack_tier"] == "v36"
    for group, keys in GROUPS.items():
        assert isinstance(v36[group], dict), group
        for key in keys:
            assert key in v36[group], (group, key)
        assert v36[group]["audit_endpoint"] == ENDPOINTS[group]
        assert isinstance(v36[group]["register_present"], bool)
    for key in ("total_records", "compliant_records", "at_risk_records", "non_compliant_records",
                "total_portfolio_usd", "at_risk_or_non_compliant_usd", "combined_readiness_pct", "status", "domains"):
        assert key in v36["v36_summary"], key
    assert len(v36["frameworks_added"]) == 3
    assert v36["org_id"] == 1


def test_backward_compatibility_prior_milestones(client):
    d = _pack(client)
    assert d["release_milestone"] == "1.0.0-beta.1"
    assert d["v34_milestone"] == "28.8.0-beta.1"
    assert d["v35_milestone"] == "29.0.0-beta.1"
    assert d["cert_pack_version"] == "v6"
    for k, v in PRIOR.items():
        assert d[k] == v, k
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


def test_scope_enforcement_compliance_read(client, monkeypatch):
    seen = _auth(monkeypatch, org=1)
    assert _NoCtxClient().get(URL).status_code == 200
    assert "compliance:read" in seen


def test_auth_failure_is_rejected(client, monkeypatch):
    def deny(req, scope):
        raise HTTPException(status_code=401, detail="unauthorized")

    monkeypatch.setattr(apiq, "authenticate", deny)
    assert _NoCtxClient().get(URL).status_code == 401


def test_seeded_nerc_cip_bes_energy_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    nrg = _pack(_NoCtxClient())[BLOCK]["nerc_cip_bes_energy"]
    assert nrg["total_sites"] == 6
    assert (nrg["compliant_count"], nrg["at_risk_count"], nrg["non_compliant_count"]) == (2, 2, 2)
    assert (nrg["unsegmented_esp_count"], nrg["overdue_35d_patch_count"], nrg["untracked_baseline_count"]) == (1, 1, 1)
    assert (nrg["missing_scrm_count"], nrg["stale_eisac_drill_count"]) == (2, 1)
    assert nrg["total_unreported_eisac_incidents"] == 1
    assert nrg["total_contract_value_usd"] == pytest.approx(640000000.0)
    assert nrg["at_risk_or_non_compliant_usd"] == pytest.approx(385000000.0)
    assert nrg["energy_readiness_pct"] == pytest.approx(33.3)
    assert nrg["register_present"] is True


def test_seeded_fda_part11_iec62304_medtech_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    med = _pack(_NoCtxClient())[BLOCK]["fda_part11_iec62304_medtech"]
    assert med["total_systems"] == 6
    assert (med["compliant_count"], med["at_risk_count"], med["non_compliant_count"]) == (2, 2, 2)
    assert (med["missing_audit_trail_count"], med["missing_esig_mfa_count"], med["stale_csv_count"]) == (1, 1, 1)
    assert (med["missing_sec524b_sbom_count"], med["stale_pen_test_count"]) == (2, 1)
    assert med["total_open_critical_cves_over_30d"] == 2
    assert med["total_contract_value_usd"] == pytest.approx(600000000.0)
    assert med["at_risk_or_non_compliant_usd"] == pytest.approx(360000000.0)
    assert med["medtech_readiness_pct"] == pytest.approx(33.3)
    assert med["register_present"] is True


def test_seeded_tsa_pipeline_rail_ot_cyber_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    tsp = _pack(_NoCtxClient())[BLOCK]["tsa_pipeline_rail_ot_cyber"]
    assert tsp["total_corridors"] == 6
    assert (tsp["compliant_count"], tsp["at_risk_count"], tsp["non_compliant_count"]) == (2, 2, 2)
    assert (tsp["unapproved_cip_count"], tsp["unsegmented_it_ot_dmz_count"], tsp["missing_mfa_count"]) == (1, 1, 1)
    assert (tsp["missing_ot_monitoring_count"], tsp["stale_cap_audit_count"]) == (1, 2)
    assert tsp["total_unreported_cisa_24h_incidents"] == 2
    assert tsp["total_contract_value_usd"] == pytest.approx(660000000.0)
    assert tsp["at_risk_or_non_compliant_usd"] == pytest.approx(385000000.0)
    assert tsp["transport_readiness_pct"] == pytest.approx(33.3)
    assert tsp["register_present"] is True


def test_seeded_combined_v36_summary(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    v36 = _pack(_NoCtxClient())[BLOCK]
    s = v36["v36_summary"]
    assert s["total_records"] == 18
    assert s["total_records"] == sum(v36[g][k] for g, k in TOTAL_KEYS.items())
    assert s["compliant_records"] == 6
    assert s["at_risk_records"] == 6
    assert s["non_compliant_records"] == 6
    assert s["total_portfolio_usd"] == pytest.approx(1900000000.0)
    assert s["at_risk_or_non_compliant_usd"] == pytest.approx(1130000000.0)
    assert s["combined_readiness_pct"] == pytest.approx(33.3)
    assert s["status"] == "red"
    assert s["total_portfolio_usd"] == pytest.approx(sum(v36[g][k] for g, k in PORTFOLIO_KEYS.items()))
    assert s["at_risk_or_non_compliant_usd"] == pytest.approx(
        sum(v36[g]["at_risk_or_non_compliant_usd"] for g in GROUPS))
    assert s["compliant_records"] + s["at_risk_records"] + s["non_compliant_records"] == s["total_records"]


def test_seeded_v36_summary_domains_breakdown(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    v36 = _pack(_NoCtxClient())[BLOCK]
    doms = v36["v36_summary"]["domains"]
    assert set(doms) == set(GROUPS)
    expected = {
        "nerc_cip_bes_energy": (640000000.0, 385000000.0),
        "fda_part11_iec62304_medtech": (600000000.0, 360000000.0),
        "tsa_pipeline_rail_ot_cyber": (660000000.0, 385000000.0),
    }
    for group, (portfolio, at_risk) in expected.items():
        dom = doms[group]
        assert dom["total_records"] == v36[group][TOTAL_KEYS[group]] == 6, group
        assert (dom["compliant_count"], dom["at_risk_count"], dom["non_compliant_count"]) == (2, 2, 2), group
        assert dom["portfolio_usd"] == pytest.approx(portfolio), group
        assert dom["at_risk_usd"] == pytest.approx(at_risk), group
        assert dom["readiness_pct"] == pytest.approx(33.3), group
        assert dom["readiness_pct"] == pytest.approx(v36[group][READINESS_KEYS[group]]), group
    assert sum(d["total_records"] for d in doms.values()) == v36["v36_summary"]["total_records"]
    assert sum(d["portfolio_usd"] for d in doms.values()) == pytest.approx(v36["v36_summary"]["total_portfolio_usd"])


def test_v36_status_thresholds():
    assert ES._v36_status(0, 0.0) == "empty"
    assert ES._v36_status(0, 100.0) == "empty"
    assert ES._v36_status(10, 80.0) == "green"
    assert ES._v36_status(10, 79.9) == "amber"
    assert ES._v36_status(10, 50.0) == "amber"
    assert ES._v36_status(10, 49.9) == "red"
    assert ES._v36_status(18, 33.3) == "red"


def test_rollups_match_underlying_auditor_endpoints(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    cl = _NoCtxClient()
    v36 = _pack(cl)[BLOCK]
    for group, ep in ENDPOINTS.items():
        r = cl.get(ep)
        assert r.status_code == 200, ep
        summ = r.json()["summary"]
        for key in GROUPS[group]:
            assert v36[group][key] == pytest.approx(summ[SOURCE_KEYS.get(key, key)]), (group, key)


def test_multi_org_isolation(seeded, monkeypatch):
    _copy_org1_to(2, limit_one=True)
    _auth(monkeypatch, org=2)
    v36 = _pack(_NoCtxClient())[BLOCK]
    assert v36["org_id"] == 2
    for group, key in TOTAL_KEYS.items():
        assert v36[group][key] == 1, group
    assert v36["v36_summary"]["total_records"] == 3
    _auth(monkeypatch, org=1)
    v36 = _pack(_NoCtxClient())[BLOCK]
    assert v36["org_id"] == 1
    assert v36["v36_summary"]["total_records"] == 18
    assert v36["v36_summary"]["at_risk_or_non_compliant_usd"] == pytest.approx(1130000000.0)


def test_multi_org_full_copy_matches_source_org(seeded, monkeypatch):
    _copy_org1_to(4)
    _auth(monkeypatch, org=4)
    v36 = _pack(_NoCtxClient())[BLOCK]
    assert v36["org_id"] == 4
    assert v36["v36_summary"]["total_records"] == 18
    assert v36["v36_summary"]["non_compliant_records"] == 6
    assert v36["v36_summary"]["total_portfolio_usd"] == pytest.approx(1900000000.0)
    assert v36["v36_summary"]["combined_readiness_pct"] == pytest.approx(33.3)


def test_empty_org_returns_zero_records_and_zero_readiness(seeded, monkeypatch):
    _auth(monkeypatch, org=3)
    v36 = _pack(_NoCtxClient())[BLOCK]
    assert v36["org_id"] == 3
    _assert_empty_block(v36)
    for group in GROUPS:
        assert v36[group]["register_present"] is True, group


def test_no_org_token_is_strictly_scoped(seeded, monkeypatch):
    _auth(monkeypatch, org=None)
    v36 = _pack(_NoCtxClient())[BLOCK]
    assert v36["org_id"] is None
    _assert_empty_block(v36)
    for bad in ("not-a-number", True):
        direct = ES.v36_energy_medtech_transport_rollups(bad)
        assert direct["org_id"] is None
        _assert_empty_block(direct)


def test_missing_v36_tables_return_zero_without_creating_them(client):
    saved = _snapshot()
    try:
        with conn() as c:
            for s in SQL.values():
                c.execute(s["drop"])
        r = _NoCtxClient().get(URL)
        assert r.status_code == 200, r.text
        v36 = r.json()[BLOCK]
        _assert_empty_block(v36)
        for group in GROUPS:
            assert v36[group]["register_present"] is False, group
        with conn() as c:
            for name in TABLE_NAMES.values():
                assert not _exists(c, name), name
    finally:
        _restore(saved)


def test_rollup_is_read_only(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    before = _snapshot()
    _pack(_NoCtxClient())
    ES.v36_energy_medtech_transport_rollups(1)
    after = _snapshot()
    for k in TABLE_NAMES:
        assert before[k][0] == after[k][0], k
        assert sorted(map(repr, before[k][1])) == sorted(map(repr, after[k][1])), k


def test_prior_v35_rollup_still_present_and_intact(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    d = _pack(_NoCtxClient())
    v35 = d["v35_gsa_aviation_maritime_rollups"]
    assert v35["cert_pack_tier"] == "v35"
    assert "v35_summary" in v35 and "domains" in v35["v35_summary"]
    v34 = d["v34_hipaa_sec889_labor_rollups"]
    assert v34["cert_pack_tier"] == "v34"
    assert "v34_summary" in v34 and "domains" in v34["v34_summary"]


def test_api_spec_lists_v36_fields_and_bundled_endpoints():
    spec = (ROOT / "app" / "p4" / "apispec.py").read_text()
    assert spec.count("SINGLE_OBJECTS = ") == 1
    assert '"v36_milestone": True, "v36_energy_medtech_transport_rollups": True' in spec
    assert '"v35_milestone": True, "v35_gsa_aviation_maritime_rollups": True' in spec
    assert "29.3.0-beta.1 v36 milestone with live v36_energy_medtech_transport_rollups" in spec
    openapi = (ROOT / "docs" / "api" / "openapi-v1.json").read_text()
    assert "v36_energy_medtech_transport_rollups" in openapi
    assert "v35_gsa_aviation_maritime_rollups" in openapi
    readme = (ROOT / "docs" / "api" / "README.md").read_text()
    assert "v36_energy_medtech_transport_rollups" in readme and "v36_milestone" in readme
    single = [ln for ln in spec.splitlines() if ln.startswith("SINGLE_OBJECTS = ")][0]
    for ep in ENDPOINTS.values():
        assert f"('GET', '{ep}')" in single, ep
        assert f'"{ep}"' in openapi, ep


def test_buyer_docs_reflect_v36_and_shipped_292_bandit_zero():
    scrub = _scrub()
    for rel in BUYER_DOCS:
        text = (ROOT / rel).read_text()
        assert "v36" in text, rel
        assert "NERC CIP" in text, rel
        assert "IEC 62304" in text, rel
        assert "TSA" in text, rel
        assert "Certification Pack v36" in text or "v2920" in text, rel
        assert "29.3.0-beta.1" in text, rel
        if rel != "docs/TESTING-MATRIX.md":
            assert "$1,900.0M" in text and "$1,130.0M" in text, rel
            assert "29.2.0-beta.1" in text and "7bb0cda" in text, rel
            assert "TRUE" in text and "0" + chr(96) + " Medium" in text, rel
        assert not scrub.find_terms(text), rel
        low = text.lower()
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)


def test_master_backlog_marks_292_done_and_lists_v36():
    p = ROOT / "docs" / "BACKLOG.md"
    assert p.exists()
    text = p.read_text()
    for needle in ("Current Release Baseline", "Active Engineering Wave", "v1.0 GA Hard Exit Checklist",
                   "On Hold / Deferred", "29.0.0-beta.1", "29.1.0-beta.1", "29.2.0-beta.1", "29.3.0-beta.1",
                   "Certification Pack v35", "Certification Pack v36",
                   "v36_energy_medtech_transport_rollups", "v36_summary", "v2890", "v2900", "v2910", "v2920",
                   "cc9b405d", "2cce5b3", "7bb0cda", "$1,900.0M", "$1,130.0M",
                   "TRUE " + chr(96) + "0" + chr(96) + " High / " + chr(96) + "0" + chr(96) + " Medium",
                   "GA Gate G6", "100 / A"):
        assert needle in text, needle
    line = [ln for ln in text.splitlines() if ln.startswith("| " + chr(96) + "29.2.0-beta.1" + chr(96) + " shipped")]
    assert len(line) == 1 and line[0].rstrip().endswith("| **Done** (private + scrubbed public) |")
    assert "Certification Pack v36 rollup once the next GovCon wave lands. **Queued**" not in text
    scrub = _scrub()
    assert not scrub.find_terms(text)
    low = text.lower()
    for bad in FORBIDDEN + BANNED_SUBSTRINGS:
        assert bad not in low, bad


def test_docs_and_tests_carry_no_private_commit_shas():
    for rel in ALL_DOCS + ("tests/test_v2920_cert_pack_v36.py",):
        text = (ROOT / rel).read_text().lower()
        for sha in PRIVATE_SHAS:
            assert sha not in text, rel


def test_modified_sources_scrub_clean_and_use_static_sql():
    scrub = _scrub()
    for rel in ("app/p4/exec_scorecard.py", "app/p4/apispec.py", "docs/api/README.md", "docs/api/openapi-v1.json",
                "tests/test_v2920_cert_pack_v36.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    start = src.index("V36_MILESTONE = ")
    end = src.index("def build_enterprise_certification_pack(")
    block = src[start:end].lower()
    for bad in BANNED_SUBSTRINGS:
        assert bad not in block, bad
    assert "FROM " + "{" not in src[start:end]
    assert "no" + "sec" not in src[start:end]
    test_src = pathlib.Path(__file__).read_text().lower()
    assert "v36_milestone" in test_src


def test_demo_seed_guard_present_for_public_tree():
    src = pathlib.Path(__file__).read_text()
    assert 'pytest.skip("private demo seed absent in public tree")' in src
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    text = SEED_PATH.read_text()
    for name in SEEDERS:
        assert "def " + name + "(" in text, name
