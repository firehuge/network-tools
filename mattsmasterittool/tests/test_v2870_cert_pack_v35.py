"""v2870 Certification Pack v35 (29.0.0-beta.1) GSA MAS / IFF / PRC, AS9100D / DO-178C aviation and USCG MTSA / IMO maritime cyber rollups and docs refresh."""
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
BLOCK = "v35_gsa_aviation_maritime_rollups"
PRIOR = {
    "release_milestone": "1.0.0-beta.1",
    "v28_milestone": "27.0.0-beta.1",
    "v29_milestone": "27.5.0-beta.1",
    "v30_milestone": "27.6.0-beta.1",
    "v31_milestone": "27.7.0-beta.1",
    "v32_milestone": "28.1.0-beta.1",
    "v33_milestone": "28.6.0-beta.1",
    "v34_milestone": "28.8.0-beta.1",
    "cert_pack_version": "v6",
}
GROUPS = {
    "gsa_mas_iff_prc": ("total_schedules", "compliant_count", "at_risk_count", "non_compliant_count",
                        "tdr_enrolled_count", "iff_overdue_count", "iff_shortfall_count", "total_iff_shortfall_usd",
                        "prc_trigger_vehicles", "total_prc_exposure_usd", "stale_catalog_count", "stale_ioa_cav_count",
                        "total_contract_ceiling_usd", "at_risk_or_non_compliant_usd", "gsa_readiness_pct"),
    "as9100d_do178c_aviation": ("total_programs", "compliant_count", "at_risk_count", "non_compliant_count",
                                "dal_a_count", "invalid_as9100d_certs", "stale_surveillance_count",
                                "mcdc_deficiency_count", "missing_do326a_count", "unscreened_as5553_count",
                                "total_open_airworthiness_findings", "total_program_value_usd",
                                "at_risk_or_non_compliant_usd", "aviation_readiness_pct"),
    "mtsa_imo_maritime_cyber": ("total_assets", "compliant_count", "at_risk_count", "non_compliant_count",
                                "missing_cyso_count", "unapproved_cyber_plan_count", "unsegmented_it_ot_count",
                                "missing_mfa_count", "stale_drill_count", "missing_imo_sms_count",
                                "total_unreported_incidents", "total_contract_value_usd",
                                "at_risk_or_non_compliant_usd", "maritime_readiness_pct"),
}
# Rollup key -> underlying auditor summary key (auditors report total_vehicles / total_systems and compliant /
# at_risk / non_compliant / readiness_pct).
SOURCE_KEYS = {
    "total_schedules": "total_vehicles",
    "total_programs": "total_systems",
    "compliant_count": "compliant",
    "at_risk_count": "at_risk",
    "non_compliant_count": "non_compliant",
    "gsa_readiness_pct": "readiness_pct",
    "aviation_readiness_pct": "readiness_pct",
    "maritime_readiness_pct": "readiness_pct",
}
TOTAL_KEYS = {
    "gsa_mas_iff_prc": "total_schedules",
    "as9100d_do178c_aviation": "total_programs",
    "mtsa_imo_maritime_cyber": "total_assets",
}
PORTFOLIO_KEYS = {
    "gsa_mas_iff_prc": "total_contract_ceiling_usd",
    "as9100d_do178c_aviation": "total_program_value_usd",
    "mtsa_imo_maritime_cyber": "total_contract_value_usd",
}
READINESS_KEYS = {
    "gsa_mas_iff_prc": "gsa_readiness_pct",
    "as9100d_do178c_aviation": "aviation_readiness_pct",
    "mtsa_imo_maritime_cyber": "maritime_readiness_pct",
}
ENDPOINTS = {
    "gsa_mas_iff_prc": "/api/v1/contracts/govcon-gsa-mas-iff-prc-audit",
    "as9100d_do178c_aviation": "/api/v1/contracts/govcon-as9100d-do178c-aviation-audit",
    "mtsa_imo_maritime_cyber": "/api/v1/contracts/govcon-mtsa-imo-maritime-cyber-audit",
}
SEEDERS = (
    "seed_govcon_gsa_mas_iff_prc_audits",
    "seed_govcon_as9100d_do178c_aviation_audits",
    "seed_govcon_mtsa_imo_maritime_cyber_audits",
)
TABLE_NAMES = {
    "gsa": "k_govcon_gsa_mas_iff_prc_audits",
    "avn": "k_govcon_as9100d_do178c_aviation_audits",
    "mrt": "k_govcon_mtsa_imo_maritime_cyber_audits",
}
# Fixed statements per register (no table names built at runtime).
SQL = {
    "gsa": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_gsa_mas_iff_prc_audits'",
        "rows": "SELECT * FROM k_govcon_gsa_mas_iff_prc_audits",
        "drop": "DROP TABLE IF EXISTS k_govcon_gsa_mas_iff_prc_audits",
        "clear": "DELETE FROM k_govcon_gsa_mas_iff_prc_audits",
    },
    "avn": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_as9100d_do178c_aviation_audits'",
        "rows": "SELECT * FROM k_govcon_as9100d_do178c_aviation_audits",
        "drop": "DROP TABLE IF EXISTS k_govcon_as9100d_do178c_aviation_audits",
        "clear": "DELETE FROM k_govcon_as9100d_do178c_aviation_audits",
    },
    "mrt": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_mtsa_imo_maritime_cyber_audits'",
        "rows": "SELECT * FROM k_govcon_mtsa_imo_maritime_cyber_audits",
        "drop": "DROP TABLE IF EXISTS k_govcon_mtsa_imo_maritime_cyber_audits",
        "clear": "DELETE FROM k_govcon_mtsa_imo_maritime_cyber_audits",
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
        pytest.skip("private demo seed absent in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2870", SEED_PATH)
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
    spec = importlib.util.spec_from_file_location("public_scrub_v2870", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    return scrub


def _assert_empty_block(v35):
    gsa = v35["gsa_mas_iff_prc"]
    assert gsa["total_schedules"] == 0 and gsa["compliant_count"] == 0
    assert gsa["at_risk_count"] == 0 and gsa["non_compliant_count"] == 0
    assert gsa["tdr_enrolled_count"] == 0 and gsa["iff_overdue_count"] == 0 and gsa["iff_shortfall_count"] == 0
    assert gsa["total_iff_shortfall_usd"] == 0.0 and gsa["total_prc_exposure_usd"] == 0.0
    assert gsa["total_contract_ceiling_usd"] == 0.0 and gsa["at_risk_or_non_compliant_usd"] == 0.0
    assert gsa["gsa_readiness_pct"] == 0.0
    avn = v35["as9100d_do178c_aviation"]
    assert avn["total_programs"] == 0 and avn["compliant_count"] == 0
    assert avn["at_risk_count"] == 0 and avn["non_compliant_count"] == 0
    assert avn["dal_a_count"] == 0 and avn["invalid_as9100d_certs"] == 0
    assert avn["total_program_value_usd"] == 0.0 and avn["at_risk_or_non_compliant_usd"] == 0.0
    assert avn["aviation_readiness_pct"] == 0.0
    mrt = v35["mtsa_imo_maritime_cyber"]
    assert mrt["total_assets"] == 0 and mrt["compliant_count"] == 0
    assert mrt["at_risk_count"] == 0 and mrt["non_compliant_count"] == 0
    assert mrt["missing_cyso_count"] == 0 and mrt["unapproved_cyber_plan_count"] == 0
    assert mrt["total_contract_value_usd"] == 0.0 and mrt["at_risk_or_non_compliant_usd"] == 0.0
    assert mrt["maritime_readiness_pct"] == 0.0
    s = v35["v35_summary"]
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


def test_v35_milestone_and_rollup_shape(client):
    d = _pack(client)
    assert d["v35_milestone"] == "29.0.0-beta.1"
    assert ES.V35_MILESTONE == "29.0.0-beta.1"
    v35 = d[BLOCK]
    assert v35["signed_landmark_version"] == "29.0.0-beta.1"
    assert v35["cert_pack_tier"] == "v35"
    for group, keys in GROUPS.items():
        assert isinstance(v35[group], dict), group
        for key in keys:
            assert key in v35[group], (group, key)
        assert v35[group]["audit_endpoint"] == ENDPOINTS[group]
        assert isinstance(v35[group]["register_present"], bool)
    for key in ("total_records", "compliant_records", "at_risk_records", "non_compliant_records",
                "total_portfolio_usd", "at_risk_or_non_compliant_usd", "combined_readiness_pct", "status", "domains"):
        assert key in v35["v35_summary"], key
    assert len(v35["frameworks_added"]) == 3
    assert v35["org_id"] == 1


def test_backward_compatibility_prior_milestones(client):
    d = _pack(client)
    assert d["release_milestone"] == "1.0.0-beta.1"
    assert d["v33_milestone"] == "28.6.0-beta.1"
    assert d["v34_milestone"] == "28.8.0-beta.1"
    assert d["cert_pack_version"] == "v6"
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert "v34_hipaa_sec889_labor_rollups" in d
    assert d["v34_hipaa_sec889_labor_rollups"]["signed_landmark_version"] == "28.8.0-beta.1"
    assert "v33_accessibility_sox_sanctions_rollups" in d
    assert "v32_capture_protest_evm_rollups" in d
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


def test_seeded_gsa_mas_iff_prc_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    gsa = _pack(_NoCtxClient())[BLOCK]["gsa_mas_iff_prc"]
    assert gsa["total_schedules"] == 6
    assert (gsa["compliant_count"], gsa["at_risk_count"], gsa["non_compliant_count"]) == (2, 2, 2)
    assert (gsa["tdr_enrolled_count"], gsa["iff_overdue_count"], gsa["iff_shortfall_count"]) == (2, 1, 1)
    assert gsa["total_iff_shortfall_usd"] == pytest.approx(12500.0)
    assert (gsa["prc_trigger_vehicles"], gsa["stale_catalog_count"], gsa["stale_ioa_cav_count"]) == (1, 1, 1)
    assert gsa["total_prc_exposure_usd"] == pytest.approx(420000.0)
    assert gsa["total_contract_ceiling_usd"] == pytest.approx(940000000.0)
    assert gsa["at_risk_or_non_compliant_usd"] == pytest.approx(510000000.0)
    assert gsa["gsa_readiness_pct"] == pytest.approx(33.3)
    assert gsa["register_present"] is True


def test_seeded_as9100d_do178c_aviation_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    avn = _pack(_NoCtxClient())[BLOCK]["as9100d_do178c_aviation"]
    assert avn["total_programs"] == 6
    assert (avn["compliant_count"], avn["at_risk_count"], avn["non_compliant_count"]) == (2, 2, 2)
    assert (avn["dal_a_count"], avn["invalid_as9100d_certs"], avn["stale_surveillance_count"]) == (2, 1, 1)
    assert (avn["mcdc_deficiency_count"], avn["missing_do326a_count"], avn["unscreened_as5553_count"]) == (2, 2, 1)
    assert avn["total_open_airworthiness_findings"] == 3
    assert avn["total_program_value_usd"] == pytest.approx(470000000.0)
    assert avn["at_risk_or_non_compliant_usd"] == pytest.approx(240000000.0)
    assert avn["aviation_readiness_pct"] == pytest.approx(33.3)
    assert avn["register_present"] is True


def test_seeded_mtsa_imo_maritime_cyber_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    mrt = _pack(_NoCtxClient())[BLOCK]["mtsa_imo_maritime_cyber"]
    assert mrt["total_assets"] == 6
    assert (mrt["compliant_count"], mrt["at_risk_count"], mrt["non_compliant_count"]) == (2, 2, 2)
    assert (mrt["missing_cyso_count"], mrt["unapproved_cyber_plan_count"], mrt["unsegmented_it_ot_count"]) == (1, 1, 1)
    assert (mrt["missing_mfa_count"], mrt["stale_drill_count"], mrt["missing_imo_sms_count"]) == (1, 1, 1)
    assert mrt["total_unreported_incidents"] == 2
    assert mrt["total_contract_value_usd"] == pytest.approx(520000000.0)
    assert mrt["at_risk_or_non_compliant_usd"] == pytest.approx(300000000.0)
    assert mrt["maritime_readiness_pct"] == pytest.approx(33.3)
    assert mrt["register_present"] is True


def test_seeded_combined_v35_summary(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    v35 = _pack(_NoCtxClient())[BLOCK]
    s = v35["v35_summary"]
    assert s["total_records"] == 18
    assert s["total_records"] == sum(v35[g][k] for g, k in TOTAL_KEYS.items())
    assert s["compliant_records"] == 6
    assert s["at_risk_records"] == 6
    assert s["non_compliant_records"] == 6
    assert s["total_portfolio_usd"] == pytest.approx(1930000000.0)
    assert s["at_risk_or_non_compliant_usd"] == pytest.approx(1050000000.0)
    assert s["combined_readiness_pct"] == pytest.approx(33.3)
    assert s["status"] == "red"
    assert s["total_portfolio_usd"] == pytest.approx(sum(v35[g][k] for g, k in PORTFOLIO_KEYS.items()))
    assert s["at_risk_or_non_compliant_usd"] == pytest.approx(
        sum(v35[g]["at_risk_or_non_compliant_usd"] for g in GROUPS))
    assert s["compliant_records"] + s["at_risk_records"] + s["non_compliant_records"] == s["total_records"]


def test_seeded_v35_summary_domains_breakdown(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    v35 = _pack(_NoCtxClient())[BLOCK]
    doms = v35["v35_summary"]["domains"]
    assert set(doms) == set(GROUPS)
    expected = {
        "gsa_mas_iff_prc": (940000000.0, 510000000.0),
        "as9100d_do178c_aviation": (470000000.0, 240000000.0),
        "mtsa_imo_maritime_cyber": (520000000.0, 300000000.0),
    }
    for group, (portfolio, at_risk) in expected.items():
        dom = doms[group]
        assert dom["total_records"] == v35[group][TOTAL_KEYS[group]] == 6, group
        assert (dom["compliant_count"], dom["at_risk_count"], dom["non_compliant_count"]) == (2, 2, 2), group
        assert dom["portfolio_usd"] == pytest.approx(portfolio), group
        assert dom["at_risk_usd"] == pytest.approx(at_risk), group
        assert dom["readiness_pct"] == pytest.approx(33.3), group
        assert dom["readiness_pct"] == pytest.approx(v35[group][READINESS_KEYS[group]]), group
    assert sum(d["total_records"] for d in doms.values()) == v35["v35_summary"]["total_records"]
    assert sum(d["portfolio_usd"] for d in doms.values()) == pytest.approx(v35["v35_summary"]["total_portfolio_usd"])


def test_v35_status_thresholds():
    assert ES._v35_status(0, 0.0) == "empty"
    assert ES._v35_status(0, 100.0) == "empty"
    assert ES._v35_status(10, 80.0) == "green"
    assert ES._v35_status(10, 79.9) == "amber"
    assert ES._v35_status(10, 50.0) == "amber"
    assert ES._v35_status(10, 49.9) == "red"
    assert ES._v35_status(18, 33.3) == "red"


def test_rollups_match_underlying_auditor_endpoints(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    cl = _NoCtxClient()
    v35 = _pack(cl)[BLOCK]
    for group, ep in ENDPOINTS.items():
        r = cl.get(ep)
        assert r.status_code == 200, ep
        summ = r.json()["summary"]
        for key in GROUPS[group]:
            assert v35[group][key] == pytest.approx(summ[SOURCE_KEYS.get(key, key)]), (group, key)


def test_multi_org_isolation(seeded, monkeypatch):
    _copy_org1_to(2, limit_one=True)
    _auth(monkeypatch, org=2)
    v35 = _pack(_NoCtxClient())[BLOCK]
    assert v35["org_id"] == 2
    for group, key in TOTAL_KEYS.items():
        assert v35[group][key] == 1, group
    assert v35["v35_summary"]["total_records"] == 3
    _auth(monkeypatch, org=1)
    v35 = _pack(_NoCtxClient())[BLOCK]
    assert v35["org_id"] == 1
    assert v35["v35_summary"]["total_records"] == 18
    assert v35["v35_summary"]["at_risk_or_non_compliant_usd"] == pytest.approx(1050000000.0)


def test_multi_org_full_copy_matches_source_org(seeded, monkeypatch):
    _copy_org1_to(4)
    _auth(monkeypatch, org=4)
    v35 = _pack(_NoCtxClient())[BLOCK]
    assert v35["org_id"] == 4
    assert v35["v35_summary"]["total_records"] == 18
    assert v35["v35_summary"]["non_compliant_records"] == 6
    assert v35["v35_summary"]["total_portfolio_usd"] == pytest.approx(1930000000.0)
    assert v35["v35_summary"]["combined_readiness_pct"] == pytest.approx(33.3)


def test_empty_org_returns_zero_records_and_zero_readiness(seeded, monkeypatch):
    _auth(monkeypatch, org=3)
    v35 = _pack(_NoCtxClient())[BLOCK]
    assert v35["org_id"] == 3
    _assert_empty_block(v35)
    for group in GROUPS:
        assert v35[group]["register_present"] is True, group


def test_no_org_token_is_strictly_scoped(seeded, monkeypatch):
    _auth(monkeypatch, org=None)
    v35 = _pack(_NoCtxClient())[BLOCK]
    assert v35["org_id"] is None
    _assert_empty_block(v35)
    for bad in ("not-a-number", True):
        direct = ES.v35_gsa_aviation_maritime_rollups(bad)
        assert direct["org_id"] is None
        _assert_empty_block(direct)


def test_missing_v35_tables_return_zero_without_creating_them(client):
    saved = _snapshot()
    try:
        with conn() as c:
            for s in SQL.values():
                c.execute(s["drop"])
        r = _NoCtxClient().get(URL)
        assert r.status_code == 200, r.text
        v35 = r.json()[BLOCK]
        _assert_empty_block(v35)
        for group in GROUPS:
            assert v35[group]["register_present"] is False, group
        with conn() as c:
            for name in TABLE_NAMES.values():
                assert not _exists(c, name), name
    finally:
        _restore(saved)


def test_rollup_is_read_only(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    before = _snapshot()
    _pack(_NoCtxClient())
    ES.v35_gsa_aviation_maritime_rollups(1)
    after = _snapshot()
    for k in TABLE_NAMES:
        assert before[k][0] == after[k][0], k
        assert sorted(map(repr, before[k][1])) == sorted(map(repr, after[k][1])), k


def test_prior_v34_rollup_still_present_and_intact(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    d = _pack(_NoCtxClient())
    v34 = d["v34_hipaa_sec889_labor_rollups"]
    assert v34["cert_pack_tier"] == "v34"
    assert "v34_summary" in v34 and "domains" in v34["v34_summary"]


def test_api_spec_lists_v35_fields_and_bundled_endpoints():
    spec = (ROOT / "app" / "p4" / "apispec.py").read_text()
    assert spec.count("SINGLE_OBJECTS = ") == 1
    assert '"v35_milestone": True, "v35_gsa_aviation_maritime_rollups": True' in spec
    assert '"v34_milestone": True, "v34_hipaa_sec889_labor_rollups": True' in spec
    assert "29.0.0-beta.1 v35 milestone with live v35_gsa_aviation_maritime_rollups" in spec
    single = [ln for ln in spec.splitlines() if ln.startswith("SINGLE_OBJECTS = ")][0]
    openapi = (ROOT / "docs" / "api" / "openapi-v1.json").read_text()
    assert "v35_gsa_aviation_maritime_rollups" in openapi
    assert "v34_hipaa_sec889_labor_rollups" in openapi
    readme = (ROOT / "docs" / "api" / "README.md").read_text()
    assert "v35_gsa_aviation_maritime_rollups" in readme and "v35_milestone" in readme
    for ep in ENDPOINTS.values():
        assert f"('GET', '{ep}')" in single, ep
        assert f'"{ep}"' in openapi, ep


def test_buyer_docs_reflect_v35_and_bandit_289_count():
    scrub = _scrub()
    for rel in BUYER_DOCS:
        text = (ROOT / rel).read_text()
        assert "v35" in text, rel
        assert "GSA" in text, rel
        assert "AS9100D" in text and "DO-178C" in text, rel
        assert "MTSA" in text and "IMO" in text, rel
        assert "Certification Pack v35" in text or "v2870" in text, rel
        if rel != "docs/TESTING-MATRIX.md":
            assert "$1,930.0M" in text and "$1,050.0M" in text, rel
            assert "24" + chr(96) + " Medium" in text, rel
            assert "0" + chr(96) + " High" in text, rel
            assert "28.9.0-beta.1" in text, rel
        assert not scrub.find_terms(text), rel
        low = text.lower()
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
    matrix = (ROOT / "docs" / "TESTING-MATRIX.md").read_text()
    for tag in ("tests/test_v2830_cert_pack_v34_docs.py", "tests/test_v2870_cert_pack_v35.py"):
        assert tag in matrix


def test_master_backlog_exists_with_v35_and_g2_references():
    p = ROOT / "docs" / "BACKLOG.md"
    assert p.exists()
    text = p.read_text()
    for needle in ("Current Release Baseline", "Active Engineering Wave", "v1.0 GA Hard Exit Checklist",
                   "On Hold / Deferred", "28.6.0-beta.1", "28.7.0-beta.1", "28.8.0-beta.1", "28.9.0-beta.1",
                   "29.0.0-beta.1", "Certification Pack v34", "Certification Pack v35",
                   "v35_gsa_aviation_maritime_rollups", "v35_summary", "v2840", "v2850", "v2860", "v2870",
                   "v2760", "v2770", "34a624a", "2f368ca", "3af7f36",
                   "GA Gate G2 SAST (" + chr(96) + "bandit -ll" + chr(96) + ") in " + chr(96) + "28.9.0-beta.1"
                   + chr(96) + ": " + chr(96) + "0" + chr(96) + " High and " + chr(96) + "24" + chr(96)
                   + " Medium remaining repo-wide",
                   "AWS / Azure / GCP", "on hold pending live cloud test accounts", "Remaining free-work swarm",
                   "B-77", "B-79"):
        assert needle in text, needle
    assert "Certification Pack v35 rollup once the next GovCon wave lands. **Queued**" not in text
    scrub = _scrub()
    assert not scrub.find_terms(text)
    low = text.lower()
    for bad in FORBIDDEN + BANNED_SUBSTRINGS:
        assert bad not in low, bad


def test_modified_sources_scrub_clean_and_use_static_sql():
    scrub = _scrub()
    for rel in ("app/p4/exec_scorecard.py", "app/p4/apispec.py", "docs/api/README.md", "docs/api/openapi-v1.json",
                "tests/test_v2870_cert_pack_v35.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    start = src.index("V35_MILESTONE = ")
    end = src.index("def build_enterprise_certification_pack(")
    block = src[start:end].lower()
    for bad in BANNED_SUBSTRINGS:
        assert bad not in block, bad
    assert "FROM " + "{" not in src[start:end]
    assert "no" + "sec" not in src[start:end]
    test_src = pathlib.Path(__file__).read_text().lower()
    assert "v35_milestone" in test_src


def test_demo_seed_guard_present_for_public_tree():
    src = pathlib.Path(__file__).read_text()
    assert 'pytest.skip("private demo seed absent in public tree")' in src
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    text = SEED_PATH.read_text()
    for name in SEEDERS:
        assert "def " + name + "(" in text, name
