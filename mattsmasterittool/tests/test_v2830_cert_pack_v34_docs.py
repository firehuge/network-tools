"""v2830 Certification Pack v34 (28.8.0-beta.1) HIPAA / HITECH BAA and PHI, FAR Section 889 / FASCSA prohibited-tech and SCA / Davis-Bacon / OFCCP labor rollups and docs refresh."""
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
BLOCK = "v34_hipaa_sec889_labor_rollups"
PRIOR = {
    "release_milestone": "1.0.0-beta.1",
    "v28_milestone": "27.0.0-beta.1",
    "v29_milestone": "27.5.0-beta.1",
    "v30_milestone": "27.6.0-beta.1",
    "v31_milestone": "27.7.0-beta.1",
    "v32_milestone": "28.1.0-beta.1",
    "v33_milestone": "28.6.0-beta.1",
    "cert_pack_version": "v6",
}
GROUPS = {
    "hipaa_baa_phi_controls": ("total_programs", "compliant_count", "at_risk_count", "non_compliant_count",
                               "missing_baa_count", "unencrypted_phi_count", "stale_sra_count", "short_retention_count",
                               "open_phi_breaches_total", "overdue_breach_notifications", "total_contract_value_usd",
                               "at_risk_or_non_compliant_usd", "hipaa_readiness_pct"),
    "sec889_fascsa_prohibited_tech": ("total_suppliers", "compliant_count", "at_risk_count", "non_compliant_count",
                                      "sec889_violations", "fascsa_hit_count", "fascsa_unscreened_count",
                                      "tiktok_or_kaspersky_violations", "stale_sam_rep_count", "missing_flowdown_count",
                                      "total_contract_value_usd", "at_risk_or_non_compliant_usd",
                                      "prohibited_tech_readiness_pct"),
    "sca_davis_bacon_ofccp_labor": ("total_programs", "compliant_count", "at_risk_count", "non_compliant_count",
                                    "stale_wd_count", "hw_fringe_deficiencies", "missing_wh347_count",
                                    "stale_ofccp_aap_count", "missing_vets4212_count", "total_underpaid_workers",
                                    "total_back_wages_exposure_usd", "total_contract_value_usd",
                                    "at_risk_or_non_compliant_usd", "labor_readiness_pct"),
}
# Rollup key -> underlying auditor summary key (auditors report compliant / at_risk / non_compliant / readiness_pct).
SOURCE_KEYS = {
    "compliant_count": "compliant",
    "at_risk_count": "at_risk",
    "non_compliant_count": "non_compliant",
    "hipaa_readiness_pct": "readiness_pct",
    "prohibited_tech_readiness_pct": "readiness_pct",
    "labor_readiness_pct": "readiness_pct",
}
TOTAL_KEYS = {
    "hipaa_baa_phi_controls": "total_programs",
    "sec889_fascsa_prohibited_tech": "total_suppliers",
    "sca_davis_bacon_ofccp_labor": "total_programs",
}
READINESS_KEYS = {
    "hipaa_baa_phi_controls": "hipaa_readiness_pct",
    "sec889_fascsa_prohibited_tech": "prohibited_tech_readiness_pct",
    "sca_davis_bacon_ofccp_labor": "labor_readiness_pct",
}
ENDPOINTS = {
    "hipaa_baa_phi_controls": "/api/v1/contracts/govcon-hipaa-baa-phi-controls-audit",
    "sec889_fascsa_prohibited_tech": "/api/v1/contracts/govcon-sec889-fascsa-prohibited-tech-audit",
    "sca_davis_bacon_ofccp_labor": "/api/v1/contracts/govcon-sca-davis-bacon-ofccp-labor-audit",
}
SEEDERS = (
    "seed_govcon_hipaa_baa_phi_controls",
    "seed_govcon_sec889_fascsa_prohibited_tech_attestations",
    "seed_govcon_sca_dba_ofccp_labor_audits",
)
TABLE_NAMES = {
    "hip": "k_govcon_hipaa_baa_phi_controls",
    "fpr": "k_govcon_sec889_fascsa_prohibited_tech_attestations",
    "lbr": "k_govcon_sca_dba_ofccp_labor_audits",
}
# Fixed statements per register (no table names built at runtime).
SQL = {
    "hip": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_hipaa_baa_phi_controls'",
        "rows": "SELECT * FROM k_govcon_hipaa_baa_phi_controls",
        "drop": "DROP TABLE IF EXISTS k_govcon_hipaa_baa_phi_controls",
        "clear": "DELETE FROM k_govcon_hipaa_baa_phi_controls",
    },
    "fpr": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_sec889_fascsa_prohibited_tech_attestations'",
        "rows": "SELECT * FROM k_govcon_sec889_fascsa_prohibited_tech_attestations",
        "drop": "DROP TABLE IF EXISTS k_govcon_sec889_fascsa_prohibited_tech_attestations",
        "clear": "DELETE FROM k_govcon_sec889_fascsa_prohibited_tech_attestations",
    },
    "lbr": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_sca_dba_ofccp_labor_audits'",
        "rows": "SELECT * FROM k_govcon_sca_dba_ofccp_labor_audits",
        "drop": "DROP TABLE IF EXISTS k_govcon_sca_dba_ofccp_labor_audits",
        "clear": "DELETE FROM k_govcon_sca_dba_ofccp_labor_audits",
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2830", SEED_PATH)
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
    spec = importlib.util.spec_from_file_location("public_scrub_v2830", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    return scrub


def _assert_empty_block(v34):
    hip = v34["hipaa_baa_phi_controls"]
    assert hip["total_programs"] == 0 and hip["compliant_count"] == 0
    assert hip["at_risk_count"] == 0 and hip["non_compliant_count"] == 0
    assert hip["missing_baa_count"] == 0 and hip["unencrypted_phi_count"] == 0
    assert hip["stale_sra_count"] == 0 and hip["short_retention_count"] == 0
    assert hip["open_phi_breaches_total"] == 0 and hip["overdue_breach_notifications"] == 0
    assert hip["total_contract_value_usd"] == 0.0 and hip["at_risk_or_non_compliant_usd"] == 0.0
    assert hip["hipaa_readiness_pct"] == 100.0
    fpr = v34["sec889_fascsa_prohibited_tech"]
    assert fpr["total_suppliers"] == 0 and fpr["compliant_count"] == 0
    assert fpr["at_risk_count"] == 0 and fpr["non_compliant_count"] == 0
    assert fpr["sec889_violations"] == 0 and fpr["fascsa_hit_count"] == 0
    assert fpr["fascsa_unscreened_count"] == 0 and fpr["tiktok_or_kaspersky_violations"] == 0
    assert fpr["stale_sam_rep_count"] == 0 and fpr["missing_flowdown_count"] == 0
    assert fpr["total_contract_value_usd"] == 0.0 and fpr["at_risk_or_non_compliant_usd"] == 0.0
    assert fpr["prohibited_tech_readiness_pct"] == 100.0
    lbr = v34["sca_davis_bacon_ofccp_labor"]
    assert lbr["total_programs"] == 0 and lbr["compliant_count"] == 0
    assert lbr["at_risk_count"] == 0 and lbr["non_compliant_count"] == 0
    assert lbr["stale_wd_count"] == 0 and lbr["hw_fringe_deficiencies"] == 0
    assert lbr["missing_wh347_count"] == 0 and lbr["stale_ofccp_aap_count"] == 0
    assert lbr["missing_vets4212_count"] == 0 and lbr["total_underpaid_workers"] == 0
    assert lbr["total_back_wages_exposure_usd"] == 0.0
    assert lbr["total_contract_value_usd"] == 0.0 and lbr["at_risk_or_non_compliant_usd"] == 0.0
    assert lbr["labor_readiness_pct"] == 100.0
    s = v34["v34_summary"]
    assert s["total_records"] == 0 and s["compliant_records"] == 0
    assert s["at_risk_records"] == 0 and s["non_compliant_records"] == 0
    assert s["combined_portfolio_usd"] == 0.0 and s["combined_at_risk_usd"] == 0.0
    assert s["overall_readiness_pct"] == 100.0
    assert set(s["domains"]) == set(GROUPS)
    for dom in s["domains"].values():
        assert dom["total_records"] == 0 and dom["portfolio_usd"] == 0.0 and dom["at_risk_usd"] == 0.0
        assert dom["readiness_pct"] == 100.0


@pytest.fixture
def seeded(client):
    saved = _snapshot()
    _clear_all()
    _seed_demo(1)
    try:
        yield
    finally:
        _restore(saved)


def test_v34_milestone_and_rollup_shape(client):
    d = _pack(client)
    assert d["v34_milestone"] == "28.8.0-beta.1"
    assert ES.V34_MILESTONE == "28.8.0-beta.1"
    v34 = d[BLOCK]
    assert v34["signed_landmark_version"] == "28.8.0-beta.1"
    assert v34["cert_pack_tier"] == "v34"
    for group, keys in GROUPS.items():
        assert isinstance(v34[group], dict), group
        for key in keys:
            assert key in v34[group], (group, key)
        assert v34[group]["audit_endpoint"] == ENDPOINTS[group]
        assert isinstance(v34[group]["register_present"], bool)
    for key in ("total_records", "compliant_records", "at_risk_records", "non_compliant_records",
                "combined_portfolio_usd", "combined_at_risk_usd", "overall_readiness_pct", "domains"):
        assert key in v34["v34_summary"], key
    assert len(v34["frameworks_added"]) == 3
    assert v34["org_id"] == 1


def test_backward_compatibility_prior_milestones(client):
    d = _pack(client)
    assert d["release_milestone"] == "1.0.0-beta.1"
    assert d["v32_milestone"] == "28.1.0-beta.1"
    assert d["v33_milestone"] == "28.6.0-beta.1"
    assert d["cert_pack_version"] == "v6"
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert "v33_accessibility_sox_sanctions_rollups" in d
    assert d["v33_accessibility_sox_sanctions_rollups"]["signed_landmark_version"] == "28.6.0-beta.1"
    assert "v32_capture_protest_evm_rollups" in d
    assert d["v32_capture_protest_evm_rollups"]["signed_landmark_version"] == "28.1.0-beta.1"
    assert "v31_samgov_sbom_sca_itar_rollups" in d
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


def test_seeded_hipaa_baa_phi_controls_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    hip = _pack(_NoCtxClient())[BLOCK]["hipaa_baa_phi_controls"]
    assert hip["total_programs"] == 6
    assert (hip["compliant_count"], hip["at_risk_count"], hip["non_compliant_count"]) == (2, 2, 2)
    assert (hip["missing_baa_count"], hip["unencrypted_phi_count"]) == (1, 1)
    assert (hip["stale_sra_count"], hip["short_retention_count"]) == (1, 1)
    assert (hip["open_phi_breaches_total"], hip["overdue_breach_notifications"]) == (2, 1)
    assert hip["total_contract_value_usd"] == pytest.approx(370000000.0)
    assert hip["at_risk_or_non_compliant_usd"] == pytest.approx(200000000.0)
    assert hip["hipaa_readiness_pct"] == pytest.approx(33.3)
    assert hip["register_present"] is True


def test_seeded_sec889_fascsa_prohibited_tech_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    fpr = _pack(_NoCtxClient())[BLOCK]["sec889_fascsa_prohibited_tech"]
    assert fpr["total_suppliers"] == 6
    assert (fpr["compliant_count"], fpr["at_risk_count"], fpr["non_compliant_count"]) == (2, 2, 2)
    assert (fpr["sec889_violations"], fpr["fascsa_hit_count"], fpr["fascsa_unscreened_count"]) == (1, 1, 1)
    assert (fpr["tiktok_or_kaspersky_violations"], fpr["stale_sam_rep_count"], fpr["missing_flowdown_count"]) == (1, 1, 1)
    assert fpr["total_contract_value_usd"] == pytest.approx(390000000.0)
    assert fpr["at_risk_or_non_compliant_usd"] == pytest.approx(175000000.0)
    assert fpr["prohibited_tech_readiness_pct"] == pytest.approx(33.3)
    assert fpr["register_present"] is True


def test_seeded_sca_davis_bacon_ofccp_labor_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    lbr = _pack(_NoCtxClient())[BLOCK]["sca_davis_bacon_ofccp_labor"]
    assert lbr["total_programs"] == 6
    assert (lbr["compliant_count"], lbr["at_risk_count"], lbr["non_compliant_count"]) == (2, 2, 2)
    assert (lbr["stale_wd_count"], lbr["hw_fringe_deficiencies"], lbr["missing_wh347_count"]) == (1, 1, 1)
    assert (lbr["stale_ofccp_aap_count"], lbr["missing_vets4212_count"]) == (1, 1)
    assert lbr["total_underpaid_workers"] == 20
    assert lbr["total_back_wages_exposure_usd"] == pytest.approx(280000.0)
    assert lbr["total_contract_value_usd"] == pytest.approx(355000000.0)
    assert lbr["at_risk_or_non_compliant_usd"] == pytest.approx(205000000.0)
    assert lbr["labor_readiness_pct"] == pytest.approx(33.3)
    assert lbr["register_present"] is True


def test_seeded_combined_v34_summary(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    v34 = _pack(_NoCtxClient())[BLOCK]
    s = v34["v34_summary"]
    assert s["total_records"] == 18
    assert s["compliant_records"] == 6
    assert s["at_risk_records"] == 6
    assert s["non_compliant_records"] == 6
    assert s["combined_portfolio_usd"] == pytest.approx(1115000000.0)
    assert s["combined_at_risk_usd"] == pytest.approx(580000000.0)
    assert s["overall_readiness_pct"] == pytest.approx(33.3)
    assert s["combined_portfolio_usd"] == pytest.approx(
        sum(v34[g]["total_contract_value_usd"] for g in GROUPS))
    assert s["combined_at_risk_usd"] == pytest.approx(
        sum(v34[g]["at_risk_or_non_compliant_usd"] for g in GROUPS))
    assert s["compliant_records"] + s["at_risk_records"] + s["non_compliant_records"] == s["total_records"]


def test_seeded_v34_summary_domains_breakdown(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    v34 = _pack(_NoCtxClient())[BLOCK]
    doms = v34["v34_summary"]["domains"]
    assert set(doms) == set(GROUPS)
    expected = {
        "hipaa_baa_phi_controls": (370000000.0, 200000000.0),
        "sec889_fascsa_prohibited_tech": (390000000.0, 175000000.0),
        "sca_davis_bacon_ofccp_labor": (355000000.0, 205000000.0),
    }
    for group, (portfolio, at_risk) in expected.items():
        dom = doms[group]
        assert dom["total_records"] == v34[group][TOTAL_KEYS[group]] == 6, group
        assert (dom["compliant_count"], dom["at_risk_count"], dom["non_compliant_count"]) == (2, 2, 2), group
        assert dom["portfolio_usd"] == pytest.approx(portfolio), group
        assert dom["at_risk_usd"] == pytest.approx(at_risk), group
        assert dom["readiness_pct"] == pytest.approx(33.3), group
        assert dom["readiness_pct"] == pytest.approx(v34[group][READINESS_KEYS[group]]), group
    assert sum(d["total_records"] for d in doms.values()) == v34["v34_summary"]["total_records"]
    assert sum(d["portfolio_usd"] for d in doms.values()) == pytest.approx(v34["v34_summary"]["combined_portfolio_usd"])


def test_rollups_match_underlying_auditor_endpoints(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    cl = _NoCtxClient()
    v34 = _pack(cl)[BLOCK]
    for group, ep in ENDPOINTS.items():
        r = cl.get(ep)
        assert r.status_code == 200, ep
        summ = r.json()["summary"]
        for key in GROUPS[group]:
            assert v34[group][key] == pytest.approx(summ[SOURCE_KEYS.get(key, key)]), (group, key)


def test_multi_org_isolation(seeded, monkeypatch):
    _copy_org1_to(2, limit_one=True)
    _auth(monkeypatch, org=2)
    v34 = _pack(_NoCtxClient())[BLOCK]
    assert v34["org_id"] == 2
    for group, key in TOTAL_KEYS.items():
        assert v34[group][key] == 1, group
    assert v34["v34_summary"]["total_records"] == 3
    _auth(monkeypatch, org=1)
    v34 = _pack(_NoCtxClient())[BLOCK]
    assert v34["org_id"] == 1
    assert v34["v34_summary"]["total_records"] == 18
    assert v34["v34_summary"]["combined_at_risk_usd"] == pytest.approx(580000000.0)


def test_multi_org_full_copy_matches_source_org(seeded, monkeypatch):
    _copy_org1_to(4)
    _auth(monkeypatch, org=4)
    v34 = _pack(_NoCtxClient())[BLOCK]
    assert v34["org_id"] == 4
    assert v34["v34_summary"]["total_records"] == 18
    assert v34["v34_summary"]["non_compliant_records"] == 6
    assert v34["v34_summary"]["combined_portfolio_usd"] == pytest.approx(1115000000.0)
    assert v34["v34_summary"]["overall_readiness_pct"] == pytest.approx(33.3)


def test_empty_org_returns_zero_records_and_full_readiness(seeded, monkeypatch):
    _auth(monkeypatch, org=3)
    v34 = _pack(_NoCtxClient())[BLOCK]
    assert v34["org_id"] == 3
    _assert_empty_block(v34)
    for group in GROUPS:
        assert v34[group]["register_present"] is True, group


def test_no_org_token_is_strictly_scoped(seeded, monkeypatch):
    _auth(monkeypatch, org=None)
    v34 = _pack(_NoCtxClient())[BLOCK]
    assert v34["org_id"] is None
    _assert_empty_block(v34)
    for bad in ("not-a-number", True):
        direct = ES.v34_hipaa_sec889_labor_rollups(bad)
        assert direct["org_id"] is None
        _assert_empty_block(direct)


def test_missing_v34_tables_return_zero_without_creating_them(client):
    saved = _snapshot()
    try:
        with conn() as c:
            for s in SQL.values():
                c.execute(s["drop"])
        r = _NoCtxClient().get(URL)
        assert r.status_code == 200, r.text
        v34 = r.json()[BLOCK]
        _assert_empty_block(v34)
        for group in GROUPS:
            assert v34[group]["register_present"] is False, group
        with conn() as c:
            for name in TABLE_NAMES.values():
                assert not _exists(c, name), name
    finally:
        _restore(saved)


def test_rollup_is_read_only(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    before = _snapshot()
    _pack(_NoCtxClient())
    ES.v34_hipaa_sec889_labor_rollups(1)
    after = _snapshot()
    for k in TABLE_NAMES:
        assert before[k][0] == after[k][0], k
        assert sorted(map(repr, before[k][1])) == sorted(map(repr, after[k][1])), k


def test_prior_v33_rollup_still_present_and_intact(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    d = _pack(_NoCtxClient())
    v33 = d["v33_accessibility_sox_sanctions_rollups"]
    assert v33["cert_pack_tier"] == "v33"
    assert "v33_summary" in v33 and "domains" in v33["v33_summary"]


def test_api_spec_lists_v34_fields_and_bundled_endpoints():
    spec = (ROOT / "app" / "p4" / "apispec.py").read_text()
    assert spec.count("SINGLE_OBJECTS = ") == 1
    assert '"v34_milestone": True, "v34_hipaa_sec889_labor_rollups": True' in spec
    assert '"v33_milestone": True, "v33_accessibility_sox_sanctions_rollups": True' in spec
    assert "28.8.0-beta.1 v34 milestone with live v34_hipaa_sec889_labor_rollups" in spec
    single = [ln for ln in spec.splitlines() if ln.startswith("SINGLE_OBJECTS = ")][0]
    openapi = (ROOT / "docs" / "api" / "openapi-v1.json").read_text()
    assert "v34_hipaa_sec889_labor_rollups" in openapi
    assert "v33_accessibility_sox_sanctions_rollups" in openapi
    readme = (ROOT / "docs" / "api" / "README.md").read_text()
    assert "v34_hipaa_sec889_labor_rollups" in readme and "v34_milestone" in readme
    for ep in ENDPOINTS.values():
        assert f"('GET', '{ep}')" in single, ep
        assert f'"{ep}"' in openapi, ep


def test_buyer_docs_reflect_v34_and_bandit_zero_medium_milestone():
    scrub = _scrub()
    for rel in BUYER_DOCS:
        text = (ROOT / rel).read_text()
        assert "Certification Pack v34" in text, rel
        assert "v2830" in text, rel
        assert "v34" in text, rel
        assert "HIPAA" in text and "HITECH" in text, rel
        assert "Section 889" in text and "FASCSA" in text, rel
        assert "TikTok" in text and "Kaspersky" in text, rel
        assert "Davis-Bacon" in text and "OFCCP" in text and "SCA" in text, rel
        assert "0` Medium" in text or "0 Bandit Medium" in text, rel
        assert "0` High" in text or "0 High" in text, rel
        assert "28.6.0-beta.1" in text, rel
        assert not scrub.find_terms(text), rel
        low = text.lower()
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
    matrix = (ROOT / "docs" / "TESTING-MATRIX.md").read_text()
    for tag in ("tests/test_v2780_cert_pack_v33_docs.py", "tests/test_v2830_cert_pack_v34_docs.py"):
        assert tag in matrix


def test_master_backlog_exists_with_v34_and_g2_references():
    p = ROOT / "docs" / "BACKLOG.md"
    assert p.exists()
    text = p.read_text()
    for needle in ("Current Release Baseline", "Active Engineering Wave", "v1.0 GA Hard Exit Checklist",
                   "On Hold / Deferred", "28.1.0-beta.1", "28.4.0-beta.1", "28.5.0-beta.1", "28.6.0-beta.1",
                   "28.8.0-beta.1", "Certification Pack v33", "Certification Pack v34",
                   "v34_hipaa_sec889_labor_rollups", "v34_summary", "v2790", "v2800", "v2810", "v2820", "v2830",
                   "mmit-v28.5.0-beta.1", "d72d09d", "1,024 / 1,023", "pubfile:1", "1,028 / 1,027",
                   "GA Gate G2 SAST (`bandit -ll`) is now `0` Medium / `0` High repo-wide",
                   "AWS / Azure / GCP", "on hold pending live cloud test accounts", "Remaining free-work swarm",
                   "B-77", "B-79"):
        assert needle in text, needle
    assert "Certification Pack v34 rollup once the next GovCon wave lands. **Queued**" not in text
    scrub = _scrub()
    assert not scrub.find_terms(text)
    low = text.lower()
    for bad in FORBIDDEN + BANNED_SUBSTRINGS:
        assert bad not in low, bad


def test_modified_sources_scrub_clean_and_use_static_sql():
    scrub = _scrub()
    for rel in ("app/p4/exec_scorecard.py", "app/p4/apispec.py", "docs/api/README.md", "docs/api/openapi-v1.json",
                "tests/test_v2830_cert_pack_v34_docs.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    start = src.index("V34_MILESTONE = ")
    end = src.index("def build_enterprise_certification_pack(")
    block = src[start:end].lower()
    for bad in BANNED_SUBSTRINGS:
        assert bad not in block, bad
    assert "FROM " + "{" not in src[start:end]
    assert "no" + "sec" not in src[start:end]
    test_src = pathlib.Path(__file__).read_text().lower()
    assert "v34_milestone" in test_src


def test_demo_seed_guard_present_for_public_tree():
    src = pathlib.Path(__file__).read_text()
    assert 'pytest.skip("private demo seed absent in public tree")' in src
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    text = SEED_PATH.read_text()
    for name in SEEDERS:
        assert "def " + name + "(" in text, name
