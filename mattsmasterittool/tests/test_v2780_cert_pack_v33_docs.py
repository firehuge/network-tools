"""v2780 Certification Pack v33 (28.6.0-beta.1) Section 508 / VPAT / WCAG, SOX 404 / ASC 606 and OFAC / FCPA / CFIUS rollups and docs refresh."""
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
BLOCK = "v33_accessibility_sox_sanctions_rollups"
PRIOR = {
    "release_milestone": "1.0.0-beta.1",
    "v28_milestone": "27.0.0-beta.1",
    "v29_milestone": "27.5.0-beta.1",
    "v30_milestone": "27.6.0-beta.1",
    "v31_milestone": "27.7.0-beta.1",
    "v32_milestone": "28.1.0-beta.1",
    "cert_pack_version": "v6",
}
GROUPS = {
    "section508_vpat_wcag": ("total_products", "compliant_count", "at_risk_count", "non_compliant_count",
                             "open_sev1_defects", "open_sev2_defects", "expired_vpat_count",
                             "valid_far39_exceptions", "total_contract_value_usd", "at_risk_value_usd",
                             "accessibility_readiness_pct"),
    "sox404_asc606_revenue": ("total_controls", "compliant_count", "at_risk_count", "non_compliant_count",
                              "material_weaknesses", "significant_deficiencies", "total_sod_conflicts",
                              "total_unapproved_changes", "overdue_access_reviews", "total_backlog_revenue_usd",
                              "at_risk_revenue_usd", "sox404_asc606_readiness_pct"),
    "ofac_fcpa_cfius_screening": ("total_entities", "compliant_count", "at_risk_count", "non_compliant_count",
                                  "sdn_blocked_count", "potential_match_count", "stale_ofac_screenings",
                                  "open_fcpa_red_flags", "unmitigated_foci_count", "total_contract_value_usd",
                                  "blocked_or_at_risk_usd", "screening_readiness_pct"),
}
# Rollup key -> underlying auditor summary key (auditors report compliant / at_risk / non_compliant / readiness_pct).
SOURCE_KEYS = {
    "compliant_count": "compliant",
    "at_risk_count": "at_risk",
    "non_compliant_count": "non_compliant",
    "accessibility_readiness_pct": "readiness_pct",
    "sox404_asc606_readiness_pct": "readiness_pct",
    "screening_readiness_pct": "readiness_pct",
}
TOTAL_KEYS = {
    "section508_vpat_wcag": "total_products",
    "sox404_asc606_revenue": "total_controls",
    "ofac_fcpa_cfius_screening": "total_entities",
}
ENDPOINTS = {
    "section508_vpat_wcag": "/api/v1/contracts/govcon-section508-vpat-wcag-audit",
    "sox404_asc606_revenue": "/api/v1/contracts/govcon-sox404-asc606-revenue-controls-audit",
    "ofac_fcpa_cfius_screening": "/api/v1/contracts/govcon-ofac-fcpa-cfius-screening-audit",
}
SEEDERS = (
    "seed_govcon_sec508_vpat_acrs",
    "seed_govcon_sox404_asc606_controls",
    "seed_govcon_ofac_fcpa_cfius_screenings",
)
TABLE_NAMES = {
    "s508": "k_govcon_sec508_vpat_acrs",
    "sox": "k_govcon_sox404_asc606_controls",
    "ofc": "k_govcon_ofac_fcpa_cfius_screenings",
}
# Fixed statements per register (no table names built at runtime).
SQL = {
    "s508": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_sec508_vpat_acrs'",
        "rows": "SELECT * FROM k_govcon_sec508_vpat_acrs",
        "drop": "DROP TABLE IF EXISTS k_govcon_sec508_vpat_acrs",
        "clear": "DELETE FROM k_govcon_sec508_vpat_acrs",
    },
    "sox": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_sox404_asc606_controls'",
        "rows": "SELECT * FROM k_govcon_sox404_asc606_controls",
        "drop": "DROP TABLE IF EXISTS k_govcon_sox404_asc606_controls",
        "clear": "DELETE FROM k_govcon_sox404_asc606_controls",
    },
    "ofc": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_ofac_fcpa_cfius_screenings'",
        "rows": "SELECT * FROM k_govcon_ofac_fcpa_cfius_screenings",
        "drop": "DROP TABLE IF EXISTS k_govcon_ofac_fcpa_cfius_screenings",
        "clear": "DELETE FROM k_govcon_ofac_fcpa_cfius_screenings",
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2780", SEED_PATH)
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
    spec = importlib.util.spec_from_file_location("public_scrub_v2780", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    return scrub


def _assert_empty_block(v33):
    s508 = v33["section508_vpat_wcag"]
    assert s508["total_products"] == 0 and s508["compliant_count"] == 0
    assert s508["at_risk_count"] == 0 and s508["non_compliant_count"] == 0
    assert s508["open_sev1_defects"] == 0 and s508["open_sev2_defects"] == 0
    assert s508["expired_vpat_count"] == 0 and s508["valid_far39_exceptions"] == 0
    assert s508["total_contract_value_usd"] == 0.0 and s508["at_risk_value_usd"] == 0.0
    assert s508["accessibility_readiness_pct"] == 100.0
    sox = v33["sox404_asc606_revenue"]
    assert sox["total_controls"] == 0 and sox["compliant_count"] == 0
    assert sox["at_risk_count"] == 0 and sox["non_compliant_count"] == 0
    assert sox["material_weaknesses"] == 0 and sox["significant_deficiencies"] == 0
    assert sox["total_sod_conflicts"] == 0 and sox["total_unapproved_changes"] == 0
    assert sox["overdue_access_reviews"] == 0
    assert sox["total_backlog_revenue_usd"] == 0.0 and sox["at_risk_revenue_usd"] == 0.0
    assert sox["sox404_asc606_readiness_pct"] == 100.0
    ofc = v33["ofac_fcpa_cfius_screening"]
    assert ofc["total_entities"] == 0 and ofc["compliant_count"] == 0
    assert ofc["at_risk_count"] == 0 and ofc["non_compliant_count"] == 0
    assert ofc["sdn_blocked_count"] == 0 and ofc["potential_match_count"] == 0
    assert ofc["stale_ofac_screenings"] == 0 and ofc["open_fcpa_red_flags"] == 0
    assert ofc["unmitigated_foci_count"] == 0
    assert ofc["total_contract_value_usd"] == 0.0 and ofc["blocked_or_at_risk_usd"] == 0.0
    assert ofc["screening_readiness_pct"] == 100.0
    s = v33["v33_summary"]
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


def test_v33_milestone_and_rollup_shape(client):
    d = _pack(client)
    assert d["v33_milestone"] == "28.6.0-beta.1"
    assert ES.V33_MILESTONE == "28.6.0-beta.1"
    v33 = d[BLOCK]
    assert v33["signed_landmark_version"] == "28.6.0-beta.1"
    assert v33["cert_pack_tier"] == "v33"
    for group, keys in GROUPS.items():
        assert isinstance(v33[group], dict), group
        for key in keys:
            assert key in v33[group], (group, key)
        assert v33[group]["audit_endpoint"] == ENDPOINTS[group]
        assert isinstance(v33[group]["register_present"], bool)
    for key in ("total_records", "compliant_records", "at_risk_records", "non_compliant_records",
                "combined_portfolio_usd", "combined_at_risk_usd", "overall_readiness_pct", "domains"):
        assert key in v33["v33_summary"], key
    assert len(v33["frameworks_added"]) == 3
    assert v33["org_id"] == 1


def test_backward_compatibility_prior_milestones(client):
    d = _pack(client)
    assert d["release_milestone"] == "1.0.0-beta.1"
    assert d["v32_milestone"] == "28.1.0-beta.1"
    assert d["cert_pack_version"] == "v6"
    for k, v in PRIOR.items():
        assert d[k] == v, k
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


def test_seeded_section508_vpat_wcag_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    s508 = _pack(_NoCtxClient())[BLOCK]["section508_vpat_wcag"]
    assert s508["total_products"] == 6
    assert (s508["compliant_count"], s508["at_risk_count"], s508["non_compliant_count"]) == (2, 2, 2)
    assert (s508["open_sev1_defects"], s508["open_sev2_defects"]) == (5, 7)
    assert (s508["expired_vpat_count"], s508["valid_far39_exceptions"]) == (2, 1)
    assert s508["total_contract_value_usd"] == pytest.approx(166000000.0)
    assert s508["at_risk_value_usd"] == pytest.approx(84000000.0)
    assert s508["accessibility_readiness_pct"] == pytest.approx(33.3)
    assert s508["register_present"] is True


def test_seeded_sox404_asc606_revenue_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    sox = _pack(_NoCtxClient())[BLOCK]["sox404_asc606_revenue"]
    assert sox["total_controls"] == 6
    assert (sox["compliant_count"], sox["at_risk_count"], sox["non_compliant_count"]) == (2, 2, 2)
    assert (sox["material_weaknesses"], sox["significant_deficiencies"]) == (2, 1)
    assert (sox["total_sod_conflicts"], sox["total_unapproved_changes"], sox["overdue_access_reviews"]) == (4, 3, 1)
    assert sox["total_backlog_revenue_usd"] == pytest.approx(680000000.0)
    assert sox["at_risk_revenue_usd"] == pytest.approx(355000000.0)
    assert sox["sox404_asc606_readiness_pct"] == pytest.approx(33.3)


def test_seeded_ofac_fcpa_cfius_screening_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    ofc = _pack(_NoCtxClient())[BLOCK]["ofac_fcpa_cfius_screening"]
    assert ofc["total_entities"] == 6
    assert (ofc["compliant_count"], ofc["at_risk_count"], ofc["non_compliant_count"]) == (2, 2, 2)
    assert (ofc["sdn_blocked_count"], ofc["potential_match_count"], ofc["stale_ofac_screenings"]) == (1, 1, 1)
    assert (ofc["open_fcpa_red_flags"], ofc["unmitigated_foci_count"]) == (2, 1)
    assert ofc["total_contract_value_usd"] == pytest.approx(236000000.0)
    assert ofc["blocked_or_at_risk_usd"] == pytest.approx(120000000.0)
    assert ofc["screening_readiness_pct"] == pytest.approx(33.3)


def test_seeded_combined_v33_summary(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    v33 = _pack(_NoCtxClient())[BLOCK]
    s = v33["v33_summary"]
    assert s["total_records"] == 18
    assert s["compliant_records"] == 6
    assert s["at_risk_records"] == 6
    assert s["non_compliant_records"] == 6
    assert s["combined_portfolio_usd"] == pytest.approx(1082000000.0)
    assert s["combined_at_risk_usd"] == pytest.approx(559000000.0)
    assert s["overall_readiness_pct"] == pytest.approx(33.3)
    assert s["combined_portfolio_usd"] == pytest.approx(
        v33["section508_vpat_wcag"]["total_contract_value_usd"]
        + v33["sox404_asc606_revenue"]["total_backlog_revenue_usd"]
        + v33["ofac_fcpa_cfius_screening"]["total_contract_value_usd"])
    assert s["combined_at_risk_usd"] == pytest.approx(
        v33["section508_vpat_wcag"]["at_risk_value_usd"]
        + v33["sox404_asc606_revenue"]["at_risk_revenue_usd"]
        + v33["ofac_fcpa_cfius_screening"]["blocked_or_at_risk_usd"])
    assert s["compliant_records"] + s["at_risk_records"] + s["non_compliant_records"] == s["total_records"]


def test_seeded_v33_summary_domains_breakdown(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    v33 = _pack(_NoCtxClient())[BLOCK]
    doms = v33["v33_summary"]["domains"]
    assert set(doms) == set(GROUPS)
    expected = {
        "section508_vpat_wcag": (166000000.0, 84000000.0),
        "sox404_asc606_revenue": (680000000.0, 355000000.0),
        "ofac_fcpa_cfius_screening": (236000000.0, 120000000.0),
    }
    for group, (portfolio, at_risk) in expected.items():
        dom = doms[group]
        assert dom["total_records"] == v33[group][TOTAL_KEYS[group]] == 6, group
        assert (dom["compliant_count"], dom["at_risk_count"], dom["non_compliant_count"]) == (2, 2, 2), group
        assert dom["portfolio_usd"] == pytest.approx(portfolio), group
        assert dom["at_risk_usd"] == pytest.approx(at_risk), group
        assert dom["readiness_pct"] == pytest.approx(33.3), group
    assert sum(d["total_records"] for d in doms.values()) == v33["v33_summary"]["total_records"]


def test_rollups_match_underlying_auditor_endpoints(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    cl = _NoCtxClient()
    v33 = _pack(cl)[BLOCK]
    for group, ep in ENDPOINTS.items():
        r = cl.get(ep)
        assert r.status_code == 200, ep
        summ = r.json()["summary"]
        for key in GROUPS[group]:
            assert v33[group][key] == pytest.approx(summ[SOURCE_KEYS.get(key, key)]), (group, key)


def test_multi_org_isolation(seeded, monkeypatch):
    _copy_org1_to(2, limit_one=True)
    _auth(monkeypatch, org=2)
    v33 = _pack(_NoCtxClient())[BLOCK]
    assert v33["org_id"] == 2
    for group, key in TOTAL_KEYS.items():
        assert v33[group][key] == 1, group
    assert v33["v33_summary"]["total_records"] == 3
    _auth(monkeypatch, org=1)
    v33 = _pack(_NoCtxClient())[BLOCK]
    assert v33["org_id"] == 1
    assert v33["v33_summary"]["total_records"] == 18
    assert v33["v33_summary"]["combined_at_risk_usd"] == pytest.approx(559000000.0)


def test_multi_org_full_copy_matches_source_org(seeded, monkeypatch):
    _copy_org1_to(4)
    _auth(monkeypatch, org=4)
    v33 = _pack(_NoCtxClient())[BLOCK]
    assert v33["org_id"] == 4
    assert v33["v33_summary"]["total_records"] == 18
    assert v33["v33_summary"]["non_compliant_records"] == 6
    assert v33["v33_summary"]["combined_portfolio_usd"] == pytest.approx(1082000000.0)
    assert v33["v33_summary"]["overall_readiness_pct"] == pytest.approx(33.3)


def test_empty_org_returns_zero_records_and_full_readiness(seeded, monkeypatch):
    _auth(monkeypatch, org=3)
    v33 = _pack(_NoCtxClient())[BLOCK]
    assert v33["org_id"] == 3
    _assert_empty_block(v33)
    for group in GROUPS:
        assert v33[group]["register_present"] is True, group


def test_no_org_token_is_strictly_scoped(seeded, monkeypatch):
    _auth(monkeypatch, org=None)
    v33 = _pack(_NoCtxClient())[BLOCK]
    assert v33["org_id"] is None
    _assert_empty_block(v33)
    for bad in ("not-a-number", True):
        direct = ES.v33_accessibility_sox_sanctions_rollups(bad)
        assert direct["org_id"] is None
        _assert_empty_block(direct)


def test_missing_v33_tables_return_zero_without_creating_them(client):
    saved = _snapshot()
    try:
        with conn() as c:
            for s in SQL.values():
                c.execute(s["drop"])
        r = _NoCtxClient().get(URL)
        assert r.status_code == 200, r.text
        v33 = r.json()[BLOCK]
        _assert_empty_block(v33)
        for group in GROUPS:
            assert v33[group]["register_present"] is False, group
        with conn() as c:
            for name in TABLE_NAMES.values():
                assert not _exists(c, name), name
    finally:
        _restore(saved)


def test_rollup_is_read_only(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    before = _snapshot()
    _pack(_NoCtxClient())
    ES.v33_accessibility_sox_sanctions_rollups(1)
    after = _snapshot()
    for k in TABLE_NAMES:
        assert before[k][0] == after[k][0], k
        assert sorted(map(repr, before[k][1])) == sorted(map(repr, after[k][1])), k


def test_api_spec_lists_v33_fields_and_bundled_endpoints():
    spec = (ROOT / "app" / "p4" / "apispec.py").read_text()
    assert spec.count("SINGLE_OBJECTS = ") == 1
    assert '"v33_milestone": True, "v33_accessibility_sox_sanctions_rollups": True' in spec
    assert '"v32_milestone": True, "v32_capture_protest_evm_rollups": True' in spec
    assert "28.6.0-beta.1 v33 milestone with live v33_accessibility_sox_sanctions_rollups" in spec
    single = [ln for ln in spec.splitlines() if ln.startswith("SINGLE_OBJECTS = ")][0]
    openapi = (ROOT / "docs" / "api" / "openapi-v1.json").read_text()
    assert "v33_accessibility_sox_sanctions_rollups" in openapi
    assert "v32_capture_protest_evm_rollups" in openapi
    readme = (ROOT / "docs" / "api" / "README.md").read_text()
    assert "v33_accessibility_sox_sanctions_rollups" in readme and "v33_milestone" in readme
    for ep in ENDPOINTS.values():
        assert f"('GET', '{ep}')" in single, ep
        assert f'"{ep}"' in openapi, ep


def test_buyer_docs_reflect_v33_and_bandit_high_milestone():
    scrub = _scrub()
    for rel in BUYER_DOCS:
        text = (ROOT / rel).read_text()
        assert "Certification Pack v33" in text, rel
        assert "v2780" in text, rel
        assert "v33" in text, rel
        assert "393,263" in text, rel
        assert "28.4.0-beta.1" in text, rel
        assert "SOX 404" in text and "ASC 606" in text, rel
        assert "OFAC" in text and "FCPA" in text and "CFIUS" in text, rel
        assert "Section 508" in text and "VPAT 2.5" in text and "WCAG 2.1" in text, rel
        assert not scrub.find_terms(text), rel
        low = text.lower()
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
    matrix = (ROOT / "docs" / "TESTING-MATRIX.md").read_text()
    for tag in ("tests/test_v2730_cert_pack_v32_gtm.py", "tests/test_v2780_cert_pack_v33_docs.py"):
        assert tag in matrix


def test_master_backlog_exists_with_v33_and_g2_references():
    p = ROOT / "docs" / "BACKLOG.md"
    assert p.exists()
    text = p.read_text()
    for needle in ("Current Release Baseline", "Active Engineering Wave", "v1.0 GA Hard Exit Checklist",
                   "On Hold / Deferred", "28.1.0-beta.1", "28.4.0-beta.1", "28.5.0-beta.1", "28.6.0-beta.1",
                   "Certification Pack v32", "Certification Pack v33", "v33_accessibility_sox_sanctions_rollups",
                   "v33_summary", "v2750", "v2760", "v2770", "v2780", "GA Gate G2",
                   "0` repo-wide Bandit `HIGH` across all `393,263` LOC of `app/`", "AWS / Azure / GCP",
                   "on hold pending live cloud test accounts", "Remaining free-work swarm", "B-77", "B-79"):
        assert needle in text, needle
    assert "Certification Pack v33 rollup once the next GovCon wave lands. **Queued**" not in text
    scrub = _scrub()
    assert not scrub.find_terms(text)
    low = text.lower()
    for bad in FORBIDDEN + BANNED_SUBSTRINGS:
        assert bad not in low, bad


def test_modified_sources_scrub_clean_and_use_static_sql():
    scrub = _scrub()
    for rel in ("app/p4/exec_scorecard.py", "app/p4/apispec.py", "docs/api/README.md", "docs/api/openapi-v1.json",
                "tests/test_v2780_cert_pack_v33_docs.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    start = src.index("V33_MILESTONE = ")
    end = src.index("def build_enterprise_certification_pack(")
    block = src[start:end].lower()
    for bad in BANNED_SUBSTRINGS:
        assert bad not in block, bad
    assert "FROM " + "{" not in src[start:end]
    assert "no" + "sec" not in src[start:end]
    test_src = pathlib.Path(__file__).read_text().lower()
    assert "v33_milestone" in test_src


def test_demo_seed_guard_present_for_public_tree():
    src = pathlib.Path(__file__).read_text()
    assert 'pytest.skip("private demo seed absent in public tree")' in src
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    text = SEED_PATH.read_text()
    for name in SEEDERS:
        assert "def " + name + "(" in text, name
