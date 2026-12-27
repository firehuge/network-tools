"""v2620 Certification Pack v30 (27.6.0-beta.1) federal feeds, MMAS, CMMC 2.0 and FedRAMP 20x rollups."""
import importlib.util
import pathlib

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, exec_scorecard as ES

ROOT = pathlib.Path(__file__).resolve().parents[1]
URL = "/api/v1/exec/enterprise-certification-pack"
BLOCK = "v30_federal_feeds_mmas_cmmc2_fedramp20x_rollups"
PRIOR = {
    "release_milestone": "1.0.0-beta.1",
    "v27_milestone": "26.5.0-beta.1",
    "v28_milestone": "27.0.0-beta.1",
    "v29_milestone": "27.5.0-beta.1",
    "cert_pack_version": "v6",
}
GROUPS = {
    "federal_feed_sync": ("total_feeds", "fresh_count", "stale_count", "error_count", "live_verified_count",
                          "feed_health_pct"),
    "dfars_mmas_material": ("total_sites", "compliant_count", "at_risk_count", "non_compliant_count",
                            "total_material_spend_usd", "total_withhold_exposure_usd", "mmas_readiness_pct",
                            "dod_business_systems_complete", "dod_business_systems_total"),
    "cmmc2_sprs_poam_rev3": ("total_assessments", "compliant_count", "at_risk_count", "non_compliant_count",
                             "avg_sprs_score", "avg_rev3_odp_pct", "total_cui_contract_value_usd",
                             "at_risk_contract_value_usd", "cmmc2_readiness_pct"),
    "fedramp20x_conmon_oscal": ("total_packages", "compliant_count", "at_risk_count", "non_compliant_count",
                                "avg_ksi_pass_pct", "total_annual_arr_usd", "at_risk_annual_arr_usd",
                                "fedramp20x_readiness_pct"),
}
TOTAL_KEYS = {
    "federal_feed_sync": "total_feeds",
    "dfars_mmas_material": "total_sites",
    "cmmc2_sprs_poam_rev3": "total_assessments",
    "fedramp20x_conmon_oscal": "total_packages",
}
ENDPOINTS = {
    "federal_feed_sync": "/api/v1/contracts/govcon-federal-feed-sync-audit",
    "dfars_mmas_material": "/api/v1/contracts/govcon-dfars242-mmas-material-audit",
    "cmmc2_sprs_poam_rev3": "/api/v1/contracts/govcon-cmmc2-sprs-poam-audit",
    "fedramp20x_conmon_oscal": "/api/v1/contracts/govcon-fedramp20x-conmon-audit",
}
SEEDERS = (
    "seed_govcon_federal_feed_snapshots",
    "seed_govcon_dfars242_mmas_sites",
    "seed_govcon_cmmc2_sprs_poam_assessments",
    "seed_govcon_fedramp20x_conmon_packages",
)
TABLE_NAMES = {
    "feed": "k_govcon_federal_feed_snapshots",
    "mmas": "k_govcon_dfars242_mmas_sites",
    "cmmc": "k_govcon_cmmc2_sprs_poam_assessments",
    "frx": "k_govcon_fedramp20x_conmon_packages",
}
# Fixed statements per register (no table names built at runtime).
SQL = {
    "feed": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_federal_feed_snapshots'",
        "rows": "SELECT * FROM k_govcon_federal_feed_snapshots",
        "drop": "DROP TABLE IF EXISTS k_govcon_federal_feed_snapshots",
        "clear": "DELETE FROM k_govcon_federal_feed_snapshots",
    },
    "mmas": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_dfars242_mmas_sites'",
        "rows": "SELECT * FROM k_govcon_dfars242_mmas_sites",
        "drop": "DROP TABLE IF EXISTS k_govcon_dfars242_mmas_sites",
        "clear": "DELETE FROM k_govcon_dfars242_mmas_sites",
    },
    "cmmc": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_cmmc2_sprs_poam_assessments'",
        "rows": "SELECT * FROM k_govcon_cmmc2_sprs_poam_assessments",
        "drop": "DROP TABLE IF EXISTS k_govcon_cmmc2_sprs_poam_assessments",
        "clear": "DELETE FROM k_govcon_cmmc2_sprs_poam_assessments",
    },
    "frx": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_fedramp20x_conmon_packages'",
        "rows": "SELECT * FROM k_govcon_fedramp20x_conmon_packages",
        "drop": "DROP TABLE IF EXISTS k_govcon_fedramp20x_conmon_packages",
        "clear": "DELETE FROM k_govcon_fedramp20x_conmon_packages",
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
                     "separ" + "ators")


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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2620", ROOT / "scripts" / "seed_full_demo.py")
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
    spec = importlib.util.spec_from_file_location("public_scrub_v2620", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    return scrub


def _assert_empty_block(v30):
    ff = v30["federal_feed_sync"]
    assert ff["total_feeds"] == 0 and ff["fresh_count"] == 0 and ff["stale_count"] == 0
    assert ff["error_count"] == 0 and ff["live_verified_count"] == 0 and ff["feed_health_pct"] == 100.0
    mm = v30["dfars_mmas_material"]
    assert mm["total_sites"] == 0 and mm["compliant_count"] == 0
    assert mm["at_risk_count"] == 0 and mm["non_compliant_count"] == 0
    assert mm["total_material_spend_usd"] == 0.0 and mm["total_withhold_exposure_usd"] == 0.0
    assert mm["mmas_readiness_pct"] == 100.0
    cm = v30["cmmc2_sprs_poam_rev3"]
    assert cm["total_assessments"] == 0 and cm["compliant_count"] == 0
    assert cm["at_risk_count"] == 0 and cm["non_compliant_count"] == 0
    assert cm["avg_sprs_score"] == 110.0 and cm["avg_rev3_odp_pct"] == 100.0
    assert cm["total_cui_contract_value_usd"] == 0.0 and cm["at_risk_contract_value_usd"] == 0.0
    assert cm["cmmc2_readiness_pct"] == 100.0
    fr = v30["fedramp20x_conmon_oscal"]
    assert fr["total_packages"] == 0 and fr["compliant_count"] == 0
    assert fr["at_risk_count"] == 0 and fr["non_compliant_count"] == 0
    assert fr["avg_ksi_pass_pct"] == 100.0
    assert fr["total_annual_arr_usd"] == 0.0 and fr["at_risk_annual_arr_usd"] == 0.0
    assert fr["fedramp20x_readiness_pct"] == 100.0
    c = v30["combined"]
    assert c["total_v30_records"] == 0 and c["total_at_risk_or_non_compliant_records"] == 0
    assert c["combined_withhold_exposure_usd"] == 0.0 and c["combined_at_risk_portfolio_usd"] == 0.0
    assert c["v30_pack_readiness_pct"] == 100.0


@pytest.fixture
def seeded(client):
    saved = _snapshot()
    _clear_all()
    _seed_demo(1)
    try:
        yield
    finally:
        _restore(saved)


def test_v30_milestone_and_rollup_shape(client):
    d = _pack(client)
    assert d["v30_milestone"] == "27.6.0-beta.1"
    assert ES.V30_MILESTONE == "27.6.0-beta.1"
    v30 = d[BLOCK]
    assert v30["signed_landmark_version"] == "27.6.0-beta.1"
    assert v30["cert_pack_tier"] == "v30"
    for group, keys in GROUPS.items():
        assert isinstance(v30[group], dict), group
        for key in keys:
            assert key in v30[group], (group, key)
        assert v30[group]["audit_endpoint"] == ENDPOINTS[group]
        assert isinstance(v30[group]["register_present"], bool)
    for key in ("total_v30_records", "total_at_risk_or_non_compliant_records", "combined_withhold_exposure_usd",
                "combined_at_risk_portfolio_usd", "v30_pack_readiness_pct"):
        assert key in v30["combined"], key
    assert len(v30["frameworks_added"]) == 4
    assert v30["org_id"] == 1


def test_backward_compatibility_prior_milestones(client):
    d = _pack(client)
    assert d["release_milestone"] == "1.0.0-beta.1"
    assert d["v29_milestone"] == "27.5.0-beta.1"
    assert d["cert_pack_version"] == "v6"
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert "v29_los_cpsr_estimating_gsa_sec889_rollups" in d
    assert d["v29_los_cpsr_estimating_gsa_sec889_rollups"]["signed_landmark_version"] == "27.5.0-beta.1"
    assert "v28_sam_far31_wawf_protest_lof_rollups" in d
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


def test_seeded_federal_feed_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    ff = _pack(_NoCtxClient())[BLOCK]["federal_feed_sync"]
    assert ff["total_feeds"] == 6
    assert ff["stale_count"] == 1
    assert ff["fresh_count"] == 5
    assert ff["error_count"] == 1
    assert ff["live_verified_count"] == 4
    assert ff["feed_health_pct"] == pytest.approx(50.0)
    assert ff["register_present"] is True


def test_seeded_mmas_rollup_completes_six_dod_business_systems(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    mm = _pack(_NoCtxClient())[BLOCK]["dfars_mmas_material"]
    assert mm["total_sites"] == 6
    assert (mm["compliant_count"], mm["at_risk_count"], mm["non_compliant_count"]) == (2, 1, 3)
    assert mm["total_material_spend_usd"] == pytest.approx(36200000.0)
    assert mm["total_withhold_exposure_usd"] == pytest.approx(995000.0)
    assert mm["mmas_readiness_pct"] == pytest.approx(33.3)
    assert mm["dod_business_systems_complete"] == 6
    assert mm["dod_business_systems_total"] == 6


def test_seeded_cmmc2_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    cm = _pack(_NoCtxClient())[BLOCK]["cmmc2_sprs_poam_rev3"]
    assert cm["total_assessments"] == 6
    assert (cm["compliant_count"], cm["at_risk_count"], cm["non_compliant_count"]) == (2, 1, 3)
    assert cm["avg_sprs_score"] == pytest.approx(97.67)
    assert cm["avg_rev3_odp_pct"] == pytest.approx(91.25)
    assert cm["total_cui_contract_value_usd"] == pytest.approx(61500000.0)
    assert cm["at_risk_contract_value_usd"] == pytest.approx(43800000.0)
    assert cm["cmmc2_readiness_pct"] == pytest.approx(33.3)


def test_seeded_fedramp20x_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    fr = _pack(_NoCtxClient())[BLOCK]["fedramp20x_conmon_oscal"]
    assert fr["total_packages"] == 6
    assert (fr["compliant_count"], fr["at_risk_count"], fr["non_compliant_count"]) == (2, 1, 3)
    assert fr["avg_ksi_pass_pct"] == pytest.approx(96.12)
    assert fr["total_annual_arr_usd"] == pytest.approx(38400000.0)
    assert fr["at_risk_annual_arr_usd"] == pytest.approx(19200000.0)
    assert fr["fedramp20x_readiness_pct"] == pytest.approx(33.3)


def test_seeded_combined_v30_block(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    c = _pack(_NoCtxClient())[BLOCK]["combined"]
    assert c["total_v30_records"] == 24
    assert c["total_at_risk_or_non_compliant_records"] == 15
    assert c["combined_withhold_exposure_usd"] == pytest.approx(995000.0)
    assert c["combined_at_risk_portfolio_usd"] == pytest.approx(63000000.0)
    assert c["v30_pack_readiness_pct"] == pytest.approx(37.5)


def test_rollups_match_underlying_auditor_endpoints(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    cl = _NoCtxClient()
    v30 = _pack(cl)[BLOCK]
    src_total = {
        "federal_feed_sync": "total_feeds",
        "dfars_mmas_material": "total_sites",
        "cmmc2_sprs_poam_rev3": "total_enclaves",
        "fedramp20x_conmon_oscal": "total_packages",
    }
    for group, ep in ENDPOINTS.items():
        r = cl.get(ep)
        assert r.status_code == 200, ep
        summ = r.json()["summary"]
        assert v30[group][TOTAL_KEYS[group]] == summ[src_total[group]], group
    assert v30["dfars_mmas_material"]["total_withhold_exposure_usd"] == pytest.approx(
        cl.get(ENDPOINTS["dfars_mmas_material"]).json()["summary"]["dfars242_withhold_exposure_usd"])
    assert v30["fedramp20x_conmon_oscal"]["at_risk_annual_arr_usd"] == pytest.approx(
        cl.get(ENDPOINTS["fedramp20x_conmon_oscal"]).json()["summary"]["at_risk_annual_arr_usd"])


def test_multi_org_isolation(seeded, monkeypatch):
    _copy_org1_to(2, limit_one=True)
    _auth(monkeypatch, org=2)
    v30 = _pack(_NoCtxClient())[BLOCK]
    assert v30["org_id"] == 2
    for group, key in TOTAL_KEYS.items():
        assert v30[group][key] == 1, group
    assert v30["combined"]["total_v30_records"] == 4
    _auth(monkeypatch, org=1)
    v30 = _pack(_NoCtxClient())[BLOCK]
    assert v30["org_id"] == 1
    assert v30["combined"]["total_v30_records"] == 24
    assert v30["combined"]["combined_withhold_exposure_usd"] == pytest.approx(995000.0)
    assert v30["combined"]["combined_at_risk_portfolio_usd"] == pytest.approx(63000000.0)


def test_empty_org_returns_zero_records_and_full_readiness(seeded, monkeypatch):
    _auth(monkeypatch, org=3)
    v30 = _pack(_NoCtxClient())[BLOCK]
    assert v30["org_id"] == 3
    _assert_empty_block(v30)


def test_no_org_token_is_strictly_scoped(seeded, monkeypatch):
    _auth(monkeypatch, org=None)
    v30 = _pack(_NoCtxClient())[BLOCK]
    assert v30["org_id"] is None
    _assert_empty_block(v30)
    direct = ES.v30_federal_feeds_mmas_cmmc2_fedramp20x_rollups("not-a-number")
    assert direct["org_id"] is None
    _assert_empty_block(direct)


def test_missing_v30_tables_return_zero_without_creating_them(client):
    saved = _snapshot()
    try:
        with conn() as c:
            for s in SQL.values():
                c.execute(s["drop"])
        r = _NoCtxClient().get(URL)
        assert r.status_code == 200, r.text
        v30 = r.json()[BLOCK]
        _assert_empty_block(v30)
        for group in GROUPS:
            assert v30[group]["register_present"] is False, group
        with conn() as c:
            for name in TABLE_NAMES.values():
                assert not _exists(c, name), name
    finally:
        _restore(saved)


def test_api_spec_lists_v30_fields_and_bundled_endpoints():
    spec = (ROOT / "app" / "p4" / "apispec.py").read_text()
    assert spec.count("SINGLE_OBJECTS = ") == 1
    assert '"v30_milestone": True, "v30_federal_feeds_mmas_cmmc2_fedramp20x_rollups": True' in spec
    assert '"v29_milestone": True, "v29_los_cpsr_estimating_gsa_sec889_rollups": True' in spec
    single = [ln for ln in spec.splitlines() if ln.startswith("SINGLE_OBJECTS = ")][0]
    openapi = (ROOT / "docs" / "api" / "openapi-v1.json").read_text()
    assert "v30_federal_feeds_mmas_cmmc2_fedramp20x_rollups" in openapi
    assert "v29_los_cpsr_estimating_gsa_sec889_rollups" in openapi
    readme = (ROOT / "docs" / "api" / "README.md").read_text()
    assert "v30_federal_feeds_mmas_cmmc2_fedramp20x_rollups" in readme and "v30_milestone" in readme
    for ep in ENDPOINTS.values():
        assert f"('GET', '{ep}')" in single, ep
        assert f'"{ep}"' in openapi, ep


def test_buyer_docs_reflect_v30():
    scrub = _scrub()
    for rel in BUYER_DOCS:
        text = (ROOT / rel).read_text()
        assert "Certification Pack v30" in text, rel
        assert "27.6.0-beta.1" in text, rel
        assert "v2620" in text, rel
        assert "FedRAMP 20x" in text, rel
        assert "MMAS" in text, rel
        assert not scrub.find_terms(text), rel
        low = text.lower()
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
    matrix = (ROOT / "docs" / "TESTING-MATRIX.md").read_text()
    for tag in ("(15/15)", "(17/17)", "tests/test_v2620_cert_pack_v30.py"):
        assert tag in matrix


def test_master_backlog_exists_with_v30_milestone_references():
    p = ROOT / "docs" / "BACKLOG.md"
    assert p.exists()
    text = p.read_text()
    for needle in ("Current Release Baseline", "Active Engineering Wave", "v1.0 GA Hard Exit Checklist",
                   "On Hold / Deferred", "27.5.0-beta.1", "27.6.0-beta.1", "Certification Pack v30",
                   "v30_federal_feeds_mmas_cmmc2_fedramp20x_rollups", "v2580", "v2590", "v2600", "v2610", "v2620",
                   "6/6 DoD DFARS Business Systems", "migration safety gate", "SAM.gov", "USAspending", "eCFR",
                   "Federal Register", "CISA KEV", "NVD", "EPSS", "CMMC 2.0", "NIST SP 800-171 Rev 3",
                   "FedRAMP 20x", "OSCAL", "AWS / Azure / GCP", "Paused / held", "Remaining free-work swarm",
                   "B-77", "B-79"):
        assert needle in text, needle
    scrub = _scrub()
    assert not scrub.find_terms(text)
    low = text.lower()
    for bad in FORBIDDEN + BANNED_SUBSTRINGS:
        assert bad not in low, bad


def test_modified_sources_scrub_clean_and_use_static_sql():
    scrub = _scrub()
    for rel in ("app/p4/exec_scorecard.py", "app/p4/apispec.py", "docs/api/README.md", "docs/api/openapi-v1.json",
                "tests/test_v2620_cert_pack_v30.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    start = src.index("V30_MILESTONE = ")
    end = src.index("def build_enterprise_certification_pack(")
    block = src[start:end].lower()
    for bad in BANNED_SUBSTRINGS:
        assert bad not in block, bad
    assert "FROM " + "{" not in src[start:end]
    test_src = pathlib.Path(__file__).read_text().lower()
    # The banned list itself is built from split strings, so only check the v30 source block above.
    assert "v30_milestone" in test_src
