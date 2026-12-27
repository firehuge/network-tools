"""v3160 Certification Pack v42 (30.1.0-beta.1) NIST SP 800-172 / CMMC Level 3 (DIBCAC) APT-defense, CMS MARS-E v2.2 / ARS v5.1 Federal Health Exchange and Medicaid security and FAR 52.225 BAA / TAA and DFARS 252.225 domestic-sourcing rollups and docs refresh."""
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
BLOCK = "v42_cmmc_l3_cms_baa_taa_rollups"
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
    "v39_milestone": "29.7.0-beta.1",
    "v40_milestone": "29.8.0-beta.1",
    "v41_milestone": "30.0.0-beta.1",
    "cert_pack_version": "v6",
}
CORE_KEYS = ("total_records", "compliant_count", "at_risk_count", "non_compliant_count",
             "portfolio_value_usd", "at_risk_value_usd", "readiness_pct")
GROUPS = {
    "nist_800_172_cmmc_l3": CORE_KEYS,
    "cms_marse_ars_health": CORE_KEYS,
    "far52225_baa_taa_sourcing": CORE_KEYS,
}
CONTROL_PREFIXES = {
    "nist_800_172_cmmc_l3": "CL3-",
    "cms_marse_ars_health": "CMS-",
    "far52225_baa_taa_sourcing": "TAA-",
}
SEEDED_PORTFOLIO = {
    "nist_800_172_cmmc_l3": (980000000.0, 550000000.0),
    "cms_marse_ars_health": (910000000.0, 515000000.0),
    "far52225_baa_taa_sourcing": (870000000.0, 495000000.0),
}
ENDPOINTS = {
    "nist_800_172_cmmc_l3": "/api/v1/contracts/govcon-nist-800-172-cmmc-l3-audit",
    "cms_marse_ars_health": "/api/v1/contracts/govcon-cms-marse-ars-health-audit",
    "far52225_baa_taa_sourcing": "/api/v1/contracts/govcon-far52225-baa-taa-sourcing-audit",
}
SEEDERS = (
    "seed_v3130_govcon_nist_800_172_cmmc_l3_audits",
    "seed_v3140_govcon_cms_marse_ars_health_audits",
    "seed_v3150_govcon_far52225_baa_taa_sourcing_audits",
)
TABLE_NAMES = {
    "cl3": "k_govcon_nist_800_172_cmmc_l3_audits",
    "cms": "k_govcon_cms_marse_ars_health_audits",
    "taa": "k_govcon_far52225_baa_taa_sourcing_audits",
}
GROUP_TABLE = {
    "nist_800_172_cmmc_l3": "cl3",
    "cms_marse_ars_health": "cms",
    "far52225_baa_taa_sourcing": "taa",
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
TESTING_MATRIX = "docs/TESTING-MATRIX.md"
BUYER_GTM_DOCS = (
    "docs/GOVCON-CAPTURE-TO-DELIVERY.md",
    "docs/EXECUTIVE-OVERVIEW.md",
    "docs/COMPETITIVE-BATTLECARD.md",
)
ALL_DOCS = ("docs/BACKLOG.md", TESTING_MATRIX) + BUYER_GTM_DOCS
FORBIDDEN = (
    "mc" + "hugh", "192." + "168.", "mmit-" + "demo.", "virgin" + "ia", "at" + "os",
)
_SUF = "at" + "o"
BANNED_SUBSTRINGS = ("c" + "ov", _SUF, "vi" + "ta") + tuple(w + _SUF + tail for w, tail in (
    ("indic", "r"), ("regul", "ry"), ("mand", "ry"), ("oper", "r"), ("labor", "ry"), ("alloc", "r"),
    ("valid", "r"), ("statu", "ry"), ("separ", "rs"), ("viol", "r")))
# Private commit SHAs that must never appear in docs or tests (public SHAs and release tags only).
PRIVATE_SHAS = tuple(a + b for a, b in (("b692", "2796"), ("adfb", "a55e"), ("2b28", "502c"), ("d0e2", "898f"),
                                       ("3334", "4d12"), ("e0fb", "f86e"), ("5445", "0f47"), ("d8ad", "0a59"),
                                       ("0ab2", "b1d3"), ("95f6", "9503"), ("4de1", "1c09"), ("deb", "d8a8b"),
                                       ("cbe", "9d663"), ("9b2", "1b6e5"), ("4c1", "224fe"), ("644", "a85bf"),
                                       ("c60", "6f23a"), ("1ed", "95d89"), ("7a0", "991a5"), ("7fd", "10993"),
                                       ("0a0", "d6f6f"), ("048", "ca4e7"), ("75d", "31a2d"), ("413", "ad1e0"),
                                       ("868", "76f1e"), ("8a5", "91d33"), ("b70", "95d9e"), ("200", "fc738"),
                                       ("5db", "f6a30"), ("f9d", "6afed"), ("fcd", "31951"),
                                       ("9cd", "6131d"), ("413", "97f0f"), ("0ea", "bb3f0"), ("d3a", "1a648"),
                                       ("122", "57275"), ("604", "c1d23"), ("d8f6", "915b"), ("27e3", "94f8"), ("e7dd", "cc98"),
                                       ("9d5c", "1a78")))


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
        pytest.skip("demo seed not in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3160", SEED_PATH)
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
    spec = importlib.util.spec_from_file_location("public_scrub_v3160", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    return scrub


def _assert_empty_block(v42):
    for group in GROUPS:
        blk = v42[group]
        assert blk["total_records"] == 0 and blk["compliant_count"] == 0, group
        assert blk["at_risk_count"] == 0 and blk["non_compliant_count"] == 0, group
        assert blk["portfolio_value_usd"] == 0.0 and blk["at_risk_value_usd"] == 0.0, group
        assert blk["readiness_pct"] == 0.0, group
        assert all(c["failing_count"] == 0 and c["at_risk_count"] == 0 for c in blk["control_counts"].values()), group
    s = v42["v42_summary"]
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


def _assert_seeded_domain(blk, group):
    portfolio, at_risk = SEEDED_PORTFOLIO[group]
    assert blk["total_records"] == 6
    assert (blk["compliant_count"], blk["at_risk_count"], blk["non_compliant_count"]) == (2, 2, 2)
    assert blk["portfolio_value_usd"] == pytest.approx(portfolio)
    assert blk["at_risk_value_usd"] == pytest.approx(at_risk)
    assert blk["readiness_pct"] == pytest.approx(33.3)
    assert blk["register_present"] is True
    assert blk["audit_endpoint"] == ENDPOINTS[group]
    counts = blk["control_counts"]
    assert len(counts) == 6
    assert all(cid.startswith(CONTROL_PREFIXES[group]) for cid in counts)
    assert sum(c["failing_count"] for c in counts.values()) >= 1


def test_v42_milestone_and_rollup_shape(client):
    d = _pack(client)
    assert d["v42_milestone"] == "30.1.0-beta.1"
    assert ES.V42_MILESTONE == "30.1.0-beta.1"
    v42 = d[BLOCK]
    assert v42["signed_landmark_version"] == "30.1.0-beta.1"
    assert v42["cert_pack_tier"] == "v42"
    for group, keys in GROUPS.items():
        assert isinstance(v42[group], dict), group
        for key in keys:
            assert key in v42[group], (group, key)
        assert isinstance(v42[group]["control_counts"], dict)
        assert v42[group]["audit_endpoint"] == ENDPOINTS[group]
        assert isinstance(v42[group]["register_present"], bool)
    for key in ("total_records", "compliant_records", "at_risk_records", "non_compliant_records",
                "total_portfolio_usd", "at_risk_or_non_compliant_usd", "combined_readiness_pct", "status", "domains"):
        assert key in v42["v42_summary"], key
    assert len(v42["frameworks_added"]) == 3
    assert v42["org_id"] == 1


def test_backward_compatibility_prior_milestones(client):
    d = _pack(client)
    assert d["release_milestone"] == "1.0.0-beta.1"
    assert d["cert_pack_version"] == "v6"
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert d["v39_milestone"] == "29.7.0-beta.1"
    assert "v39_sec_nis2_sbom_rollups" in d
    assert "v38_justice_fti_nydfs_rollups" in d
    assert "v37_payments_privacy_ai_rollups" in d
    assert "v36_energy_medtech_transport_rollups" in d
    assert d["v35_gsa_aviation_maritime_rollups"]["signed_landmark_version"] == "29.0.0-beta.1"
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


def test_all_prior_milestone_keys_v1_through_v41_preserved(client):
    d = _pack(client)
    present = {k for k in d if k.endswith("_milestone")}
    for n in range(5, 43):
        name = "V" + str(n) + "_MILESTONE"
        if hasattr(ES, name):
            key = "v" + str(n) + "_milestone"
            assert key in present, key
            assert d[key] == getattr(ES, name), key
    assert "v39_milestone" in present and "v40_milestone" in present and "v42_milestone" in present


def test_scope_enforcement_compliance_read(client, monkeypatch):
    seen = _auth(monkeypatch, org=1)
    assert _NoCtxClient().get(URL).status_code == 200
    assert "compliance:read" in seen


def test_auth_failure_is_rejected(client, monkeypatch):
    def deny(req, scope):
        raise HTTPException(status_code=401, detail="unauthorized")

    monkeypatch.setattr(apiq, "authenticate", deny)
    assert _NoCtxClient().get(URL).status_code == 401


def test_seeded_nist_800_172_cmmc_l3_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    _assert_seeded_domain(_pack(_NoCtxClient())[BLOCK]["nist_800_172_cmmc_l3"], "nist_800_172_cmmc_l3")


def test_seeded_cms_marse_ars_health_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    _assert_seeded_domain(_pack(_NoCtxClient())[BLOCK]["cms_marse_ars_health"], "cms_marse_ars_health")


def test_seeded_far52225_baa_taa_sourcing_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    _assert_seeded_domain(_pack(_NoCtxClient())[BLOCK]["far52225_baa_taa_sourcing"], "far52225_baa_taa_sourcing")


def test_seeded_combined_v42_summary(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    v42 = _pack(_NoCtxClient())[BLOCK]
    s = v42["v42_summary"]
    assert s["total_records"] == 18
    assert s["total_records"] == sum(v42[g]["total_records"] for g in GROUPS)
    assert s["compliant_records"] == 6
    assert s["at_risk_records"] == 6
    assert s["non_compliant_records"] == 6
    assert s["total_portfolio_usd"] == pytest.approx(2760000000.0)
    assert s["at_risk_or_non_compliant_usd"] == pytest.approx(1560000000.0)
    assert s["combined_readiness_pct"] == pytest.approx(33.3)
    assert s["status"] == "red"
    assert s["total_portfolio_usd"] == pytest.approx(sum(v42[g]["portfolio_value_usd"] for g in GROUPS))
    assert s["at_risk_or_non_compliant_usd"] == pytest.approx(sum(v42[g]["at_risk_value_usd"] for g in GROUPS))
    assert s["compliant_records"] + s["at_risk_records"] + s["non_compliant_records"] == s["total_records"]


def test_seeded_v42_summary_domains_breakdown(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    v42 = _pack(_NoCtxClient())[BLOCK]
    doms = v42["v42_summary"]["domains"]
    assert set(doms) == {"nist_800_172_cmmc_l3", "cms_marse_ars_health", "far52225_baa_taa_sourcing"}
    for group, (portfolio, at_risk) in SEEDED_PORTFOLIO.items():
        dom = doms[group]
        assert dom["total_records"] == v42[group]["total_records"] == 6, group
        assert (dom["compliant_count"], dom["at_risk_count"], dom["non_compliant_count"]) == (2, 2, 2), group
        assert dom["portfolio_usd"] == pytest.approx(portfolio), group
        assert dom["at_risk_usd"] == pytest.approx(at_risk), group
        assert dom["readiness_pct"] == pytest.approx(33.3), group
        assert dom["readiness_pct"] == pytest.approx(v42[group]["readiness_pct"]), group
    assert sum(d["total_records"] for d in doms.values()) == v42["v42_summary"]["total_records"]
    assert sum(d["portfolio_usd"] for d in doms.values()) == pytest.approx(v42["v42_summary"]["total_portfolio_usd"])


def test_v42_status_thresholds():
    assert ES._v42_status(0, 0.0) == "empty"
    assert ES._v42_status(0, 100.0) == "empty"
    assert ES._v42_status(10, 80.0) == "green"
    assert ES._v42_status(10, 79.9) == "amber"
    assert ES._v42_status(10, 50.0) == "amber"
    assert ES._v42_status(10, 49.9) == "red"
    assert ES._v42_status(18, 33.3) == "red"


def test_rollups_match_underlying_auditor_endpoints(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    cl = _NoCtxClient()
    v42 = _pack(cl)[BLOCK]
    for group, ep in ENDPOINTS.items():
        r = cl.get(ep)
        assert r.status_code == 200, ep
        summ = r.json()["summary"]
        for key in GROUPS[group]:
            assert v42[group][key] == pytest.approx(summ[key]), (group, key)
        roll = {c["control"]: c for c in summ["control_rollup"]}
        assert set(v42[group]["control_counts"]) == set(roll), group
        for cid, c in v42[group]["control_counts"].items():
            assert c["failing_count"] == roll[cid]["failing_count"], (group, cid)
            assert c["at_risk_count"] == roll[cid]["at_risk_count"], (group, cid)


def test_multi_org_isolation(seeded, monkeypatch):
    _copy_org1_to(2, limit_one=True)
    _auth(monkeypatch, org=2)
    v42 = _pack(_NoCtxClient())[BLOCK]
    assert v42["org_id"] == 2
    for group in GROUPS:
        assert v42[group]["total_records"] == 1, group
    assert v42["v42_summary"]["total_records"] == 3
    _auth(monkeypatch, org=1)
    v42 = _pack(_NoCtxClient())[BLOCK]
    assert v42["org_id"] == 1
    assert v42["v42_summary"]["total_records"] == 18
    assert v42["v42_summary"]["at_risk_or_non_compliant_usd"] == pytest.approx(1560000000.0)


def test_multi_org_full_copy_matches_source_org(seeded, monkeypatch):
    _copy_org1_to(4)
    _auth(monkeypatch, org=4)
    v42 = _pack(_NoCtxClient())[BLOCK]
    assert v42["org_id"] == 4
    assert v42["v42_summary"]["total_records"] == 18
    assert v42["v42_summary"]["non_compliant_records"] == 6
    assert v42["v42_summary"]["total_portfolio_usd"] == pytest.approx(2760000000.0)
    assert v42["v42_summary"]["combined_readiness_pct"] == pytest.approx(33.3)


def test_empty_org_returns_zero_records_and_zero_readiness(seeded, monkeypatch):
    _auth(monkeypatch, org=3)
    v42 = _pack(_NoCtxClient())[BLOCK]
    assert v42["org_id"] == 3
    _assert_empty_block(v42)
    for group in GROUPS:
        assert v42[group]["register_present"] is True, group


def test_no_org_token_is_strictly_scoped(seeded, monkeypatch):
    _auth(monkeypatch, org=None)
    v42 = _pack(_NoCtxClient())[BLOCK]
    assert v42["org_id"] is None
    _assert_empty_block(v42)
    for bad in ("not-a-number", True):
        direct = ES.v42_cmmc_l3_cms_baa_taa_rollups(bad)
        assert direct["org_id"] is None
        _assert_empty_block(direct)


def test_missing_v42_tables_return_zero_without_creating_them(client):
    saved = _snapshot()
    try:
        with conn() as c:
            for s in SQL.values():
                c.execute(s["drop"])
        r = _NoCtxClient().get(URL)
        assert r.status_code == 200, r.text
        v42 = r.json()[BLOCK]
        _assert_empty_block(v42)
        for group in GROUPS:
            assert v42[group]["register_present"] is False, group
        with conn() as c:
            for name in TABLE_NAMES.values():
                assert not _exists(c, name), name
    finally:
        _restore(saved)


def test_rollup_is_read_only(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    before = _snapshot()
    _pack(_NoCtxClient())
    ES.v42_cmmc_l3_cms_baa_taa_rollups(1)
    after = _snapshot()
    for k in TABLE_NAMES:
        assert before[k][0] == after[k][0], k
        assert sorted(map(repr, before[k][1])) == sorted(map(repr, after[k][1])), k


def test_prior_v41_v40_v39_and_v38_rollups_still_present_and_intact(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    d = _pack(_NoCtxClient())
    v41 = d["v41_hitrust_srg_ffiec_rollups"]
    assert v41["cert_pack_tier"] == "v41"
    assert v41["signed_landmark_version"] == "30.0.0-beta.1"
    assert "v41_summary" in v41 and "domains" in v41["v41_summary"]
    assert d["v41_milestone"] == "30.0.0-beta.1"
    v40 = d["v40_privacy_isms_sled_rollups"]
    assert v40["cert_pack_tier"] == "v40"
    assert v40["signed_landmark_version"] == "29.8.0-beta.1"
    assert "v40_summary" in v40 and "domains" in v40["v40_summary"]
    v39 = d["v39_sec_nis2_sbom_rollups"]
    assert v39["cert_pack_tier"] == "v39"
    assert v39["signed_landmark_version"] == "29.7.0-beta.1"
    assert "v39_summary" in v39 and "domains" in v39["v39_summary"]
    v38 = d["v38_justice_fti_nydfs_rollups"]
    assert v38["cert_pack_tier"] == "v38"
    assert v38["signed_landmark_version"] == "29.6.0-beta.1"
    assert "v38_summary" in v38 and "domains" in v38["v38_summary"]


def test_api_spec_lists_v42_fields_and_bundled_endpoints():
    spec = (ROOT / "app" / "p4" / "apispec.py").read_text()
    assert spec.count("SINGLE_OBJECTS = ") == 1
    assert '"v42_milestone": True, "v42_cmmc_l3_cms_baa_taa_rollups": True' in spec
    assert '"v41_milestone": True, "v41_hitrust_srg_ffiec_rollups": True' in spec
    assert "30.1.0-beta.1 v42 milestone with live v42_cmmc_l3_cms_baa_taa_rollups" in spec
    openapi = (ROOT / "docs" / "api" / "openapi-v1.json").read_text()
    assert "v42_cmmc_l3_cms_baa_taa_rollups" in openapi
    assert "v40_privacy_isms_sled_rollups" in openapi
    readme = (ROOT / "docs" / "api" / "README.md").read_text()
    assert "v42_cmmc_l3_cms_baa_taa_rollups" in readme and "v42_milestone" in readme
    single = [ln for ln in spec.splitlines() if ln.startswith("SINGLE_OBJECTS = ")][0]
    for ep in ENDPOINTS.values():
        assert f"('GET', '{ep}')" in single, ep
        assert f'"{ep}"' in openapi, ep


def test_buyer_docs_reflect_v42_cmmc_l3_cms_baa_taa():
    scrub = _scrub()
    for rel in BUYER_GTM_DOCS:
        text = (ROOT / rel).read_text()
        for needle in ("v42", "Certification Pack v42", "NIST SP 800-172", "CMMC Level 3", "DIBCAC", "MARS-E v2.2",
                       "ARS v5.1", "FAR 52.225", "BAA", "TAA", "DFARS 252.225", "30.0.0-beta.1", "30.1.0-beta.1",
                       "Ed25519-Signed Landmark", "mmit-v30.0.0-beta.1", "b673c96", "e109170", "1,071", "1,075",
                       "1,929", "1,930", "$2,760.0M", "$1,560.0M", "v42_cmmc_l3_cms_baa_taa_rollups", "v42_summary",
                       "v3130", "v3140", "v3150", "v3160", "v41_hitrust_srg_ffiec_rollups"):
            assert needle in text, (rel, needle)
        assert not scrub.find_terms(text), rel
        low = text.lower()
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
        added = "\n".join(ln for ln in text.splitlines()
                           if "Certification Pack v42" in ln or "v3130" in ln or "b673c96" in ln).lower()
        assert "v42_cmmc_l3_cms_baa_taa_rollups" in added, rel
        for bad in BANNED_SUBSTRINGS:
            assert bad not in added, (rel, bad)


def test_testing_matrix_lists_v42_and_shipped_30x_releases():
    text = (ROOT / TESTING_MATRIX).read_text()
    for needle in ("Certification Pack v42", "v42_milestone = 30.1.0-beta.1", "v42_cmmc_l3_cms_baa_taa_rollups",
                   "v42_summary", "NIST SP 800-172", "CMMC Level 3", "MARS-E v2.2", "ARS v5.1", "FAR 52.225",
                   "DFARS 252.225", "30.0.0-beta.1 Ed25519-Signed Landmark", "mmit-v30.0.0-beta.1", "b673c96",
                   "e109170", "1,071", "1,075", "1,929", "1,930", "$2,760.0M", "$1,560.0M", "v3130-v3150",
                   "tests/test_v3160_cert_pack_v42_cmmc_l3_cms_baa_taa_docs.py"):
        assert needle in text, needle
    rows = [ln for ln in text.splitlines() if ln.startswith("| 2026-12-27 | 30.")]
    assert len(rows) >= 2
    scrub = _scrub()
    assert not scrub.find_terms(text)
    added = "\n".join(rows).lower()
    for bad in FORBIDDEN + BANNED_SUBSTRINGS:
        assert bad not in added, bad


def test_master_backlog_lists_v3130_through_v3160_and_v42():
    p = ROOT / "docs" / "BACKLOG.md"
    assert p.exists()
    text = p.read_text()
    for needle in ("Current Release Baseline", "Active Engineering Wave", "v1.0 GA Hard Exit Checklist",
                   "On Hold / Deferred", "29.8.0-beta.1", "29.9.0-beta.1", "ee75695", "e41ee1e",
                   "30.0.0-beta.1", "30.1.0-beta.1", "Ed25519-Signed Landmark", "mmit-v30.0.0-beta.1",
                   "b673c96", "e109170", "1,071", "1,075", "1,929", "1,930",
                   "Certification Pack v41", "Certification Pack v42", "v42_cmmc_l3_cms_baa_taa_rollups", "v42_summary",
                   "v3130", "v3140", "v3150", "v3160", "NIST SP 800-172", "CMMC Level 3", "MARS-E v2.2",
                   "ARS v5.1", "FAR 52.225", "DFARS 252.225", "$2,760.0M", "$1,560.0M", "$1,550.0M"):
        assert needle in text, needle
    v42_line = [ln for ln in text.splitlines() if "Certification Pack v42 |" in ln and ln.startswith("|")]
    assert len(v42_line) == 1 and v42_line[0].rstrip().endswith("| **Queued** |")
    v41_line = [ln for ln in text.splitlines() if "Certification Pack v41 |" in ln and ln.startswith("|")]
    assert len(v41_line) == 1
    shipped = [ln for ln in text.splitlines() if ln.startswith("| `30.0.0-beta.1` Ed25519-Signed Landmark shipped |")]
    assert len(shipped) == 1 and "b673c96" in shipped[0] and "mmit-v30.0.0-beta.1" in shipped[0]
    shipped = [ln for ln in text.splitlines() if ln.startswith("| `30.1.0-beta.1` shipped |")]
    assert len(shipped) == 1 and "e109170" in shipped[0]
    for n in ("v3130", "v3140", "v3150"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    scrub = _scrub()
    assert not scrub.find_terms(text)
    low = text.lower()
    for bad in FORBIDDEN + BANNED_SUBSTRINGS:
        assert bad not in low, bad


def test_docs_and_tests_carry_no_private_commit_shas():
    for rel in ALL_DOCS + ("tests/test_v3160_cert_pack_v42_cmmc_l3_cms_baa_taa_docs.py",):
        text = (ROOT / rel).read_text().lower()
        for sha in PRIVATE_SHAS:
            assert sha not in text, rel


def test_modified_sources_scrub_clean_and_use_static_sql():
    scrub = _scrub()
    for rel in ("app/p4/exec_scorecard.py", "app/p4/apispec.py", "docs/api/README.md", "docs/api/openapi-v1.json",
                "tests/test_v3160_cert_pack_v42_cmmc_l3_cms_baa_taa_docs.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    start = src.index("V42_MILESTONE = ")
    end = src.index("def build_enterprise_certification_pack(")
    block = src[start:end].lower()
    for bad in BANNED_SUBSTRINGS:
        assert bad not in block, bad
    assert "FROM " + "{" not in src[start:end]
    assert "no" + "sec" not in src[start:end]
    test_src = pathlib.Path(__file__).read_text().lower()
    assert "v42_milestone" in test_src


def test_demo_seed_guard_present_for_public_tree():
    src = pathlib.Path(__file__).read_text()
    assert 'pytest.skip("demo seed not in public tree")' in src
    if not SEED_PATH.exists():
        pytest.skip("demo seed not in public tree")
    text = SEED_PATH.read_text()
    for name in SEEDERS:
        assert "def " + name + "(" in text, name
