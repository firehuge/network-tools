"""Tests for the 18.5.0-beta.1 v16 Enterprise Certification Pack modern cloud / zero-trust / OT / API rollup and buyer GTM refresh."""
import importlib.util
import os
import pathlib
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1860_"))

import pytest
from fastapi.testclient import TestClient
from app import db
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, exec_scorecard as ES

ROOT = pathlib.Path(__file__).resolve().parents[1]
URL = "/api/v1/exec/enterprise-certification-pack"
V16_TABLES = (
    "k_cloud_iam_federation_accounts", "k_pki_kms_hsm_keystores", "k_soc_siem_m2131_programs",
    "k_zta_cisa_ztmm_enclaves", "k_ot_ics_iec62443_zones", "k_api_security_owasp_gateways",
)
V16_KEYS = (
    "cloud_iam_oidc", "pki_kms_hsm_pqc", "soc_siem_m2131", "zta_cisa_ztmm",
    "ot_ics_iec62443", "api_security_owasp",
)
V16_PATHS = (
    "GET /api/v1/contracts/cloud-iam-root-mfa-oidc-audit",
    "GET /api/v1/contracts/pki-kms-hsm-pqc-agility-audit",
    "GET /api/v1/contracts/soc-siem-omb-m2131-log-audit",
    "GET /api/v1/contracts/zta-cisa-ztmm-dod-m2209-audit",
    "GET /api/v1/contracts/ot-ics-nerc-cip-iec62443-audit",
    "GET /api/v1/contracts/api-security-owasp-shadow-oauth-audit",
)
SEED_FUNCS = (
    "seed_1710_cloud_iam_root_mfa_oidc_demo", "seed_1720_pki_kms_hsm_pqc_demo",
    "seed_1780_soc_siem_m2131_demo", "seed_1790_zta_cisa_ztmm_demo",
    "seed_1820_ot_ics_iec62443_demo", "seed_1830_api_security_owasp_demo",
)
PRIOR = {
    "release_milestone": "1.0.0-beta.1",
    "suite_milestone": "2.0.0-beta.1",
    "refresh_milestone": "3.0.0-beta.1",
    "v5_milestone": "5.0.0-beta.1",
    "v6_milestone": "6.5.0-beta.1",
    "v7_milestone": "8.0.0-beta.1",
    "v8_milestone": "9.5.0-beta.1",
    "v9_milestone": "12.0.0-beta.1",
    "v10_milestone": "13.0.0-beta.1",
    "v11_milestone": "14.0.0-beta.1",
    "v12_milestone": "15.0.0-beta.1",
    "v13_milestone": "15.5.0-beta.1",
    "v14_milestone": "16.5.0-beta.1",
    "v15_milestone": "17.5.0-beta.1",
}
BUYER_DOCS = (
    "docs/GOVCON-CAPTURE-TO-DELIVERY.md",
    "docs/EXECUTIVE-OVERVIEW.md",
    "docs/COMPETITIVE-BATTLECARD.md",
    "docs/TESTING-MATRIX.md",
)
FORBIDDEN = (
    "mc" + "hugh", "192." + "168.", "mmit-demo.", "gd" + "it", "boe" + "ing",
    "vi" + "ta", "virgin" + "ia", "at" + "os", "cs" + "ra", "rd" + "c", "ncm" + "mis", "emed" + "ny",
    "bs" + "oc", "nys" + "oh", "ny" + "hx",
)


@pytest.fixture(scope="module")
def client():
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
        with TestClient(fastapi_app) as cl:
            yield cl


def _seed_mod():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1860", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo():
    mod = _seed_mod()
    s = mod.Seeder(db.DB_PATH)
    for fn in SEED_FUNCS:
        getattr(mod, fn)(s, 1, {})
    s.db.commit()
    s.db.close()


def _exists(c, t):
    return bool(c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone())


def _snapshot():
    saved = {}
    with conn() as c:
        for t in V16_TABLES:
            row = c.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone()
            saved[t] = (row[0] if row else None,
                        [dict(r) for r in c.execute("SELECT * FROM " + t).fetchall()] if row else [])
    return saved


def _restore(saved):
    with conn() as c:
        for t, (sql, rows) in saved.items():
            c.execute("DROP TABLE IF EXISTS " + t)
            if sql:
                c.execute(sql)
                for r in rows:
                    cols = list(r)
                    c.execute("INSERT INTO " + t + "(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                              [r[k] for k in cols])


def _drop_all():
    with conn() as c:
        for t in V16_TABLES:
            c.execute("DROP TABLE IF EXISTS " + t)


def _clear_all():
    with conn() as c:
        for t in V16_TABLES:
            if _exists(c, t):
                c.execute("DELETE FROM " + t)


def _insert(t, row):
    with conn() as c:
        cols = list(row)
        c.execute("INSERT INTO " + t + "(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                  [row[k] for k in cols])


def _expected_counts():
    out = {}
    with conn() as c:
        for t in V16_TABLES:
            out[t] = c.execute("SELECT COUNT(*) FROM " + t).fetchone()[0] if _exists(c, t) else 0
    return out


def _pack(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def _v16(client):
    return _pack(client)["v16_modern_cloud_zt_ot_api_rollups"]


def _scrub():
    spec = importlib.util.spec_from_file_location("public_scrub_v1860", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    return scrub


def test_prior_milestones_preserved_and_v16_added(client):
    d = _pack(client)
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert d["v16_milestone"] == "18.5.0-beta.1"
    assert d["cert_pack_version"] == "v6"
    assert d["summary"]["pillars_total"] == 8
    assert d["v16_modern_cloud_zt_ot_api_rollups"]["v16_milestone"] == "18.5.0-beta.1"
    assert d["v15_enterprise_assurance_rollups"]["v15_milestone"] == "17.5.0-beta.1"
    assert "v15_enterprise_assurance_rollups" in d and "v14_enterprise_governance_rollups" in d
    assert d["total_v15_tracked_records"] == d["v15_enterprise_assurance_rollups"]["total_records"]
    assert d["total_v16_tracked_records"] == d["v16_modern_cloud_zt_ot_api_rollups"]["total_records"]


def test_v16_rollups_expose_six_assurance_domains(client):
    v16 = _v16(client)
    for key, table, path in zip(V16_KEYS, V16_TABLES, V16_PATHS):
        e = v16[key]
        assert e["table"] == table
        assert e["endpoint"] == path
        assert isinstance(e["record_count"], int) and e["record_count"] >= 0
        assert isinstance(e["table_present"], bool)
        assert e["gaps"] >= 0
    assert v16["domains_audited"] == 6
    assert v16["auditors_total"] == 6
    assert v16["v16_auditor_endpoints"] == list(V16_PATHS)
    assert len(v16["v16_crosswalk_ids"]) == 6
    for k in ("total_records", "domains_with_data", "gaps_total"):
        assert isinstance(v16[k], int) and v16[k] >= 0, k
    assert "540+ Combined Posture Domains & Pillars" in v16["milestone_posture_target"]


def test_seeded_demo_data_populates_all_six_v16_domains(client):
    saved = _snapshot()
    try:
        _drop_all()
        _seed_demo()
        exp = _expected_counts()
        d = _pack(client)
        v16 = d["v16_modern_cloud_zt_ot_api_rollups"]
        for key, table in zip(V16_KEYS, V16_TABLES):
            assert v16[key]["table_present"] is True, key
            assert v16[key]["record_count"] == exp[table], key
            assert v16[key]["record_count"] > 0, key
        total = sum(exp.values())
        assert v16["total_records"] == total
        assert v16["total_v16_tracked_records"] == total
        assert d["total_v16_tracked_records"] == total
        assert v16["domains_with_data"] == 6
        assert v16["gaps_total"] > 0
        with conn() as c:
            stale = c.execute("SELECT COALESCE(SUM(stale_static_keys_count), 0) FROM k_cloud_iam_federation_accounts").fetchone()[0]
            rootmfa = c.execute("SELECT COUNT(*) FROM k_cloud_iam_federation_accounts WHERE root_hw_mfa_no_keys = 0").fetchone()[0]
            oidc = c.execute("SELECT COUNT(*) FROM k_cloud_iam_federation_accounts WHERE oidc_workload_federation = 0").fetchone()[0]
            fips = c.execute("SELECT COUNT(*) FROM k_pki_kms_hsm_keystores WHERE hsm_fips_backed = 0").fetchone()[0]
            pqc = c.execute("SELECT COUNT(*) FROM k_pki_kms_hsm_keystores WHERE pqc_roadmap_filed = 0").fetchone()[0]
            unack = c.execute("SELECT COUNT(*) FROM k_soc_siem_m2131_programs WHERE open_crit_unacknowledged > 0").fetchone()[0]
            mfa = c.execute("SELECT COUNT(*) FROM k_zta_cisa_ztmm_enclaves WHERE phishing_resistant_mfa_pct < 90").fetchone()[0]
            dod = c.execute("SELECT COUNT(*) FROM k_zta_cisa_ztmm_enclaves WHERE dod_fy27_target_pct < 60").fetchone()[0]
            esp = c.execute("SELECT COUNT(*) FROM k_ot_ics_iec62443_zones WHERE esp_dmz_enforced = 0").fetchone()[0]
            kev = c.execute("SELECT COUNT(*) FROM k_ot_ics_iec62443_zones WHERE unpatched_kev_ot_assets > 0").fetchone()[0]
            shadow = c.execute("SELECT COUNT(*) FROM k_api_security_owasp_gateways WHERE shadow_zombie_endpoints > 0").fetchone()[0]
            oauth = c.execute("SELECT COUNT(*) FROM k_api_security_owasp_gateways WHERE oauth2_mtls_enforced = 0").fetchone()[0]
        assert v16["cloud_iam_oidc"]["stale_static_keys_total"] == stale
        assert v16["cloud_iam_oidc"]["root_mfa_gap_count"] == rootmfa
        assert v16["cloud_iam_oidc"]["oidc_federation_gap_count"] == oidc
        assert v16["pki_kms_hsm_pqc"]["fips_hsm_gap_count"] == fips
        assert v16["pki_kms_hsm_pqc"]["pqc_plan_gap_count"] == pqc
        assert v16["soc_siem_m2131"]["unacknowledged_crit_gap_count"] == unack
        assert v16["zta_cisa_ztmm"]["phishing_mfa_gap_count"] == mfa
        assert v16["zta_cisa_ztmm"]["dod_fy27_at_risk_count"] == dod
        assert v16["ot_ics_iec62443"]["esp_dmz_gap_count"] == esp
        assert v16["ot_ics_iec62443"]["kev_gap_count"] == kev
        assert v16["api_security_owasp"]["shadow_api_gap_count"] == shadow
        assert v16["api_security_owasp"]["oauth_mtls_gap_count"] == oauth
    finally:
        _restore(saved)


def test_gap_rows_are_counted_per_v16_assurance_domain(client):
    saved = _snapshot()
    try:
        _drop_all()
        _seed_demo()
        _clear_all()
        _insert("k_cloud_iam_federation_accounts", {"org_id": 1, "account_code": "V16-A", "account_name": "V16 account",
                                                    "root_hw_mfa_no_keys": 0, "stale_static_keys_count": 3,
                                                    "oidc_workload_federation": 0})
        _insert("k_pki_kms_hsm_keystores", {"org_id": 1, "keystore_code": "V16-K", "keystore_name": "V16 keystore",
                                            "hsm_fips_backed": 0, "auto_rotation_enforced": 1,
                                            "overdue_rotation_keys_count": 2, "pqc_roadmap_filed": 0})
        _insert("k_soc_siem_m2131_programs", {"org_id": 1, "program_code": "V16-S", "program_name": "V16 soc",
                                              "active_retention_months": 6, "cold_retention_months": 18,
                                              "mttd_target_minutes": 30, "mttd_actual_minutes": 90,
                                              "mttr_target_minutes": 60, "mttr_actual_minutes": 120,
                                              "open_crit_unacknowledged": 4})
        _insert("k_zta_cisa_ztmm_enclaves", {"org_id": 1, "enclave_code": "V16-Z", "enclave_name": "V16 enclave",
                                             "phishing_resistant_mfa_pct": 40, "east_west_microseg_pct": 20,
                                             "dod_fy27_target_pct": 30})
        _insert("k_ot_ics_iec62443_zones", {"org_id": 1, "zone_code": "V16-O", "zone_name": "V16 zone",
                                            "esp_dmz_enforced": 0, "sis_physically_isolated": 0,
                                            "unpatched_kev_ot_assets": 5})
        _insert("k_api_security_owasp_gateways", {"org_id": 1, "gateway_code": "V16-G", "gateway_name": "V16 gateway",
                                                  "shadow_zombie_endpoints": 7, "oauth2_mtls_enforced": 0,
                                                  "rate_limit_waf_enforced": 0})
        v16 = _v16(client)
        for key in V16_KEYS:
            assert v16[key]["record_count"] == 1, key
        ci = v16["cloud_iam_oidc"]
        assert ci["total_accounts"] == 1 and ci["root_mfa_gap_count"] == 1
        assert ci["static_key_gap_count"] == 1 and ci["stale_static_keys_total"] == 3
        assert ci["oidc_federation_gap_count"] == 1 and ci["gaps"] == 3
        pk = v16["pki_kms_hsm_pqc"]
        assert pk["total_keystores"] == 1 and pk["fips_hsm_gap_count"] == 1
        assert pk["rotation_gap_count"] == 1 and pk["overdue_rotation_keys_total"] == 2
        assert pk["pqc_plan_gap_count"] == 1 and pk["gaps"] == 3
        so = v16["soc_siem_m2131"]
        assert so["total_programs"] == 1 and so["retention_gap_count"] == 1
        assert so["mttd_gap_count"] == 1 and so["mttr_gap_count"] == 1
        assert so["unacknowledged_crit_gap_count"] == 1 and so["unacknowledged_crit_total"] == 4
        assert so["gaps"] == 4
        zt = v16["zta_cisa_ztmm"]
        assert zt["total_enclaves"] == 1 and zt["phishing_mfa_gap_count"] == 1
        assert zt["microseg_gap_count"] == 1 and zt["dod_fy27_at_risk_count"] == 1 and zt["gaps"] == 3
        oz = v16["ot_ics_iec62443"]
        assert oz["total_zones"] == 1 and oz["esp_dmz_gap_count"] == 1
        assert oz["sis_isolation_gap_count"] == 1 and oz["kev_gap_count"] == 1
        assert oz["unpatched_kev_ot_assets_total"] == 5 and oz["gaps"] == 3
        ag = v16["api_security_owasp"]
        assert ag["total_gateways"] == 1 and ag["shadow_api_gap_count"] == 1
        assert ag["shadow_zombie_endpoints_total"] == 7
        assert ag["oauth_mtls_gap_count"] == 1 and ag["rate_limit_gap_count"] == 1 and ag["gaps"] == 3
        assert v16["total_records"] == 6
        assert v16["gaps_total"] == sum(v16[k]["gaps"] for k in V16_KEYS) == 19
    finally:
        _restore(saved)


def test_clean_rows_report_no_v16_gaps(client):
    saved = _snapshot()
    try:
        _drop_all()
        _seed_demo()
        _clear_all()
        _insert("k_cloud_iam_federation_accounts", {"org_id": 1, "account_code": "V16-OK", "account_name": "V16 clean",
                                                    "root_hw_mfa_no_keys": 1, "stale_static_keys_count": 0,
                                                    "oidc_workload_federation": 1})
        _insert("k_api_security_owasp_gateways", {"org_id": 1, "gateway_code": "V16-OK", "gateway_name": "V16 clean gw",
                                                  "shadow_zombie_endpoints": 0, "oauth2_mtls_enforced": 1,
                                                  "rate_limit_waf_enforced": 1})
        _insert("k_soc_siem_m2131_programs", {"org_id": 1, "program_code": "V16-OK", "program_name": "V16 clean soc",
                                              "active_retention_months": 12, "cold_retention_months": 24,
                                              "mttd_target_minutes": 30, "mttd_actual_minutes": 10,
                                              "mttr_target_minutes": 60, "mttr_actual_minutes": 20,
                                              "open_crit_unacknowledged": 0})
        v16 = _v16(client)
        assert v16["cloud_iam_oidc"]["gaps"] == 0
        assert v16["api_security_owasp"]["gaps"] == 0
        assert v16["soc_siem_m2131"]["gaps"] == 0
        assert v16["total_records"] == 3 and v16["domains_with_data"] == 3
    finally:
        _restore(saved)


def test_empty_v16_tables_return_zero(client):
    saved = _snapshot()
    try:
        _seed_demo()
        _clear_all()
        r = client.get(URL)
        assert r.status_code == 200, r.text
        v16 = r.json()["v16_modern_cloud_zt_ot_api_rollups"]
        for key in V16_KEYS:
            assert v16[key]["record_count"] == 0, key
            assert v16[key]["table_present"] is True, key
            assert v16[key]["gaps"] == 0, key
        for k in ("total_records", "total_v16_tracked_records", "domains_with_data", "gaps_total",
                  "stale_static_keys_total", "overdue_rotation_keys_total", "unacknowledged_crit_total",
                  "unpatched_kev_ot_assets_total", "shadow_zombie_endpoints_total"):
            assert v16[k] == 0, k
        assert r.json()["total_v16_tracked_records"] == 0
        assert v16["domains_audited"] == 6
    finally:
        _restore(saved)


def test_missing_v16_tables_return_zero_without_crash(client):
    saved = _snapshot()
    try:
        _drop_all()
        r = client.get(URL)
        assert r.status_code == 200, r.text
        v16 = r.json()["v16_modern_cloud_zt_ot_api_rollups"]
        for key in V16_KEYS:
            assert v16[key]["record_count"] == 0, key
            assert v16[key]["table_present"] is False, key
        assert v16["total_records"] == 0
        assert v16["tables_present_count"] == 0
        md = client.get(URL, params={"format": "md"})
        assert md.status_code == 200
        assert "Modern Cloud, Zero-Trust, OT & API Assurance Rollups (v16" in md.text
        assert "not yet provisioned" in md.text
    finally:
        _restore(saved)


def test_markdown_includes_v16_modern_cloud_zt_ot_api_section(client):
    saved = _snapshot()
    try:
        _seed_demo()
        r = client.get(URL, params={"format": "md"})
        assert r.status_code == 200
        assert "markdown" in r.headers.get("content-type", "")
        text = r.text
        for needle in ("Certification Pack v16 Milestone:", "18.5.0-beta.1",
                       "Modern Cloud, Zero-Trust, OT & API Assurance Rollups (v16",
                       "540+ Combined Posture Domains & Pillars",
                       "Certification Pack v15 Milestone:", "17.5.0-beta.1", "Total v16 tracked records",
                       "Modern cloud, zero-trust, OT & API domains audited (v16)",
                       "k_cloud_iam_federation_accounts", "k_pki_kms_hsm_keystores", "k_soc_siem_m2131_programs",
                       "k_zta_cisa_ztmm_enclaves", "k_ot_ics_iec62443_zones", "k_api_security_owasp_gateways"):
            assert needle in text, needle
    finally:
        _restore(saved)


def test_openapi_spec_registers_v16_fields():
    entry = apispec.PUBLIC[("GET", URL)]
    assert "v16" in entry["summary"] and "18.5.0-beta.1" in entry["summary"]
    assert "v15" in entry["summary"]
    assert entry["scope"] == "compliance:read"
    src = pathlib.Path(apispec.__file__).read_text()
    assert '"v16_milestone": True' in src and '"v16_modern_cloud_zt_ot_api_rollups": True' in src
    assert '"total_v16_tracked_records": True' in src
    assert '"v15_milestone": True' in src and '"v15_enterprise_assurance_rollups": True' in src
    spec = (ROOT / "docs" / "api" / "openapi-v1.json").read_text()
    assert "v16 milestone" in spec and "18.5.0-beta.1" in spec
    readme = (ROOT / "docs" / "api" / "README.md").read_text()
    assert "v16_milestone" in readme and "v16_modern_cloud_zt_ot_api_rollups" in readme
    assert "total_v16_tracked_records" in readme


def test_buyer_docs_reflect_v16_assurance_and_are_scrubbed():
    scrub = _scrub()
    for rel in BUYER_DOCS:
        p = ROOT / rel
        assert p.exists(), rel
        text = p.read_text()
        assert "18.5.0-beta.1" in text, rel
        assert "540+ Combined Posture Domains & Pillars" in text, rel
        assert "Certification Pack v16" in text, rel
        low = text.lower()
        for needle in ("cloud iam", "pqc", "siem", "zero trust", "ot / ics", "api security",
                       "public mmit demo host"):
            assert needle in low, (rel, needle)
        assert "17.5.0-beta.1" in text, rel
        assert not scrub.find_terms(text), rel
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
        assert "c" + "ov" not in low, rel


def test_modified_sources_scrub_clean_and_use_static_sql():
    scrub = _scrub()
    for rel in ("app/p4/exec_scorecard.py", "app/p4/apispec.py", "docs/api/README.md", "docs/api/openapi-v1.json",
                "tests/test_v1860_cert_pack_v16_zt_ot_api_rollup.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    assert "c" + "ov" not in src.lower()
    assert "FROM " + "{" not in src
    for t in V16_TABLES:
        assert "FROM " + t in src
    tsrc = pathlib.Path(__file__).read_text()
    assert "c" + "ov" not in tsrc.lower().replace('"c" + "ov"', "")


def test_scope_enforcement_compliance_read(client, monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    assert client.get(URL).status_code == 200
    assert client.get(URL, params={"format": "md"}).status_code == 200
    assert seen and all(x == "compliance:read" for x in seen)
