"""Tests for the 19.0.0-beta.1 v17 Enterprise Certification Pack workforce / endpoint / SaaS / NHI rollup and buyer GTM refresh."""
import importlib.util
import os
import pathlib
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1920_"))

import pytest
from fastapi.testclient import TestClient
from app import db
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, exec_scorecard as ES

ROOT = pathlib.Path(__file__).resolve().parents[1]
URL = "/api/v1/exec/enterprise-certification-pack"
V17_TABLES = (
    "k_email_dmarc_phishing_domains", "k_saas_sspm_tenants", "k_endpoint_edr_mdm_fleets",
    "k_nhi_secret_vault_domains", "k_sec_awareness_board_programs",
)
V17_KEYS = (
    "email_dmarc_phishing", "saas_sspm_oauth", "endpoint_edr_mdm_fde",
    "nhi_secrets_vault", "sec_awareness_board_gov",
)
V17_PATHS = (
    "GET /api/v1/contracts/email-dmarc-mtasts-phishing-sim-audit",
    "GET /api/v1/contracts/saas-sspm-oauth-shadow-sharing-audit",
    "GET /api/v1/contracts/endpoint-edr-mdm-fde-cis-audit",
    "GET /api/v1/contracts/nhi-secrets-vault-scanning-audit",
    "GET /api/v1/contracts/sec-awareness-training-board-gov-audit",
)
SEED_FUNCS = (
    "seed_1870_email_dmarc_phishing_demo", "seed_1880_saas_sspm_demo",
    "seed_1890_endpoint_edr_mdm_demo", "seed_1900_nhi_secrets_vault_demo",
    "seed_1910_sec_awareness_board_demo",
)
LANDMARK = "600+ Combined Posture Domains & Pillars (520+ Server + 100 Network)"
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
    "v16_milestone": "18.5.0-beta.1",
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

# Fixed statements per register (no table names built at runtime).
SQL = {
    "k_email_dmarc_phishing_domains": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_email_dmarc_phishing_domains'",
        "rows": "SELECT * FROM k_email_dmarc_phishing_domains",
        "count": "SELECT COUNT(*) FROM k_email_dmarc_phishing_domains",
        "drop": "DROP TABLE IF EXISTS k_email_dmarc_phishing_domains",
        "clear": "DELETE FROM k_email_dmarc_phishing_domains",
    },
    "k_saas_sspm_tenants": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_saas_sspm_tenants'",
        "rows": "SELECT * FROM k_saas_sspm_tenants",
        "count": "SELECT COUNT(*) FROM k_saas_sspm_tenants",
        "drop": "DROP TABLE IF EXISTS k_saas_sspm_tenants",
        "clear": "DELETE FROM k_saas_sspm_tenants",
    },
    "k_endpoint_edr_mdm_fleets": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_endpoint_edr_mdm_fleets'",
        "rows": "SELECT * FROM k_endpoint_edr_mdm_fleets",
        "count": "SELECT COUNT(*) FROM k_endpoint_edr_mdm_fleets",
        "drop": "DROP TABLE IF EXISTS k_endpoint_edr_mdm_fleets",
        "clear": "DELETE FROM k_endpoint_edr_mdm_fleets",
    },
    "k_nhi_secret_vault_domains": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_nhi_secret_vault_domains'",
        "rows": "SELECT * FROM k_nhi_secret_vault_domains",
        "count": "SELECT COUNT(*) FROM k_nhi_secret_vault_domains",
        "drop": "DROP TABLE IF EXISTS k_nhi_secret_vault_domains",
        "clear": "DELETE FROM k_nhi_secret_vault_domains",
    },
    "k_sec_awareness_board_programs": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_sec_awareness_board_programs'",
        "rows": "SELECT * FROM k_sec_awareness_board_programs",
        "count": "SELECT COUNT(*) FROM k_sec_awareness_board_programs",
        "drop": "DROP TABLE IF EXISTS k_sec_awareness_board_programs",
        "clear": "DELETE FROM k_sec_awareness_board_programs",
    },
}
AWARENESS_DDL = (
    "CREATE TABLE IF NOT EXISTS k_sec_awareness_board_programs ("
    "id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, program_code TEXT NOT NULL, "
    "business_unit TEXT NOT NULL, regulatory_tier TEXT NOT NULL DEFAULT 'enterprise', "
    "status TEXT NOT NULL DEFAULT 'active', headcount INTEGER NOT NULL DEFAULT 0, "
    "annual_awareness_complete_pct REAL NOT NULL DEFAULT 0.0, newhire_30d_complete_pct REAL NOT NULL DEFAULT 0.0, "
    "role_based_dev_admin_pct REAL NOT NULL DEFAULT 0.0, overdue_learners_count INTEGER NOT NULL DEFAULT 0, "
    "ir_tabletop_last_date TEXT NOT NULL DEFAULT '', board_briefings_last_12m INTEGER NOT NULL DEFAULT 0, "
    "sec_materiality_playbook_tested INTEGER NOT NULL DEFAULT 0, ciso_board_charter_current INTEGER NOT NULL DEFAULT 0, "
    "notes TEXT NOT NULL DEFAULT '', UNIQUE (org_id, program_code))"
)


@pytest.fixture(scope="module")
def client():
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
        with TestClient(fastapi_app) as cl:
            yield cl


def _seed_mod():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1920", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo():
    mod = _seed_mod()
    s = mod.Seeder(db.DB_PATH)
    for fn in SEED_FUNCS:
        f = getattr(mod, fn, None)
        if f is not None:
            f(s, 1, {})
    s.db.commit()
    s.db.close()


def _exists(c, t):
    return bool(c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone())


def _snapshot():
    saved = {}
    with conn() as c:
        for t in V17_TABLES:
            row = c.execute(SQL[t]["ddl"]).fetchone()
            saved[t] = (row[0] if row else None,
                        [dict(r) for r in c.execute(SQL[t]["rows"]).fetchall()] if row else [])
    return saved


def _restore(saved):
    with conn() as c:
        for t, (sql, rows) in saved.items():
            c.execute(SQL[t]["drop"])
            if sql:
                c.execute(sql)
                for r in rows:
                    cols = list(r)
                    c.execute("INSERT INTO " + t + "(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                              [r[k] for k in cols])


def _drop_all():
    with conn() as c:
        for t in V17_TABLES:
            c.execute(SQL[t]["drop"])


def _clear_all():
    with conn() as c:
        for t in V17_TABLES:
            if _exists(c, t):
                c.execute(SQL[t]["clear"])


def _insert(t, row):
    with conn() as c:
        cols = list(row)
        c.execute("INSERT INTO " + t + "(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                  [row[k] for k in cols])


def _expected_counts():
    out = {}
    with conn() as c:
        for t in V17_TABLES:
            out[t] = c.execute(SQL[t]["count"]).fetchone()[0] if _exists(c, t) else 0
    return out


def _pack(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def _v17(client):
    return _pack(client)["v17_workforce_endpoint_nhi_rollups"]


def _scrub():
    spec = importlib.util.spec_from_file_location("public_scrub_v1920", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    return scrub


def test_prior_milestones_preserved_and_v17_added(client):
    d = _pack(client)
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert d["v17_milestone"] == "19.0.0-beta.1"
    assert d["cert_pack_version"] == "v6"
    assert d["summary"]["pillars_total"] == 8
    v17 = d["v17_workforce_endpoint_nhi_rollups"]
    assert v17["v17_milestone"] == "19.0.0-beta.1"
    assert d["v16_modern_cloud_zt_ot_api_rollups"]["v16_milestone"] == "18.5.0-beta.1"
    assert d["v15_enterprise_assurance_rollups"]["v15_milestone"] == "17.5.0-beta.1"
    for k in ("v16_modern_cloud_zt_ot_api_rollups", "v15_enterprise_assurance_rollups", "v14_enterprise_governance_rollups"):
        assert k in d, k
    assert d["total_v16_tracked_records"] == d["v16_modern_cloud_zt_ot_api_rollups"]["total_records"]
    assert d["total_v17_tracked_records"] == v17["total_records"]


def test_v17_rollups_expose_five_assurance_domains(client):
    v17 = _v17(client)
    for key, table, path in zip(V17_KEYS, V17_TABLES, V17_PATHS):
        e = v17[key]
        assert e["table"] == table
        assert e["endpoint"] == path
        assert isinstance(e["record_count"], int) and e["record_count"] >= 0
        assert isinstance(e["table_present"], bool)
        assert e["gaps"] >= 0
    assert v17["domains_audited"] == 5
    assert v17["auditors_total"] == 5
    assert v17["v17_auditor_endpoints"] == list(V17_PATHS)
    assert len(v17["v17_crosswalk_ids"]) == 5
    s = v17["v17_summary"]
    assert s["milestone"] == "19.0.0-beta.1"
    assert s["combined_posture_landmark"] == LANDMARK
    assert s["total_records_tracked"] == v17["total_records"]
    assert 0 <= s["auditors_present"] <= 5
    for k in ("total_records", "domains_with_data", "gaps_total"):
        assert isinstance(v17[k], int) and v17[k] >= 0, k


def test_seeded_demo_data_populates_v17_domains(client):
    saved = _snapshot()
    try:
        _drop_all()
        _seed_demo()
        exp = _expected_counts()
        d = _pack(client)
        v17 = d["v17_workforce_endpoint_nhi_rollups"]
        for key, table in zip(V17_KEYS, V17_TABLES):
            assert v17[key]["record_count"] == exp[table], key
        for key in V17_KEYS[:4]:
            assert v17[key]["table_present"] is True, key
            assert v17[key]["record_count"] == 6, key
        total = sum(exp.values())
        assert v17["total_records"] == total
        assert v17["total_v17_tracked_records"] == total
        assert d["total_v17_tracked_records"] == total
        assert v17["v17_summary"]["total_records_tracked"] == total
        assert v17["domains_with_data"] >= 4
        assert v17["gaps_total"] > 0
        with conn() as c:
            reject = c.execute("SELECT COUNT(*) FROM k_email_dmarc_phishing_domains WHERE dmarc_policy = 'reject'").fetchone()[0]
            not_reject = c.execute("SELECT COUNT(*) FROM k_email_dmarc_phishing_domains WHERE dmarc_policy <> 'reject'").fetchone()[0]
            sso = c.execute("SELECT COUNT(*) FROM k_saas_sspm_tenants WHERE sso_mfa_enforced = 0").fetchone()[0]
            scim = c.execute("SELECT COUNT(*) FROM k_saas_sspm_tenants WHERE scim_auto_deprov = 0").fetchone()[0]
            oauth = c.execute("SELECT COUNT(*) FROM k_saas_sspm_tenants WHERE high_risk_oauth_grants >= 3").fetchone()[0]
            endpoints = c.execute("SELECT COALESCE(SUM(total_endpoints), 0) FROM k_endpoint_edr_mdm_fleets").fetchone()[0]
            cis = c.execute("SELECT COUNT(*) FROM k_endpoint_edr_mdm_fleets WHERE cis_benchmark_pass_pct < 90").fetchone()[0]
            nhis = c.execute("SELECT COALESCE(SUM(total_nhi_identities), 0) FROM k_nhi_secret_vault_domains").fetchone()[0]
            leaked = c.execute("SELECT COALESCE(SUM(open_leaked_secret_alerts), 0) FROM k_nhi_secret_vault_domains").fetchone()[0]
        em = v17["email_dmarc_phishing"]
        assert em["total_domains"] == 6 and em["dmarc_reject_count"] == reject == 4
        assert em["dmarc_reject_gap_count"] == not_reject == 2
        ss = v17["saas_sspm_oauth"]
        assert ss["total_tenants"] == 6
        assert ss["sso_mfa_gap_count"] == sso == 1
        assert ss["scim_deprov_gap_count"] == scim == 2
        assert ss["oauth_risk_gap_count"] == oauth == 2
        ep = v17["endpoint_edr_mdm_fde"]
        assert ep["total_fleets"] == 6 and ep["total_endpoints"] == endpoints == 3170
        assert ep["cis_gap_count"] == cis == 1
        nh = v17["nhi_secrets_vault"]
        assert nh["total_domains"] == 6 and nh["total_nhi_identities"] == nhis == 1400
        assert nh["open_leaked_secret_alerts_total"] == leaked == 5
        aw = v17["sec_awareness_board_gov"]
        if aw["table_present"]:
            assert aw["total_programs"] == exp["k_sec_awareness_board_programs"]
        else:
            assert aw["total_programs"] == 0
    finally:
        _restore(saved)


def test_gap_rows_are_counted_per_v17_assurance_domain(client):
    saved = _snapshot()
    try:
        _drop_all()
        _seed_demo()
        with conn() as c:
            c.execute(AWARENESS_DDL)
        _clear_all()
        _insert("k_email_dmarc_phishing_domains", {"org_id": 1, "domain_code": "V17-E", "domain_name": "v17.example.com",
                                                   "dmarc_policy": "none", "spf_hardfail_enforced": 0,
                                                   "dkim_2048_rotated": 0, "mtasts_enforcing": 0,
                                                   "phishing_sim_click_rate_pct": 9.0})
        _insert("k_saas_sspm_tenants", {"org_id": 1, "tenant_code": "V17-S", "saas_app_name": "V17 SaaS",
                                        "sso_mfa_enforced": 0, "scim_auto_deprov": 0, "high_risk_oauth_grants": 4,
                                        "public_anonymous_share_links": 6})
        _insert("k_endpoint_edr_mdm_fleets", {"org_id": 1, "fleet_code": "V17-F", "fleet_name": "V17 fleet",
                                             "total_endpoints": 50, "edr_active_pct": 80.0,
                                             "edr_tamper_protection_enabled": 0, "mdm_enrolled_pct": 80.0,
                                             "fde_fips_encrypted_pct": 80.0, "cis_benchmark_pass_pct": 70.0,
                                             "critical_os_patch_sla_met": 0})
        _insert("k_nhi_secret_vault_domains", {"org_id": 1, "domain_code": "V17-N", "domain_name": "V17 nhi",
                                               "total_nhi_identities": 25, "vault_managed_pct": 60.0,
                                               "git_precommit_secret_scan_enabled": 0, "open_leaked_secret_alerts": 3})
        _insert("k_sec_awareness_board_programs", {"org_id": 1, "program_code": "V17-A", "business_unit": "V17 unit",
                                                   "headcount": 100, "annual_awareness_complete_pct": 70.0,
                                                   "board_briefings_last_12m": 1, "ciso_board_charter_current": 0})
        v17 = _v17(client)
        for key in V17_KEYS:
            assert v17[key]["record_count"] == 1, key
        em = v17["email_dmarc_phishing"]
        assert em["dmarc_reject_count"] == 0 and em["dmarc_none_count"] == 1 and em["dmarc_reject_gap_count"] == 1
        assert em["phishing_click_gap_count"] == 1 and em["gaps"] == 5
        ss = v17["saas_sspm_oauth"]
        assert ss["sso_mfa_gap_count"] == 1 and ss["scim_deprov_gap_count"] == 1
        assert ss["oauth_risk_gap_count"] == 1 and ss["high_risk_oauth_grants_total"] == 4
        assert ss["public_share_gap_count"] == 1 and ss["gaps"] == 4
        ep = v17["endpoint_edr_mdm_fde"]
        assert ep["total_endpoints"] == 50 and ep["edr_gap_count"] == 1 and ep["mdm_gap_count"] == 1
        assert ep["fde_gap_count"] == 1 and ep["cis_gap_count"] == 1 and ep["patch_sla_gap_count"] == 1
        assert ep["gaps"] == 5
        nh = v17["nhi_secrets_vault"]
        assert nh["total_nhi_identities"] == 25 and nh["vault_managed_gap_count"] == 1
        assert nh["git_secret_scan_gap_count"] == 1 and nh["open_leaked_secret_alerts_total"] == 3
        assert nh["leaked_secret_alert_gap_count"] == 1 and nh["gaps"] == 3
        aw = v17["sec_awareness_board_gov"]
        assert aw["total_programs"] == 1 and aw["total_headcount"] == 100
        assert aw["annual_awareness_gap_count"] == 1 and aw["board_briefing_gap_count"] == 1
        assert aw["ciso_board_charter_gap_count"] == 1 and aw["gaps"] == 3
        assert v17["total_records"] == 5
        assert v17["gaps_total"] == sum(v17[k]["gaps"] for k in V17_KEYS) == 20
        assert v17["v17_summary"]["auditors_present"] == 5
    finally:
        _restore(saved)


def test_clean_rows_report_no_v17_gaps(client):
    saved = _snapshot()
    try:
        _drop_all()
        _seed_demo()
        _clear_all()
        _insert("k_email_dmarc_phishing_domains", {"org_id": 1, "domain_code": "V17-OK", "domain_name": "ok.example.com",
                                                   "dmarc_policy": "reject", "spf_hardfail_enforced": 1,
                                                   "dkim_2048_rotated": 1, "mtasts_enforcing": 1,
                                                   "phishing_sim_click_rate_pct": 1.0})
        _insert("k_saas_sspm_tenants", {"org_id": 1, "tenant_code": "V17-OK", "saas_app_name": "V17 clean SaaS",
                                        "sso_mfa_enforced": 1, "scim_auto_deprov": 1, "high_risk_oauth_grants": 0,
                                        "public_anonymous_share_links": 0})
        _insert("k_nhi_secret_vault_domains", {"org_id": 1, "domain_code": "V17-OK", "domain_name": "V17 clean nhi",
                                               "total_nhi_identities": 10, "vault_managed_pct": 99.0,
                                               "git_precommit_secret_scan_enabled": 1, "open_leaked_secret_alerts": 0})
        v17 = _v17(client)
        assert v17["email_dmarc_phishing"]["dmarc_reject_count"] == 1
        assert v17["email_dmarc_phishing"]["gaps"] == 0
        assert v17["saas_sspm_oauth"]["gaps"] == 0
        assert v17["nhi_secrets_vault"]["gaps"] == 0
        assert v17["total_records"] == 3 and v17["domains_with_data"] == 3
    finally:
        _restore(saved)


def test_empty_v17_tables_return_zero(client):
    saved = _snapshot()
    try:
        _seed_demo()
        _clear_all()
        r = client.get(URL)
        assert r.status_code == 200, r.text
        v17 = r.json()["v17_workforce_endpoint_nhi_rollups"]
        for key in V17_KEYS:
            assert v17[key]["record_count"] == 0, key
            assert v17[key]["gaps"] == 0, key
        assert v17["sec_awareness_board_gov"]["total_programs"] == 0
        for k in ("total_records", "total_v17_tracked_records", "domains_with_data", "gaps_total",
                  "dmarc_reject_count", "total_endpoints", "total_nhi_identities", "open_leaked_secret_alerts_total"):
            assert v17[k] == 0, k
        assert v17["v17_summary"]["total_records_tracked"] == 0
        assert r.json()["total_v17_tracked_records"] == 0
        assert v17["domains_audited"] == 5
    finally:
        _restore(saved)


def test_missing_v17_tables_return_zero_without_crash(client):
    saved = _snapshot()
    try:
        _drop_all()
        r = client.get(URL)
        assert r.status_code == 200, r.text
        v17 = r.json()["v17_workforce_endpoint_nhi_rollups"]
        for key in V17_KEYS:
            assert v17[key]["record_count"] == 0, key
            assert v17[key]["table_present"] is False, key
        assert v17["sec_awareness_board_gov"]["total_programs"] == 0
        assert v17["total_records"] == 0
        assert v17["tables_present_count"] == 0
        assert v17["v17_summary"]["auditors_present"] == 0
        md = client.get(URL, params={"format": "md"})
        assert md.status_code == 200
        assert "Enterprise Certification Pack v17 (19.0.0-beta.1" in md.text
        assert "not yet provisioned" in md.text
    finally:
        _restore(saved)


def test_awareness_register_optional_until_its_release_merges(client):
    saved = _snapshot()
    try:
        _seed_demo()
        with conn() as c:
            c.execute(SQL["k_sec_awareness_board_programs"]["drop"])
        v17 = _v17(client)
        assert v17["sec_awareness_board_gov"]["table_present"] is False
        assert v17["sec_awareness_board_gov"]["total_programs"] == 0
        assert v17["email_dmarc_phishing"]["total_domains"] >= 6
        with conn() as c:
            c.execute(AWARENESS_DDL)
            c.execute("INSERT INTO k_sec_awareness_board_programs(org_id, program_code, business_unit, headcount, "
                      "annual_awareness_complete_pct, board_briefings_last_12m, ciso_board_charter_current) "
                      "VALUES(1, 'V17-L1', 'V17 live unit', 50, 96.0, 4, 1)")
            c.execute("INSERT INTO k_sec_awareness_board_programs(org_id, program_code, business_unit, headcount, "
                      "annual_awareness_complete_pct, board_briefings_last_12m, ciso_board_charter_current) "
                      "VALUES(1, 'V17-L2', 'V17 late unit', 30, 80.0, 0, 0)")
        v17 = _v17(client)
        aw = v17["sec_awareness_board_gov"]
        assert aw["table_present"] is True and aw["total_programs"] == 2
        assert aw["total_headcount"] == 80 and aw["annual_awareness_gap_count"] == 1
        assert aw["board_briefing_gap_count"] == 1 and aw["ciso_board_charter_gap_count"] == 1
    finally:
        _restore(saved)


def test_markdown_includes_v17_workforce_endpoint_nhi_section(client):
    saved = _snapshot()
    try:
        _seed_demo()
        r = client.get(URL, params={"format": "md"})
        assert r.status_code == 200
        assert "markdown" in r.headers.get("content-type", "")
        text = r.text
        for needle in ("Certification Pack v17 Milestone:", "19.0.0-beta.1",
                       "Enterprise Certification Pack v17 (19.0.0-beta.1 — Workforce, Endpoint, SaaS & NHI Assurance Rollup)",
                       LANDMARK, "Certification Pack v16 Milestone:", "18.5.0-beta.1", "Total v17 tracked records",
                       "k_email_dmarc_phishing_domains", "k_saas_sspm_tenants", "k_endpoint_edr_mdm_fleets",
                       "k_nhi_secret_vault_domains", "k_sec_awareness_board_programs"):
            assert needle in text, needle
    finally:
        _restore(saved)


def test_dynamic_posture_counts_meet_landmark(client):
    v17 = _v17(client)
    assert v17["server_posture_pillars"] >= 520
    assert v17["network_posture_domains"] >= 100
    assert v17["combined_posture_domains_and_pillars"] >= 620
    assert v17["combined_posture_domains_and_pillars"] == v17["server_posture_pillars"] + v17["network_posture_domains"]


def test_openapi_spec_registers_v17_fields():
    entry = apispec.PUBLIC[("GET", URL)]
    assert "v17" in entry["summary"] and "19.0.0-beta.1" in entry["summary"]
    assert "v16" in entry["summary"]
    assert entry["scope"] == "compliance:read"
    src = pathlib.Path(apispec.__file__).read_text()
    assert '"v17_milestone": True' in src and '"v17_workforce_endpoint_nhi_rollups": True' in src
    assert '"total_v17_tracked_records": True' in src
    assert '"v16_milestone": True' in src and '"v16_modern_cloud_zt_ot_api_rollups": True' in src
    assert src.count("SINGLE_OBJECTS = ") == 1
    spec = (ROOT / "docs" / "api" / "openapi-v1.json").read_text()
    assert "v17 milestone" in spec and "19.0.0-beta.1" in spec
    readme = (ROOT / "docs" / "api" / "README.md").read_text()
    assert "v17_milestone" in readme and "v17_workforce_endpoint_nhi_rollups" in readme
    assert "total_v17_tracked_records" in readme


def test_buyer_docs_reflect_v17_assurance_and_are_scrubbed():
    scrub = _scrub()
    for rel in BUYER_DOCS:
        p = ROOT / rel
        assert p.exists(), rel
        text = p.read_text()
        assert "19.0.0-beta.1" in text, rel
        assert "mmit-v19.0.0-beta.1" in text, rel
        assert "600+ Combined Posture Domains & Pillars" in text, rel
        assert "520+ Server + 100 Network" in text, rel
        assert "Certification Pack v17" in text, rel
        assert "v17" in text, rel
        low = text.lower()
        for needle in ("dmarc", "sspm", "edr", "non-human identity", "awareness", "public mmit demo host"):
            assert needle in low, (rel, needle)
        assert "18.5.0-beta.1" in text, rel
        assert not scrub.find_terms(text), rel
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
        assert "c" + "ov" not in low, rel


def test_modified_sources_scrub_clean_and_use_static_sql():
    scrub = _scrub()
    for rel in ("app/p4/exec_scorecard.py", "app/p4/apispec.py", "docs/api/README.md", "docs/api/openapi-v1.json",
                "tests/test_v1920_cert_pack_v17_workforce_endpoint_nhi_rollup.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    assert "c" + "ov" not in src.lower()
    assert "FROM " + "{" not in src
    for t in V17_TABLES:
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
