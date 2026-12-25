"""Tests for the 8.0.0-beta.1 v7 refresh of the Unified Enterprise & GovCon Go-Live Certification Pack."""
import os
import pathlib
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v820_"))

import pytest
from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, exec_scorecard as ES
from app.p4 import kcontracts as KC

ROOT = pathlib.Path(__file__).resolve().parents[1]
URL = "/api/v1/exec/enterprise-certification-pack"
V7_ENDPOINTS = [
    "GET /api/v1/contracts/scrm-subcontractor-flowdown-audit",
    "GET /api/v1/contracts/sovereign-cloud-il5-boundary-audit",
    "GET /api/v1/contracts/tech-debt-fitara-modernization-audit",
    "GET /api/v1/contracts/workforce-8140-key-personnel-audit",
    "GET /api/v1/contracts/zero-trust-m2209-governance-audit",
]
V7_TABLES = (
    "k_scrm_subcontractor_flowdowns", "k_sovereign_cloud_enclaves", "k_tech_debt_modernization_apps",
    "k_workforce_8140_assignments", "k_zero_trust_governance_programs",
)
CODE_COL = {
    "k_scrm_subcontractor_flowdowns": "sub_code",
    "k_sovereign_cloud_enclaves": "enclave_code",
    "k_tech_debt_modernization_apps": "app_code",
    "k_workforce_8140_assignments": "assignment_code",
    "k_zero_trust_governance_programs": "program_code",
}
ROWS = {
    "k_scrm_subcontractor_flowdowns": dict(
        sub_code="V820-SCRM-1", supplier_name="V7 supplier", cage_code="0V82X", supplier_tier="tier1_critical",
        annual_subcontract_usd=250000.0, handles_cui=1, dfars_7012_flowdown_signed=0, sprs_score=70,
        ndaa_889_rep_current=0, foci_risk_flag=1, single_source_critical=1, subtier_visibility_verified=0,
        open_scrm_poam_count=2, status="active"),
    "k_sovereign_cloud_enclaves": dict(
        enclave_code="V820-SCB-1", enclave_name="V7 enclave", cloud_provider="aws_govcloud", region_code="gov-east",
        impact_level="dod_il5", handles_itar_tdp=1, sovereign_partition_verified=0, us_person_admin_only=0,
        byok_fips140_3_hsm=0, dod_cap_egress_enforced=1, unapproved_cross_region_flows=2, status="active"),
    "k_tech_debt_modernization_apps": dict(
        app_code="V820-TD-1", app_name="V7 legacy app", business_unit="Operations", app_tier="legacy_mainframe",
        runtime_stack="legacy", eos_date="2020-01-01", security_patches_available=0, annual_ktlo_spend_usd=120000.0,
        annual_modernization_spend_usd=10000.0, estimated_replatform_cost_usd=400000.0,
        projected_annual_savings_usd=60000.0, sme_bus_factor=1, retirement_plan_approved=0, status="active"),
    "k_workforce_8140_assignments": dict(
        assignment_code="V820-WF-1", role_title="V7 lead", personnel_handle="v7-handle", work_role_code="541",
        proficiency_level="advanced", is_key_personnel=1, co_substitution_approved=0, required_cert_name="V7 cert",
        cert_held=0, cert_expiry_date="2020-06-01", cpe_credits_completed=10, cpe_credits_required=40,
        backup_bench_count=0, status="active"),
    "k_zero_trust_governance_programs": dict(
        program_code="V820-ZT-1", program_name="V7 program", business_unit="Operations",
        framework_profile="omb_m2209", identity_stage="initial", devices_stage="advanced", networks_stage="advanced",
        apps_workloads_stage="advanced", data_stage="advanced", phishing_resistant_mfa_pct=60.0,
        edr_enrolled_pct=80.0, encrypted_east_west_pct=70.0, open_zt_poam_items=3, executive_sponsor_assigned=0,
        status="active"),
}
BUYER_DOCS = (
    "docs/GOVCON-CAPTURE-TO-DELIVERY.md",
    "docs/EXECUTIVE-OVERVIEW.md",
    "docs/COMPETITIVE-BATTLECARD.md",
    "docs/TESTING-MATRIX.md",
)
FORBIDDEN = (
    "mc" + "hugh", "192." + "168.", "mmit-demo.", "gd" + "it", "general dyn" + "amics", "boe" + "ing",
    "vi" + "ta", "virgin" + "ia", "at" + "os", "cs" + "ra", "rd" + "c", "ncm" + "mis", "emed" + "ny",
    "bs" + "oc", "nys" + "oh", "ny" + "hx", "firehuge-" + "cybpc",
)


@pytest.fixture(scope="module")
def client():
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
        with TestClient(fastapi_app) as cl:
            for fn in ("ensure_scrm_subcontractor_flowdown_table", "ensure_sovereign_cloud_enclave_table",
                       "ensure_tech_debt_modernization_table", "ensure_workforce_8140_assignment_table", "ensure_zero_trust_governance_table"):
                getattr(KC, fn)()
            for name in dir(KC):
                if name.startswith("ensure_") and "zero_trust" in name and name.endswith("table"):
                    getattr(KC, name)()
            yield cl


def _ensure_all():
    with conn() as c:
        for t in V7_TABLES:
            if not c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone():
                schema = getattr(KC, {
                    "k_scrm_subcontractor_flowdowns": "SCRM_FLOWDOWN_SCHEMA",
                    "k_sovereign_cloud_enclaves": "SOVEREIGN_CLOUD_ENCLAVE_SCHEMA",
                    "k_tech_debt_modernization_apps": "TECH_DEBT_MODERNIZATION_SCHEMA",
                }.get(t, ""), None)
                if schema:
                    c.executescript(schema)


def _clear():
    with conn() as c:
        for t in V7_TABLES:
            try:
                c.execute("DELETE FROM " + t + " WHERE " + CODE_COL[t] + " LIKE 'V820-%'")
            except Exception:
                pass


def _insert(table, row):
    cols = list(row)
    with conn() as c:
        c.execute("INSERT INTO " + table + "(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                  [row[k] for k in cols])


def test_prior_milestones_preserved_and_v7_added(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["release_milestone"] == "1.0.0-beta.1"
    assert d["suite_milestone"] == "2.0.0-beta.1"
    assert d["refresh_milestone"] == "3.0.0-beta.1"
    assert d["v5_milestone"] == "5.0.0-beta.1"
    assert d["v6_milestone"] == "6.5.0-beta.1"
    assert d["v7_milestone"] == "8.0.0-beta.1"
    assert d["cert_pack_version"] == "v6"
    assert d["summary"]["pillars_total"] == 8
    v7 = d["v7_milestone_metrics"]
    assert v7["v7_milestone"] == "8.0.0-beta.1" and v7["cert_pack_version"] == "v7"
    s = d["v7_summary"]
    assert s["v7_milestone"] == "8.0.0-beta.1"
    assert len(s["governance_pillars"]) == 5
    assert s["attestation_endpoints"] == len(ES.ATTESTATION_MANIFEST)
    assert apispec.PUBLIC[("GET", URL)]["scope"] == "compliance:read"


def test_v7_endpoints_in_attestation_catalog_live_and_unique():
    eps = [a["endpoint"] for a in ES.ATTESTATION_MANIFEST]
    assert len(eps) == len(set(eps))
    assert len(eps) >= 142
    for e in V7_ENDPOINTS:
        assert e in eps, e
        method, path = e.split(" ", 1)
        assert (method, path) in apispec.PUBLIC, e


def test_dynamic_posture_counts_meet_v7_thresholds(client):
    d = client.get(URL).json()
    for block in (d["v7_milestone_metrics"], d["v7_summary"]):
        net, srv = block["network_posture_domains"], block["server_posture_pillars"]
        assert net >= 100, net
        assert srv >= 75, srv
        assert block["combined_posture_domains_and_pillars"] == net + srv
        assert block["combined_posture_domains_and_pillars"] >= 175


def test_live_v7_tables_feed_metrics(client):
    _ensure_all()
    _clear()
    before = client.get(URL).json()["v7_milestone_metrics"]
    for t, row in ROWS.items():
        _insert(t, row)
    try:
        after = client.get(URL).json()["v7_milestone_metrics"]
        md = client.get(URL, params={"format": "md"}).text
    finally:
        _clear()
    for key in ("scrm_subcontractor_flowdowns", "sovereign_cloud_enclaves", "tech_debt_modernization_apps",
                "workforce_8140_assignments", "zero_trust_governance_programs"):
        assert after[key] == before[key] + 1, key
    assert after["governance_records_total"] == before["governance_records_total"] + 5
    assert after["scrm_dfars_7012_flowdown_missing"] >= before["scrm_dfars_7012_flowdown_missing"] + 1
    assert after["scrm_ndaa_889_rep_not_current"] >= before["scrm_ndaa_889_rep_not_current"] + 1
    assert after["scrm_foci_risk_suppliers"] >= before["scrm_foci_risk_suppliers"] + 1
    assert after["scrm_sprs_missing_or_below_floor"] >= before["scrm_sprs_missing_or_below_floor"] + 1
    assert after["sovereign_cloud_il4_il6_enclaves"] >= before["sovereign_cloud_il4_il6_enclaves"] + 1
    assert after["sovereign_cloud_itar_enclaves"] >= before["sovereign_cloud_itar_enclaves"] + 1
    assert after["sovereign_cloud_itar_geo_fencing_gaps"] >= before["sovereign_cloud_itar_geo_fencing_gaps"] + 1
    assert after["tech_debt_annual_ktlo_spend_usd"] >= before["tech_debt_annual_ktlo_spend_usd"] + 120000
    assert after["tech_debt_end_of_support_apps"] >= before["tech_debt_end_of_support_apps"] + 1
    assert after["tech_debt_unpatched_apps"] >= before["tech_debt_unpatched_apps"] + 1
    assert after["workforce_8140_key_personnel"] >= before["workforce_8140_key_personnel"] + 1
    assert after["workforce_8140_cert_missing"] >= before["workforce_8140_cert_missing"] + 1
    assert after["workforce_8140_cert_expired"] >= before["workforce_8140_cert_expired"] + 1
    assert after["zero_trust_governance_table_present"] is True
    assert after["zero_trust_governance_gaps"] >= before["zero_trust_governance_gaps"] + 1
    assert after["governance_gaps_total"] >= before["governance_gaps_total"] + 5
    assert len(after["domains"]) == 5
    for dom in after["domains"]:
        assert dom["table"] in V7_TABLES
        assert dom["endpoint"] in V7_ENDPOINTS
    for t in V7_TABLES:
        assert t in md, t


def test_missing_v7_tables_return_zero(client):
    saved = {}
    with conn() as c:
        for t in V7_TABLES:
            row = c.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone()
            saved[t] = row[0] if row else None
            c.execute("DROP TABLE IF EXISTS " + t)
    try:
        r = client.get(URL)
        assert r.status_code == 200, r.text
        v7 = r.json()["v7_milestone_metrics"]
        for key in ("scrm_subcontractor_flowdowns", "sovereign_cloud_enclaves", "tech_debt_modernization_apps",
                    "workforce_8140_assignments", "zero_trust_governance_programs", "governance_records_total",
                    "governance_gaps_total", "tech_debt_annual_ktlo_spend_usd"):
            assert v7[key] == 0, key
        assert v7["zero_trust_governance_table_present"] is False
        assert client.get(URL, params={"format": "md"}).status_code == 200
    finally:
        with conn() as c:
            for t, sql in saved.items():
                if sql:
                    c.execute(sql)


def test_markdown_export_includes_v7_rollup(client):
    for fmt in ("md", "markdown"):
        r = client.get(URL, params={"format": fmt})
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/markdown")
        text = r.text
        assert "**Certification Pack v6 Milestone:** 6.5.0-beta.1" in text
        assert "**Certification Pack v7 Milestone:** 8.0.0-beta.1" in text
        assert "## Milestone 8.0.0-beta.1 (Cert Pack v7) Executive Rollup" in text
        assert "## 6.5.0-beta.1 Certification Pack v6 Enterprise & GovCon Compliance Pillars" in text
        for e in V7_ENDPOINTS:
            assert e in text, e
        assert "c" + "ov" not in text.lower()


def test_buyer_docs_reflect_v7_and_are_scrubbed():
    for rel in BUYER_DOCS:
        text = (ROOT / rel).read_text()
        for needle in ("8.0.0-beta.1", "Certification Pack v7", "6.5.0-beta.1", "SCRM", "Sovereign Cloud",
                       "8140", "Zero Trust"):
            assert needle in text, (rel, needle)
        low = text.lower()
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
        assert "c" + "ov" not in low, rel


def test_module_source_has_no_banned_substring_and_uses_static_sql():
    src = pathlib.Path(ES.__file__).read_text()
    assert "c" + "ov" not in src.lower()
    assert "FROM " + "{" not in src
    for t in V7_TABLES:
        assert "FROM " + t in src
    tsrc = pathlib.Path(__file__).read_text()
    assert "c" + "ov" not in tsrc.lower().replace('"c" + "ov"', "")
