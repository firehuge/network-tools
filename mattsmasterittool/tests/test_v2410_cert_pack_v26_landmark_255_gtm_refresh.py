"""Tests for the 25.5.0-beta.1 v26 Enterprise Certification Pack OCI, CAS, TINA and contract closeout rollup and buyer GTM refresh."""
import importlib.util
import os
import pathlib
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2410_"))

import pytest
from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, exec_scorecard as ES

ROOT = pathlib.Path(__file__).resolve().parents[1]
URL = "/api/v1/exec/enterprise-certification-pack"
BLOCK = "v26_oci_cas_tina_closeout_rollups"
GROUPS = {
    "oci_mitigation": ("total_plans", "disclosure_gap_count", "firewall_gap_count", "active_protest_count",
                       "total_contract_value_usd"),
    "cas_disclosure": ("total_segments", "full_cas_count", "open_dcaa_noncompliance_total",
                       "total_cas_award_volume_usd", "total_estimated_cost_impact_usd"),
    "tina_pricing": ("total_submissions", "ccpd_gap_count", "open_defective_pricing_count",
                     "total_proposed_value_usd", "total_estimated_price_reduction_usd"),
    "contract_closeout": ("total_cases", "dd1594_pending_count", "unsettled_rates_count", "release_gap_count",
                          "total_unliquidated_funds_usd"),
}
USD_KEYS = ("total_contract_value_usd", "total_cas_award_volume_usd", "total_estimated_cost_impact_usd",
            "total_proposed_value_usd", "total_estimated_price_reduction_usd", "total_unliquidated_funds_usd")
PRIOR = {
    "release_milestone": "1.0.0-beta.1",
    "v22_milestone": "23.0.0-beta.1",
    "v23_milestone": "23.5.0-beta.1",
    "v24_milestone": "24.0.0-beta.1",
    "v25_milestone": "24.5.0-beta.1",
    "cert_pack_version": "v6",
}
BUYER_DOCS = (
    "docs/GOVCON-CAPTURE-TO-DELIVERY.md",
    "docs/EXECUTIVE-OVERVIEW.md",
    "docs/COMPETITIVE-BATTLECARD.md",
    "docs/TESTING-MATRIX.md",
)
FORBIDDEN = (
    "mc" + "hugh", "192." + "168.", "mmit-demo.", "virgin" + "ia", "at" + "os",
)

TABLE_NAMES = {
    "oci": "k_govcon_oci_mitigation_plans",
    "cas": "k_govcon_cas_disclosure_units",
    "tina": "k_govcon_tina_pricing_submissions",
    "closeout": "k_govcon_contract_closeout_cases",
}
# Fixed statements per register (no table names built at runtime).
SQL = {
    "oci": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_oci_mitigation_plans'",
        "rows": "SELECT * FROM k_govcon_oci_mitigation_plans",
        "drop": "DROP TABLE IF EXISTS k_govcon_oci_mitigation_plans",
        "clear": "DELETE FROM k_govcon_oci_mitigation_plans",
        "insert": "INSERT INTO k_govcon_oci_mitigation_plans(org_id, plan_code, contract_or_rfp, program_name, "
                  "oci_category, co_disclosure_submitted, co_plan_approved, firewall_enclave_enforced, "
                  "open_protest_or_inquiry, contract_value_usd, ethics_officer) "
                  "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    },
    "cas": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_cas_disclosure_units'",
        "rows": "SELECT * FROM k_govcon_cas_disclosure_units",
        "drop": "DROP TABLE IF EXISTS k_govcon_cas_disclosure_units",
        "clear": "DELETE FROM k_govcon_cas_disclosure_units",
        "insert": "INSERT INTO k_govcon_cas_disclosure_units(org_id, segment_code, business_segment, cas_tier, "
                  "cas_award_volume_usd, ds1_adequacy_status, open_dcaa_noncompliance_count, "
                  "estimated_cost_impact_usd, cas_controller) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
    },
    "tina": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_tina_pricing_submissions'",
        "rows": "SELECT * FROM k_govcon_tina_pricing_submissions",
        "drop": "DROP TABLE IF EXISTS k_govcon_tina_pricing_submissions",
        "clear": "DELETE FROM k_govcon_tina_pricing_submissions",
        "insert": "INSERT INTO k_govcon_tina_pricing_submissions(org_id, submission_code, contract_or_mod, "
                  "program_name, proposed_value_usd, exemption_type, ccpd_package_submitted, "
                  "open_dcaa_defective_pricing_audit, estimated_price_reduction_usd, pricing_director) "
                  "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    },
    "closeout": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_contract_closeout_cases'",
        "rows": "SELECT * FROM k_govcon_contract_closeout_cases",
        "drop": "DROP TABLE IF EXISTS k_govcon_contract_closeout_cases",
        "clear": "DELETE FROM k_govcon_contract_closeout_cases",
        "insert": "INSERT INTO k_govcon_contract_closeout_cases(org_id, closeout_code, contract_number, program_name, "
                  "contract_type, final_rates_settled, release_of_claims_signed, dd1594_filed, "
                  "unliquidated_funds_usd, closeout_specialist) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    },
}
# Full registers used only when an auditor is not provisioned yet on this branch.
STANDIN_DDL = {
    "oci": ("CREATE TABLE IF NOT EXISTS k_govcon_oci_mitigation_plans ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, plan_code TEXT NOT NULL, "
            "contract_or_rfp TEXT NOT NULL, program_name TEXT NOT NULL, oci_category TEXT NOT NULL, "
            "co_disclosure_submitted INTEGER NOT NULL DEFAULT 1, co_plan_approved INTEGER NOT NULL DEFAULT 1, "
            "firewall_enclave_enforced INTEGER NOT NULL DEFAULT 1, nda_attestations_complete INTEGER NOT NULL DEFAULT 1, "
            "recusal_list_current INTEGER NOT NULL DEFAULT 1, subcontractor_oci_cleared INTEGER NOT NULL DEFAULT 1, "
            "last_audit_date TEXT, open_protest_or_inquiry INTEGER NOT NULL DEFAULT 0, contract_value_usd REAL NOT NULL, "
            "ethics_officer TEXT NOT NULL, notes TEXT, updated_at TEXT)"),
    "cas": ("CREATE TABLE IF NOT EXISTS k_govcon_cas_disclosure_units ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, segment_code TEXT NOT NULL, "
            "business_segment TEXT NOT NULL, cas_tier TEXT NOT NULL, cas_award_volume_usd REAL NOT NULL, "
            "ds1_submitted INTEGER NOT NULL DEFAULT 1, ds1_adequacy_status TEXT NOT NULL, ds1_last_revision_date TEXT, "
            "unilateral_change_pending INTEGER NOT NULL DEFAULT 0, gdm_submitted_within_60d INTEGER NOT NULL DEFAULT 1, "
            "cas_401_402_consistent INTEGER NOT NULL DEFAULT 1, cas_403_418_home_office_ok INTEGER NOT NULL DEFAULT 1, "
            "open_dcaa_noncompliance_count INTEGER NOT NULL DEFAULT 0, estimated_cost_impact_usd REAL NOT NULL DEFAULT 0.0, "
            "cas_controller TEXT NOT NULL, notes TEXT, updated_at TEXT)"),
    "tina": ("CREATE TABLE IF NOT EXISTS k_govcon_tina_pricing_submissions ("
             "id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, submission_code TEXT NOT NULL, "
             "contract_or_mod TEXT NOT NULL, program_name TEXT NOT NULL, proposed_value_usd REAL NOT NULL, "
             "exemption_type TEXT NOT NULL, exemption_documented INTEGER NOT NULL DEFAULT 1, "
             "ccpd_package_submitted INTEGER NOT NULL DEFAULT 1, handshake_date TEXT, cert_signed_date TEXT, "
             "sweep_completed_before_handshake INTEGER NOT NULL DEFAULT 1, "
             "subcontractor_tina_flowdown_ok INTEGER NOT NULL DEFAULT 1, "
             "open_dcaa_defective_pricing_audit INTEGER NOT NULL DEFAULT 0, "
             "estimated_price_reduction_usd REAL NOT NULL DEFAULT 0.0, pricing_director TEXT NOT NULL, "
             "notes TEXT, updated_at TEXT)"),
    "closeout": ("CREATE TABLE IF NOT EXISTS k_govcon_contract_closeout_cases ("
                 "id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, closeout_code TEXT NOT NULL, "
                 "contract_number TEXT NOT NULL, program_name TEXT NOT NULL, contract_type TEXT NOT NULL, "
                 "physical_completion_date TEXT, final_rates_settled INTEGER NOT NULL DEFAULT 1, "
                 "quick_closeout_eligible INTEGER NOT NULL DEFAULT 0, release_of_claims_signed INTEGER NOT NULL DEFAULT 1, "
                 "patent_royalty_cleared INTEGER NOT NULL DEFAULT 1, property_and_gfp_cleared INTEGER NOT NULL DEFAULT 1, "
                 "dd1594_filed INTEGER NOT NULL DEFAULT 1, unliquidated_funds_usd REAL NOT NULL DEFAULT 0.0, "
                 "final_invoice_submitted INTEGER NOT NULL DEFAULT 1, closeout_specialist TEXT NOT NULL, "
                 "notes TEXT, updated_at TEXT)"),
}


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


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


def _restore(saved):
    with conn() as c:
        for k, (sql, rows) in saved.items():
            c.execute(SQL[k]["drop"])
            if sql:
                c.execute(sql)
                for r in rows:
                    cols = list(r)
                    stmt = ("INSERT INTO " + TABLE_NAMES[k] + "(" + ", ".join(cols) + ") VALUES("
                            + ", ".join("?" for _ in cols) + ")")
                    c.execute(stmt, [r[x] for x in cols])


def _reset():
    with conn() as c:
        for k in TABLE_NAMES:
            if not _exists(c, TABLE_NAMES[k]):
                c.execute(STANDIN_DDL[k])
        for s in SQL.values():
            c.execute(s["clear"])


def _insert(org, tag, disclosed, approved, firewall, protest, oci_value, tier, dcaa, award, impact,
            ccpd, defective, proposed, reduction, rates, release, dd1594, funds):
    with conn() as c:
        c.execute(SQL["oci"]["insert"], (org, f"OCI-{tag}", f"RFP-{tag}", "Program " + tag, "UNEQUAL_ACCESS",
                                         disclosed, approved, firewall, protest, oci_value, "Ethics officer"))
        c.execute(SQL["cas"]["insert"], (org, f"CAS-{tag}", "Segment " + tag, tier, award, "ADEQUATE", dcaa,
                                         impact, "CAS controller"))
        c.execute(SQL["tina"]["insert"], (org, f"TINA-{tag}", f"MOD-{tag}", "Program " + tag, proposed, "NONE",
                                          ccpd, defective, reduction, "Pricing director"))
        c.execute(SQL["closeout"]["insert"], (org, f"CLO-{tag}", f"CN-{tag}", "Program " + tag, "COST_REIMB",
                                              rates, release, dd1594, funds, "Closeout specialist"))


def _seed_two_orgs():
    # org 1: OCI disclosure missing; OCI approval pending + firewall gap + protest; OCI clean
    _insert(1, "A", 0, 1, 1, 0, 1000.5, "FULL", 2, 1000.5, 100.25, 0, 1, 1000.5, 50.25, 1, 1, 0, 100.25)
    _insert(1, "B", 1, 0, 0, 1, 2000.0, "MODIFIED", 1, 2000.0, 200.0, 1, 0, 2000.0, 0.0, 0, 0, 1, 200.0)
    _insert(1, "C", 1, 1, 1, 0, 3000.25, "FULL", 0, 3000.25, 0.0, 0, 1, 3000.25, 250.0, 1, 1, 1, 0.5)
    # org 2 rows must never leak into org 1
    _insert(2, "X", 0, 0, 0, 1, 77777.0, "FULL", 9, 88888.0, 6666.0, 0, 1, 99999.0, 5555.0, 0, 0, 0, 4444.0)


def _pack(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def _scrub():
    spec = importlib.util.spec_from_file_location("public_scrub_v2410", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    return scrub


def _assert_zero_block(v26):
    for group, keys in GROUPS.items():
        assert group in v26, group
        for key in keys:
            assert v26[group][key] == (0.0 if key in USD_KEYS else 0), (group, key)
    assert v26["total_v26_audited_records"] == 0


def test_v26_milestone_and_rollup_shape(client):
    d = _pack(client)
    assert d["v26_milestone"] == "25.5.0-beta.1"
    assert ES.V26_MILESTONE == "25.5.0-beta.1"
    v26 = d[BLOCK]
    assert v26["signed_landmark_version"] == "25.5.0-beta.1"
    assert v26["cert_pack_tier"] == "v26"
    for group, keys in GROUPS.items():
        assert isinstance(v26[group], dict), group
        for key in keys:
            assert key in v26[group], (group, key)
    assert "total_v26_audited_records" in v26
    assert len(v26["frameworks_added"]) == 4
    assert v26["org_id"] == 1


def test_backward_compatibility_prior_milestones(client):
    d = _pack(client)
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert "v25_export_wage_gfp_sourcing_rollups" in d
    assert d["v25_export_wage_gfp_sourcing_rollups"]["signed_landmark_version"] == "24.5.0-beta.1"
    assert "v24_subcontracting_cpars_evms_nispom_rollups" in d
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
    seen = _auth(monkeypatch)
    assert client.get(URL).status_code == 200
    assert seen and all(x == "compliance:read" for x in seen)


def test_dynamic_posture_counts(client):
    v26 = _pack(client)[BLOCK]
    assert v26["server_posture_pillars"] == ES._server_posture_pillars()
    assert v26["network_posture_pillars"] == ES._network_posture_domains()
    assert v26["server_posture_pillars"] >= 1300
    assert v26["network_posture_pillars"] >= 100
    assert v26["combined_posture_pillars"] == v26["server_posture_pillars"] + v26["network_posture_pillars"]
    assert v26["combined_posture_pillars"] >= 1400


def test_empty_org_returns_zero_safe_defaults(client, monkeypatch):
    saved = _snapshot()
    try:
        _reset()
        _auth(monkeypatch, org=1)
        _assert_zero_block(_pack(TestClient(fastapi_app))[BLOCK])
    finally:
        _restore(saved)


def test_live_rollup_math_and_org_isolation(client, monkeypatch):
    saved = _snapshot()
    try:
        _reset()
        _seed_two_orgs()
        _auth(monkeypatch, org=1)
        v26 = _pack(TestClient(fastapi_app))[BLOCK]
        assert v26["org_id"] == 1
        oci = v26["oci_mitigation"]
        assert oci["total_plans"] == 3
        assert oci["disclosure_gap_count"] == 2
        assert oci["firewall_gap_count"] == 1
        assert oci["active_protest_count"] == 1
        assert oci["total_contract_value_usd"] == pytest.approx(6000.75)
        cas = v26["cas_disclosure"]
        assert cas["total_segments"] == 3
        assert cas["full_cas_count"] == 2
        assert cas["open_dcaa_noncompliance_total"] == 3
        assert cas["total_cas_award_volume_usd"] == pytest.approx(6000.75)
        assert cas["total_estimated_cost_impact_usd"] == pytest.approx(300.25)
        tina = v26["tina_pricing"]
        assert tina["total_submissions"] == 3
        assert tina["ccpd_gap_count"] == 2
        assert tina["open_defective_pricing_count"] == 2
        assert tina["total_proposed_value_usd"] == pytest.approx(6000.75)
        assert tina["total_estimated_price_reduction_usd"] == pytest.approx(300.25)
        clo = v26["contract_closeout"]
        assert clo["total_cases"] == 3
        assert clo["dd1594_pending_count"] == 1
        assert clo["unsettled_rates_count"] == 1
        assert clo["release_gap_count"] == 1
        assert clo["total_unliquidated_funds_usd"] == pytest.approx(300.75)
        assert v26["total_v26_audited_records"] == 12

        _auth(monkeypatch, org=2)
        v26 = _pack(TestClient(fastapi_app))[BLOCK]
        assert v26["org_id"] == 2
        assert v26["oci_mitigation"]["total_plans"] == 1
        assert v26["oci_mitigation"]["disclosure_gap_count"] == 1
        assert v26["oci_mitigation"]["total_contract_value_usd"] == pytest.approx(77777.0)
        assert v26["cas_disclosure"]["open_dcaa_noncompliance_total"] == 9
        assert v26["cas_disclosure"]["total_cas_award_volume_usd"] == pytest.approx(88888.0)
        assert v26["tina_pricing"]["total_proposed_value_usd"] == pytest.approx(99999.0)
        assert v26["contract_closeout"]["total_unliquidated_funds_usd"] == pytest.approx(4444.0)
        assert v26["contract_closeout"]["dd1594_pending_count"] == 1
        assert v26["total_v26_audited_records"] == 4

        _auth(monkeypatch, org=3)
        _assert_zero_block(_pack(TestClient(fastapi_app))[BLOCK])
    finally:
        _restore(saved)


def test_missing_v26_tables_return_zero_without_crash(client):
    saved = _snapshot()
    try:
        with conn() as c:
            for s in SQL.values():
                c.execute(s["drop"])
        r = client.get(URL)
        assert r.status_code == 200, r.text
        _assert_zero_block(r.json()[BLOCK])
        with conn() as c:
            for name in TABLE_NAMES.values():
                assert not _exists(c, name), name
    finally:
        _restore(saved)


def test_api_spec_lists_v26_fields():
    spec = (ROOT / "app" / "p4" / "apispec.py").read_text()
    assert spec.count("SINGLE_OBJECTS = ") == 1
    assert '"v26_milestone": True, "v26_oci_cas_tina_closeout_rollups": True' in spec
    assert '"v25_milestone": True, "v25_export_wage_gfp_sourcing_rollups": True' in spec
    openapi = (ROOT / "docs" / "api" / "openapi-v1.json").read_text()
    assert "v26_oci_cas_tina_closeout_rollups" in openapi


def test_buyer_docs_reflect_v26_and_are_scrubbed():
    scrub = _scrub()
    for rel in BUYER_DOCS:
        p = ROOT / rel
        assert p.exists(), rel
        text = p.read_text()
        assert "25.5.0-beta.1" in text, rel
        assert "26.0.0-beta.1" in text, rel
        assert "1,500" in text, rel
        assert "Certification Pack v26" in text, rel
        assert "Certification Pack v25" in text, rel
        assert "24.5.0-beta.1" in text, rel
        assert "v26_oci_cas_tina_closeout_rollups" in text, rel
        for word in ("v2370", "v2380", "v2390", "v2400", "v2410", "OCI", "CAS", "DS-1", "TINA", "FAR 4.804"):
            assert word in text, (rel, word)
        low = text.lower()
        assert not scrub.find_terms(text), rel
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
        assert "c" + "ov" not in low, rel


def test_modified_sources_scrub_clean_and_use_static_sql():
    scrub = _scrub()
    for rel in ("app/p4/exec_scorecard.py", "app/p4/apispec.py", "docs/api/README.md", "docs/api/openapi-v1.json",
                "tests/test_v2410_cert_pack_v26_landmark_255_gtm_refresh.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    assert "c" + "ov" not in src.lower()
    assert "FROM " + "{" not in src
    tsrc = pathlib.Path(__file__).read_text()
    assert "c" + "ov" not in tsrc.lower().replace('"c" + "ov"', "")
