"""Tests for the 26.5.0-beta.1 v27 Enterprise Certification Pack DFARS 227 IP rights, FAR 52.203 ethics and FAR 52.222-50 CTIP rollup and buyer GTM refresh."""
import importlib.util
import os
import pathlib
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2450_"))

import pytest
from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, exec_scorecard as ES

ROOT = pathlib.Path(__file__).resolve().parents[1]
URL = "/api/v1/exec/enterprise-certification-pack"
BLOCK = "v27_ip_ethics_ctip_rollups"
GROUPS = {
    "dfars227_ip_rights": ("total_assets", "assertion_gap_count", "legend_gap_count", "challenge_count",
                           "total_estimated_ip_value_usd"),
    "far52203_ethics_pia": ("total_programs", "ethics_code_gap_count", "hotline_gap_count",
                            "pending_violation_count", "pia_firewall_gap_count", "total_contract_value_usd"),
    "far52222_ctip": ("total_plans", "plan_gap_count", "recruitment_fee_gap_count", "unreported_incident_count",
                      "total_contract_value_usd"),
}
USD_KEYS = ("total_estimated_ip_value_usd", "total_contract_value_usd")
ENDPOINTS = {
    "dfars227_ip_rights": "/api/v1/contracts/govcon-dfars227-ip-rights-audit",
    "far52203_ethics_pia": "/api/v1/contracts/govcon-far52203-ethics-pia-audit",
    "far52222_ctip": "/api/v1/contracts/govcon-far52222-ctip-audit",
}
PRIOR = {
    "release_milestone": "1.0.0-beta.1",
    "v22_milestone": "23.0.0-beta.1",
    "v23_milestone": "23.5.0-beta.1",
    "v24_milestone": "24.0.0-beta.1",
    "v25_milestone": "24.5.0-beta.1",
    "v26_milestone": "25.5.0-beta.1",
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
    "ip": "k_govcon_ip_data_rights_assets",
    "ethics": "k_govcon_ethics_pia_programs",
    "ctip": "k_govcon_ctip_compliance_plans",
}
# Fixed statements per register (no table names built at runtime).
SQL = {
    "ip": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_ip_data_rights_assets'",
        "rows": "SELECT * FROM k_govcon_ip_data_rights_assets",
        "drop": "DROP TABLE IF EXISTS k_govcon_ip_data_rights_assets",
        "clear": "DELETE FROM k_govcon_ip_data_rights_assets",
        "insert": "INSERT INTO k_govcon_ip_data_rights_assets(org_id, asset_code, contract_number, ip_asset_name, "
                  "asset_type, asserted_rights_tier, pre_award_assertion_filed, restrictive_legend_verified, "
                  "open_gov_rights_challenge, estimated_ip_value_usd, ip_counsel_owner) "
                  "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    },
    "ethics": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_ethics_pia_programs'",
        "rows": "SELECT * FROM k_govcon_ethics_pia_programs",
        "drop": "DROP TABLE IF EXISTS k_govcon_ethics_pia_programs",
        "clear": "DELETE FROM k_govcon_ethics_pia_programs",
        "insert": "INSERT INTO k_govcon_ethics_pia_programs(org_id, program_code, contract_number, business_unit, "
                  "program_scope, contract_value_usd, code_of_ethics_active, whistleblower_hotline_active, "
                  "credible_violation_pending, pia_firewall_verified, ethics_officer_owner) "
                  "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    },
    "ctip": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_ctip_compliance_plans'",
        "rows": "SELECT * FROM k_govcon_ctip_compliance_plans",
        "drop": "DROP TABLE IF EXISTS k_govcon_ctip_compliance_plans",
        "clear": "DELETE FROM k_govcon_ctip_compliance_plans",
        "insert": "INSERT INTO k_govcon_ctip_compliance_plans(org_id, plan_code, contract_number, program_name, "
                  "performance_scope, contract_value_usd, compliance_plan_posted, zero_recruitment_fee_verified, "
                  "credible_incident_unreported, compliance_owner) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    },
}
# Full registers used only when an auditor is not provisioned yet on this branch.
STANDIN_DDL = {
    "ip": ("CREATE TABLE IF NOT EXISTS k_govcon_ip_data_rights_assets ("
           "id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, asset_code TEXT NOT NULL, "
           "contract_number TEXT NOT NULL, ip_asset_name TEXT NOT NULL, asset_type TEXT NOT NULL, "
           "asserted_rights_tier TEXT NOT NULL, pre_award_assertion_filed INTEGER NOT NULL DEFAULT 1, "
           "restrictive_legend_verified INTEGER NOT NULL DEFAULT 1, private_expense_proof_on_file INTEGER NOT NULL DEFAULT 1, "
           "sbir_protection_expiry_date TEXT, open_gov_rights_challenge INTEGER NOT NULL DEFAULT 0, "
           "subcontractor_ip_flowdown_ok INTEGER NOT NULL DEFAULT 1, estimated_ip_value_usd REAL NOT NULL, "
           "ip_counsel_owner TEXT NOT NULL, notes TEXT, updated_at TEXT)"),
    "ethics": ("CREATE TABLE IF NOT EXISTS k_govcon_ethics_pia_programs ("
               "id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, program_code TEXT NOT NULL, "
               "contract_number TEXT NOT NULL, business_unit TEXT NOT NULL, program_scope TEXT NOT NULL, "
               "contract_value_usd REAL NOT NULL, code_of_ethics_active INTEGER NOT NULL DEFAULT 1, "
               "ethics_training_due_date TEXT, whistleblower_hotline_active INTEGER NOT NULL DEFAULT 1, "
               "credible_violation_pending INTEGER NOT NULL DEFAULT 0, oig_disclosure_filed INTEGER NOT NULL DEFAULT 0, "
               "anti_kickback_controls_ok INTEGER NOT NULL DEFAULT 1, pia_firewall_verified INTEGER NOT NULL DEFAULT 1, "
               "subcontractor_flowdown_ok INTEGER NOT NULL DEFAULT 1, ethics_officer_owner TEXT NOT NULL, "
               "notes TEXT, updated_at TEXT)"),
    "ctip": ("CREATE TABLE IF NOT EXISTS k_govcon_ctip_compliance_plans ("
             "id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, plan_code TEXT NOT NULL, "
             "contract_number TEXT NOT NULL, program_name TEXT NOT NULL, performance_scope TEXT NOT NULL, "
             "contract_value_usd REAL NOT NULL, compliance_plan_posted INTEGER NOT NULL DEFAULT 1, "
             "annual_cert_due_date TEXT, zero_recruitment_fee_verified INTEGER NOT NULL DEFAULT 1, "
             "employee_rights_notice_posted INTEGER NOT NULL DEFAULT 1, housing_transport_compliant INTEGER NOT NULL DEFAULT 1, "
             "subcontractor_ctip_cert_ok INTEGER NOT NULL DEFAULT 1, credible_incident_unreported INTEGER NOT NULL DEFAULT 0, "
             "compliance_owner TEXT NOT NULL, notes TEXT, updated_at TEXT)"),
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


def _insert(org, tag, assertion, legend, challenge, ip_value, ethics_code, hotline, pending, pia, ethics_value,
            plan, fee, incident, ctip_value):
    with conn() as c:
        c.execute(SQL["ip"]["insert"], (org, f"IP-{tag}", f"CN-{tag}", "Asset " + tag, "TECH_DATA", "LIMITED",
                                       assertion, legend, challenge, ip_value, "IP counsel"))
        c.execute(SQL["ethics"]["insert"], (org, f"ETH-{tag}", f"CN-{tag}", "Unit " + tag, "PRIME_OVER_6M",
                                           ethics_value, ethics_code, hotline, pending, pia, "Ethics officer"))
        c.execute(SQL["ctip"]["insert"], (org, f"CTIP-{tag}", f"CN-{tag}", "Program " + tag, "OVERSEAS_OVER_550K",
                                         ctip_value, plan, fee, incident, "Compliance owner"))


def _seed_two_orgs():
    # org 1: assertion missing; legend missing + challenge; clean IP
    _insert(1, "A", 0, 1, 0, 1000.5, 0, 1, 0, 1, 1000.5, 0, 1, 0, 1000.5)
    _insert(1, "B", 1, 0, 1, 2000.0, 1, 0, 1, 0, 2000.0, 1, 0, 1, 2000.0)
    _insert(1, "C", 1, 1, 0, 3000.25, 1, 1, 0, 1, 3000.25, 1, 1, 0, 3000.25)
    # org 2 rows must never leak into org 1
    _insert(2, "X", 0, 0, 1, 77777.0, 0, 0, 1, 0, 88888.0, 0, 0, 1, 99999.0)


def _pack(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def _scrub():
    spec = importlib.util.spec_from_file_location("public_scrub_v2450", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    return scrub


def _assert_zero_block(v27):
    for group, keys in GROUPS.items():
        assert group in v27, group
        for key in keys:
            assert v27[group][key] == (0.0 if key in USD_KEYS else 0), (group, key)
    assert v27["total_v27_audited_records"] == 0


def test_v27_milestone_and_rollup_shape(client):
    d = _pack(client)
    assert d["v27_milestone"] == "26.5.0-beta.1"
    assert ES.V27_MILESTONE == "26.5.0-beta.1"
    v27 = d[BLOCK]
    assert v27["signed_landmark_version"] == "26.5.0-beta.1"
    assert v27["cert_pack_tier"] == "v27"
    for group, keys in GROUPS.items():
        assert isinstance(v27[group], dict), group
        for key in keys:
            assert key in v27[group], (group, key)
        assert v27[group]["audit_endpoint"] == ENDPOINTS[group]
    assert "total_v27_audited_records" in v27
    assert len(v27["frameworks_added"]) == 3
    assert v27["org_id"] == 1


def test_backward_compatibility_prior_milestones(client):
    d = _pack(client)
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert "v26_oci_cas_tina_closeout_rollups" in d
    assert d["v26_oci_cas_tina_closeout_rollups"]["signed_landmark_version"] == "25.5.0-beta.1"
    assert "v25_export_wage_gfp_sourcing_rollups" in d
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
    v27 = _pack(client)[BLOCK]
    assert v27["server_posture_pillars"] == ES._server_posture_pillars()
    assert v27["network_posture_pillars"] == ES._network_posture_domains()
    assert v27["server_posture_pillars"] >= 1500
    assert v27["network_posture_pillars"] >= 100
    assert v27["combined_posture_pillars"] == v27["server_posture_pillars"] + v27["network_posture_pillars"]
    assert v27["combined_posture_pillars"] >= 1600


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
        v27 = _pack(TestClient(fastapi_app))[BLOCK]
        assert v27["org_id"] == 1
        ip = v27["dfars227_ip_rights"]
        assert ip["total_assets"] == 3
        assert ip["assertion_gap_count"] == 1
        assert ip["legend_gap_count"] == 1
        assert ip["challenge_count"] == 1
        assert ip["total_estimated_ip_value_usd"] == pytest.approx(6000.75)
        eth = v27["far52203_ethics_pia"]
        assert eth["total_programs"] == 3
        assert eth["ethics_code_gap_count"] == 1
        assert eth["hotline_gap_count"] == 1
        assert eth["pending_violation_count"] == 1
        assert eth["pia_firewall_gap_count"] == 1
        assert eth["total_contract_value_usd"] == pytest.approx(6000.75)
        ctip = v27["far52222_ctip"]
        assert ctip["total_plans"] == 3
        assert ctip["plan_gap_count"] == 1
        assert ctip["recruitment_fee_gap_count"] == 1
        assert ctip["unreported_incident_count"] == 1
        assert ctip["total_contract_value_usd"] == pytest.approx(6000.75)
        assert v27["total_v27_audited_records"] == 9

        _auth(monkeypatch, org=2)
        v27 = _pack(TestClient(fastapi_app))[BLOCK]
        assert v27["org_id"] == 2
        assert v27["dfars227_ip_rights"]["total_assets"] == 1
        assert v27["dfars227_ip_rights"]["assertion_gap_count"] == 1
        assert v27["dfars227_ip_rights"]["legend_gap_count"] == 1
        assert v27["dfars227_ip_rights"]["challenge_count"] == 1
        assert v27["dfars227_ip_rights"]["total_estimated_ip_value_usd"] == pytest.approx(77777.0)
        assert v27["far52203_ethics_pia"]["total_programs"] == 1
        assert v27["far52203_ethics_pia"]["ethics_code_gap_count"] == 1
        assert v27["far52203_ethics_pia"]["total_contract_value_usd"] == pytest.approx(88888.0)
        assert v27["far52222_ctip"]["total_plans"] == 1
        assert v27["far52222_ctip"]["unreported_incident_count"] == 1
        assert v27["far52222_ctip"]["total_contract_value_usd"] == pytest.approx(99999.0)
        assert v27["total_v27_audited_records"] == 3

        _auth(monkeypatch, org=3)
        _assert_zero_block(_pack(TestClient(fastapi_app))[BLOCK])
    finally:
        _restore(saved)


def test_missing_v27_tables_return_zero_without_crash(client):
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


def test_api_spec_lists_v27_fields():
    spec = (ROOT / "app" / "p4" / "apispec.py").read_text()
    assert spec.count("SINGLE_OBJECTS = ") == 1
    assert '"v27_milestone": True, "v27_ip_ethics_ctip_rollups": True' in spec
    assert '"v26_milestone": True, "v26_oci_cas_tina_closeout_rollups": True' in spec
    openapi = (ROOT / "docs" / "api" / "openapi-v1.json").read_text()
    assert "v27_ip_ethics_ctip_rollups" in openapi


def test_buyer_docs_reflect_v27_and_are_scrubbed():
    scrub = _scrub()
    for rel in BUYER_DOCS:
        p = ROOT / rel
        assert p.exists(), rel
        text = p.read_text()
        assert "26.5.0-beta.1" in text, rel
        assert "1,600" in text, rel
        assert "1,700" in text, rel
        assert "Certification Pack v27" in text, rel
        assert "Certification Pack v26" in text, rel
        assert "25.5.0-beta.1" in text, rel
        assert "v27_ip_ethics_ctip_rollups" in text, rel
        for word in ("v2420", "v2430", "v2440", "v2450", "DFARS", "CTIP", "FWV152"):
            assert word in text, (rel, word)
        low = text.lower()
        assert not scrub.find_terms(text), rel
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
        assert "c" + "ov" not in low, rel


def test_modified_sources_scrub_clean_and_use_static_sql():
    scrub = _scrub()
    for rel in ("app/p4/exec_scorecard.py", "app/p4/apispec.py", "docs/api/README.md", "docs/api/openapi-v1.json",
                "tests/test_v2450_cert_pack_v27_landmark_265_gtm_refresh.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    assert "c" + "ov" not in src.lower()
    assert "FROM " + "{" not in src
    tsrc = pathlib.Path(__file__).read_text()
    assert "c" + "ov" not in tsrc.lower().replace('"c" + "ov"', "")
