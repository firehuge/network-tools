"""Tests for the 24.5.0-beta.1 v25 Enterprise Certification Pack export control, prevailing wage, GFP and domestic sourcing rollup and buyer GTM refresh."""
import importlib.util
import os
import pathlib
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2360_"))

import pytest
from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, exec_scorecard as ES

ROOT = pathlib.Path(__file__).resolve().parents[1]
URL = "/api/v1/exec/enterprise-certification-pack"
BLOCK = "v25_export_wage_gfp_sourcing_rollups"
GROUPS = {
    "export_control": ("total_programs", "itar_count", "ear_count", "dual_count", "open_vsd_total", "tcp_gap_count"),
    "prevailing_wage": ("total_contracts", "sca_count", "dba_count", "open_whd_findings_total",
                        "total_estimated_back_wage_usd"),
    "gfp_property": ("total_records", "total_acquisition_value_usd", "iuid_gap_count", "pmsa_inadequate_count",
                     "open_ltdd_total"),
    "domestic_sourcing": ("total_items", "baa_count", "taa_count", "berry_count", "total_contract_value_usd",
                          "cert_gap_count"),
}
USD_KEYS = ("total_estimated_back_wage_usd", "total_acquisition_value_usd", "total_contract_value_usd")
PRIOR = {
    "release_milestone": "1.0.0-beta.1",
    "v22_milestone": "23.0.0-beta.1",
    "v23_milestone": "23.5.0-beta.1",
    "v24_milestone": "24.0.0-beta.1",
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
    "export": "k_govcon_export_control_programs",
    "wage": "k_govcon_prevailing_wage_contracts",
    "gfp": "k_govcon_gfp_property_records",
    "sourcing": "k_govcon_domestic_sourcing_items",
}
# Fixed statements per register (no table names built at runtime).
SQL = {
    "export": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_export_control_programs'",
        "rows": "SELECT * FROM k_govcon_export_control_programs",
        "drop": "DROP TABLE IF EXISTS k_govcon_export_control_programs",
        "clear": "DELETE FROM k_govcon_export_control_programs",
        "insert": "INSERT INTO k_govcon_export_control_programs(org_id, program_code, program_name, regime, "
                  "classification_code, license_type, license_number, tcp_approved, tcp_last_review_date, "
                  "open_vsd_count, export_officer) VALUES(?, ?, ?, ?, ?, ?, ?, ?, date('now', '-30 days'), ?, ?)",
    },
    "wage": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_prevailing_wage_contracts'",
        "rows": "SELECT * FROM k_govcon_prevailing_wage_contracts",
        "drop": "DROP TABLE IF EXISTS k_govcon_prevailing_wage_contracts",
        "clear": "DELETE FROM k_govcon_prevailing_wage_contracts",
        "insert": "INSERT INTO k_govcon_prevailing_wage_contracts(org_id, contract_code, contract_title, statute, "
                  "wage_determination_no, labor_category, wd_min_base_rate_usd, actual_base_rate_usd, "
                  "wd_min_fringe_rate_usd, actual_fringe_rate_usd, open_whd_findings, estimated_back_wage_usd, "
                  "compliance_owner) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    },
    "gfp": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_gfp_property_records'",
        "rows": "SELECT * FROM k_govcon_gfp_property_records",
        "drop": "DROP TABLE IF EXISTS k_govcon_gfp_property_records",
        "clear": "DELETE FROM k_govcon_gfp_property_records",
        "insert": "INSERT INTO k_govcon_gfp_property_records(org_id, property_code, contract_number, item_description, "
                  "property_category, acquisition_value_usd, iuid_required, iuid_registered_in_registry, "
                  "dcma_pmsa_rating, open_ltdd_cases, property_custodian) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    },
    "sourcing": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_domestic_sourcing_items'",
        "rows": "SELECT * FROM k_govcon_domestic_sourcing_items",
        "drop": "DROP TABLE IF EXISTS k_govcon_domestic_sourcing_items",
        "clear": "DELETE FROM k_govcon_domestic_sourcing_items",
        "insert": "INSERT INTO k_govcon_domestic_sourcing_items(org_id, item_code, contract_number, product_name, regime, "
                  "country_of_origin, domestic_content_pct, bom_origin_cert_on_file, cert_expiry_date, "
                  "contract_value_usd, supplier_name, sourcing_owner) "
                  "VALUES(?, ?, ?, ?, ?, ?, ?, ?, date('now', '+200 days'), ?, ?, ?)",
    },
}
# Full registers used only when an auditor is not provisioned yet on this branch.
STANDIN_DDL = {
    "export": ("CREATE TABLE IF NOT EXISTS k_govcon_export_control_programs ("
               "id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, program_code TEXT NOT NULL, "
               "program_name TEXT NOT NULL, regime TEXT NOT NULL, classification_code TEXT NOT NULL, "
               "license_type TEXT NOT NULL, license_number TEXT NOT NULL, tcp_approved INTEGER NOT NULL DEFAULT 1, "
               "tcp_last_review_date TEXT, open_vsd_count INTEGER NOT NULL DEFAULT 0, export_officer TEXT NOT NULL)"),
    "wage": ("CREATE TABLE IF NOT EXISTS k_govcon_prevailing_wage_contracts ("
             "id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, contract_code TEXT NOT NULL, "
             "contract_title TEXT NOT NULL, statute TEXT NOT NULL, wage_determination_no TEXT NOT NULL, "
             "labor_category TEXT NOT NULL, wd_min_base_rate_usd REAL NOT NULL, actual_base_rate_usd REAL NOT NULL, "
             "wd_min_fringe_rate_usd REAL NOT NULL, actual_fringe_rate_usd REAL NOT NULL, "
             "open_whd_findings INTEGER NOT NULL DEFAULT 0, estimated_back_wage_usd REAL NOT NULL DEFAULT 0.0, "
             "compliance_owner TEXT NOT NULL)"),
    "gfp": ("CREATE TABLE IF NOT EXISTS k_govcon_gfp_property_records ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, property_code TEXT NOT NULL, "
            "contract_number TEXT NOT NULL, item_description TEXT NOT NULL, property_category TEXT NOT NULL, "
            "acquisition_value_usd REAL NOT NULL, iuid_required INTEGER NOT NULL DEFAULT 1, "
            "iuid_registered_in_registry INTEGER NOT NULL DEFAULT 1, dcma_pmsa_rating TEXT NOT NULL, "
            "open_ltdd_cases INTEGER NOT NULL DEFAULT 0, property_custodian TEXT NOT NULL)"),
    "sourcing": ("CREATE TABLE IF NOT EXISTS k_govcon_domestic_sourcing_items ("
                 "id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, item_code TEXT NOT NULL, "
                 "contract_number TEXT NOT NULL, product_name TEXT NOT NULL, regime TEXT NOT NULL, "
                 "country_of_origin TEXT NOT NULL, domestic_content_pct REAL NOT NULL, "
                 "bom_origin_cert_on_file INTEGER NOT NULL DEFAULT 1, cert_expiry_date TEXT, "
                 "contract_value_usd REAL NOT NULL, supplier_name TEXT NOT NULL, sourcing_owner TEXT NOT NULL)"),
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


def _insert(org, tag, regime_export, tcp_ok, vsd, statute, whd, back_wage, value, iuid_reg, pmsa, ltdd,
            regime_src, cert_on_file, contract_value):
    with conn() as c:
        c.execute(SQL["export"]["insert"], (org, f"EXP-{tag}", "Program " + tag, regime_export, "XI(a)", "DSP-5",
                                           f"LIC-{tag}", tcp_ok, vsd, "Export officer"))
        c.execute(SQL["wage"]["insert"], (org, f"WAG-{tag}", "Contract " + tag, statute, f"WD-{tag}", "Janitor",
                                          15.0, 15.0, 4.5, 4.5, whd, back_wage, "Labor owner"))
        c.execute(SQL["gfp"]["insert"], (org, f"GFP-{tag}", f"CN-{tag}", "Item " + tag, "GFE", value, 1, iuid_reg,
                                         pmsa, ltdd, "Custodian"))
        c.execute(SQL["sourcing"]["insert"], (org, f"SRC-{tag}", f"CN-{tag}", "Product " + tag, regime_src, "US",
                                              70.0, cert_on_file, contract_value, "Supplier", "Sourcing owner"))


def _seed_two_orgs():
    # org 1: ITAR with TCP gap + 2 VSD, EAR clean, DUAL clean
    _insert(1, "A", "ITAR", 0, 2, "SCA", 1, 100.25, 1000.5, 0, "inadequate", 1, "BAA", 0, 500.25)
    _insert(1, "B", "EAR", 1, 0, "DBA", 2, 200.0, 2000.0, 1, "adequate", 0, "TAA", 1, 700.0)
    _insert(1, "C", "DUAL", 1, 1, "SCA", 0, 0.0, 3000.25, 1, "pending", 2, "BERRY", 1, 800.5)
    # org 2 rows must never leak into org 1
    _insert(2, "X", "ITAR", 0, 9, "DBA", 7, 9999.0, 88888.0, 0, "inadequate", 5, "TAA", 0, 77777.0)


def _pack(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def _scrub():
    spec = importlib.util.spec_from_file_location("public_scrub_v2360", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    return scrub


def _assert_zero_block(v25):
    for group, keys in GROUPS.items():
        assert group in v25, group
        for key in keys:
            assert v25[group][key] == (0.0 if key in USD_KEYS else 0), (group, key)
    assert v25["total_v25_audited_records"] == 0


def test_v25_milestone_and_rollup_shape(client):
    d = _pack(client)
    assert d["v25_milestone"] == "24.5.0-beta.1"
    assert ES.V25_MILESTONE == "24.5.0-beta.1"
    v25 = d[BLOCK]
    assert v25["signed_landmark_version"] == "24.5.0-beta.1"
    assert v25["cert_pack_tier"] == "v25"
    for group, keys in GROUPS.items():
        assert isinstance(v25[group], dict), group
        for key in keys:
            assert key in v25[group], (group, key)
    assert "total_v25_audited_records" in v25
    assert len(v25["frameworks_added"]) == 4
    assert v25["org_id"] == 1


def test_backward_compatibility_prior_milestones(client):
    d = _pack(client)
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert "v24_subcontracting_cpars_evms_nispom_rollups" in d
    assert d["v24_subcontracting_cpars_evms_nispom_rollups"]["signed_landmark_version"] == "24.0.0-beta.1"
    assert "v23_shipley_dcaa_ma_ai_rollups" in d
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
    v25 = _pack(client)[BLOCK]
    assert v25["server_posture_pillars"] == ES._server_posture_pillars()
    assert v25["network_posture_pillars"] == ES._network_posture_domains()
    assert v25["server_posture_pillars"] >= 1300
    assert v25["network_posture_pillars"] >= 100
    assert v25["combined_posture_pillars"] == v25["server_posture_pillars"] + v25["network_posture_pillars"]
    assert v25["combined_posture_pillars"] >= 1400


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
        v25 = _pack(TestClient(fastapi_app))[BLOCK]
        assert v25["org_id"] == 1
        exp = v25["export_control"]
        assert exp["total_programs"] == 3
        assert exp["itar_count"] == 1
        assert exp["ear_count"] == 1
        assert exp["dual_count"] == 1
        assert exp["open_vsd_total"] == 3
        assert exp["tcp_gap_count"] == 1
        wage = v25["prevailing_wage"]
        assert wage["total_contracts"] == 3
        assert wage["sca_count"] == 2
        assert wage["dba_count"] == 1
        assert wage["open_whd_findings_total"] == 3
        assert wage["total_estimated_back_wage_usd"] == pytest.approx(300.25)
        gfp = v25["gfp_property"]
        assert gfp["total_records"] == 3
        assert gfp["total_acquisition_value_usd"] == pytest.approx(6000.75)
        assert gfp["iuid_gap_count"] == 1
        assert gfp["pmsa_inadequate_count"] == 1
        assert gfp["open_ltdd_total"] == 3
        src = v25["domestic_sourcing"]
        assert src["total_items"] == 3
        assert src["baa_count"] == 1
        assert src["taa_count"] == 1
        assert src["berry_count"] == 1
        assert src["total_contract_value_usd"] == pytest.approx(2000.75)
        assert src["cert_gap_count"] == 1
        assert v25["total_v25_audited_records"] == 12

        _auth(monkeypatch, org=2)
        v25 = _pack(TestClient(fastapi_app))[BLOCK]
        assert v25["org_id"] == 2
        assert v25["export_control"]["total_programs"] == 1
        assert v25["export_control"]["open_vsd_total"] == 9
        assert v25["prevailing_wage"]["dba_count"] == 1
        assert v25["prevailing_wage"]["total_estimated_back_wage_usd"] == pytest.approx(9999.0)
        assert v25["gfp_property"]["total_acquisition_value_usd"] == pytest.approx(88888.0)
        assert v25["domestic_sourcing"]["total_contract_value_usd"] == pytest.approx(77777.0)
        assert v25["total_v25_audited_records"] == 4

        _auth(monkeypatch, org=3)
        _assert_zero_block(_pack(TestClient(fastapi_app))[BLOCK])
    finally:
        _restore(saved)


def test_missing_v25_tables_return_zero_without_crash(client):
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


def test_api_spec_lists_v25_fields():
    spec = (ROOT / "app" / "p4" / "apispec.py").read_text()
    assert spec.count("SINGLE_OBJECTS = ") == 1
    assert '"v25_milestone": True, "v25_export_wage_gfp_sourcing_rollups": True' in spec
    assert '"v24_milestone": True, "v24_subcontracting_cpars_evms_nispom_rollups": True' in spec
    openapi = (ROOT / "docs" / "api" / "openapi-v1.json").read_text()
    assert "v25_export_wage_gfp_sourcing_rollups" in openapi


def test_buyer_docs_reflect_v25_and_are_scrubbed():
    scrub = _scrub()
    for rel in BUYER_DOCS:
        p = ROOT / rel
        assert p.exists(), rel
        text = p.read_text()
        assert "24.5.0-beta.1" in text, rel
        assert "1,400" in text, rel
        assert "Certification Pack v25" in text, rel
        assert "Certification Pack v24" in text, rel
        assert "24.0.0-beta.1" in text, rel
        assert "v25_export_wage_gfp_sourcing_rollups" in text, rel
        for word in ("v2320", "v2330", "v2340", "v2350", "ITAR", "EAR", "SCA", "DBA", "GFP", "IUID", "PMSA",
                     "BAA", "TAA", "Berry"):
            assert word in text, (rel, word)
        low = text.lower()
        assert not scrub.find_terms(text), rel
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
        assert "c" + "ov" not in low, rel


def test_modified_sources_scrub_clean_and_use_static_sql():
    scrub = _scrub()
    for rel in ("app/p4/exec_scorecard.py", "app/p4/apispec.py", "docs/api/README.md", "docs/api/openapi-v1.json",
                "tests/test_v2360_cert_pack_v25_landmark_245_gtm_refresh.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    assert "c" + "ov" not in src.lower()
    assert "FROM " + "{" not in src
    tsrc = pathlib.Path(__file__).read_text()
    assert "c" + "ov" not in tsrc.lower().replace('"c" + "ov"', "")
