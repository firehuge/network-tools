"""Tests for the 24.0.0-beta.1 v24 Enterprise Certification Pack subcontracting, CPARS, EVMS and NISPOM rollup and buyer GTM refresh."""
import importlib.util
import os
import pathlib
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2310_"))

import pytest
from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, exec_scorecard as ES

ROOT = pathlib.Path(__file__).resolve().parents[1]
URL = "/api/v1/exec/enterprise-certification-pack"
BLOCK = "v24_subcontracting_cpars_evms_nispom_rollups"
V24_KEYS = (
    "signed_landmark_version", "cert_pack_tier", "org_id", "server_posture_pillars", "network_posture_pillars",
    "combined_posture_pillars", "subcontracting_plan_count", "subcontracting_total_dollars_usd",
    "cpars_evaluation_count", "cpars_contract_value_usd", "evms_program_count", "evms_total_bac_usd",
    "nispom_facility_count", "nispom_cleared_personnel", "frameworks_added",
)
COUNT_KEYS = (
    "subcontracting_plan_count", "subcontracting_total_dollars_usd", "cpars_evaluation_count",
    "cpars_contract_value_usd", "evms_program_count", "evms_total_bac_usd",
    "nispom_facility_count", "nispom_cleared_personnel",
)
FRAMEWORKS = [
    "FAR 52.219-9 / eSRS Small Business Subcontracting & Flow-Downs",
    "FAR 42.15 CPARS / FAPIIS Past Performance & Cure-Notice Guard",
    "ANSI/EIA-748 & DFARS 252.234-7002 EVMS CPI/SPI & IBR Governance",
    "32 CFR Part 117 NISPOM FCL / DCSA SVA / DISS CV & ICD 705 SCIF",
]
PRIOR = {
    "release_milestone": "1.0.0-beta.1",
    "v22_milestone": "23.0.0-beta.1",
    "v23_milestone": "23.5.0-beta.1",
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

# Fixed statements per register (no table names built at runtime).
SQL = {
    "sub": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_subcontracting_plans'",
        "rows": "SELECT * FROM k_govcon_subcontracting_plans",
        "drop": "DROP TABLE IF EXISTS k_govcon_subcontracting_plans",
        "clear": "DELETE FROM k_govcon_subcontracting_plans",
        "insert": "INSERT INTO k_govcon_subcontracting_plans(org_id, plan_code, contract_number, program_name, agency_name, "
                  "total_subcontract_dollars_usd) VALUES(?, ?, ?, ?, ?, ?)",
    },
    "cpars": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_cpars_evaluations'",
        "rows": "SELECT * FROM k_govcon_cpars_evaluations",
        "drop": "DROP TABLE IF EXISTS k_govcon_cpars_evaluations",
        "clear": "DELETE FROM k_govcon_cpars_evaluations",
        "insert": "INSERT INTO k_govcon_cpars_evaluations(org_id, eval_code, contract_number, program_name, agency_name, "
                  "contract_value_usd, eval_status, quality_rating, schedule_rating, cost_control_rating, "
                  "management_rating, regulatory_rating) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    },
    "evms": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_evms_programs'",
        "rows": "SELECT * FROM k_govcon_evms_programs",
        "drop": "DROP TABLE IF EXISTS k_govcon_evms_programs",
        "clear": "DELETE FROM k_govcon_evms_programs",
        "insert": "INSERT INTO k_govcon_evms_programs(org_id, program_code, contract_number, program_name, agency_name, bac_usd) VALUES(?, ?, ?, ?, ?, ?)",
    },
    "nispom": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_nispom_facilities'",
        "rows": "SELECT * FROM k_govcon_nispom_facilities",
        "drop": "DROP TABLE IF EXISTS k_govcon_nispom_facilities",
        "clear": "DELETE FROM k_govcon_nispom_facilities",
        "insert": "INSERT INTO k_govcon_nispom_facilities(org_id, facility_code, cage_code, facility_name, fcl_level, cleared_personnel_count, dcsa_sva_rating) VALUES(?, ?, ?, ?, ?, ?, ?)",
    },
}
TABLE_NAMES = {
    "sub": "k_govcon_subcontracting_plans",
    "cpars": "k_govcon_cpars_evaluations",
    "evms": "k_govcon_evms_programs",
    "nispom": "k_govcon_nispom_facilities",
}
# Stand-in registers used only when the EVMS / NISPOM auditors are not provisioned yet.
STANDIN_DDL = {
    "evms": ("CREATE TABLE IF NOT EXISTS k_govcon_evms_programs ("
             "id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, program_code TEXT NOT NULL, "
             "bac_usd REAL NOT NULL DEFAULT 0.0)"),
    "nispom": ("CREATE TABLE IF NOT EXISTS k_govcon_nispom_facilities ("
               "id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, facility_code TEXT NOT NULL, "
               "cleared_personnel_count INTEGER NOT NULL DEFAULT 0)"),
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
                    stmt = "INSERT INTO " + TABLE_NAMES[k] + "(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")"
                    c.execute(stmt, [r[x] for x in cols])


def _reset():
    with conn() as c:
        for k in ("evms", "nispom"):
            if not _exists(c, TABLE_NAMES[k]):
                c.execute(STANDIN_DDL[k])
        for s in SQL.values():
            c.execute(s["clear"])


def _insert(org, tag, sub_usd, cpars_usd, bac_usd, cleared):
    with conn() as c:
        c.execute(SQL["sub"]["insert"], (org, f"SBP-{tag}", f"CN-{tag}", "Program " + tag, "Example buyer", sub_usd))
        c.execute(SQL["cpars"]["insert"], (org, f"CP-{tag}", f"CN-{tag}", "Program " + tag, "Example buyer", cpars_usd,
                                          "final", "satisfactory", "satisfactory", "satisfactory", "satisfactory",
                                          "satisfactory"))
        c.execute(SQL["evms"]["insert"], (org, f"EV-{tag}", f"CN-{tag}", "Program " + tag, "Example buyer", bac_usd))
        c.execute(SQL["nispom"]["insert"], (org, f"FCL-{tag}", f"CAGE{tag}", "Facility " + tag, "secret", cleared, "satisfactory"))


def _pack(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def _scrub():
    spec = importlib.util.spec_from_file_location("public_scrub_v2310", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    return scrub


def test_v24_milestone_and_rollup_keys(client):
    d = _pack(client)
    assert d["v24_milestone"] == "24.0.0-beta.1"
    v24 = d[BLOCK]
    for key in V24_KEYS:
        assert key in v24, key
    assert v24["signed_landmark_version"] == "24.0.0-beta.1"
    assert v24["cert_pack_tier"] == "v24"
    assert v24["frameworks_added"] == FRAMEWORKS
    assert v24["org_id"] == 1
    assert ES.V24_MILESTONE == "24.0.0-beta.1"


def test_backward_compatibility_prior_milestones(client):
    d = _pack(client)
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert "v23_shipley_dcaa_ma_ai_rollups" in d
    assert d["v23_shipley_dcaa_ma_ai_rollups"]["signed_landmark_version"] == "23.5.0-beta.1"
    assert d["v23_shipley_dcaa_ma_ai_rollups"]["cert_pack_tier"] == "v23"
    assert "v22_kev_pqc_finops_cscrm_rollups" in d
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
    v24 = _pack(client)[BLOCK]
    assert v24["server_posture_pillars"] == ES._server_posture_pillars()
    assert v24["network_posture_pillars"] == ES._network_posture_domains()
    assert v24["server_posture_pillars"] >= 1200
    assert v24["network_posture_pillars"] >= 100
    assert v24["combined_posture_pillars"] == v24["server_posture_pillars"] + v24["network_posture_pillars"]
    assert v24["combined_posture_pillars"] >= 1300


def test_rollup_accuracy_and_org_isolation(client, monkeypatch):
    saved = _snapshot()
    try:
        _reset()
        _insert(1, "A", 1000.5, 4000.25, 250.0, 10)
        _insert(1, "B", 2000.0, 6000.0, 750.5, 15)
        _insert(2, "C", 99999.0, 88888.0, 77777.0, 999)
        _auth(monkeypatch, org=1)
        v24 = _pack(TestClient(fastapi_app))[BLOCK]
        assert v24["org_id"] == 1
        assert v24["subcontracting_plan_count"] == 2
        assert v24["subcontracting_total_dollars_usd"] == pytest.approx(3000.5)
        assert v24["cpars_evaluation_count"] == 2
        assert v24["cpars_contract_value_usd"] == pytest.approx(10000.25)
        assert v24["evms_program_count"] == 2
        assert v24["evms_total_bac_usd"] == pytest.approx(1000.5)
        assert v24["nispom_facility_count"] == 2
        assert v24["nispom_cleared_personnel"] == 25
        _auth(monkeypatch, org=2)
        v24 = _pack(TestClient(fastapi_app))[BLOCK]
        assert v24["org_id"] == 2
        assert v24["subcontracting_plan_count"] == 1
        assert v24["subcontracting_total_dollars_usd"] == pytest.approx(99999.0)
        assert v24["cpars_evaluation_count"] == 1
        assert v24["cpars_contract_value_usd"] == pytest.approx(88888.0)
        assert v24["evms_program_count"] == 1
        assert v24["evms_total_bac_usd"] == pytest.approx(77777.0)
        assert v24["nispom_facility_count"] == 1
        assert v24["nispom_cleared_personnel"] == 999
        _auth(monkeypatch, org=3)
        v24 = _pack(TestClient(fastapi_app))[BLOCK]
        for key in COUNT_KEYS:
            assert v24[key] == 0, key
    finally:
        _restore(saved)


def test_missing_v24_tables_return_zero_without_crash(client):
    saved = _snapshot()
    try:
        with conn() as c:
            for s in SQL.values():
                c.execute(s["drop"])
        r = client.get(URL)
        assert r.status_code == 200, r.text
        v24 = r.json()[BLOCK]
        for key in ("subcontracting_plan_count", "cpars_evaluation_count", "evms_program_count",
                    "nispom_facility_count", "nispom_cleared_personnel"):
            assert v24[key] == 0, key
        for key in ("subcontracting_total_dollars_usd", "cpars_contract_value_usd", "evms_total_bac_usd"):
            assert v24[key] == 0.0, key
        with conn() as c:
            for name in TABLE_NAMES.values():
                assert not _exists(c, name), name
    finally:
        _restore(saved)


def test_api_spec_lists_v24_fields():
    spec = (ROOT / "app" / "p4" / "apispec.py").read_text()
    assert spec.count("SINGLE_OBJECTS = ") == 1
    assert '"v24_milestone": True, "v24_subcontracting_cpars_evms_nispom_rollups": True' in spec
    assert '"v23_milestone": True, "v23_shipley_dcaa_ma_ai_rollups": True' in spec
    assert "v24_subcontracting_cpars_evms_nispom_rollups" in (ROOT / "docs" / "api" / "openapi-v1.json").read_text()


def test_buyer_docs_reflect_v24_and_are_scrubbed():
    scrub = _scrub()
    for rel in BUYER_DOCS:
        p = ROOT / rel
        assert p.exists(), rel
        text = p.read_text()
        assert "24.0.0-beta.1" in text, rel
        assert "1,300" in text, rel
        assert "Certification Pack v24" in text, rel
        assert "Certification Pack v23" in text, rel
        assert "23.5.0-beta.1" in text, rel
        for word in ("v2270", "v2280", "v2290", "v2300", "Subcontracting", "CPARS", "EVMS", "NISPOM"):
            assert word in text, (rel, word)
        low = text.lower()
        assert not scrub.find_terms(text), rel
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
        assert "c" + "ov" not in low, rel


def test_modified_sources_scrub_clean_and_use_static_sql():
    scrub = _scrub()
    for rel in ("app/p4/exec_scorecard.py", "app/p4/apispec.py", "docs/api/README.md", "docs/api/openapi-v1.json",
                "tests/test_v2310_cert_pack_v24_landmark_240_gtm_refresh.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    assert "c" + "ov" not in src.lower()
    assert "FROM " + "{" not in src
    tsrc = pathlib.Path(__file__).read_text()
    assert "c" + "ov" not in tsrc.lower().replace('"c" + "ov"', "")
