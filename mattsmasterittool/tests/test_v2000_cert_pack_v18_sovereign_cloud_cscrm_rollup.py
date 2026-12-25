"""Tests for the 20.5.0-beta.1 v18 Enterprise Certification Pack sovereign cloud / cloud resilience / C-SCRM rollup and buyer GTM refresh."""
import importlib.util
import os
import pathlib
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2000_"))

import pytest
from fastapi.testclient import TestClient
from app import db
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, exec_scorecard as ES

ROOT = pathlib.Path(__file__).resolve().parents[1]
URL = "/api/v1/exec/enterprise-certification-pack"
V18_KEYS = (
    "data_residency_sovereign", "cloud_cspm_governance", "ransomware_cleanroom",
    "iot_edge_firmware", "cscrm_ndaa889_hardware",
)
V18_TABLES = (
    "k_data_residency_sovereign_zones", "k_cloud_cspm_accounts", "k_ransomware_cleanroom_vaults",
    "k_iot_edge_device_fleets", "k_cscrm_hardware_lots",
)
V18_PATHS = (
    "GET /api/v1/contracts/data-residency-sovereign-cmek-audit",
    "GET /api/v1/contracts/cloud-cspm-imds-bucket-drift-audit",
    "GET /api/v1/contracts/ransomware-immutable-cleanroom-audit",
    "GET /api/v1/contracts/iot-edge-firmware-sb327-cra-audit",
    "GET /api/v1/contracts/cscrm-ndaa889-counterfeit-hw-audit",
)
V18_HEADINGS = (
    "Data Residency & Sovereign Cloud",
    "Multi-Cloud CSPM Governance",
    "Ransomware Resilience Clean-Room",
    "IoT & Edge Firmware",
    "C-SCRM Hardware Provenance",
)
SEED_FUNCS = (
    "seed_1930_data_residency_sovereign_demo", "seed_1940_cloud_cspm_accounts_demo",
    "seed_1950_ransomware_cleanroom_demo", "seed_1960_iot_edge_fleets_demo",
    "seed_1970_cscrm_hardware_lots_demo",
)
LANDMARK = "700+ Combined Posture Domains & Pillars (600+ Server + 100 Network)"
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
    "v17_milestone": "19.0.0-beta.1",
}
PRIOR_BLOCKS = (
    "v7_milestone_metrics", "v8_milestone_metrics", "v9_regulated_enterprise_rollups",
    "v10_global_sector_rollups", "v11_defense_supply_privacy_rollups", "v12_critical_infra_finance_zt_rollups",
    "v13_resilience_finops_ai_rollups", "v14_enterprise_governance_rollups", "v15_enterprise_assurance_rollups",
    "v16_modern_cloud_zt_ot_api_rollups", "v17_workforce_endpoint_nhi_rollups",
)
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
    "k_data_residency_sovereign_zones": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_data_residency_sovereign_zones'",
        "rows": "SELECT * FROM k_data_residency_sovereign_zones",
        "count": "SELECT COUNT(*) FROM k_data_residency_sovereign_zones",
        "drop": "DROP TABLE IF EXISTS k_data_residency_sovereign_zones",
        "clear": "DELETE FROM k_data_residency_sovereign_zones",
    },
    "k_cloud_cspm_accounts": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_cloud_cspm_accounts'",
        "rows": "SELECT * FROM k_cloud_cspm_accounts",
        "count": "SELECT COUNT(*) FROM k_cloud_cspm_accounts",
        "drop": "DROP TABLE IF EXISTS k_cloud_cspm_accounts",
        "clear": "DELETE FROM k_cloud_cspm_accounts",
    },
    "k_ransomware_cleanroom_vaults": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_ransomware_cleanroom_vaults'",
        "rows": "SELECT * FROM k_ransomware_cleanroom_vaults",
        "count": "SELECT COUNT(*) FROM k_ransomware_cleanroom_vaults",
        "drop": "DROP TABLE IF EXISTS k_ransomware_cleanroom_vaults",
        "clear": "DELETE FROM k_ransomware_cleanroom_vaults",
    },
    "k_iot_edge_device_fleets": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_iot_edge_device_fleets'",
        "rows": "SELECT * FROM k_iot_edge_device_fleets",
        "count": "SELECT COUNT(*) FROM k_iot_edge_device_fleets",
        "drop": "DROP TABLE IF EXISTS k_iot_edge_device_fleets",
        "clear": "DELETE FROM k_iot_edge_device_fleets",
    },
    "k_cscrm_hardware_lots": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_cscrm_hardware_lots'",
        "rows": "SELECT * FROM k_cscrm_hardware_lots",
        "count": "SELECT COUNT(*) FROM k_cscrm_hardware_lots",
        "drop": "DROP TABLE IF EXISTS k_cscrm_hardware_lots",
        "clear": "DELETE FROM k_cscrm_hardware_lots",
    },
}


@pytest.fixture(scope="module")
def client():
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
        with TestClient(fastapi_app) as cl:
            yield cl


def _seed_demo():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2000", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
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
        for t in V18_TABLES:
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
                cols_sql = {
                    "k_data_residency_sovereign_zones": None,
                }
                for r in rows:
                    cols = list(r)
                    stmt = _insert_stmt(t, cols)
                    c.execute(stmt, [r[k] for k in cols])


def _insert_stmt(t, cols):
    # Column lists come from the stored schema rows; table names are chosen from fixed statements only.
    names = ", ".join(cols)
    marks = ", ".join("?" for _ in cols)
    fixed = {
        "k_data_residency_sovereign_zones": "INSERT INTO k_data_residency_sovereign_zones(",
        "k_cloud_cspm_accounts": "INSERT INTO k_cloud_cspm_accounts(",
        "k_ransomware_cleanroom_vaults": "INSERT INTO k_ransomware_cleanroom_vaults(",
        "k_iot_edge_device_fleets": "INSERT INTO k_iot_edge_device_fleets(",
        "k_cscrm_hardware_lots": "INSERT INTO k_cscrm_hardware_lots(",
    }
    return fixed[t] + names + ") VALUES(" + marks + ")"


def _drop_all():
    with conn() as c:
        for t in V18_TABLES:
            c.execute(SQL[t]["drop"])


def _clear_all():
    with conn() as c:
        for t in V18_TABLES:
            if _exists(c, t):
                c.execute(SQL[t]["clear"])


def _pack(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def _v18(client):
    return _pack(client)["v18_sovereign_cloud_resilience_cscrm_rollups"]


def _scrub():
    spec = importlib.util.spec_from_file_location("public_scrub_v2000", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    return scrub


def test_prior_milestones_preserved_and_v18_added(client):
    d = _pack(client)
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert d["v18_milestone"] == "20.5.0-beta.1"
    assert d["cert_pack_version"] == "v6"
    assert d["summary"]["pillars_total"] == 8
    for k in PRIOR_BLOCKS:
        assert k in d, k
    v18 = d["v18_sovereign_cloud_resilience_cscrm_rollups"]
    assert v18["v18_milestone"] == "20.5.0-beta.1"
    assert d["v17_workforce_endpoint_nhi_rollups"]["v17_milestone"] == "19.0.0-beta.1"
    assert d["total_v18_tracked_records"] == v18["total_records"]
    assert d["total_v17_tracked_records"] == d["v17_workforce_endpoint_nhi_rollups"]["total_records"]


def test_v18_rollups_expose_five_domains(client):
    v18 = _v18(client)
    for key, table, path in zip(V18_KEYS, V18_TABLES, V18_PATHS):
        e = v18[key]
        assert e["table"] == table
        assert e["endpoint"] == path
        for f in ("total", "pass_count", "warn_count", "fail_count"):
            assert isinstance(e[f], int) and e[f] >= 0, (key, f)
        assert e["total"] == e["pass_count"] + e["warn_count"] + e["fail_count"]
        assert e["overall_status"] in ("pass", "warn", "fail")
        assert isinstance(e["table_present"], bool)
    assert v18["total_auditors"] == 5
    assert v18["v18_auditor_endpoints"] == list(V18_PATHS)
    assert v18["total_records"] == sum(v18[k]["total"] for k in V18_KEYS)
    assert v18["total_pass"] == sum(v18[k]["pass_count"] for k in V18_KEYS)
    assert v18["total_warn"] == sum(v18[k]["warn_count"] for k in V18_KEYS)
    assert v18["total_fail"] == sum(v18[k]["fail_count"] for k in V18_KEYS)
    s = v18["v18_summary"]
    assert s["milestone"] == "20.5.0-beta.1"
    assert s["combined_posture_landmark"] == LANDMARK
    assert s["total_records"] == v18["total_records"]


def test_empty_org_returns_zeroed_v18_rollups(client):
    saved = _snapshot()
    try:
        _seed_demo()
        _clear_all()
        v18 = _v18(client)
        for key in V18_KEYS:
            e = v18[key]
            assert e["total"] == 0 and e["pass_count"] == 0 and e["warn_count"] == 0 and e["fail_count"] == 0, key
            assert e["overall_status"] == "pass", key
        assert v18["total_records"] == 0
        assert v18["total_v18_tracked_records"] == 0
        assert v18["total_pass"] == 0 and v18["total_warn"] == 0 and v18["total_fail"] == 0
        assert v18["overall_status"] == "pass"
        assert v18["domains_with_data"] == 0
        assert v18["total_auditors"] == 5
    finally:
        _restore(saved)


def test_missing_v18_tables_return_zero_without_crash(client):
    saved = _snapshot()
    try:
        _drop_all()
        r = client.get(URL)
        assert r.status_code == 200, r.text
        v18 = r.json()["v18_sovereign_cloud_resilience_cscrm_rollups"]
        for key, table in zip(V18_KEYS, V18_TABLES):
            assert v18[key]["total"] == 0, key
            assert v18[key]["table_present"] is False, key
        assert v18["total_records"] == 0
        assert v18["auditors_present"] == 0
        assert v18["overall_status"] == "pass"
        with conn() as c:
            for table in V18_TABLES:
                assert not _exists(c, table), table
        md = client.get(URL, params={"format": "md"})
        assert md.status_code == 200
        assert "Enterprise Certification Pack v18 (20.5.0-beta.1" in md.text
        assert "not yet provisioned" in md.text
    finally:
        _restore(saved)


def test_seeded_demo_data_populates_v18_domains(client):
    saved = _snapshot()
    try:
        _drop_all()
        _seed_demo()
        d = _pack(client)
        v18 = d["v18_sovereign_cloud_resilience_cscrm_rollups"]
        with conn() as c:
            counts = {t: c.execute(SQL[t]["count"]).fetchone()[0] for t in V18_TABLES}
        for key, table in zip(V18_KEYS, V18_TABLES):
            e = v18[key]
            assert e["table_present"] is True, key
            assert e["total"] == counts[table] == 6, key
            assert (e["pass_count"], e["warn_count"], e["fail_count"]) == (2, 2, 2), key
            assert e["overall_status"] == "fail", key
        assert v18["total_records"] == 30
        assert v18["total_v18_tracked_records"] == 30
        assert d["total_v18_tracked_records"] == 30
        assert (v18["total_pass"], v18["total_warn"], v18["total_fail"]) == (10, 10, 10)
        assert v18["overall_status"] == "fail"
        assert v18["domains_with_data"] == 5
        assert v18["auditors_present"] == 5
    finally:
        _restore(saved)


def test_v18_tallies_match_live_auditor_endpoints(client):
    saved = _snapshot()
    try:
        _drop_all()
        _seed_demo()
        v18 = _v18(client)
        for key, path in zip(V18_KEYS, V18_PATHS):
            r = client.get(path.split(" ", 1)[1])
            assert r.status_code == 200, (path, r.text)
            s = r.json()["summary"]
            e = v18[key]
            assert (e["pass_count"], e["warn_count"], e["fail_count"]) == (s["pass_count"], s["warn_count"], s["fail_count"]), key
            live = s.get("overall_readiness_status", s.get("overall_status"))
            assert e["overall_status"] == live, key
    finally:
        _restore(saved)


def test_markdown_includes_v18_section_and_auditor_headings(client):
    saved = _snapshot()
    try:
        _seed_demo()
        r = client.get(URL, params={"format": "md"})
        assert r.status_code == 200
        assert "markdown" in r.headers.get("content-type", "")
        text = r.text
        for needle in ("Certification Pack v18 Milestone:", "20.5.0-beta.1",
                       "Enterprise Certification Pack v18 (20.5.0-beta.1",
                       "Certification Pack v17 Milestone:", "19.0.0-beta.1", LANDMARK,
                       "Total v18 tracked records") + V18_TABLES + V18_HEADINGS:
            assert needle in text, needle
        for h in V18_HEADINGS:
            assert ("### " + h) in text, h
    finally:
        _restore(saved)


def test_dynamic_posture_counts_meet_landmark(client):
    v18 = _v18(client)
    assert v18["server_posture_pillars"] >= 600
    assert v18["network_posture_domains"] >= 100
    assert v18["combined_posture_domains_and_pillars"] >= 700
    assert v18["combined_posture_domains_and_pillars"] == v18["server_posture_pillars"] + v18["network_posture_domains"]


def test_openapi_spec_registers_v18_fields():
    entry = apispec.PUBLIC[("GET", URL)]
    assert "v18" in entry["summary"] and "20.5.0-beta.1" in entry["summary"]
    assert "v17" in entry["summary"]
    assert entry["scope"] == "compliance:read"
    src = pathlib.Path(apispec.__file__).read_text()
    assert '"v18_milestone": True' in src and '"v18_sovereign_cloud_resilience_cscrm_rollups": True' in src
    assert '"v17_milestone": True' in src and '"v17_workforce_endpoint_nhi_rollups": True' in src
    assert src.count("SINGLE_OBJECTS = ") == 1
    spec = (ROOT / "docs" / "api" / "openapi-v1.json").read_text()
    assert "v18 milestone" in spec and "20.5.0-beta.1" in spec
    readme = (ROOT / "docs" / "api" / "README.md").read_text()
    assert "v18_milestone" in readme and "v18_sovereign_cloud_resilience_cscrm_rollups" in readme
    assert "v17_milestone" in readme and "v17_workforce_endpoint_nhi_rollups" in readme


def test_buyer_docs_reflect_v18_and_are_scrubbed():
    scrub = _scrub()
    for rel in BUYER_DOCS:
        p = ROOT / rel
        assert p.exists(), rel
        text = p.read_text()
        assert "20.5.0-beta.1" in text, rel
        assert "v18" in text, rel
        assert "700+ Combined Posture Domains & Pillars" in text, rel
        assert "600+ Server + 100 Network" in text, rel
        assert "Certification Pack v18" in text, rel
        low = text.lower()
        for needle in ("sovereign", "cspm", "clean-room", "sb-327", "889", "public mmit demo host"):
            assert needle in low, (rel, needle)
        assert "19.0.0-beta.1" in text, rel
        assert not scrub.find_terms(text), rel
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
        assert "c" + "ov" not in low, rel


def test_modified_sources_scrub_clean_and_use_static_sql():
    scrub = _scrub()
    for rel in ("app/p4/exec_scorecard.py", "app/p4/apispec.py", "docs/api/README.md", "docs/api/openapi-v1.json",
                "tests/test_v2000_cert_pack_v18_sovereign_cloud_cscrm_rollup.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    assert "c" + "ov" not in src.lower()
    assert "FROM " + "{" not in src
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
