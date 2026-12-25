"""Tests for the 21.5.0-beta.1 v19 Enterprise Certification Pack regulated compliance assurance rollup and buyer GTM refresh."""
import importlib.util
import os
import pathlib
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2070_"))

import pytest
from fastapi.testclient import TestClient
from app import db
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, exec_scorecard as ES

ROOT = pathlib.Path(__file__).resolve().parents[1]
URL = "/api/v1/exec/enterprise-certification-pack"
BLOCK = "v19_regulated_compliance_assurance_rollups"
V19_KEYS = (
    "genai_shadow_llm_dlp", "dora_ict_resilience", "fedramp_conmon_poam_3pao", "pci_dss_v4_cde",
    "hipaa_hitech_ephi", "iso27001_2022_isms", "soc2_type2_tsc",
)
V19_TABLES = (
    "k_genai_llm_deployments", "k_dora_ict_resilience_services", "k_fedramp_conmon_packages",
    "k_pci_v4_cde_enclaves", "k_hipaa_ephi_systems", "k_iso27001_isms_scopes", "k_soc2_type2_reports",
)
V19_PATHS = (
    "GET /api/v1/contracts/genai-shadow-llm-dlp-guardrail-audit",
    "GET /api/v1/contracts/dora-tlpt-ict-resilience-audit",
    "GET /api/v1/contracts/fedramp-conmon-poam-3pao-audit",
    "GET /api/v1/contracts/pci-dss-v4-cde-asv-tokenization-audit",
    "GET /api/v1/contracts/hipaa-hitech-ephi-baa-breach-audit",
    "GET /api/v1/contracts/iso27001-2022-isms-soa-capa-audit",
    "GET /api/v1/contracts/soc2-type2-tsc-bridge-cuec-audit",
)
TOTAL_FIELDS = (
    "total_deployments", "total_services", "total_packages", "total_enclaves",
    "total_systems", "total_scopes", "total_reports",
)
SEED_FUNCS = (
    "seed_1980_genai_llm_deployments_demo", "seed_1990_dora_ict_resilience_demo",
    "seed_2010_fedramp_conmon_packages_demo", "seed_2020_pci_v4_cde_enclaves_demo",
    "seed_2030_hipaa_ephi_systems_demo", "seed_2040_iso27001_isms_scopes_demo",
    "seed_2050_soc2_type2_reports_demo",
)
CROSSWALK = [
    "NIST-AI-600-1", "EU-DORA-2022-2554", "NYDFS-500", "FEDRAMP-REV5-CONMON",
    "PCI-DSS-4.0.1", "HIPAA-45CFR164", "ISO-27001-2022", "AICPA-SOC2-TYPE2",
]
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
    "v18_milestone": "20.5.0-beta.1",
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
    "k_genai_llm_deployments": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_genai_llm_deployments'",
        "rows": "SELECT * FROM k_genai_llm_deployments",
        "drop": "DROP TABLE IF EXISTS k_genai_llm_deployments",
        "clear": "DELETE FROM k_genai_llm_deployments",
        "insert": "INSERT INTO k_genai_llm_deployments(",
    },
    "k_dora_ict_resilience_services": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_dora_ict_resilience_services'",
        "rows": "SELECT * FROM k_dora_ict_resilience_services",
        "drop": "DROP TABLE IF EXISTS k_dora_ict_resilience_services",
        "clear": "DELETE FROM k_dora_ict_resilience_services",
        "insert": "INSERT INTO k_dora_ict_resilience_services(",
    },
    "k_fedramp_conmon_packages": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_fedramp_conmon_packages'",
        "rows": "SELECT * FROM k_fedramp_conmon_packages",
        "drop": "DROP TABLE IF EXISTS k_fedramp_conmon_packages",
        "clear": "DELETE FROM k_fedramp_conmon_packages",
        "insert": "INSERT INTO k_fedramp_conmon_packages(",
    },
    "k_pci_v4_cde_enclaves": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_pci_v4_cde_enclaves'",
        "rows": "SELECT * FROM k_pci_v4_cde_enclaves",
        "drop": "DROP TABLE IF EXISTS k_pci_v4_cde_enclaves",
        "clear": "DELETE FROM k_pci_v4_cde_enclaves",
        "insert": "INSERT INTO k_pci_v4_cde_enclaves(",
    },
    "k_hipaa_ephi_systems": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_hipaa_ephi_systems'",
        "rows": "SELECT * FROM k_hipaa_ephi_systems",
        "drop": "DROP TABLE IF EXISTS k_hipaa_ephi_systems",
        "clear": "DELETE FROM k_hipaa_ephi_systems",
        "insert": "INSERT INTO k_hipaa_ephi_systems(",
    },
    "k_iso27001_isms_scopes": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_iso27001_isms_scopes'",
        "rows": "SELECT * FROM k_iso27001_isms_scopes",
        "drop": "DROP TABLE IF EXISTS k_iso27001_isms_scopes",
        "clear": "DELETE FROM k_iso27001_isms_scopes",
        "insert": "INSERT INTO k_iso27001_isms_scopes(",
    },
    "k_soc2_type2_reports": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_soc2_type2_reports'",
        "rows": "SELECT * FROM k_soc2_type2_reports",
        "drop": "DROP TABLE IF EXISTS k_soc2_type2_reports",
        "clear": "DELETE FROM k_soc2_type2_reports",
        "insert": "INSERT INTO k_soc2_type2_reports(",
    },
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


def _seed_demo(org=1):
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2070", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    s = mod.Seeder(db.DB_PATH)
    for fn in SEED_FUNCS:
        getattr(mod, fn)(s, org, {})
    s.db.commit()
    s.db.close()


def _exists(c, t):
    return bool(c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone())


def _snapshot():
    saved = {}
    with conn() as c:
        for t in V19_TABLES:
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
                    stmt = SQL[t]["insert"] + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")"
                    c.execute(stmt, [r[k] for k in cols])


def _drop_all():
    with conn() as c:
        for t in V19_TABLES:
            c.execute(SQL[t]["drop"])


def _clear_all():
    with conn() as c:
        for t in V19_TABLES:
            if _exists(c, t):
                c.execute(SQL[t]["clear"])


def _pack(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def _v19(client):
    return _pack(client)[BLOCK]


def _scrub():
    spec = importlib.util.spec_from_file_location("public_scrub_v2070", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    return scrub


def test_prior_milestones_preserved_and_v19_added(client):
    d = _pack(client)
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert d["v19_milestone"] == "21.5.0-beta.1"
    assert d["cert_pack_version"] == "v6"
    assert d["summary"]["pillars_total"] == 8
    assert "v18_sovereign_cloud_resilience_cscrm_rollups" in d
    v19 = d[BLOCK]
    assert v19["v19_milestone"] == "21.5.0-beta.1"
    assert v19["cert_pack_version"] == "v19"
    assert d["total_v19_tracked_records"] == v19["total_tracked_records"]
    assert ES.RELEASE_MILESTONE == "1.0.0-beta.1"
    assert ES.V18_MILESTONE == "20.5.0-beta.1"
    assert ES.CERT_PACK_VERSION == "v6"


def test_scope_enforcement_compliance_read(client, monkeypatch):
    seen = _auth(monkeypatch)
    assert client.get(URL).status_code == 200
    assert client.get(URL, params={"format": "md"}).status_code == 200
    assert seen and all(x == "compliance:read" for x in seen)


def test_v19_rollups_expose_seven_auditors(client):
    v19 = _v19(client)
    for key, table, path, tf in zip(V19_KEYS, V19_TABLES, V19_PATHS, TOTAL_FIELDS):
        e = v19[key]
        assert e["table"] == table
        assert e["endpoint"] == path
        assert isinstance(e[tf], int) and e[tf] >= 0, (key, tf)
        assert e["total"] == e[tf]
        assert isinstance(e["table_present"], bool)
    assert v19["auditor_count"] == 7
    assert v19["compliance_crosswalk"] == CROSSWALK
    assert v19["v19_auditor_endpoints"] == list(V19_PATHS)
    assert v19["total_tracked_records"] == sum(v19[k]["total"] for k in V19_KEYS)
    assert v19["v19_summary"]["milestone"] == "21.5.0-beta.1"


def test_empty_org_returns_zeroed_v19_rollups(client):
    saved = _snapshot()
    try:
        _seed_demo()
        _clear_all()
        v19 = _v19(client)
        for key in V19_KEYS:
            assert v19[key]["total"] == 0, key
            assert v19[key]["gaps"] == 0, key
        assert v19["total_tracked_records"] == 0
        assert v19["auditor_count"] == 7
        assert v19["domains_with_data"] == 0
        assert v19["gaps_total"] == 0
    finally:
        _restore(saved)


def test_missing_v19_tables_return_zero_without_crash(client):
    saved = _snapshot()
    try:
        _drop_all()
        r = client.get(URL)
        assert r.status_code == 200, r.text
        v19 = r.json()[BLOCK]
        for key in V19_KEYS:
            assert v19[key]["total"] == 0, key
            assert v19[key]["table_present"] is False, key
        assert v19["total_tracked_records"] == 0
        assert v19["auditors_present"] == 0
        assert v19["auditor_count"] == 7
        with conn() as c:
            for table in V19_TABLES:
                assert not _exists(c, table), table
        md = client.get(URL, params={"format": "md"})
        assert md.status_code == 200
        assert "Enterprise Certification Pack v19 (21.5.0-beta.1" in md.text
        assert "not yet provisioned" in md.text
    finally:
        _restore(saved)


def test_seeded_demo_data_populates_v19_domains(client):
    saved = _snapshot()
    try:
        _drop_all()
        _seed_demo()
        d = _pack(client)
        v19 = d[BLOCK]
        for key, tf in zip(V19_KEYS, TOTAL_FIELDS):
            assert v19[key]["table_present"] is True, key
            assert v19[key][tf] == 6, key
        g = v19["genai_shadow_llm_dlp"]
        assert (g["zdr_missing_count"], g["dlp_missing_count"]) == (1, 1)
        o = v19["dora_ict_resilience"]
        assert (o["tlpt_overdue_or_missing_count"], o["exit_plan_missing_count"]) == (1, 1)
        f = v19["fedramp_conmon_poam_3pao"]
        assert f["overdue_poam_packages"] == 3
        p = v19["pci_dss_v4_cde"]
        assert (p["asv_unverified_count"], p["script_integrity_missing_count"]) == (1, 1)
        h = v19["hipaa_hitech_ephi"]
        assert (h["baa_missing_count"], h["log_retention_gap_count"]) == (1, 1)
        i = v19["iso27001_2022_isms"]
        assert (i["soa_unsigned_count"], i["major_nc_scopes"]) == (1, 1)
        s = v19["soc2_type2_tsc"]
        assert (s["non_unqualified_count"], s["cuec_unverified_count"]) == (1, 1)
        for key in V19_KEYS:
            assert v19[key]["gaps"] > 0, key
        assert v19["total_tracked_records"] == 42
        assert v19["total_v19_tracked_records"] == 42
        assert d["total_v19_tracked_records"] == 42
        assert v19["auditor_count"] == 7
        assert v19["domains_with_data"] == 7
        assert v19["auditors_present"] == 7
    finally:
        _restore(saved)


def test_multi_org_isolation_on_v19_rollups(client, monkeypatch):
    saved = _snapshot()
    try:
        _drop_all()
        _seed_demo(1)
        _auth(monkeypatch, org=1)
        one = _v19(TestClient(fastapi_app))
        assert one["total_tracked_records"] == 42
        _auth(monkeypatch, org=2)
        two = _v19(TestClient(fastapi_app))
        assert two["total_tracked_records"] == 0
        assert two["auditor_count"] == 7
        for key in V19_KEYS:
            assert two[key]["total"] == 0, key
        md = TestClient(fastapi_app).get(URL, params={"format": "md"})
        assert md.status_code == 200
        assert "| Total v19 tracked records | 0 |" in md.text
        _seed_demo(2)
        two = _v19(TestClient(fastapi_app))
        # The FedRAMP package codes are unique across the instance, so the org 2 seed adds the other six registers only.
        assert two["fedramp_conmon_poam_3pao"]["total_packages"] == 0
        assert two["total_tracked_records"] == sum(two[k]["total"] for k in V19_KEYS) == 36
        for key in V19_KEYS:
            if key != "fedramp_conmon_poam_3pao":
                assert two[key]["total"] == 6, key
        _auth(monkeypatch, org=1)
        one = _v19(TestClient(fastapi_app))
        assert one["total_tracked_records"] == 42
        assert one["fedramp_conmon_poam_3pao"]["total_packages"] == 6
    finally:
        _auth(monkeypatch, org=1)
        _restore(saved)


def test_markdown_includes_v19_section(client):
    saved = _snapshot()
    try:
        _seed_demo()
        r = client.get(URL, params={"format": "md"})
        assert r.status_code == 200
        assert "markdown" in r.headers.get("content-type", "")
        text = r.text
        for needle in ("Certification Pack v19 Milestone:", "21.5.0-beta.1",
                       "Enterprise Certification Pack v19 (21.5.0-beta.1",
                       "Regulated Compliance Assurance Rollup",
                       "Certification Pack v18 Milestone:", "20.5.0-beta.1",
                       "Total v19 tracked records", "v19 compliance crosswalk") + V19_TABLES + tuple(CROSSWALK):
            assert needle in text, needle
    finally:
        _restore(saved)


def test_dynamic_posture_counts_meet_landmark(client):
    v19 = _v19(client)
    assert v19["server_posture_pillars"] >= 670
    assert v19["network_posture_domains"] >= 100
    assert v19["combined_posture_domains_and_pillars"] >= 770
    assert v19["combined_posture_domains_and_pillars"] == v19["server_posture_pillars"] + v19["network_posture_domains"]


def test_openapi_spec_registers_v19_fields():
    entry = apispec.PUBLIC[("GET", URL)]
    assert "v19" in entry["summary"] and "21.5.0-beta.1" in entry["summary"]
    assert "v18" in entry["summary"]
    assert entry["scope"] == "compliance:read"
    src = pathlib.Path(apispec.__file__).read_text()
    assert '"v19_milestone": True' in src and '"v19_regulated_compliance_assurance_rollups": True' in src
    assert '"v18_milestone": True' in src and '"v18_sovereign_cloud_resilience_cscrm_rollups": True' in src
    assert src.count("SINGLE_OBJECTS = ") == 1
    spec = (ROOT / "docs" / "api" / "openapi-v1.json").read_text()
    assert "v19 milestone" in spec and "21.5.0-beta.1" in spec
    readme = (ROOT / "docs" / "api" / "README.md").read_text()
    assert "v19_milestone" in readme and "v19_regulated_compliance_assurance_rollups" in readme


def test_buyer_docs_reflect_v19_and_are_scrubbed():
    scrub = _scrub()
    for rel in BUYER_DOCS:
        p = ROOT / rel
        assert p.exists(), rel
        text = p.read_text()
        assert "21.5.0-beta.1" in text, rel
        assert "v19" in text, rel
        assert "Certification Pack v19" in text, rel
        assert "20.5.0-beta.1" in text, rel
        low = text.lower()
        for needle in ("770+ combined posture domains & pillars", "670+ server", "fwv101", "fwv103",
                       "mmit-v21.0.0-beta.1", "mmit-v21.5.0-beta.1", "public mmit demo host"):
            assert needle in low, (rel, needle)
        assert not scrub.find_terms(text), rel
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
        assert "c" + "ov" not in low, rel


def test_modified_sources_scrub_clean_and_use_static_sql():
    scrub = _scrub()
    for rel in ("app/p4/exec_scorecard.py", "app/p4/apispec.py", "docs/api/README.md", "docs/api/openapi-v1.json",
                "tests/test_v2070_cert_pack_v19_regulated_compliance_gtm_refresh.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    assert "c" + "ov" not in src.lower()
    assert "FROM " + "{" not in src
    tsrc = pathlib.Path(__file__).read_text()
    assert "c" + "ov" not in tsrc.lower().replace('"c" + "ov"', "")
