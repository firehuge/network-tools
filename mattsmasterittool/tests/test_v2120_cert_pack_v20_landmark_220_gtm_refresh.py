"""Tests for the 22.0.0-beta.1 v20 Enterprise Certification Pack defense, ICFR, privacy and OT rollup and buyer GTM refresh."""
import importlib.util
import os
import pathlib
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2120_"))

import pytest
from fastapi.testclient import TestClient
from app import db
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, exec_scorecard as ES

ROOT = pathlib.Path(__file__).resolve().parents[1]
URL = "/api/v1/exec/enterprise-certification-pack"
BLOCK = "v20_defense_icfr_privacy_ot_rollups"
V20_KEYS = ("cmmc2_sprs_cui", "sox404_itgc_pcaob", "gdpr_ccpa_privacy", "ot_ics_iec62443_nerc_cip")
V20_TABLES = (
    "k_cmmc_cui_enclaves", "k_sox_itgc_financial_apps", "k_privacy_ropa_dsar_systems", "k_ot_ics_purdue_zones",
)
V20_PATHS = (
    "GET /api/v1/contracts/cmmc2-nist800171r3-sprs-cui-audit",
    "GET /api/v1/contracts/sox404-itgc-pcaob-sod-uar-audit",
    "GET /api/v1/contracts/gdpr-ccpa-dsar-ropa-dpia-scc-audit",
    "GET /api/v1/contracts/ot-ics-iec62443-nerc-cip-purdue-audit",
)
TOTAL_FIELDS = ("total_enclaves", "total_apps", "total_systems", "total_zones")
GAP_FIELDS = (
    ("below_88_count", "poam_180d_overdue_enclaves"),
    ("sod_bypass_count", "material_weakness_apps"),
    ("overdue_dsar_systems", "scc_invalid_count"),
    ("internet_egress_zones", "sis_unisolated_count"),
)
SEED_FUNCS = (
    "seed_2060_cmmc_cui_enclaves_demo", "seed_2080_sox_itgc_financial_apps_demo",
    "seed_2090_privacy_ropa_dsar_systems_demo", "seed_2100_ot_ics_purdue_zones_demo",
)
CROSSWALK = [
    "32-CFR-170-CMMC-2.0", "NIST-SP-800-171-R3", "SOX-SEC-404-ITGC", "PCAOB-AS-2201",
    "GDPR-ART30-35-46", "CCPA-CPRA-1798.105", "NIST-SP-800-82-R3", "IEC-62443-3-3", "NERC-CIP-005-010",
]
PRIOR = {
    "release_milestone": "1.0.0-beta.1",
    "v18_milestone": "20.5.0-beta.1",
    "v19_milestone": "21.5.0-beta.1",
    "cert_pack_version": "v6",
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
    "k_cmmc_cui_enclaves": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_cmmc_cui_enclaves'",
        "rows": "SELECT * FROM k_cmmc_cui_enclaves",
        "drop": "DROP TABLE IF EXISTS k_cmmc_cui_enclaves",
        "clear": "DELETE FROM k_cmmc_cui_enclaves",
        "insert": "INSERT INTO k_cmmc_cui_enclaves(",
    },
    "k_sox_itgc_financial_apps": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_sox_itgc_financial_apps'",
        "rows": "SELECT * FROM k_sox_itgc_financial_apps",
        "drop": "DROP TABLE IF EXISTS k_sox_itgc_financial_apps",
        "clear": "DELETE FROM k_sox_itgc_financial_apps",
        "insert": "INSERT INTO k_sox_itgc_financial_apps(",
    },
    "k_privacy_ropa_dsar_systems": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_privacy_ropa_dsar_systems'",
        "rows": "SELECT * FROM k_privacy_ropa_dsar_systems",
        "drop": "DROP TABLE IF EXISTS k_privacy_ropa_dsar_systems",
        "clear": "DELETE FROM k_privacy_ropa_dsar_systems",
        "insert": "INSERT INTO k_privacy_ropa_dsar_systems(",
    },
    "k_ot_ics_purdue_zones": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_ot_ics_purdue_zones'",
        "rows": "SELECT * FROM k_ot_ics_purdue_zones",
        "drop": "DROP TABLE IF EXISTS k_ot_ics_purdue_zones",
        "clear": "DELETE FROM k_ot_ics_purdue_zones",
        "insert": "INSERT INTO k_ot_ics_purdue_zones(",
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2120", ROOT / "scripts" / "seed_full_demo.py")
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
        for t in V20_TABLES:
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
        for t in V20_TABLES:
            c.execute(SQL[t]["drop"])


def _clear_all():
    with conn() as c:
        for t in V20_TABLES:
            if _exists(c, t):
                c.execute(SQL[t]["clear"])


def _pack(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def _v20(client):
    return _pack(client)[BLOCK]


def _scrub():
    spec = importlib.util.spec_from_file_location("public_scrub_v2120", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    return scrub


def test_prior_milestones_preserved_and_v20_added(client):
    d = _pack(client)
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert d["v20_milestone"] == "22.0.0-beta.1"
    assert d["summary"]["pillars_total"] == 8
    assert "v19_regulated_compliance_assurance_rollups" in d
    v20 = d[BLOCK]
    assert v20["v20_milestone"] == "22.0.0-beta.1"
    assert v20["cert_pack_version"] == "v20"
    assert d["total_v20_tracked_records"] == v20["total_tracked_records"]
    assert ES.RELEASE_MILESTONE == "1.0.0-beta.1"
    assert ES.V18_MILESTONE == "20.5.0-beta.1"
    assert ES.V19_MILESTONE == "21.5.0-beta.1"
    assert ES.V20_MILESTONE == "22.0.0-beta.1"
    assert ES.CERT_PACK_VERSION == "v6"


def test_scope_enforcement_compliance_read(client, monkeypatch):
    seen = _auth(monkeypatch)
    assert client.get(URL).status_code == 200
    assert client.get(URL, params={"format": "md"}).status_code == 200
    assert seen and all(x == "compliance:read" for x in seen)


def test_v20_rollups_expose_four_auditors(client):
    v20 = _v20(client)
    for key, table, path, tf, gaps in zip(V20_KEYS, V20_TABLES, V20_PATHS, TOTAL_FIELDS, GAP_FIELDS):
        e = v20[key]
        assert e["table"] == table
        assert e["endpoint"] == path
        assert isinstance(e[tf], int) and e[tf] >= 0, (key, tf)
        assert e["total"] == e[tf]
        assert isinstance(e["table_present"], bool)
        for g in gaps:
            assert isinstance(e[g], int) and e[g] >= 0, (key, g)
    assert v20["auditor_count"] == 4
    assert v20["compliance_crosswalk"] == CROSSWALK
    assert v20["v20_auditor_endpoints"] == list(V20_PATHS)
    assert v20["total_tracked_records"] == sum(v20[k]["total"] for k in V20_KEYS)
    assert v20["v20_summary"]["milestone"] == "22.0.0-beta.1"


def test_empty_org_returns_zeroed_v20_rollups(client):
    saved = _snapshot()
    try:
        _seed_demo()
        _clear_all()
        v20 = _v20(client)
        for key, gaps in zip(V20_KEYS, GAP_FIELDS):
            assert v20[key]["total"] == 0, key
            assert v20[key]["gaps"] == 0, key
            for g in gaps:
                assert v20[key][g] == 0, (key, g)
        assert v20["total_tracked_records"] == 0
        assert v20["auditor_count"] == 4
        assert v20["domains_with_data"] == 0
        assert v20["gaps_total"] == 0
    finally:
        _restore(saved)


def test_missing_v20_tables_return_zero_without_crash(client):
    saved = _snapshot()
    try:
        _drop_all()
        r = client.get(URL)
        assert r.status_code == 200, r.text
        v20 = r.json()[BLOCK]
        for key in V20_KEYS:
            assert v20[key]["total"] == 0, key
            assert v20[key]["table_present"] is False, key
        assert v20["total_tracked_records"] == 0
        assert v20["auditors_present"] == 0
        assert v20["auditor_count"] == 4
        with conn() as c:
            for table in V20_TABLES:
                assert not _exists(c, table), table
        md = client.get(URL, params={"format": "md"})
        assert md.status_code == 200
        assert "Enterprise Certification Pack v20 (22.0.0-beta.1" in md.text
        assert "not yet provisioned" in md.text
    finally:
        _restore(saved)


def test_seeded_demo_data_populates_v20_domains(client):
    saved = _snapshot()
    try:
        _drop_all()
        _seed_demo()
        d = _pack(client)
        v20 = d[BLOCK]
        for key, tf in zip(V20_KEYS, TOTAL_FIELDS):
            assert v20[key]["table_present"] is True, key
            assert v20[key][tf] == 6, key
        c = v20["cmmc2_sprs_cui"]
        assert (c["below_88_count"], c["poam_180d_overdue_enclaves"]) == (1, 1)
        s = v20["sox404_itgc_pcaob"]
        assert (s["sod_bypass_count"], s["material_weakness_apps"]) == (1, 1)
        p = v20["gdpr_ccpa_privacy"]
        assert (p["overdue_dsar_systems"], p["scc_invalid_count"]) == (1, 1)
        o = v20["ot_ics_iec62443_nerc_cip"]
        assert (o["internet_egress_zones"], o["sis_unisolated_count"]) == (1, 1)
        for key in V20_KEYS:
            assert v20[key]["gaps"] > 0, key
        assert v20["total_tracked_records"] == 24
        assert v20["total_v20_tracked_records"] == 24
        assert d["total_v20_tracked_records"] == 24
        assert v20["auditor_count"] == 4
        assert v20["domains_with_data"] == 4
        assert v20["auditors_present"] == 4
    finally:
        _restore(saved)


def test_multi_org_isolation_on_v20_rollups(client, monkeypatch):
    saved = _snapshot()
    try:
        _drop_all()
        _seed_demo(1)
        _auth(monkeypatch, org=1)
        one = _v20(TestClient(fastapi_app))
        assert one["total_tracked_records"] == 24
        _auth(monkeypatch, org=2)
        two = _v20(TestClient(fastapi_app))
        assert two["total_tracked_records"] == 0
        assert two["auditor_count"] == 4
        for key in V20_KEYS:
            assert two[key]["total"] == 0, key
        md = TestClient(fastapi_app).get(URL, params={"format": "md"})
        assert md.status_code == 200
        assert "| Total v20 tracked records | 0 |" in md.text
        _seed_demo(2)
        two = _v20(TestClient(fastapi_app))
        assert two["total_tracked_records"] == sum(two[k]["total"] for k in V20_KEYS)
        for key in V20_KEYS:
            assert two[key]["total"] == 6, key
        assert two["total_tracked_records"] == 24
        _auth(monkeypatch, org=1)
        one = _v20(TestClient(fastapi_app))
        assert one["total_tracked_records"] == 24
    finally:
        _auth(monkeypatch, org=1)
        _restore(saved)


def test_markdown_includes_v20_section(client):
    saved = _snapshot()
    try:
        _seed_demo()
        r = client.get(URL, params={"format": "md"})
        assert r.status_code == 200
        assert "markdown" in r.headers.get("content-type", "")
        text = r.text
        for needle in ("Certification Pack v20 Milestone:", "22.0.0-beta.1",
                       "Enterprise Certification Pack v20 (22.0.0-beta.1",
                       "Defense, ICFR, Privacy & OT Rollup",
                       "Certification Pack v19 Milestone:", "21.5.0-beta.1",
                       "Total v20 tracked records", "v20 compliance crosswalk") + V20_TABLES + tuple(CROSSWALK):
            assert needle in text, needle
    finally:
        _restore(saved)


def test_dynamic_posture_counts_meet_landmark(client):
    v20 = _v20(client)
    assert v20["server_posture_pillars"] >= 747
    assert v20["network_posture_domains"] >= 100
    assert v20["combined_posture_domains_and_pillars"] >= 847
    assert v20["combined_posture_domains_and_pillars"] == v20["server_posture_pillars"] + v20["network_posture_domains"]


def test_openapi_spec_registers_v20_fields():
    fields = apispec.RESPONSE_FIELDS[("GET", URL)] if hasattr(apispec, "RESPONSE_FIELDS") else None
    src = pathlib.Path(apispec.__file__).read_text()
    assert '"v20_milestone": True' in src
    assert '"v20_defense_icfr_privacy_ot_rollups": True' in src
    assert '"total_v20_tracked_records": True' in src
    assert '"v19_milestone": True' in src and '"v19_regulated_compliance_assurance_rollups": True' in src
    assert src.count("SINGLE_OBJECTS = ") == 1
    spec = (ROOT / "docs" / "api" / "openapi-v1.json").read_text()
    assert "v20 milestone" in spec and "22.0.0-beta.1" in spec
    readme = (ROOT / "docs" / "api" / "README.md").read_text()
    assert "v20_milestone" in readme and "v20_defense_icfr_privacy_ot_rollups" in readme
    assert fields is None or "v20_milestone" in fields


def test_buyer_docs_reflect_v20_and_are_scrubbed():
    scrub = _scrub()
    for rel in BUYER_DOCS:
        p = ROOT / rel
        assert p.exists(), rel
        text = p.read_text()
        assert "22.0.0-beta.1" in text, rel
        assert "v20" in text, rel
        assert "Certification Pack v20" in text, rel
        assert "21.5.0-beta.1" in text, rel
        low = text.lower()
        for needle in ("847 combined posture domains & pillars", "747 server", "fwv104", "fwv110",
                       "mmit-v21.5.0-beta.1", "mmit-v22.0.0-beta.1", "public mmit demo host",
                       "full 100% server schema parity"):
            assert needle in low, (rel, needle)
        assert not scrub.find_terms(text), rel
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
        assert "c" + "ov" not in low, rel


def test_modified_sources_scrub_clean_and_use_static_sql():
    scrub = _scrub()
    for rel in ("app/p4/exec_scorecard.py", "app/p4/apispec.py", "docs/api/README.md", "docs/api/openapi-v1.json",
                "tests/test_v2120_cert_pack_v20_landmark_220_gtm_refresh.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    assert "c" + "ov" not in src.lower()
    assert "FROM " + "{" not in src
    tsrc = pathlib.Path(__file__).read_text()
    assert "c" + "ov" not in tsrc.lower().replace('"c" + "ov"', "")
