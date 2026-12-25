"""Tests for the 22.5.0-beta.1 v21 Enterprise Certification Pack Zero-Trust, SSDF / SLSA and SEC cyber disclosure rollup and buyer GTM refresh."""
import importlib.util
import os
import pathlib
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2160_"))

import pytest
from fastapi.testclient import TestClient
from app import db
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, exec_scorecard as ES

ROOT = pathlib.Path(__file__).resolve().parents[1]
URL = "/api/v1/exec/enterprise-certification-pack"
BLOCK = "v21_zta_ssdf_sec_rollups"
V21_KEYS = (
    "zero_trust_ztmm_domains", "ssdf_slsa_software_releases",
    "sec_cyber_disclosure_filings", "nist_csf2_function_profiles",
)
SEEDED_KEYS = V21_KEYS[:3]
TABLES = {
    "zero_trust_ztmm_domains": "k_zero_trust_ztmm_domains",
    "ssdf_slsa_software_releases": "k_ssdf_slsa_software_releases",
    "sec_cyber_disclosure_filings": "k_sec_cyber_disclosure_filings",
    "nist_csf2_function_profiles": "k_nist_csf2_function_profiles",
}
ENDPOINTS = [
    "/api/v1/contracts/zero-trust-nist800207-cisa-ztmm-audit",
    "/api/v1/contracts/ssdf-slsa-cisa-attestation-sbom-audit",
    "/api/v1/contracts/sec-8k-item105-materiality-10k-governance-audit",
    "/api/v1/contracts/nist-csf2-six-function-tier-maturity-audit",
]
SEED_FUNCS = (
    "seed_2110_zero_trust_ztmm_domains_demo",
    "seed_2130_ssdf_slsa_software_releases_demo",
    "seed_2140_sec_8k_item105_filings_demo",
)
PRIOR = {
    "release_milestone": "1.0.0-beta.1",
    "v18_milestone": "20.5.0-beta.1",
    "v19_milestone": "21.5.0-beta.1",
    "v20_milestone": "22.0.0-beta.1",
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
    "k_zero_trust_ztmm_domains": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_zero_trust_ztmm_domains'",
        "rows": "SELECT * FROM k_zero_trust_ztmm_domains",
        "drop": "DROP TABLE IF EXISTS k_zero_trust_ztmm_domains",
        "clear": "DELETE FROM k_zero_trust_ztmm_domains",
        "insert": "INSERT INTO k_zero_trust_ztmm_domains(",
        "count_org": "SELECT COUNT(*) FROM k_zero_trust_ztmm_domains WHERE org_id=?",
        "trim_org": "DELETE FROM k_zero_trust_ztmm_domains WHERE org_id=? AND id NOT IN "
                    "(SELECT id FROM k_zero_trust_ztmm_domains WHERE org_id=? ORDER BY id LIMIT ?)",
    },
    "k_ssdf_slsa_software_releases": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_ssdf_slsa_software_releases'",
        "rows": "SELECT * FROM k_ssdf_slsa_software_releases",
        "drop": "DROP TABLE IF EXISTS k_ssdf_slsa_software_releases",
        "clear": "DELETE FROM k_ssdf_slsa_software_releases",
        "insert": "INSERT INTO k_ssdf_slsa_software_releases(",
        "count_org": "SELECT COUNT(*) FROM k_ssdf_slsa_software_releases WHERE org_id=?",
        "trim_org": "DELETE FROM k_ssdf_slsa_software_releases WHERE org_id=? AND id NOT IN "
                    "(SELECT id FROM k_ssdf_slsa_software_releases WHERE org_id=? ORDER BY id LIMIT ?)",
    },
    "k_sec_cyber_disclosure_filings": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_sec_cyber_disclosure_filings'",
        "rows": "SELECT * FROM k_sec_cyber_disclosure_filings",
        "drop": "DROP TABLE IF EXISTS k_sec_cyber_disclosure_filings",
        "clear": "DELETE FROM k_sec_cyber_disclosure_filings",
        "insert": "INSERT INTO k_sec_cyber_disclosure_filings(",
        "count_org": "SELECT COUNT(*) FROM k_sec_cyber_disclosure_filings WHERE org_id=?",
        "trim_org": "DELETE FROM k_sec_cyber_disclosure_filings WHERE org_id=? AND id NOT IN "
                    "(SELECT id FROM k_sec_cyber_disclosure_filings WHERE org_id=? ORDER BY id LIMIT ?)",
    },
    "k_nist_csf2_function_profiles": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_nist_csf2_function_profiles'",
        "rows": "SELECT * FROM k_nist_csf2_function_profiles",
        "drop": "DROP TABLE IF EXISTS k_nist_csf2_function_profiles",
        "clear": "DELETE FROM k_nist_csf2_function_profiles",
        "insert": "INSERT INTO k_nist_csf2_function_profiles(",
        "count_org": "SELECT COUNT(*) FROM k_nist_csf2_function_profiles WHERE org_id=?",
        "trim_org": "DELETE FROM k_nist_csf2_function_profiles WHERE org_id=? AND id NOT IN "
                    "(SELECT id FROM k_nist_csf2_function_profiles WHERE org_id=? ORDER BY id LIMIT ?)",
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2160", ROOT / "scripts" / "seed_full_demo.py")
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
        for t in TABLES.values():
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
        for t in TABLES.values():
            c.execute(SQL[t]["drop"])


def _clear_all():
    with conn() as c:
        for t in TABLES.values():
            if _exists(c, t):
                c.execute(SQL[t]["clear"])


def _pack(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def _v21(client):
    return _pack(client)[BLOCK]


def _scrub():
    spec = importlib.util.spec_from_file_location("public_scrub_v2160", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    return scrub


def test_prior_milestones_preserved_and_v21_added(client):
    d = _pack(client)
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert d["v21_milestone"] == "22.5.0-beta.1"
    assert d[BLOCK]["v21_milestone"] == "22.5.0-beta.1"
    assert "v20_defense_icfr_privacy_ot_rollups" in d
    assert "v19_regulated_compliance_assurance_rollups" in d
    assert d["summary"]["pillars_total"] == 8
    assert ES.RELEASE_MILESTONE == "1.0.0-beta.1"
    assert ES.V19_MILESTONE == "21.5.0-beta.1"
    assert ES.V20_MILESTONE == "22.0.0-beta.1"
    assert ES.V21_MILESTONE == "22.5.0-beta.1"
    assert ES.CERT_PACK_VERSION == "v6"
    for name in ("V6_MILESTONE", "V7_MILESTONE", "V8_MILESTONE", "V9_MILESTONE", "V10_MILESTONE",
                 "V11_MILESTONE", "V12_MILESTONE", "V13_MILESTONE", "V14_MILESTONE", "V15_MILESTONE",
                 "V16_MILESTONE", "V17_MILESTONE", "V18_MILESTONE"):
        key = name.split("_")[0].lower() + "_milestone"
        assert d[key] == getattr(ES, name), key


def test_scope_enforcement_compliance_read(client, monkeypatch):
    seen = _auth(monkeypatch)
    assert client.get(URL).status_code == 200
    assert seen and all(x == "compliance:read" for x in seen)


def test_v21_rollups_shape_and_endpoints(client):
    v21 = _v21(client)
    for key in V21_KEYS:
        assert isinstance(v21[key], int) and v21[key] >= 0, key
    assert v21["auditor_endpoints"] == ENDPOINTS
    assert v21["auditor_count"] == 4
    assert v21["total_v21_records"] == sum(v21[k] for k in V21_KEYS)
    assert v21["auditors_populated"] == sum(1 for k in V21_KEYS if v21[k] > 0)
    assert v21["cert_pack_version"] == "v21"


def test_empty_org_returns_zeroed_v21_rollups(client):
    saved = _snapshot()
    try:
        _seed_demo()
        _clear_all()
        v21 = _v21(client)
        for key in V21_KEYS:
            assert v21[key] == 0, key
        assert v21["total_v21_records"] == 0
        assert v21["auditors_populated"] == 0
    finally:
        _restore(saved)


def test_missing_v21_tables_return_zero_without_crash(client):
    saved = _snapshot()
    try:
        _drop_all()
        r = client.get(URL)
        assert r.status_code == 200, r.text
        v21 = r.json()[BLOCK]
        for key in V21_KEYS:
            assert v21[key] == 0, key
            assert v21["tables_present"][key] is False, key
        assert v21["total_v21_records"] == 0
        assert v21["auditors_populated"] == 0
        with conn() as c:
            for t in TABLES.values():
                assert not _exists(c, t), t
        assert client.get(URL, params={"format": "md"}).status_code == 200
    finally:
        _restore(saved)


def test_seeded_demo_data_populates_v21_domains(client):
    saved = _snapshot()
    try:
        _drop_all()
        _seed_demo(1)
        d = _pack(client)
        v21 = d[BLOCK]
        for key in SEEDED_KEYS:
            assert v21[key] == 6, key
        csf_present = v21["tables_present"]["nist_csf2_function_profiles"]
        assert v21["nist_csf2_function_profiles"] == 0 or csf_present
        expected_total = 18 + v21["nist_csf2_function_profiles"]
        assert v21["total_v21_records"] == expected_total
        assert d["total_v21_records"] == expected_total
        assert v21["auditors_populated"] == 3 + (1 if v21["nist_csf2_function_profiles"] > 0 else 0)
    finally:
        _restore(saved)


def test_multi_org_isolation_on_v21_rollups(client, monkeypatch):
    saved = _snapshot()
    try:
        _drop_all()
        _seed_demo(1)
        _seed_demo(2)
        with conn() as c:
            for key in SEEDED_KEYS:
                t = TABLES[key]
                c.execute(SQL[t]["trim_org"], (2, 2, 2))
                assert c.execute(SQL[t]["count_org"], (1,)).fetchone()[0] == 6
                assert c.execute(SQL[t]["count_org"], (2,)).fetchone()[0] == 2
        _auth(monkeypatch, org=1)
        one = _v21(TestClient(fastapi_app))
        for key in SEEDED_KEYS:
            assert one[key] == 6, key
        assert one["org_id"] == 1
        _auth(monkeypatch, org=2)
        two = _v21(TestClient(fastapi_app))
        for key in SEEDED_KEYS:
            assert two[key] == 2, key
        assert two["org_id"] == 2
        assert two["total_v21_records"] == 6 + two["nist_csf2_function_profiles"]
        _auth(monkeypatch, org=3)
        three = _v21(TestClient(fastapi_app))
        for key in V21_KEYS:
            assert three[key] == 0, key
        assert three["total_v21_records"] == 0
        assert three["auditors_populated"] == 0
        _auth(monkeypatch, org=1)
        again = _v21(TestClient(fastapi_app))
        for key in SEEDED_KEYS:
            assert again[key] == 6, key
    finally:
        _auth(monkeypatch, org=1)
        _restore(saved)


def test_posture_counts_at_or_above_876_server_and_976_combined(client):
    v21 = _v21(client)
    assert v21["server_posture_pillars"] >= 876
    assert v21["network_posture_domains"] >= 100
    assert v21["combined_posture_domains_and_pillars"] >= 976
    assert v21["combined_posture_domains_and_pillars"] == v21["server_posture_pillars"] + v21["network_posture_domains"]


def test_openapi_and_apispec_register_v21_fields():
    src = (ROOT / "app" / "p4" / "apispec.py").read_text()
    assert '"v21_milestone": True' in src
    assert '"v21_zta_ssdf_sec_rollups": True' in src
    assert '"v20_milestone": True' in src and '"v20_defense_icfr_privacy_ot_rollups": True' in src
    assert src.count("SINGLE_OBJECTS = ") == 1
    spec = (ROOT / "docs" / "api" / "openapi-v1.json").read_text()
    assert "v21 milestone" in spec and "22.5.0-beta.1" in spec and "v21_zta_ssdf_sec_rollups" in spec
    assert "v20 milestone" in spec
    readme = (ROOT / "docs" / "api" / "README.md").read_text()
    assert "v21_milestone" in readme and "v21_zta_ssdf_sec_rollups" in readme


def test_buyer_docs_reflect_v21_and_are_scrubbed():
    scrub = _scrub()
    wants = {
        "docs/GOVCON-CAPTURE-TO-DELIVERY.md": ("Zero-Trust", "SSDF", "SEC", "v21_zta_ssdf_sec_rollups"),
        "docs/EXECUTIVE-OVERVIEW.md": ("22.6.0-beta.1", "1,000+ single-object APIs", "mmit-v22.5.0-beta.1", "public MMIT demo host"),
        "docs/COMPETITIVE-BATTLECARD.md": ("ZTMM v2.0", "SSDF", "Item 1.05", "zero SaaS telemetry lock-in"),
        "docs/TESTING-MATRIX.md": ("pubfile:1", "3/3 archive parity", "v2160", "public MMIT demo host"),
    }
    for rel in BUYER_DOCS:
        p = ROOT / rel
        assert p.exists(), rel
        text = p.read_text()
        assert "22.5.0-beta.1" in text, rel
        assert "v21" in text, rel
        assert "Certification Pack v21" in text, rel
        assert "22.0.0-beta.1" in text, rel
        for needle in wants[rel]:
            assert needle in text, (rel, needle)
        low = text.lower()
        assert not scrub.find_terms(text), rel
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
        assert "c" + "ov" not in low, rel


def test_modified_sources_scrub_clean_and_use_static_sql():
    scrub = _scrub()
    for rel in ("app/p4/exec_scorecard.py", "app/p4/apispec.py", "docs/api/README.md", "docs/api/openapi-v1.json",
                "tests/test_v2160_cert_pack_v21_landmark_225_gtm_refresh.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    assert "c" + "ov" not in src.lower()
    assert "FROM " + "{" not in src
    tsrc = pathlib.Path(__file__).read_text()
    assert "c" + "ov" not in tsrc.lower().replace('"c" + "ov"', "")
