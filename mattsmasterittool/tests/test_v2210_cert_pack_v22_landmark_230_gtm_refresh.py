"""Tests for the 23.0.0-beta.1 v22 Enterprise Certification Pack CISA KEV, post-quantum, FinOps and C-SCRM rollup and buyer GTM refresh."""
import importlib.util
import os
import pathlib
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2210_"))

import pytest
from fastapi.testclient import TestClient
from app import db
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, exec_scorecard as ES

ROOT = pathlib.Path(__file__).resolve().parents[1]
URL = "/api/v1/exec/enterprise-certification-pack"
BLOCK = "v22_kev_pqc_finops_cscrm_rollups"
V22_KEYS = (
    "cisa_kev_remediation_sla", "pqc_cnsa2_crypto_systems",
    "finops_focus_v11_governance", "cscrm_dfars7012_ndaa889_vendors",
)
TABLES = {
    "cisa_kev_remediation_sla": "k_cisa_kev_remediation_sla",
    "pqc_cnsa2_crypto_systems": "k_pqc_cnsa2_crypto_systems",
    "finops_focus_v11_governance": "k_finops_focus_v11_governance",
    "cscrm_dfars7012_ndaa889_vendors": "k_cscrm_dfars7012_ndaa889_vendors",
}
ENDPOINTS = [
    "/api/v1/contracts/cisa-kev-bod2201-cve-sla-remediation-audit",
    "/api/v1/contracts/pqc-cnsa2-fips203-omb-m2302-crypto-audit",
    "/api/v1/contracts/finops-focus-v11-commitment-waste-anomaly-audit",
    "/api/v1/contracts/dfars7012-ndaa889-fasc-cscrm-supply-chain-audit",
]
SEED_FUNCS = {
    "cisa_kev_remediation_sla": "seed_2170_cisa_kev_remediation_sla_demo",
    "pqc_cnsa2_crypto_systems": "seed_2180_pqc_cnsa2_crypto_systems_demo",
}
PRIOR = {
    "release_milestone": "1.0.0-beta.1",
    "v18_milestone": "20.5.0-beta.1",
    "v19_milestone": "21.5.0-beta.1",
    "v20_milestone": "22.0.0-beta.1",
    "v21_milestone": "22.5.0-beta.1",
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
    "k_cisa_kev_remediation_sla": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_cisa_kev_remediation_sla'",
        "rows": "SELECT * FROM k_cisa_kev_remediation_sla",
        "drop": "DROP TABLE IF EXISTS k_cisa_kev_remediation_sla",
        "clear": "DELETE FROM k_cisa_kev_remediation_sla",
        "insert": "INSERT INTO k_cisa_kev_remediation_sla(",
        "count_org": "SELECT COUNT(*) FROM k_cisa_kev_remediation_sla WHERE org_id=?",
        "trim_org": "DELETE FROM k_cisa_kev_remediation_sla WHERE org_id=? AND id NOT IN "
                    "(SELECT id FROM k_cisa_kev_remediation_sla WHERE org_id=? ORDER BY id LIMIT ?)",
    },
    "k_pqc_cnsa2_crypto_systems": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_pqc_cnsa2_crypto_systems'",
        "rows": "SELECT * FROM k_pqc_cnsa2_crypto_systems",
        "drop": "DROP TABLE IF EXISTS k_pqc_cnsa2_crypto_systems",
        "clear": "DELETE FROM k_pqc_cnsa2_crypto_systems",
        "insert": "INSERT INTO k_pqc_cnsa2_crypto_systems(",
        "count_org": "SELECT COUNT(*) FROM k_pqc_cnsa2_crypto_systems WHERE org_id=?",
        "trim_org": "DELETE FROM k_pqc_cnsa2_crypto_systems WHERE org_id=? AND id NOT IN "
                    "(SELECT id FROM k_pqc_cnsa2_crypto_systems WHERE org_id=? ORDER BY id LIMIT ?)",
    },
    "k_finops_focus_v11_governance": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_finops_focus_v11_governance'",
        "rows": "SELECT * FROM k_finops_focus_v11_governance",
        "drop": "DROP TABLE IF EXISTS k_finops_focus_v11_governance",
        "clear": "DELETE FROM k_finops_focus_v11_governance",
        "insert": "INSERT INTO k_finops_focus_v11_governance(",
        "count_org": "SELECT COUNT(*) FROM k_finops_focus_v11_governance WHERE org_id=?",
        "trim_org": "DELETE FROM k_finops_focus_v11_governance WHERE org_id=? AND id NOT IN "
                    "(SELECT id FROM k_finops_focus_v11_governance WHERE org_id=? ORDER BY id LIMIT ?)",
    },
    "k_cscrm_dfars7012_ndaa889_vendors": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_cscrm_dfars7012_ndaa889_vendors'",
        "rows": "SELECT * FROM k_cscrm_dfars7012_ndaa889_vendors",
        "drop": "DROP TABLE IF EXISTS k_cscrm_dfars7012_ndaa889_vendors",
        "clear": "DELETE FROM k_cscrm_dfars7012_ndaa889_vendors",
        "insert": "INSERT INTO k_cscrm_dfars7012_ndaa889_vendors(",
        "count_org": "SELECT COUNT(*) FROM k_cscrm_dfars7012_ndaa889_vendors WHERE org_id=?",
        "trim_org": "DELETE FROM k_cscrm_dfars7012_ndaa889_vendors WHERE org_id=? AND id NOT IN "
                    "(SELECT id FROM k_cscrm_dfars7012_ndaa889_vendors WHERE org_id=? ORDER BY id LIMIT ?)",
    },
}
# Minimal schemas used only when a later auditor register is not provisioned on this branch.
FALLBACK_DDL = {
    "finops_focus_v11_governance": "CREATE TABLE IF NOT EXISTS k_finops_focus_v11_governance ("
                                   "id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, record_code TEXT NOT NULL)",
    "cscrm_dfars7012_ndaa889_vendors": "CREATE TABLE IF NOT EXISTS k_cscrm_dfars7012_ndaa889_vendors ("
                                       "id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, record_code TEXT NOT NULL)",
}
FALLBACK_INSERT = {
    "finops_focus_v11_governance": "INSERT INTO k_finops_focus_v11_governance(org_id, record_code) VALUES(?, ?)",
    "cscrm_dfars7012_ndaa889_vendors": "INSERT INTO k_cscrm_dfars7012_ndaa889_vendors(org_id, record_code) VALUES(?, ?)",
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


def _seeder():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2210", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo(org=1):
    mod = _seeder()
    s = mod.Seeder(db.DB_PATH)
    for fn in SEED_FUNCS.values():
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


def _v22(client):
    return _pack(client)[BLOCK]


def _scrub():
    spec = importlib.util.spec_from_file_location("public_scrub_v2210", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    return scrub


def test_prior_milestones_preserved_and_v22_added(client):
    d = _pack(client)
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert d["v22_milestone"] == "23.0.0-beta.1"
    assert d[BLOCK]["v22_milestone"] == "23.0.0-beta.1"
    assert d[BLOCK]["cert_pack_version"] == "v22"
    assert "v21_zta_ssdf_sec_rollups" in d
    assert "v20_defense_icfr_privacy_ot_rollups" in d
    assert d["summary"]["pillars_total"] == 8
    assert ES.RELEASE_MILESTONE == "1.0.0-beta.1"
    assert ES.V20_MILESTONE == "22.0.0-beta.1"
    assert ES.V21_MILESTONE == "22.5.0-beta.1"
    assert ES.V22_MILESTONE == "23.0.0-beta.1"
    assert ES.CERT_PACK_VERSION == "v6"
    for name in ("V6_MILESTONE", "V7_MILESTONE", "V8_MILESTONE", "V9_MILESTONE", "V10_MILESTONE",
                 "V11_MILESTONE", "V12_MILESTONE", "V13_MILESTONE", "V14_MILESTONE", "V15_MILESTONE",
                 "V16_MILESTONE", "V17_MILESTONE", "V18_MILESTONE", "V19_MILESTONE"):
        key = name.split("_")[0].lower() + "_milestone"
        assert d[key] == getattr(ES, name), key


def test_scope_enforcement_compliance_read(client, monkeypatch):
    seen = _auth(monkeypatch)
    assert client.get(URL).status_code == 200
    assert seen and all(x == "compliance:read" for x in seen)


def test_v22_rollups_shape_and_endpoints(client):
    d = _pack(client)
    v22 = d[BLOCK]
    for key in V22_KEYS:
        assert isinstance(v22[key], int) and v22[key] >= 0, key
    assert v22["auditor_endpoints"] == ENDPOINTS
    assert v22["auditor_count"] == 4
    assert v22["total_v22_records"] == sum(v22[k] for k in V22_KEYS)
    assert d["total_v22_records"] == v22["total_v22_records"]
    assert v22["auditors_populated"] == sum(1 for k in V22_KEYS if v22[k] > 0)
    assert v22["org_id"] == 1
    assert set(v22["tables_present"]) == set(V22_KEYS)


def test_empty_org_returns_zeroed_v22_rollups(client):
    saved = _snapshot()
    try:
        _seed_demo()
        _clear_all()
        v22 = _v22(client)
        for key in V22_KEYS:
            assert v22[key] == 0, key
        assert v22["total_v22_records"] == 0
        assert v22["auditors_populated"] == 0
    finally:
        _restore(saved)


def test_missing_v22_tables_return_zero_without_crash(client):
    saved = _snapshot()
    try:
        _drop_all()
        r = client.get(URL)
        assert r.status_code == 200, r.text
        v22 = r.json()[BLOCK]
        for key in V22_KEYS:
            assert v22[key] == 0, key
            assert v22["tables_present"][key] is False, key
        assert v22["total_v22_records"] == 0
        assert v22["auditors_populated"] == 0
        with conn() as c:
            for t in TABLES.values():
                assert not _exists(c, t), t
        assert client.get(URL, params={"format": "md"}).status_code == 200
    finally:
        _restore(saved)


def test_seeded_demo_data_populates_v22_domains(client):
    saved = _snapshot()
    try:
        _drop_all()
        _seed_demo(1)
        d = _pack(client)
        v22 = d[BLOCK]
        for key in SEED_FUNCS:
            assert v22[key] == 6, key
            assert v22["tables_present"][key] is True, key
        later = [k for k in V22_KEYS if k not in SEED_FUNCS]
        assert v22["total_v22_records"] == 12 + sum(v22[k] for k in later)
        assert d["total_v22_records"] == v22["total_v22_records"]
        assert v22["auditors_populated"] == 2 + sum(1 for k in later if v22[k] > 0)
    finally:
        _restore(saved)


def test_multi_org_isolation_on_v22_rollups(client, monkeypatch):
    saved = _snapshot()
    try:
        _drop_all()
        _seed_demo(1)
        _seed_demo(2)
        with conn() as c:
            for key in SEED_FUNCS:
                t = TABLES[key]
                c.execute(SQL[t]["trim_org"], (2, 2, 2))
                assert c.execute(SQL[t]["count_org"], (1,)).fetchone()[0] == 6
                assert c.execute(SQL[t]["count_org"], (2,)).fetchone()[0] == 2
            # Later auditor registers: use the real table when provisioned, else a minimal stand-in.
            for key in FALLBACK_DDL:
                t = TABLES[key]
                if not _exists(c, t):
                    c.execute(FALLBACK_DDL[key])
                    for org, n in ((1, 4), (2, 1)):
                        for i in range(n):
                            c.execute(FALLBACK_INSERT[key], (org, f"V22-{org}-{i}"))
        expected = {}
        with conn() as c:
            for org in (1, 2):
                expected[org] = {key: c.execute(SQL[TABLES[key]]["count_org"], (org,)).fetchone()[0] for key in V22_KEYS}
        assert expected[1]["cisa_kev_remediation_sla"] == 6 and expected[2]["cisa_kev_remediation_sla"] == 2
        assert expected[1]["pqc_cnsa2_crypto_systems"] == 6 and expected[2]["pqc_cnsa2_crypto_systems"] == 2
        for org in (1, 2):
            _auth(monkeypatch, org=org)
            got = _v22(TestClient(fastapi_app))
            assert got["org_id"] == org
            for key in V22_KEYS:
                assert got[key] == expected[org][key], (org, key)
            assert got["total_v22_records"] == sum(expected[org].values())
            assert got["auditors_populated"] == sum(1 for k in V22_KEYS if expected[org][k] > 0)
        _auth(monkeypatch, org=3)
        three = _v22(TestClient(fastapi_app))
        for key in V22_KEYS:
            assert three[key] == 0, key
        assert three["total_v22_records"] == 0
        assert three["auditors_populated"] == 0
    finally:
        _auth(monkeypatch, org=1)
        _restore(saved)


def test_posture_counts_at_or_above_1000_server_and_1100_combined(client):
    v22 = _v22(client)
    assert v22["server_posture_pillars"] >= 1000
    assert v22["network_posture_domains"] >= 100
    assert v22["combined_posture_domains_and_pillars"] >= 1100
    assert v22["combined_posture_domains_and_pillars"] == v22["server_posture_pillars"] + v22["network_posture_domains"]


def test_openapi_and_apispec_register_v22_fields():
    src = (ROOT / "app" / "p4" / "apispec.py").read_text()
    assert '"v22_milestone": True' in src
    assert '"v22_kev_pqc_finops_cscrm_rollups": True' in src
    assert '"total_v22_records": True' in src
    assert '"v21_milestone": True' in src and '"v21_zta_ssdf_sec_rollups": True' in src
    assert src.count("SINGLE_OBJECTS = ") == 1
    spec = (ROOT / "docs" / "api" / "openapi-v1.json").read_text()
    assert "v22 milestone" in spec and "23.0.0-beta.1" in spec and "v22_kev_pqc_finops_cscrm_rollups" in spec
    assert "total_v22_records" in spec
    assert "v21 milestone" in spec
    readme = (ROOT / "docs" / "api" / "README.md").read_text()
    assert "v22_milestone" in readme and "v22_kev_pqc_finops_cscrm_rollups" in readme and "total_v22_records" in readme


def test_buyer_docs_reflect_v22_and_are_scrubbed():
    scrub = _scrub()
    wants = {
        "docs/GOVCON-CAPTURE-TO-DELIVERY.md": ("v22_kev_pqc_finops_cscrm_rollups", "BOD 22-01", "FIPS 203"),
        "docs/EXECUTIVE-OVERVIEW.md": ("1,000 Server Posture Pillars + 100 Network = 1,100 Combined", "1,167+ single-object APIs",
                                       "mmit-v23.0.0-beta.1", "public MMIT demo host"),
        "docs/COMPETITIVE-BATTLECARD.md": ("1,100+ combined server+network posture pillars", "zero SaaS telemetry lock-in", "air-gapped"),
        "docs/TESTING-MATRIX.md": ("pubfile:1", "3/3 archive parity", "v2170", "v2180", "v2210", "public MMIT demo host"),
    }
    for rel in BUYER_DOCS:
        p = ROOT / rel
        assert p.exists(), rel
        text = p.read_text()
        assert "23.0.0-beta.1" in text, rel
        assert "v22" in text, rel
        assert "Certification Pack v22" in text, rel
        assert "22.5.0-beta.1" in text, rel
        for word in ("KEV", "CNSA", "FinOps", "DFARS"):
            assert word in text, (rel, word)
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
                "tests/test_v2210_cert_pack_v22_landmark_230_gtm_refresh.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    assert "c" + "ov" not in src.lower()
    assert "FROM " + "{" not in src
    tsrc = pathlib.Path(__file__).read_text()
    assert "c" + "ov" not in tsrc.lower().replace('"c" + "ov"', "")
