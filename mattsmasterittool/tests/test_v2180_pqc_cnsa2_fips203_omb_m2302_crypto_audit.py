"""Tests for v21.80 Enterprise Post-Quantum Cryptography (PQC) / NSA CNSA 2.0 / NIST FIPS 203-204-205 & OMB M-23-02 Cryptographic-Inventory Migration Readiness Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2180_pqc_cnsa2_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/pqc-cnsa2-fips203-omb-m2302-crypto-audit"
TABLE = "k_pqc_cnsa2_crypto_systems"
BANNED = "c" + "ov"
MARKER = "# ---------------- v21.80 enterprise post-quantum cryptography"
COLUMNS = (
    "id", "org_id", "crypto_code", "system_name", "system_tier", "harvest_now_decrypt_later_risk",
    "cbom_inventory_complete", "current_key_exchange", "current_signature_alg", "symmetric_cipher",
    "pqc_migration_status", "hsm_fips140_3_pqc_ready", "crypto_agility_verified", "omb_m2302_annual_reported",
    "cnsa2_target_deadline", "last_cbom_scan_date", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_crypto_systems", "critical_findings", "high_findings", "medium_findings", "compliant_systems",
    "hndl_exposed_systems", "deprecated_crypto_systems", "missing_cbom_inventory", "hsm_not_pqc_ready",
    "overdue_cnsa2_deadlines", "pqc_readiness_score_pct", "overall_status",
)
FRAMEWORK_REFS = [
    "NSA CNSA 2.0 (2025-2033 Quantum-Resistant Suite)",
    "NIST FIPS 203 (ML-KEM)",
    "NIST FIPS 204 (ML-DSA)",
    "NIST FIPS 205 (SLH-DSA)",
    "OMB M-23-02 (Migrating to Post-Quantum Cryptography)",
]
SEED_CODES = ["PQC-01", "PQC-02", "PQC-03", "PQC-04", "PQC-05", "PQC-06"]
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = (
    "INSERT INTO k_pqc_cnsa2_crypto_systems(" + ", ".join(INSERT_COLS) + ") VALUES("
    + ",".join("?" for _ in INSERT_COLS) + ")"
)


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ago(n):
    return (dt.date.today() - dt.timedelta(days=n)).isoformat()


def _ahead(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_pqc_cnsa2_crypto_systems_table()
    c.execute("DELETE FROM k_pqc_cnsa2_crypto_systems")


def _sys(c, code, **kw):
    row = dict(
        org_id=1, crypto_code=code, system_name="generic crypto system", system_tier="enterprise_core",
        harvest_now_decrypt_later_risk=0, cbom_inventory_complete=1, current_key_exchange="ML-KEM-1024-hybrid",
        current_signature_alg="ML-DSA-87", symmetric_cipher="AES-256-GCM", pqc_migration_status="cnsa2_compliant",
        hsm_fips140_3_pqc_ready=1, crypto_agility_verified=1, omb_m2302_annual_reported=1,
        cnsa2_target_deadline=_ahead(365), last_cbom_scan_date=_ago(10), notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["crypto_systems"] if p["crypto_code"] == code)


def _rules(p):
    return {f["rule_id"] for f in p["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2180_pqc", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows(runs=2):
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    for _ in range(runs):
        mod.seed_2180_pqc_cnsa2_crypto_systems_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_pqc_cnsa2_crypto_systems ORDER BY crypto_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            c.execute(INSERT_SQL, tuple(r[k] for k in INSERT_COLS))
    return mod, rows, td


def test_empty_org_baseline(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code in (401, 403)
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_pqc_cnsa2_crypto_systems_table()
        c.execute("DROP TABLE IF EXISTS k_pqc_cnsa2_crypto_systems")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_crypto_systems"] == 0 and s["overall_status"] == "pass"
    assert s["pqc_readiness_score_pct"] == 0.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("overall_status", "pqc_readiness_score_pct"))
    assert d["crypto_systems"] == [] and d["findings"] == []
    assert d["framework_refs"] == FRAMEWORK_REFS
    with conn() as c:
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_pqc_cnsa2_crypto_systems)").fetchall())
    assert cols == COLUMNS
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\ndef ")]
    assert "ensure_pqc_cnsa2_crypto_systems_table()" in mig
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block
    assert "WHERE org_id = ?" in block
    assert "date.today()" in block and "utcnow" not in block


def test_compliant_cnsa2_ml_kem_ml_dsa_system(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sys(c, "OK-CNSA2", system_tier="nss_high_value")
        _sys(c, "OK-HYBRID", current_key_exchange="X25519-ML-KEM-768", current_signature_alg="ECDSA-P384",
             pqc_migration_status="hybrid_deployed", harvest_now_decrypt_later_risk=1)
        _sys(c, "OK-SLH", current_signature_alg="SLH-DSA-SHA2-256f", symmetric_cipher="AES-256")
    d = _get(TestClient(fastapi_app))
    s = d["summary"]
    assert s["total_crypto_systems"] == 3 and s["compliant_systems"] == 3
    assert s["critical_findings"] == 0 and s["high_findings"] == 0 and s["medium_findings"] == 0
    assert s["overall_status"] == "pass" and d["findings"] == []
    assert s["pqc_readiness_score_pct"] == 100.0
    for code in ("OK-CNSA2", "OK-HYBRID", "OK-SLH"):
        p = _one(d, code)
        assert p["status"] == "pass" and p["severity"] == "none" and p["findings"] == []
        assert p["is_pqc_kex"] is True and p["has_deprecated_alg"] is False
    assert _one(d, "OK-CNSA2")["is_pqc_sig"] is True
    assert _one(d, "OK-SLH")["is_pqc_sig"] is True
    assert _one(d, "OK-HYBRID")["is_pqc_sig"] is False


def test_deprecated_crypto_critical_finding(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sys(c, "SHA1", system_tier="edge_firmware", current_signature_alg="sha1-rsa",
             pqc_migration_status="not_started", current_key_exchange="RSA-2048")
        _sys(c, "TDES", system_tier="edge_firmware", symmetric_cipher="3des", pqc_migration_status="roadmap_funded")
        _sys(c, "RSA1024", current_key_exchange="rsa-1024", pqc_migration_status="roadmap_funded")
        _sys(c, "DH1024", current_key_exchange="DH-1024", pqc_migration_status="roadmap_funded")
    d = _get(TestClient(fastapi_app))
    for code in ("SHA1", "TDES", "RSA1024", "DH1024"):
        p = _one(d, code)
        assert p["status"] == "fail" and p["severity"] == "critical", code
        assert "PQC-CRIT-DEPRECATED" in _rules(p)
        assert p["has_deprecated_alg"] is True
    s = d["summary"]
    assert s["deprecated_crypto_systems"] == 4 and s["critical_findings"] == 4
    assert s["overall_status"] == "fail"


def test_hndl_not_started_critical_finding(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sys(c, "HNDL", system_tier="federal_cui", harvest_now_decrypt_later_risk=1,
             pqc_migration_status="not_started", current_key_exchange="ECDHE-P384",
             current_signature_alg="ECDSA-P384")
        _sys(c, "HNDL-PQC", harvest_now_decrypt_later_risk=1, pqc_migration_status="not_started",
             current_key_exchange="ML-KEM-768")
    d = _get(TestClient(fastapi_app))
    p = _one(d, "HNDL")
    assert p["status"] == "fail" and p["severity"] == "critical"
    assert "PQC-CRIT-HNDL-NOT-STARTED" in _rules(p)
    assert p["is_pqc_kex"] is False
    ok = _one(d, "HNDL-PQC")
    assert "PQC-CRIT-HNDL-NOT-STARTED" not in _rules(ok)
    s = d["summary"]
    assert s["hndl_exposed_systems"] == 1 and s["critical_findings"] >= 1
    assert s["overall_status"] == "fail"


def test_overdue_cnsa2_deadline_critical_finding(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sys(c, "LATE", pqc_migration_status="roadmap_funded", cnsa2_target_deadline=_ago(5),
             current_key_exchange="ECDHE-P384")
        _sys(c, "LATE-DONE", pqc_migration_status="cnsa2_compliant", cnsa2_target_deadline=_ago(5))
        _sys(c, "DUE-TODAY", pqc_migration_status="not_started", cnsa2_target_deadline=dt.date.today().isoformat(),
             current_key_exchange="ML-KEM-1024-hybrid")
    d = _get(TestClient(fastapi_app))
    p = _one(d, "LATE")
    assert p["status"] == "fail" and p["severity"] == "critical"
    assert "PQC-CRIT-DEADLINE-OVERDUE" in _rules(p)
    assert p["overdue_cnsa2_deadline"] is True
    assert "PQC-CRIT-DEADLINE-OVERDUE" not in _rules(_one(d, "LATE-DONE"))
    assert "PQC-CRIT-DEADLINE-OVERDUE" not in _rules(_one(d, "DUE-TODAY"))
    s = d["summary"]
    assert s["overdue_cnsa2_deadlines"] == 1 and s["overall_status"] == "fail"


def test_missing_cbom_weak_cipher_hsm_omb_high_findings(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sys(c, "NOCBOM", cbom_inventory_complete=0)
        _sys(c, "AES128", system_tier="federal_cui", symmetric_cipher="AES-128-GCM")
        _sys(c, "NOHSM", system_tier="nss_high_value", hsm_fips140_3_pqc_ready=0)
        _sys(c, "NOOMB", system_tier="federal_cui", omb_m2302_annual_reported=0)
        _sys(c, "EDGE-AES128", system_tier="edge_firmware", symmetric_cipher="AES-128-GCM",
             hsm_fips140_3_pqc_ready=0, omb_m2302_annual_reported=0)
    d = _get(TestClient(fastapi_app))
    expect = {
        "NOCBOM": "PQC-HIGH-CBOM-MISSING",
        "AES128": "PQC-HIGH-SYMMETRIC-NOT-AES256",
        "NOHSM": "PQC-HIGH-HSM-NOT-PQC",
        "NOOMB": "PQC-HIGH-OMB-NOT-REPORTED",
    }
    for code, rule in expect.items():
        p = _one(d, code)
        assert p["severity"] == "high" and p["status"] == "warn", code
        assert rule in _rules(p)
    edge = _one(d, "EDGE-AES128")
    assert edge["status"] == "pass" and edge["findings"] == []
    s = d["summary"]
    assert s["high_findings"] == 4 and s["critical_findings"] == 0
    assert s["missing_cbom_inventory"] == 1 and s["hsm_not_pqc_ready"] == 2
    assert s["overall_status"] == "warn"


def test_stale_cbom_and_crypto_agility_medium_warnings(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sys(c, "NOAGILITY", crypto_agility_verified=0)
        _sys(c, "STALE", last_cbom_scan_date=_ago(181))
        _sys(c, "NOSCAN", last_cbom_scan_date="")
        _sys(c, "FRESH180", last_cbom_scan_date=_ago(180))
        _sys(c, "ROADMAP", pqc_migration_status="roadmap_funded", harvest_now_decrypt_later_risk=1,
             current_key_exchange="ECDHE-P384")
    d = _get(TestClient(fastapi_app))
    for code, rule in (("NOAGILITY", "PQC-MED-AGILITY"), ("STALE", "PQC-MED-STALE-CBOM"),
                       ("NOSCAN", "PQC-MED-STALE-CBOM"), ("ROADMAP", "PQC-MED-ROADMAP-HNDL")):
        p = _one(d, code)
        assert p["severity"] == "medium" and p["status"] == "warn", code
        assert rule in _rules(p)
    fresh = _one(d, "FRESH180")
    assert fresh["status"] == "pass" and fresh["findings"] == []
    s = d["summary"]
    assert s["medium_findings"] == 4 and s["critical_findings"] == 0 and s["high_findings"] == 0
    assert s["overall_status"] == "warn"


def test_strict_org_id_multi_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _sys(c, "ORG1")
        _sys(c, "ORG2-A", org_id=2, current_signature_alg="SHA1-RSA", system_tier="edge_firmware")
        _sys(c, "ORG2-B", org_id=2, cbom_inventory_complete=0)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [p["crypto_code"] for p in d1["crypto_systems"]] == ["ORG1"]
    assert d1["summary"]["overall_status"] == "pass" and d1["org_id"] == 1
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert [p["crypto_code"] for p in d2["crypto_systems"]] == ["ORG2-A", "ORG2-B"]
    assert all(p["org_id"] == 2 for p in d2["crypto_systems"])
    assert all(f["crypto_code"].startswith("ORG2") for f in d2["findings"])
    assert d2["summary"]["overall_status"] == "fail"
    _auth(monkeypatch, org=3)
    d3 = _get(TestClient(fastapi_app))
    assert d3["crypto_systems"] == [] and d3["summary"]["total_crypto_systems"] == 0
    assert kcontracts.build_pqc_cnsa2_fips203_omb_m2302_crypto_audit(org_id=None)["crypto_systems"] == []
    assert kcontracts.build_pqc_cnsa2_fips203_omb_m2302_crypto_audit(org_id="2")["summary"]["total_crypto_systems"] == 2


def test_demo_seeder_idempotent_and_findings_mix(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows(runs=2)
    try:
        assert [r["crypto_code"] for r in rows] == SEED_CODES
        main_src = (ROOT / "scripts/seed_full_demo.py").read_text()
        assert "seed_2180_pqc_cnsa2_crypto_systems_demo(s, org, A)" in main_src
    finally:
        td.cleanup()
    d = _get(TestClient(fastapi_app))
    assert _one(d, "PQC-01")["status"] == "pass"
    assert _one(d, "PQC-01")["is_pqc_kex"] is True and _one(d, "PQC-01")["is_pqc_sig"] is True
    assert _one(d, "PQC-02")["status"] == "pass" and _one(d, "PQC-02")["is_pqc_kex"] is True
    p3 = _one(d, "PQC-03")
    assert p3["status"] == "fail" and _rules(p3) == {"PQC-CRIT-HNDL-NOT-STARTED"}
    p4 = _one(d, "PQC-04")
    assert p4["status"] == "fail" and "PQC-CRIT-DEPRECATED" in _rules(p4)
    assert set(p4["deprecated_algorithms"]) == {"SHA1-RSA", "3DES"}
    p5 = _one(d, "PQC-05")
    assert p5["severity"] == "high" and p5["status"] == "warn"
    assert _rules(p5) == {"PQC-HIGH-SYMMETRIC-NOT-AES256", "PQC-HIGH-HSM-NOT-PQC", "PQC-HIGH-OMB-NOT-REPORTED"}
    p6 = _one(d, "PQC-06")
    assert p6["severity"] == "medium" and p6["status"] == "warn"
    assert _rules(p6) == {"PQC-MED-AGILITY", "PQC-MED-STALE-CBOM", "PQC-MED-ROADMAP-HNDL"}
    s = d["summary"]
    assert s["total_crypto_systems"] == 6 and s["compliant_systems"] == 2
    assert s["critical_findings"] == 2 and s["high_findings"] == 3 and s["medium_findings"] == 3
    assert s["deprecated_crypto_systems"] == 1 and s["hndl_exposed_systems"] == 2
    assert s["overall_status"] == "fail"
    assert s["pqc_readiness_score_pct"] == round(2 / 6 * 100.0, 2)
    for f in d["findings"]:
        assert set(f) == {"crypto_code", "rule_id", "severity", "message", "standard_ref"}
        assert f["standard_ref"] in FRAMEWORK_REFS


def test_apispec_and_openapi_registration(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["framework_refs"] == FRAMEWORK_REFS
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    spec_src = (ROOT / "app/p4/apispec.py").read_text()
    assert spec_src.count("SINGLE_OBJECTS = ") == 1
    assert "pqc-cnsa2-fips203-omb-m2302-crypto-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "pqc-cnsa2-fips203-omb-m2302-crypto-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_2180_pqc_cnsa2_crypto_systems_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/pqc-cnsa2-fips203-omb-m2302-crypto-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
