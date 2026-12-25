"""Tests for v17.20 Enterprise PKI / KMS Key-Lifecycle, FIPS 140-3 HSM Backing, Automated Rotation & PQC Crypto-Agility Governance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1720_pki_kms_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/pki-kms-hsm-pqc-agility-audit"
TABLE = "k_pki_kms_hsm_keystores"
BANNED = "c" + "ov"
MARKER = "# ---------------- v17.20 enterprise PKI / KMS"
COLUMNS = (
    "id", "org_id", "keystore_code", "keystore_name", "keystore_class", "hsm_fips_backed",
    "weak_crypto_keys_count", "auto_rotation_enforced", "overdue_rotation_keys_count",
    "quorum_key_ceremony", "pqc_roadmap_filed", "last_kms_audit_date", "crypto_officer", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_keystores", "pass_count", "warn_count", "fail_count", "weak_crypto_keystores_count",
    "total_weak_crypto_keys", "hsm_gap_count", "overdue_rotation_keystores_count", "total_overdue_rotation_keys",
    "auto_rotation_gap_count", "quorum_gap_count", "kms_audit_overdue_count", "pqc_roadmap_gap_count", "avg_kms_score",
)
CROSSWALK = [
    "NIST-SP-800-57-KeyMgmt", "FIPS-140-3-HSM", "OMB-M-23-02-PQC", "NSA-CNSA-2-0", "PCI-DSS-v4-Req-3-6-3-7",
]
SEED_CODES = ["KMS-01", "KMS-02", "KMS-03", "KMS-04", "KMS-05", "KMS-06"]


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ago(n):
    return (dt.date.today() - dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_pki_kms_hsm_keystores_table()
    c.execute("DELETE FROM k_pki_kms_hsm_keystores")


def _keystore(c, code, name="Generic Enterprise Keystore", **kw):
    row = dict(
        org_id=1, keystore_code=code, keystore_name=name, keystore_class="cloud_kms",
        hsm_fips_backed=1, weak_crypto_keys_count=0, auto_rotation_enforced=1, overdue_rotation_keys_count=0,
        quorum_key_ceremony=1, pqc_roadmap_filed=1, last_kms_audit_date=_ago(30),
        crypto_officer="Example Crypto Officer", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_pki_kms_hsm_keystores(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["keystores"] if p["keystore_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _penalties(d, code):
    return {f["code"]: f["penalty"] for f in _one(d, code)["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1720", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1720_pki_kms_hsm_pqc_demo(s, 1, {})
    mod.seed_1720_pki_kms_hsm_pqc_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_pki_kms_hsm_keystores ORDER BY keystore_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_pki_kms_hsm_keystores(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_table_created_in_migrate_idempotently_and_static_sql():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(PKI_KMS_HSM_KEYSTORES_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.PKI_KMS_HSM_KEYSTORES_SCHEMA)
    scratch.executescript(kcontracts.PKI_KMS_HSM_KEYSTORES_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_pki_kms_hsm_keystores)").fetchall()]
    scratch.execute("INSERT INTO k_pki_kms_hsm_keystores(org_id, keystore_code, keystore_name) VALUES(1, 'U-1', 'Unique One')")
    scratch.execute("INSERT INTO k_pki_kms_hsm_keystores(org_id, keystore_code, keystore_name) VALUES(2, 'U-1', 'Other Org')")
    try:
        scratch.execute("INSERT INTO k_pki_kms_hsm_keystores(org_id, keystore_code, keystore_name) VALUES(1, 'U-1', 'Unique Two')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert "{TABLE" not in block and "{table" not in block


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_pki_kms_hsm_keystores_table()
        c.execute("DROP TABLE IF EXISTS k_pki_kms_hsm_keystores")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_keystores"] == 0 and s["avg_kms_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "avg_kms_score")
    assert d["keystores"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_pki_kms_hsm_keystores)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Keystores audited: 0" in r.text
    d = _get(TestClient(fastapi_app), status="bogus", keystore_class="bogus", hsm_fips_backed="maybe")
    assert d["filters"] == {"keystore_class": None, "status": None, "hsm_fips_backed": None,
                            "pqc_roadmap_filed": None, "has_weak_crypto": None, "q": None}
    assert d["summary"]["total_keystores"] == 0


def test_seeded_demo_six_keystores(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        assert [r["keystore_code"] for r in rows] == SEED_CODES
        assert len(rows) == 6
        assert all(not str(r["keystore_code"]).startswith("RS-") for r in rows)
        main_src = inspect.getsource(mod.main)
        assert "seed_1720_pki_kms_hsm_pqc_demo(s, org, A)" in main_src
        assert main_src.index("seed_1690_ssdf_slsa_sbom_demo(s, org, A)") < main_src.index("seed_1720_pki_kms_hsm_pqc_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["keystore_code"]: x for x in d["keystores"]}
    s = d["summary"]
    assert s["total_keystores"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["KMS-01"]["status"] == "fail" and m["KMS-02"]["status"] == "fail"
    assert m["KMS-03"]["status"] == "warn" and m["KMS-04"]["status"] == "warn"
    assert m["KMS-05"]["status"] == "pass" and m["KMS-06"]["status"] == "pass"

    e1 = m["KMS-01"]
    assert e1["keystore_name"] == "Legacy On-Prem Software CA" and e1["keystore_class"] == "onprem_pki"
    assert e1["hsm_fips_backed"] == 0 and e1["weak_crypto_keys_count"] == 4 and e1["overdue_rotation_keys_count"] == 3
    assert e1["auto_rotation_enforced"] == 0 and e1["quorum_key_ceremony"] == 0 and e1["pqc_roadmap_filed"] == 0
    assert e1["days_since_kms_audit"] == 460
    assert e1["score"] == 0
    assert _codes(d, "KMS-01") == {
        "pki_kms_weak_crypto_keys_active": "critical",
        "pki_kms_root_master_keys_not_hsm_backed": "critical",
        "pki_kms_rotation_overdue_cryptoperiod": "critical",
        "pki_kms_auto_rotation_disabled": "high",
        "pki_kms_quorum_key_ceremony_not_enforced": "high",
        "pki_kms_annual_audit_overdue_365d": "high",
        "pki_kms_pqc_roadmap_not_filed": "medium",
    }
    assert _penalties(d, "KMS-01") == {
        "pki_kms_weak_crypto_keys_active": 35,
        "pki_kms_root_master_keys_not_hsm_backed": 30,
        "pki_kms_rotation_overdue_cryptoperiod": 25,
        "pki_kms_auto_rotation_disabled": 20,
        "pki_kms_quorum_key_ceremony_not_enforced": 15,
        "pki_kms_annual_audit_overdue_365d": 15,
        "pki_kms_pqc_roadmap_not_filed": 10,
    }

    e2 = m["KMS-02"]
    assert e2["keystore_name"] == "Acquired Payment Tokenization Vault" and e2["keystore_class"] == "pci_hsm_vault"
    assert e2["weak_crypto_keys_count"] == 1 and e2["hsm_fips_backed"] == 1 and e2["days_since_kms_audit"] == 120
    assert e2["score"] == 65 and e2["critical_findings"] == 1
    assert _codes(d, "KMS-02") == {"pki_kms_weak_crypto_keys_active": "critical"}

    e3 = m["KMS-03"]
    assert e3["keystore_name"] == "Commercial Cloud KMS Multi-Region" and e3["keystore_class"] == "cloud_kms"
    assert e3["auto_rotation_enforced"] == 0 and e3["pqc_roadmap_filed"] == 0 and e3["days_since_kms_audit"] == 180
    assert e3["score"] == 70
    assert _codes(d, "KMS-03") == {
        "pki_kms_auto_rotation_disabled": "high",
        "pki_kms_pqc_roadmap_not_filed": "medium",
    }

    e4 = m["KMS-04"]
    assert e4["keystore_name"] == "Enterprise Code-Signing HSM" and e4["keystore_class"] == "code_signing_hsm"
    assert e4["quorum_key_ceremony"] == 0 and e4["days_since_kms_audit"] == 400
    assert e4["score"] == 70
    assert _codes(d, "KMS-04") == {
        "pki_kms_quorum_key_ceremony_not_enforced": "high",
        "pki_kms_annual_audit_overdue_365d": "high",
    }

    for code, days in (("KMS-05", 45), ("KMS-06", 60)):
        assert m[code]["score"] == 100 and m[code]["findings"] == []
        assert m[code]["days_since_kms_audit"] == days and m[code]["hsm_fips_backed"] == 1
    assert m["KMS-05"]["keystore_name"] == "Federal PQC-Ready Root & Issuing CA" and m["KMS-05"]["keystore_class"] == "federal_pqc_pki"
    assert m["KMS-06"]["keystore_name"] == "Core Production FIPS 140-3 CloudHSM" and m["KMS-06"]["keystore_class"] == "cloud_kms"

    assert s["weak_crypto_keystores_count"] == 2 and s["total_weak_crypto_keys"] == 5
    assert s["hsm_gap_count"] == 1
    assert s["overdue_rotation_keystores_count"] == 1 and s["total_overdue_rotation_keys"] == 3
    assert s["auto_rotation_gap_count"] == 2
    assert s["quorum_gap_count"] == 2
    assert s["kms_audit_overdue_count"] == 2
    assert s["pqc_roadmap_gap_count"] == 2
    assert s["avg_kms_score"] == round((0 + 65 + 70 + 70 + 100 + 100) / 6, 1)


def test_filters(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    td.cleanup()
    client = TestClient(fastapi_app)

    def codes(**params):
        return sorted(x["keystore_code"] for x in _get(client, **params)["keystores"])

    assert codes(keystore_class="onprem_pki") == ["KMS-01"]
    assert codes(keystore_class="pci_hsm_vault") == ["KMS-02"]
    assert codes(keystore_class="cloud_kms") == ["KMS-03", "KMS-06"]
    assert codes(keystore_class="code-signing-hsm") == ["KMS-04"]
    assert codes(keystore_class="federal_pqc_pki") == ["KMS-05"]
    assert codes(keystore_class="lunar") == SEED_CODES
    assert codes(status="fail") == ["KMS-01", "KMS-02"]
    assert codes(status="warn") == ["KMS-03", "KMS-04"]
    assert codes(status="pass") == ["KMS-05", "KMS-06"]
    assert codes(hsm_fips_backed="false") == ["KMS-01"]
    assert codes(hsm_fips_backed="true") == ["KMS-02", "KMS-03", "KMS-04", "KMS-05", "KMS-06"]
    assert codes(pqc_roadmap_filed="false") == ["KMS-01", "KMS-03"]
    assert codes(pqc_roadmap_filed="true") == ["KMS-02", "KMS-04", "KMS-05", "KMS-06"]
    assert codes(has_weak_crypto="true") == ["KMS-01", "KMS-02"]
    assert codes(has_weak_crypto="false") == ["KMS-03", "KMS-04", "KMS-05", "KMS-06"]
    assert codes(q="tokenization") == ["KMS-02"]
    assert codes(q="FEDERAL") == ["KMS-05"]
    assert codes(q="software release signing officer") == ["KMS-04"]
    assert codes(q="kms-0") == SEED_CODES
    d = _get(client, status="fail", has_weak_crypto="true")
    assert d["filters"]["status"] == "fail" and d["filters"]["has_weak_crypto"] is True
    assert d["summary"]["total_keystores"] == 2


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    td.cleanup()
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "attachment" in r.headers.get("content-disposition", "")
    body = r.text
    assert body.startswith("# Enterprise PKI / KMS Key-Lifecycle, FIPS 140-3 HSM Backing, Automated Rotation & PQC Crypto-Agility Governance Audit")
    for code in SEED_CODES:
        assert "| " + code + " |" in body
    assert "pki_kms_weak_crypto_keys_active" in body
    assert "pki_kms_root_master_keys_not_hsm_backed" in body
    assert "pki_kms_rotation_overdue_cryptoperiod" in body
    assert "Keystores audited: 6 (pass 2, warn 2, fail 2)" in body
    for cid in CROSSWALK:
        assert "- " + cid in body
    r = TestClient(fastapi_app).get(URL, params={"format": "markdown", "status": "pass"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert "| KMS-05 |" in body and "| KMS-06 |" in body
    for code in ("KMS-01", "KMS-02", "KMS-03", "KMS-04"):
        assert "| " + code + " |" not in body
    assert "Keystores audited: 2 (pass 2, warn 0, fail 0)" in body
    assert "No findings." in body


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def test_scoring_rules_and_boundaries(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _keystore(c, "R-WEAK", weak_crypto_keys_count=2)
        _keystore(c, "R-HSM", hsm_fips_backed=0)
        _keystore(c, "R-ROT", overdue_rotation_keys_count=1)
        _keystore(c, "R-AUTO", auto_rotation_enforced=0)
        _keystore(c, "R-QUORUM", quorum_key_ceremony=0)
        _keystore(c, "R-AUD365", last_kms_audit_date=_ago(365))
        _keystore(c, "R-AUD366", last_kms_audit_date=_ago(366))
        _keystore(c, "R-AUD-MISS", last_kms_audit_date=None)
        _keystore(c, "R-AUD-BAD", last_kms_audit_date="not-a-date")
        _keystore(c, "R-PQC", pqc_roadmap_filed=0)
        _keystore(c, "R-OK")
    d = _get(TestClient(fastapi_app))
    assert _one(d, "R-WEAK")["score"] == 65 and _one(d, "R-WEAK")["status"] == "fail"
    assert _one(d, "R-WEAK")["has_weak_crypto"] is True
    assert _codes(d, "R-WEAK") == {"pki_kms_weak_crypto_keys_active": "critical"}
    assert _one(d, "R-HSM")["score"] == 70 and _one(d, "R-HSM")["status"] == "fail"
    assert _codes(d, "R-HSM") == {"pki_kms_root_master_keys_not_hsm_backed": "critical"}
    assert _one(d, "R-ROT")["score"] == 75 and _one(d, "R-ROT")["status"] == "fail"
    assert _codes(d, "R-ROT") == {"pki_kms_rotation_overdue_cryptoperiod": "critical"}
    assert _one(d, "R-AUTO")["score"] == 80 and _one(d, "R-AUTO")["status"] == "warn"
    assert _codes(d, "R-AUTO") == {"pki_kms_auto_rotation_disabled": "high"}
    assert _one(d, "R-QUORUM")["score"] == 85 and _one(d, "R-QUORUM")["status"] == "warn"
    assert _codes(d, "R-QUORUM") == {"pki_kms_quorum_key_ceremony_not_enforced": "high"}
    assert _one(d, "R-AUD365")["score"] == 100 and _one(d, "R-AUD365")["status"] == "pass"
    assert _one(d, "R-AUD365")["days_since_kms_audit"] == 365
    assert _one(d, "R-AUD366")["score"] == 85 and _one(d, "R-AUD366")["status"] == "warn"
    assert _codes(d, "R-AUD366") == {"pki_kms_annual_audit_overdue_365d": "high"}
    assert _one(d, "R-AUD-MISS")["days_since_kms_audit"] is None
    assert _codes(d, "R-AUD-MISS") == {"pki_kms_annual_audit_overdue_365d": "high"}
    assert "audit date missing" in _one(d, "R-AUD-MISS")["findings"][0]["detail"]
    assert _codes(d, "R-AUD-BAD") == {"pki_kms_annual_audit_overdue_365d": "high"}
    assert _one(d, "R-PQC")["score"] == 90 and _one(d, "R-PQC")["status"] == "warn"
    assert _codes(d, "R-PQC") == {"pki_kms_pqc_roadmap_not_filed": "medium"}
    assert _one(d, "R-OK")["score"] == 100 and _one(d, "R-OK")["status"] == "pass" and _one(d, "R-OK")["findings"] == []


def test_score_floor_and_warn_band_below_threshold(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _keystore(c, "F-ALL", weak_crypto_keys_count=3, hsm_fips_backed=0, overdue_rotation_keys_count=2,
                  auto_rotation_enforced=0, quorum_key_ceremony=0, last_kms_audit_date=None, pqc_roadmap_filed=0)
        # -20 -15 -15 -10 = 40... use a combination landing under 60 without critical findings
        _keystore(c, "F-BAND", auto_rotation_enforced=0, quorum_key_ceremony=0, last_kms_audit_date=None, pqc_roadmap_filed=0)
        _keystore(c, "W-BAND", auto_rotation_enforced=0, quorum_key_ceremony=0)
    d = _get(TestClient(fastapi_app))
    x = _one(d, "F-ALL")
    assert x["score"] == 0 and x["status"] == "fail"
    assert x["critical_findings"] == 3 and x["high_findings"] == 3 and x["medium_findings"] == 1
    # -20 -15 -15 -10 = 40, no critical finding, still fail because score < 60
    y = _one(d, "F-BAND")
    assert y["score"] == 40 and y["critical_findings"] == 0 and y["status"] == "fail"
    # -20 -15 = 65, warn
    z = _one(d, "W-BAND")
    assert z["score"] == 65 and z["status"] == "warn"


def test_crosswalk_ids_and_registered_in_apispec_and_sources_scrubbed(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["crosswalk_ids"] == CROSSWALK
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1720_pki_kms_hsm_pqc_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines()
                         if "contracts/pki-kms-hsm-pqc-agility-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1720_pki_kms_hsm_pqc_agility_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "pki-kms-hsm-pqc-agility-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "pki-kms-hsm-pqc-agility-audit" in (ROOT / "docs/api/README.md").read_text()
