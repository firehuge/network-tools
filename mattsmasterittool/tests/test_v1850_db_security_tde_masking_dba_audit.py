"""Tests for v18.50 Enterprise Database Security, TDE Encryption-at-Rest, Dynamic Data Masking, Privileged DBA Audit-Logging & Non-Prod PII Anonymization Governance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1850_db_sec_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/db-security-tde-masking-dba-audit"
TABLE = "k_db_security_tde_clusters"
BANNED = "c" + "ov"
MARKER = "# ---------------- v18.50 enterprise database security"
COLUMNS = (
    "id", "org_id", "db_code", "db_name", "db_owner", "db_engine", "data_class",
    "tde_kms_enabled", "tls_in_transit_enforced", "dynamic_masking_pct", "dba_audit_to_siem",
    "nonprod_anonymized", "shared_dba_accounts", "open_crit_db_patches",
    "last_dba_priv_review_date", "status", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_clusters", "pass_count", "warn_count", "fail_count", "tde_tls_gap_count",
    "masking_gap_count", "dba_audit_gap_count", "nonprod_pii_gap_count", "priv_review_overdue_count",
    "shared_dba_accounts_total", "open_crit_db_patches_total", "avg_dynamic_masking_pct",
    "compliance_score_pct", "crosswalk_ids",
)
CROSSWALK = [
    "NIST-SP-800-53-SC-28", "NIST-SP-800-53-AU-9", "NIST-SP-800-53-AC-6",
    "PCI-DSS-v4.0-Req-3.5", "PCI-DSS-v4.0-Req-10.2", "HIPAA-164.312-a-2-iv",
    "HIPAA-164.312-b", "SOX-ITGC-DB-Access", "DISA-Database-STIG",
]
SEED_CODES = ["DBS-01", "DBS-02", "DBS-03", "DBS-04", "DBS-05", "DBS-06"]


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
    kcontracts.ensure_db_security_tde_clusters_table()
    c.execute("DELETE FROM k_db_security_tde_clusters")


def _cluster(c, code, name="Generic Database Cluster", **kw):
    row = dict(
        org_id=1, db_code=code, db_name=name, db_owner="Example DBA", db_engine="PostgreSQL 16 FIPS",
        data_class="INTERNAL", tde_kms_enabled=1, tls_in_transit_enforced=1, dynamic_masking_pct=98.0,
        dba_audit_to_siem=1, nonprod_anonymized=1, shared_dba_accounts=0, open_crit_db_patches=0,
        last_dba_priv_review_date=_ago(30), status="active", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_db_security_tde_clusters(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(z for z in d["clusters"] if z["db_code"] == code)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1850", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1850_db_security_tde_demo(s, 1, {})
    mod.seed_1850_db_security_tde_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_db_security_tde_clusters ORDER BY db_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_db_security_tde_clusters(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_schema_created_in_migrate_idempotently_and_static_sql():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(DB_SECURITY_TDE_CLUSTERS_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.DB_SECURITY_TDE_CLUSTERS_SCHEMA)
    scratch.executescript(kcontracts.DB_SECURITY_TDE_CLUSTERS_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_db_security_tde_clusters)").fetchall()]
    scratch.execute("INSERT INTO k_db_security_tde_clusters(org_id, db_code, db_name) VALUES(1, 'U-1', 'Unique One')")
    scratch.execute("INSERT INTO k_db_security_tde_clusters(org_id, db_code, db_name) VALUES(2, 'U-1', 'Other Org')")
    try:
        scratch.execute("INSERT INTO k_db_security_tde_clusters(org_id, db_code, db_name) VALUES(1, 'U-1', 'Unique Two')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert "{TABLE" not in block and "{table" not in block


def test_seeded_demo_six_clusters_two_fail_two_warn_two_pass(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        assert [r["db_code"] for r in rows] == SEED_CODES
        assert len(rows) == 6
        assert all(not str(r["db_code"]).startswith("RS-") for r in rows)
        main_src = inspect.getsource(mod.main)
        assert "seed_1850_db_security_tde_demo(s, org, A)" in main_src
        assert main_src.index("seed_1820_ot_ics_iec62443_demo(s, org, A)") < main_src.index("seed_1850_db_security_tde_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["db_code"]: x for x in d["clusters"]}
    s = d["summary"]
    assert s["total_clusters"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["DBS-01"]["verdict"] == "fail" and m["DBS-02"]["verdict"] == "fail"
    assert m["DBS-03"]["verdict"] == "warn" and m["DBS-04"]["verdict"] == "warn"
    assert m["DBS-05"]["verdict"] == "pass" and m["DBS-06"]["verdict"] == "pass"
    assert m["DBS-01"]["tde_tls_gap"] and m["DBS-01"]["dba_audit_gap"] and m["DBS-01"]["nonprod_pii_gap"]
    assert m["DBS-01"]["shared_dba_accounts"] == 3 and m["DBS-01"]["open_crit_db_patches"] == 2
    assert m["DBS-02"]["dba_audit_gap"] and not m["DBS-02"]["tde_tls_gap"] and m["DBS-02"]["masking_gap"]
    assert m["DBS-03"]["masking_gap"] and not m["DBS-03"]["priv_review_overdue"]
    assert m["DBS-04"]["priv_review_overdue"] and m["DBS-04"]["days_since_dba_priv_review"] == 140
    assert not m["DBS-06"]["priv_review_overdue"] and m["DBS-06"]["days_since_dba_priv_review"] == 90
    assert m["DBS-05"]["findings"] == [] and m["DBS-06"]["findings"] == []


def test_summary_kpis_and_crosswalk_ids(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    d = _get(TestClient(fastapi_app))
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["tde_tls_gap_count"] == 1
    assert s["masking_gap_count"] == 3
    assert s["dba_audit_gap_count"] == 2
    assert s["nonprod_pii_gap_count"] == 1
    assert s["priv_review_overdue_count"] == 2
    assert s["shared_dba_accounts_total"] == 5
    assert s["open_crit_db_patches_total"] == 3
    assert s["avg_dynamic_masking_pct"] == round((55 + 91 + 88 + 98 + 99.5 + 96) / 6, 1)
    assert s["compliance_score_pct"] == 50.0
    assert s["crosswalk_ids"] == CROSSWALK
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_query_filters(monkeypatch):
    seen = _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    client = TestClient(fastapi_app)
    d = _get(client, data_class="CUI-ITAR")
    assert [x["db_code"] for x in d["clusters"]] == ["DBS-04", "DBS-05"]
    assert d["filters"]["data_class"] == "CUI-ITAR"
    d = _get(client, data_class="pci-chd")
    assert [x["db_code"] for x in d["clusters"]] == ["DBS-01"]
    d = _get(client, data_class="HIPAA-PHI")
    assert [x["db_code"] for x in d["clusters"]] == ["DBS-02"]
    d = _get(client, data_class="SOX-FIN")
    assert [x["db_code"] for x in d["clusters"]] == ["DBS-03"]
    d = _get(client, data_class="INTERNAL")
    assert [x["db_code"] for x in d["clusters"]] == ["DBS-06"]
    d = _get(client, status="remediation")
    assert [x["db_code"] for x in d["clusters"]] == ["DBS-01", "DBS-02"]
    d = _get(client, status="active")
    assert [x["db_code"] for x in d["clusters"]] == ["DBS-03", "DBS-04", "DBS-05", "DBS-06"]
    d = _get(client, status="archived")
    assert d["clusters"] == [] and d["summary"]["total_clusters"] == 0
    d = _get(client, tde_tls_gap="true")
    assert [x["db_code"] for x in d["clusters"]] == ["DBS-01"]
    d = _get(client, tde_tls_gap="false")
    assert len(d["clusters"]) == 5
    d = _get(client, masking_gap="true")
    assert [x["db_code"] for x in d["clusters"]] == ["DBS-01", "DBS-02", "DBS-03"]
    d = _get(client, masking_gap="false")
    assert len(d["clusters"]) == 3
    d = _get(client, dba_audit_gap="true")
    assert [x["db_code"] for x in d["clusters"]] == ["DBS-01", "DBS-02"]
    d = _get(client, dba_audit_gap="false")
    assert len(d["clusters"]) == 4
    d = _get(client, nonprod_pii_gap="true")
    assert [x["db_code"] for x in d["clusters"]] == ["DBS-01"]
    d = _get(client, nonprod_pii_gap="false")
    assert len(d["clusters"]) == 5
    d = _get(client, data_class="bogus", status="bogus", tde_tls_gap="maybe")
    assert d["filters"] == {"data_class": None, "status": None, "tde_tls_gap": None,
                            "masking_gap": None, "dba_audit_gap": None, "nonprod_pii_gap": None}
    assert d["summary"]["total_clusters"] == 6
    assert seen and seen[-1] == "compliance:read"


def test_verdict_rules_boundaries(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _cluster(c, "C-OK")
        _cluster(c, "C-TDE", tde_kms_enabled=0)
        _cluster(c, "C-TLS", tls_in_transit_enforced=0)
        _cluster(c, "C-DBA", dba_audit_to_siem=0)
        _cluster(c, "C-NONPROD", nonprod_anonymized=0)
        _cluster(c, "C-SHARED", shared_dba_accounts=1)
        _cluster(c, "C-PATCH", open_crit_db_patches=1)
        _cluster(c, "C-MASK79", dynamic_masking_pct=79.9)
        _cluster(c, "C-MASK80", dynamic_masking_pct=80.0)
        _cluster(c, "C-MASK95", dynamic_masking_pct=95.0)
        _cluster(c, "C-REV90", last_dba_priv_review_date=_ago(90))
        _cluster(c, "C-REV91", last_dba_priv_review_date=_ago(91))
        _cluster(c, "C-REV-NONE", last_dba_priv_review_date=None)
    d = _get(TestClient(fastapi_app))
    v = {x["db_code"]: x["verdict"] for x in d["clusters"]}
    for code in ("C-OK", "C-MASK95", "C-REV90"):
        assert v[code] == "pass", code
    for code in ("C-TDE", "C-TLS", "C-DBA", "C-NONPROD", "C-SHARED", "C-PATCH", "C-MASK79"):
        assert v[code] == "fail", code
    for code in ("C-MASK80", "C-REV91", "C-REV-NONE"):
        assert v[code] == "warn", code
    assert _one(d, "C-REV-NONE")["days_since_dba_priv_review"] is None
    assert _one(d, "C-TLS")["tde_tls_gap"] is True
    assert _one(d, "C-SHARED")["dba_audit_gap"] is True


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-db-security-tde-masking-dba-audit.md" in r.headers.get("content-disposition", "")
    txt = r.text
    assert txt.startswith("# Enterprise Database Security, TDE Encryption-at-Rest")
    assert "Database clusters audited: 6 (pass 2, warn 2, fail 2)" in txt
    for code in SEED_CODES:
        assert code in txt
    assert "## Findings" in txt and "db_tde_kms_encryption_at_rest_missing" in txt
    for cid in CROSSWALK:
        assert cid in txt


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_db_security_tde_clusters_table()
        c.execute("DROP TABLE IF EXISTS k_db_security_tde_clusters")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_clusters"] == 0 and s["compliance_score_pct"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("compliance_score_pct", "crosswalk_ids"))
    assert d["clusters"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_db_security_tde_clusters)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Database clusters audited: 0" in r.text


def test_openapi_spec_and_single_objects_registration(monkeypatch):
    _auth(monkeypatch)
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    assert "db-security-tde-masking-dba-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "db-security-tde-masking-dba-audit" in (ROOT / "docs/api/README.md").read_text()


def test_new_sources_scrubbed(monkeypatch):
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1850_db_security_tde_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines()
                         if "contracts/db-security-tde-masking-dba-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1850_db_security_tde_masking_dba_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
