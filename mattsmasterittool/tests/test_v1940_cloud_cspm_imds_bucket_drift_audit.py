"""Tests for v19.40 Multi-Cloud CSPM Posture, IMDSv2 Enforcement, Public Storage Bucket, Open Admin Security Group & IaC Drift Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1940_cloud_cspm_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/cloud-cspm-imds-bucket-drift-audit"
TABLE = "k_cloud_cspm_accounts"
BANNED = "c" + "ov"
MARKER = "# ---------------- v19.40 multi-cloud CSPM posture"
COLUMNS = (
    "id", "org_id", "account_code", "account_name", "cloud_provider", "environment_tier", "status",
    "total_cloud_resources", "cis_cloud_pass_pct", "imdsv2_enforced_pct", "public_storage_buckets",
    "open_admin_security_groups", "immutable_audit_log_enabled", "iac_drift_resources_count",
    "mandatory_tag_compliance_pct", "last_cspm_scan_date", "notes",
)
SUMMARY_KEYS = (
    "total_accounts", "total_cloud_resources", "pass_count", "warn_count", "fail_count",
    "exposure_gap_count", "cis_imds_gap_count", "logging_drift_gap_count", "scan_freshness_gap_count",
    "total_public_storage_buckets", "total_open_admin_security_groups", "total_iac_drift_resources",
    "weighted_cis_pass_pct", "weighted_imdsv2_pct", "weighted_tag_compliance_pct", "overall_readiness_status",
)
CROSSWALK = [
    "NIST-SP-800-53-AC-3", "NIST-SP-800-53-AU-2", "NIST-SP-800-53-AU-9",
    "NIST-SP-800-53-CM-2", "NIST-SP-800-53-CM-6", "NIST-SP-800-53-SC-7",
    "NIST-SP-800-171-CM.L2-3.4.1", "NIST-SP-800-171-CM.L2-3.4.2", "NIST-SP-800-171-SC.L2-3.13.1",
    "CMMC-L2-CM.L2-3.4.1", "CMMC-L2-CM.L2-3.4.2", "CMMC-L2-SC.L2-3.13.1",
    "CIS-AWS-v3", "CIS-Azure-v2", "CIS-GCP-v3",
    "FedRAMP-High", "CISA-SCuBA",
    "SOC2-CC6.1", "SOC2-CC6.6", "SOC2-CC7.1",
    "ISO-27001-A.5.23", "ISO-27001-A.8.9", "ISO-27001-A.8.15",
]
SEED_CODES = ["CSP-01", "CSP-02", "CSP-03", "CSP-04", "CSP-05", "CSP-06"]
RES = {"CSP-01": 420, "CSP-02": 180, "CSP-03": 260, "CSP-04": 90, "CSP-05": 310, "CSP-06": 140}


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
    kcontracts.ensure_cloud_cspm_accounts_table()
    c.execute("DELETE FROM k_cloud_cspm_accounts")


def _account(c, code, name="Generic Cloud Account", **kw):
    row = dict(
        org_id=1, account_code=code, account_name=name, cloud_provider="aws", environment_tier="production",
        status="active", total_cloud_resources=100, cis_cloud_pass_pct=96.0, imdsv2_enforced_pct=99.0,
        public_storage_buckets=0, open_admin_security_groups=0, immutable_audit_log_enabled=1,
        iac_drift_resources_count=0, mandatory_tag_compliance_pct=98.0, last_cspm_scan_date=_ago(3), notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_cloud_cspm_accounts(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(z for z in d["accounts"] if z["account_code"] == code)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1940", ROOT / "scripts" / "seed_full_demo.py")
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
        mod.seed_1940_cloud_cspm_accounts_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_cloud_cspm_accounts ORDER BY account_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_cloud_cspm_accounts(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_auth_scope_and_schema_in_migrate(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code == 401
    seen = _auth(monkeypatch)
    _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(CLOUD_CSPM_ACCOUNTS_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.CLOUD_CSPM_ACCOUNTS_SCHEMA)
    scratch.executescript(kcontracts.CLOUD_CSPM_ACCOUNTS_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_cloud_cspm_accounts)").fetchall()]
    scratch.execute("INSERT INTO k_cloud_cspm_accounts(org_id, account_code, account_name) VALUES(1, 'U-1', 'Unique One')")
    scratch.execute("INSERT INTO k_cloud_cspm_accounts(org_id, account_code, account_name) VALUES(2, 'U-1', 'Other Org')")
    try:
        scratch.execute("INSERT INTO k_cloud_cspm_accounts(org_id, account_code, account_name) VALUES(1, 'U-1', 'Unique Two')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert "{TABLE" not in block and "{table" not in block


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_cloud_cspm_accounts_table()
        c.execute("DROP TABLE IF EXISTS k_cloud_cspm_accounts")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_accounts"] == 0 and s["overall_readiness_status"] == "pass"
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "overall_readiness_status")
    assert d["accounts"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_cloud_cspm_accounts)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Accounts audited: 0" in r.text


def test_seeded_demo_summary_weighted_and_verdicts(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        assert [r["account_code"] for r in rows] == SEED_CODES
        assert {r["cloud_provider"] for r in rows} == {"aws", "aws_govcloud", "azure", "azure_gov", "gcp", "oci"}
        assert {r["environment_tier"] for r in rows} == {"production", "cui_govcloud", "shared_services", "staging_dev"}
        main_src = inspect.getsource(mod.main)
        assert "seed_1940_cloud_cspm_accounts_demo(s, org, A)" in main_src
        assert main_src.index("seed_1910_sec_awareness_board_demo(s, org, A)") < main_src.index("seed_1940_cloud_cspm_accounts_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["account_code"]: x for x in d["accounts"]}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_accounts"] == 6
    assert s["total_cloud_resources"] == sum(RES.values())
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["CSP-01"]["verdict"] == "fail" and m["CSP-02"]["verdict"] == "fail"
    assert m["CSP-03"]["verdict"] == "warn" and m["CSP-04"]["verdict"] == "warn"
    assert m["CSP-05"]["verdict"] == "pass" and m["CSP-06"]["verdict"] == "pass"
    assert s["overall_readiness_status"] == "fail"
    assert m["CSP-01"]["exposure_gap"] and m["CSP-01"]["cis_imds_gap"]
    assert m["CSP-01"]["logging_drift_gap"] and m["CSP-01"]["scan_freshness_gap"]
    assert m["CSP-01"]["scan_age_days"] == 40
    assert m["CSP-02"]["logging_drift_gap"] and not m["CSP-02"]["exposure_gap"]
    assert m["CSP-02"]["immutable_audit_log_enabled"] == 0
    assert m["CSP-03"]["cis_imds_gap"] and not m["CSP-03"]["logging_drift_gap"]
    assert m["CSP-04"]["logging_drift_gap"] and m["CSP-04"]["scan_freshness_gap"]
    assert m["CSP-04"]["scan_age_days"] == 20
    assert not m["CSP-06"]["scan_freshness_gap"] and m["CSP-06"]["scan_age_days"] == 14
    assert m["CSP-05"]["findings"] == [] and m["CSP-06"]["findings"] == []
    assert s["exposure_gap_count"] == 1
    assert s["cis_imds_gap_count"] == 2
    assert s["logging_drift_gap_count"] == 3
    assert s["scan_freshness_gap_count"] == 2
    assert s["total_public_storage_buckets"] == 3
    assert s["total_open_admin_security_groups"] == 2
    assert s["total_iac_drift_resources"] == 18
    total = sum(RES.values())
    by = {r["account_code"]: r for r in rows}
    for key, field in (("weighted_cis_pass_pct", "cis_cloud_pass_pct"),
                       ("weighted_imdsv2_pct", "imdsv2_enforced_pct"),
                       ("weighted_tag_compliance_pct", "mandatory_tag_compliance_pct")):
        exp = round(sum(by[c][field] * RES[c] for c in SEED_CODES) / total, 1)
        assert s[key] == exp, key
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_gap_provider_tier_and_status_filters(monkeypatch):
    seen = _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    client = TestClient(fastapi_app)
    for prov, codes in (("aws", ["CSP-01"]), ("aws_govcloud", ["CSP-05"]), ("azure", ["CSP-03"]),
                        ("azure_gov", ["CSP-02"]), ("gcp", ["CSP-04"]), ("oci", ["CSP-06"])):
        d = _get(client, cloud_provider=prov)
        assert [x["account_code"] for x in d["accounts"]] == codes, prov
        assert d["filters"]["cloud_provider"] == prov
    d = _get(client, cloud_provider="AZURE_GOV")
    assert [x["account_code"] for x in d["accounts"]] == ["CSP-02"]
    d = _get(client, environment_tier="production")
    assert [x["account_code"] for x in d["accounts"]] == ["CSP-01", "CSP-06"]
    d = _get(client, environment_tier="cui_govcloud")
    assert [x["account_code"] for x in d["accounts"]] == ["CSP-02", "CSP-05"]
    d = _get(client, environment_tier="shared_services")
    assert [x["account_code"] for x in d["accounts"]] == ["CSP-03"]
    d = _get(client, environment_tier="staging_dev")
    assert [x["account_code"] for x in d["accounts"]] == ["CSP-04"]
    d = _get(client, status="remediating")
    assert [x["account_code"] for x in d["accounts"]] == ["CSP-01", "CSP-02"]
    d = _get(client, status="decommissioning")
    assert [x["account_code"] for x in d["accounts"]] == ["CSP-04"]
    d = _get(client, status="active")
    assert [x["account_code"] for x in d["accounts"]] == ["CSP-03", "CSP-05", "CSP-06"]
    d = _get(client, exposure_gap="true")
    assert [x["account_code"] for x in d["accounts"]] == ["CSP-01"]
    d = _get(client, exposure_gap="0")
    assert len(d["accounts"]) == 5
    d = _get(client, cis_imds_gap="yes")
    assert [x["account_code"] for x in d["accounts"]] == ["CSP-01", "CSP-03"]
    d = _get(client, cis_imds_gap="false")
    assert len(d["accounts"]) == 4
    d = _get(client, logging_drift_gap="1")
    assert [x["account_code"] for x in d["accounts"]] == ["CSP-01", "CSP-02", "CSP-04"]
    d = _get(client, logging_drift_gap="no")
    assert len(d["accounts"]) == 3
    d = _get(client, scan_freshness_gap="true")
    assert [x["account_code"] for x in d["accounts"]] == ["CSP-01", "CSP-04"]
    d = _get(client, scan_freshness_gap="false")
    assert len(d["accounts"]) == 4
    d = _get(client, cloud_provider="bogus", environment_tier="bogus", status="bogus", exposure_gap="maybe")
    assert d["filters"] == {"cloud_provider": None, "environment_tier": None, "status": None, "exposure_gap": None,
                            "cis_imds_gap": None, "logging_drift_gap": None, "scan_freshness_gap": None}
    assert d["summary"]["total_accounts"] == 6
    assert seen and seen[-1] == "compliance:read"


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-cloud-cspm-imds-bucket-drift-audit.md" in r.headers.get("content-disposition", "")
    txt = r.text
    assert txt.startswith("# Multi-Cloud CSPM Posture")
    assert "Accounts audited: 6 (pass 2, warn 2, fail 2)" in txt
    assert "## Summary" in txt and "## Accounts" in txt and "| Account | Name |" in txt
    for code in SEED_CODES:
        assert code in txt
    assert "## Findings" in txt and "cloud_cspm_immutable_audit_log_disabled" in txt
    assert "## Crosswalk" in txt
    for cid in CROSSWALK:
        assert cid in txt


def test_public_bucket_and_open_admin_sg_fail_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _account(c, "E-OK")
        _account(c, "E-BUCKET", public_storage_buckets=1)
        _account(c, "E-SG", open_admin_security_groups=2)
        _account(c, "E-CIS85", cis_cloud_pass_pct=85.0)
        _account(c, "E-CIS79", cis_cloud_pass_pct=79.9)
        _account(c, "E-CIS80", cis_cloud_pass_pct=80.0)
        _account(c, "E-IMDS95", imdsv2_enforced_pct=95.0)
        _account(c, "E-IMDS89", imdsv2_enforced_pct=89.9)
        _account(c, "E-IMDS90", imdsv2_enforced_pct=90.0)
    d = _get(TestClient(fastapi_app))
    v = {x["account_code"]: x["verdict"] for x in d["accounts"]}
    assert v["E-OK"] == "pass" and _one(d, "E-OK")["exposure_gap"] is False
    assert v["E-BUCKET"] == "fail" and _one(d, "E-BUCKET")["exposure_gap"] is True
    assert v["E-SG"] == "fail" and _one(d, "E-SG")["exposure_gap"] is True
    assert "cloud_cspm_public_storage_buckets" in [f["code"] for f in _one(d, "E-BUCKET")["findings"]]
    assert "cloud_cspm_open_admin_security_groups" in [f["code"] for f in _one(d, "E-SG")["findings"]]
    assert v["E-CIS85"] == "warn" and _one(d, "E-CIS85")["cis_imds_gap"] is True
    assert v["E-CIS79"] == "fail" and v["E-CIS80"] == "warn"
    assert v["E-IMDS95"] == "warn" and _one(d, "E-IMDS95")["cis_imds_gap"] is True
    assert v["E-IMDS89"] == "fail" and v["E-IMDS90"] == "warn"


def test_immutable_log_iac_drift_and_scan_age_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _account(c, "L-NOLOG", immutable_audit_log_enabled=0)
        _account(c, "L-DRIFT1", iac_drift_resources_count=1)
        _account(c, "L-DRIFT10", iac_drift_resources_count=10)
        _account(c, "L-DRIFT11", iac_drift_resources_count=11)
        _account(c, "L-TAG90", mandatory_tag_compliance_pct=90.0)
        _account(c, "L-TAG79", mandatory_tag_compliance_pct=79.9)
        _account(c, "L-TAG80", mandatory_tag_compliance_pct=80.0)
        _account(c, "S-14", last_cspm_scan_date=_ago(14))
        _account(c, "S-15", last_cspm_scan_date=_ago(15))
        _account(c, "S-30", last_cspm_scan_date=_ago(30))
        _account(c, "S-31", last_cspm_scan_date=_ago(31))
        _account(c, "S-NONE", last_cspm_scan_date="")
        _account(c, "S-BAD", last_cspm_scan_date="not-a-date")
    d = _get(TestClient(fastapi_app))
    v = {x["account_code"]: x["verdict"] for x in d["accounts"]}
    assert v["L-NOLOG"] == "fail" and _one(d, "L-NOLOG")["logging_drift_gap"] is True
    assert v["L-DRIFT1"] == "warn" and v["L-DRIFT10"] == "warn"
    assert v["L-DRIFT11"] == "fail" and _one(d, "L-DRIFT11")["logging_drift_gap"] is True
    assert v["L-TAG90"] == "warn" and v["L-TAG79"] == "fail" and v["L-TAG80"] == "warn"
    assert v["S-14"] == "pass" and _one(d, "S-14")["scan_freshness_gap"] is False
    assert v["S-15"] == "warn" and _one(d, "S-15")["scan_age_days"] == 15
    assert v["S-30"] == "warn" and _one(d, "S-30")["scan_freshness_gap"] is True
    assert v["S-31"] == "fail" and _one(d, "S-31")["scan_age_days"] == 31
    assert v["S-NONE"] == "fail" and _one(d, "S-NONE")["scan_age_days"] is None
    assert v["S-BAD"] == "fail" and _one(d, "S-BAD")["scan_freshness_gap"] is True


def test_idempotent_seeder_rerun():
    mod = _load_seed()
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "demo.db")
        sqlite3.connect(db).close()
        s = mod.Seeder(db)
        mod.seed_1940_cloud_cspm_accounts_demo(s, 1, {})
        first = [tuple(r) for r in s.db.execute("SELECT * FROM k_cloud_cspm_accounts ORDER BY account_code").fetchall()]
        mod.seed_1940_cloud_cspm_accounts_demo(s, 1, {})
        mod.seed_1940_cloud_cspm_accounts_demo(s, 1, {})
        again = [tuple(r) for r in s.db.execute("SELECT * FROM k_cloud_cspm_accounts ORDER BY account_code").fetchall()]
        s.db.close()
    assert len(first) == 6 and first == again


def test_crosswalk_ids_and_spec_registration(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["crosswalk"] == CROSSWALK
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    spec_src = (ROOT / "app/p4/apispec.py").read_text()
    assert spec_src.count("SINGLE_OBJECTS = ") == 1
    assert "cloud-cspm-imds-bucket-drift-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "cloud-cspm-imds-bucket-drift-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1940_cloud_cspm_accounts_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/cloud-cspm-imds-bucket-drift-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
