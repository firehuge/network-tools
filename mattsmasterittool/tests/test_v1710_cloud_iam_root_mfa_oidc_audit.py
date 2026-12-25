"""Tests for v17.10 Multi-Cloud IAM Root Hardware MFA, Static-Key Hygiene, Cross-Account Role-Trust & OIDC Workload-Identity Federation Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1710_cloud_iam_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/cloud-iam-root-mfa-oidc-audit"
TABLE = "k_cloud_iam_federation_accounts"
BANNED = "c" + "ov"
MARKER = "# ---------------- v17.10 multi-cloud IAM root hardware MFA"
COLUMNS = (
    "id", "org_id", "account_code", "account_name", "cloud_provider", "root_hw_mfa_no_keys",
    "stale_static_keys_count", "oidc_workload_federation", "cross_acct_trust_scoped",
    "wildcard_admin_policies_count", "immutable_audit_trail", "last_iam_purge_date",
    "cloud_owner", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_accounts", "pass_count", "warn_count", "fail_count", "root_mfa_gap_count",
    "stale_key_accounts_count", "total_stale_static_keys", "wildcard_policy_accounts_count",
    "total_wildcard_admin_policies", "trust_scope_gap_count", "audit_trail_gap_count",
    "oidc_gap_count", "purge_overdue_count", "avg_cloud_iam_score",
)
CROSSWALK = [
    "CIS-Cloud-IAM-Benchmarks", "NIST-SP-800-53-IA-2-AC-6", "FedRAMP-High-IAM",
    "SOC2-CC6-1-Access", "CSA-CCM-v4-IAM",
]
SEED_CODES = ["CLD-01", "CLD-02", "CLD-03", "CLD-04", "CLD-05", "CLD-06"]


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
    kcontracts.ensure_cloud_iam_federation_accounts_table()
    c.execute("DELETE FROM k_cloud_iam_federation_accounts")


def _account(c, code, name="Generic Cloud Account", **kw):
    row = dict(
        org_id=1, account_code=code, account_name=name, cloud_provider="aws_commercial",
        root_hw_mfa_no_keys=1, stale_static_keys_count=0, oidc_workload_federation=1,
        cross_acct_trust_scoped=1, wildcard_admin_policies_count=0, immutable_audit_trail=1,
        last_iam_purge_date=_ago(30), cloud_owner="Example Cloud Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_cloud_iam_federation_accounts(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["accounts"] if p["account_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _penalties(d, code):
    return {f["code"]: f["penalty"] for f in _one(d, code)["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1710", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1710_cloud_iam_root_mfa_oidc_demo(s, 1, {})
    mod.seed_1710_cloud_iam_root_mfa_oidc_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_cloud_iam_federation_accounts ORDER BY account_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_cloud_iam_federation_accounts(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_table_created_in_migrate_idempotently_and_static_sql():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(CLOUD_IAM_FEDERATION_ACCOUNTS_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.CLOUD_IAM_FEDERATION_ACCOUNTS_SCHEMA)
    scratch.executescript(kcontracts.CLOUD_IAM_FEDERATION_ACCOUNTS_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_cloud_iam_federation_accounts)").fetchall()]
    scratch.execute("INSERT INTO k_cloud_iam_federation_accounts(org_id, account_code, account_name) VALUES(1, 'U-1', 'Unique One')")
    scratch.execute("INSERT INTO k_cloud_iam_federation_accounts(org_id, account_code, account_name) VALUES(2, 'U-1', 'Other Org')")
    try:
        scratch.execute("INSERT INTO k_cloud_iam_federation_accounts(org_id, account_code, account_name) VALUES(1, 'U-1', 'Unique Two')")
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
        kcontracts.ensure_cloud_iam_federation_accounts_table()
        c.execute("DROP TABLE IF EXISTS k_cloud_iam_federation_accounts")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_accounts"] == 0 and s["avg_cloud_iam_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "avg_cloud_iam_score")
    assert d["accounts"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_cloud_iam_federation_accounts)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Accounts audited: 0" in r.text
    d = _get(TestClient(fastapi_app), status="bogus", cloud_provider="bogus", root_hw_mfa_no_keys="maybe")
    assert d["filters"] == {"cloud_provider": None, "status": None, "root_hw_mfa_no_keys": None,
                            "oidc_workload_federation": None, "has_stale_keys": None, "q": None}
    assert d["summary"]["total_accounts"] == 0


def test_seeded_demo_six_accounts(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        assert [r["account_code"] for r in rows] == SEED_CODES
        assert len(rows) == 6
        assert all(not str(r["account_code"]).startswith("RS-") for r in rows)
        main_src = inspect.getsource(mod.main)
        assert "seed_1710_cloud_iam_root_mfa_oidc_demo(s, org, A)" in main_src
        assert main_src.index("seed_1670_vdp_pentest_sla_demo(s, org, A)") < main_src.index("seed_1710_cloud_iam_root_mfa_oidc_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["account_code"]: x for x in d["accounts"]}
    s = d["summary"]
    assert s["total_accounts"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["CLD-01"]["status"] == "fail" and m["CLD-02"]["status"] == "fail"
    assert m["CLD-03"]["status"] == "warn" and m["CLD-04"]["status"] == "warn"
    assert m["CLD-05"]["status"] == "pass" and m["CLD-06"]["status"] == "pass"

    e1 = m["CLD-01"]
    assert e1["account_name"] == "Legacy Commercial AWS Sandbox" and e1["cloud_provider"] == "aws_commercial"
    assert e1["root_hw_mfa_no_keys"] == 0 and e1["stale_static_keys_count"] == 6
    assert e1["wildcard_admin_policies_count"] == 3 and e1["days_since_iam_purge"] == 150 and e1["score"] == 0
    assert _codes(d, "CLD-01") == {
        "cloud_iam_root_hw_mfa_missing_or_root_keys": "critical",
        "cloud_iam_stale_static_keys": "critical",
        "cloud_iam_wildcard_admin_policies": "critical",
        "cloud_iam_cross_acct_trust_unscoped": "high",
        "cloud_iam_immutable_audit_trail_disabled": "high",
        "cloud_iam_oidc_federation_missing": "high",
        "cloud_iam_purge_review_overdue_90d": "high",
    }
    assert _penalties(d, "CLD-01") == {
        "cloud_iam_root_hw_mfa_missing_or_root_keys": 35,
        "cloud_iam_stale_static_keys": 25,
        "cloud_iam_wildcard_admin_policies": 25,
        "cloud_iam_cross_acct_trust_unscoped": 20,
        "cloud_iam_immutable_audit_trail_disabled": 20,
        "cloud_iam_oidc_federation_missing": 15,
        "cloud_iam_purge_review_overdue_90d": 15,
    }

    e2 = m["CLD-02"]
    assert e2["account_name"] == "Acquired SaaS GCP Production" and e2["cloud_provider"] == "gcp_enterprise"
    assert e2["stale_static_keys_count"] == 2 and e2["days_since_iam_purge"] == 40 and e2["score"] == 60
    assert _codes(d, "CLD-02") == {
        "cloud_iam_stale_static_keys": "critical",
        "cloud_iam_oidc_federation_missing": "high",
    }

    e3 = m["CLD-03"]
    assert e3["account_name"] == "Enterprise Azure Analytics Hub" and e3["cloud_provider"] == "azure_enterprise"
    assert e3["days_since_iam_purge"] == 115 and e3["score"] == 70
    assert _codes(d, "CLD-03") == {
        "cloud_iam_oidc_federation_missing": "high",
        "cloud_iam_purge_review_overdue_90d": "high",
    }

    e4 = m["CLD-04"]
    assert e4["account_name"] == "Partner Integration AWS Account" and e4["cloud_provider"] == "aws_commercial"
    assert e4["cross_acct_trust_scoped"] == 0 and e4["days_since_iam_purge"] == 50 and e4["score"] == 80
    assert _codes(d, "CLD-04") == {"cloud_iam_cross_acct_trust_unscoped": "high"}

    for code, purge in (("CLD-05", 20), ("CLD-06", 30)):
        assert m[code]["score"] == 100 and m[code]["findings"] == []
        assert m[code]["days_since_iam_purge"] == purge
    assert m["CLD-05"]["account_name"] == "AWS GovCloud Mission Production" and m["CLD-05"]["cloud_provider"] == "aws_govcloud"
    assert m["CLD-06"]["account_name"] == "Core Production Multi-Cloud Landing Zone"

    assert s["root_mfa_gap_count"] == 1
    assert s["stale_key_accounts_count"] == 2 and s["total_stale_static_keys"] == 8
    assert s["wildcard_policy_accounts_count"] == 1 and s["total_wildcard_admin_policies"] == 3
    assert s["trust_scope_gap_count"] == 2
    assert s["audit_trail_gap_count"] == 1
    assert s["oidc_gap_count"] == 3
    assert s["purge_overdue_count"] == 2
    assert s["avg_cloud_iam_score"] == round((0 + 60 + 70 + 80 + 100 + 100) / 6, 1)


def test_filters(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    td.cleanup()
    client = TestClient(fastapi_app)

    def codes(**params):
        return sorted(x["account_code"] for x in _get(client, **params)["accounts"])

    assert codes(cloud_provider="aws_commercial") == ["CLD-01", "CLD-04", "CLD-06"]
    assert codes(cloud_provider="gcp_enterprise") == ["CLD-02"]
    assert codes(cloud_provider="azure-enterprise") == ["CLD-03"]
    assert codes(cloud_provider="aws_govcloud") == ["CLD-05"]
    assert codes(cloud_provider="oci_commercial") == []
    assert codes(cloud_provider="hardware") == SEED_CODES
    assert codes(status="fail") == ["CLD-01", "CLD-02"]
    assert codes(status="warn") == ["CLD-03", "CLD-04"]
    assert codes(status="pass") == ["CLD-05", "CLD-06"]
    assert codes(root_hw_mfa_no_keys="false") == ["CLD-01"]
    assert codes(root_hw_mfa_no_keys="true") == ["CLD-02", "CLD-03", "CLD-04", "CLD-05", "CLD-06"]
    assert codes(oidc_workload_federation="false") == ["CLD-01", "CLD-02", "CLD-03"]
    assert codes(oidc_workload_federation="true") == ["CLD-04", "CLD-05", "CLD-06"]
    assert codes(has_stale_keys="true") == ["CLD-01", "CLD-02"]
    assert codes(has_stale_keys="false") == ["CLD-03", "CLD-04", "CLD-05", "CLD-06"]
    assert codes(q="analytics") == ["CLD-03"]
    assert codes(q="GOVCLOUD") == ["CLD-05"]
    assert codes(q="partner integration cloud owner") == ["CLD-04"]
    assert codes(q="cld-0") == SEED_CODES
    d = _get(client, status="fail", has_stale_keys="true")
    assert d["filters"]["status"] == "fail" and d["filters"]["has_stale_keys"] is True
    assert d["summary"]["total_accounts"] == 2


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    td.cleanup()
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# Multi-Cloud IAM Root Hardware MFA, Static-Key Hygiene, Cross-Account Role-Trust & OIDC Workload-Identity Federation Audit")
    for code in SEED_CODES:
        assert "| " + code + " |" in body
    assert "cloud_iam_root_hw_mfa_missing_or_root_keys" in body
    assert "cloud_iam_stale_static_keys" in body
    assert "cloud_iam_cross_acct_trust_unscoped" in body
    for cid in CROSSWALK:
        assert "- " + cid in body
    r = TestClient(fastapi_app).get(URL, params={"format": "markdown", "status": "pass"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "attachment" in r.headers.get("content-disposition", "")
    body = r.text
    assert "| CLD-05 |" in body and "| CLD-06 |" in body
    for code in ("CLD-01", "CLD-02", "CLD-03", "CLD-04"):
        assert "| " + code + " |" not in body
    assert "Accounts audited: 2 (pass 2, warn 0, fail 0)" in body
    assert "No findings." in body


def test_scoring_rules_and_boundaries(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _account(c, "R-ROOT", root_hw_mfa_no_keys=0)
        _account(c, "R-STALE", stale_static_keys_count=1)
        _account(c, "R-WILD", wildcard_admin_policies_count=2)
        _account(c, "R-TRUST", cross_acct_trust_scoped=0)
        _account(c, "R-TRAIL", immutable_audit_trail=0)
        _account(c, "R-OIDC", oidc_workload_federation=0)
        _account(c, "R-P90", last_iam_purge_date=_ago(90))
        _account(c, "R-P91", last_iam_purge_date=_ago(91))
        _account(c, "R-PMISS", last_iam_purge_date=None)
        _account(c, "R-PBAD", last_iam_purge_date="not-a-date")
        _account(c, "R-LOW", cross_acct_trust_scoped=0, immutable_audit_trail=0, oidc_workload_federation=0)
        _account(c, "R-CLEAN")
    d = _get(TestClient(fastapi_app))

    o = _one(d, "R-ROOT")
    assert o["score"] == 65 and o["status"] == "fail"
    assert _codes(d, "R-ROOT") == {"cloud_iam_root_hw_mfa_missing_or_root_keys": "critical"}

    o = _one(d, "R-STALE")
    assert o["score"] == 75 and o["status"] == "fail" and o["has_stale_keys"] is True
    assert _penalties(d, "R-STALE") == {"cloud_iam_stale_static_keys": 25}

    o = _one(d, "R-WILD")
    assert o["score"] == 75 and o["status"] == "fail"
    assert _penalties(d, "R-WILD") == {"cloud_iam_wildcard_admin_policies": 25}

    o = _one(d, "R-TRUST")
    assert o["score"] == 80 and o["status"] == "warn"
    assert _codes(d, "R-TRUST") == {"cloud_iam_cross_acct_trust_unscoped": "high"}

    o = _one(d, "R-TRAIL")
    assert o["score"] == 80 and o["status"] == "warn"
    assert _codes(d, "R-TRAIL") == {"cloud_iam_immutable_audit_trail_disabled": "high"}

    o = _one(d, "R-OIDC")
    assert o["score"] == 85 and o["status"] == "warn"
    assert _codes(d, "R-OIDC") == {"cloud_iam_oidc_federation_missing": "high"}

    o = _one(d, "R-P90")
    assert o["score"] == 100 and o["status"] == "pass" and o["days_since_iam_purge"] == 90 and o["purge_overdue"] is False

    for code in ("R-P91", "R-PMISS", "R-PBAD"):
        o = _one(d, code)
        assert o["score"] == 85 and o["status"] == "warn" and o["purge_overdue"] is True
        assert _codes(d, code) == {"cloud_iam_purge_review_overdue_90d": "high"}
    assert _one(d, "R-P91")["days_since_iam_purge"] == 91
    assert _one(d, "R-PMISS")["days_since_iam_purge"] is None

    o = _one(d, "R-LOW")
    assert o["score"] == 45 and o["status"] == "fail" and o["critical_findings"] == 0 and o["high_findings"] == 3

    o = _one(d, "R-CLEAN")
    assert o["score"] == 100 and o["status"] == "pass" and o["findings"] == []


def test_seed_is_idempotent_and_markdown_escapes_pipes(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    with tempfile.TemporaryDirectory() as name:
        db = os.path.join(name, "demo.db")
        sqlite3.connect(db).close()
        s = mod.Seeder(db)
        mod.seed_1710_cloud_iam_root_mfa_oidc_demo(s, 1, {})
        mod.seed_1710_cloud_iam_root_mfa_oidc_demo(s, 1, {})
        s.db.commit()
        n = s.db.execute("SELECT COUNT(*) FROM k_cloud_iam_federation_accounts").fetchone()[0]
        s.db.close()
    assert n == 6
    with conn() as c:
        _reset(c)
        _account(c, "R-PIPE", name="Pipe | Name", cloud_owner="Owner | Two", root_hw_mfa_no_keys=0)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert "Pipe \\| Name" in r.text and "Owner \\| Two" in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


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
    seed_src = seed_src[seed_src.index("def seed_1710_cloud_iam_root_mfa_oidc_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines()
                         if "contracts/cloud-iam-root-mfa-oidc-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1710_cloud_iam_root_mfa_oidc_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "cloud-iam-root-mfa-oidc-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "cloud-iam-root-mfa-oidc-audit" in (ROOT / "docs/api/README.md").read_text()
