"""Tests for v18.80 Enterprise SaaS Security Posture Management (SSPM), Shadow-SaaS OAuth-App Consent, SSO/SCIM Enforcement & External-Sharing Governance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1880_saas_sspm_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/saas-sspm-oauth-shadow-sharing-audit"
TABLE = "k_saas_sspm_tenants"
BANNED = "c" + "ov"
MARKER = "# ---------------- v18.80 enterprise SaaS security posture management"
COLUMNS = (
    "id", "org_id", "tenant_code", "saas_app_name", "app_owner", "app_tier",
    "sso_mfa_enforced", "scim_auto_deprov", "high_risk_oauth_grants", "public_anonymous_share_links",
    "stale_admin_accounts", "audit_log_siem_streaming", "sspm_cis_pass_pct",
    "last_sspm_review_date", "status", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_tenants", "pass_count", "warn_count", "fail_count", "sso_scim_gap_count",
    "oauth_risk_gap_count", "external_share_gap_count", "siem_log_gap_count", "review_overdue_count",
    "high_risk_oauth_grants_total", "public_anonymous_share_links_total", "stale_admin_accounts_total",
    "avg_sspm_cis_pass_pct", "compliance_score_pct", "crosswalk_ids",
)
CROSSWALK = [
    "NIST-SP-800-53-AC-2", "NIST-SP-800-53-AC-3", "NIST-SP-800-53-AC-20", "NIST-SP-800-53-CM-7",
    "SOC2-CC6.1", "SOC2-CC6.6", "SOC2-CC6.7", "ISO-27001-A.5.15", "ISO-27001-A.5.23",
    "CIS-SaaS-Foundations-Benchmark",
]
SEED_CODES = ["SSP-01", "SSP-02", "SSP-03", "SSP-04", "SSP-05", "SSP-06"]
SEED_APPS = ["Workday HCM", "Salesforce Enterprise", "ServiceNow ITSM", "Atlassian Jira Cloud",
             "Slack Enterprise Grid", "Box Shield Content"]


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
    kcontracts.ensure_saas_sspm_tenants_table()
    c.execute("DELETE FROM k_saas_sspm_tenants")


def _tenant(c, code, name="Generic SaaS Tenant", **kw):
    row = dict(
        org_id=1, tenant_code=code, saas_app_name=name, app_owner="Example SaaS Owner", app_tier="tier-2-collab",
        sso_mfa_enforced=1, scim_auto_deprov=1, high_risk_oauth_grants=0, public_anonymous_share_links=0,
        stale_admin_accounts=0, audit_log_siem_streaming=1, sspm_cis_pass_pct=98.0,
        last_sspm_review_date=_ago(30), status="active", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_saas_sspm_tenants(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(z for z in d["tenants"] if z["tenant_code"] == code)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1880", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1880_saas_sspm_demo(s, 1, {})
    mod.seed_1880_saas_sspm_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_saas_sspm_tenants ORDER BY tenant_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_saas_sspm_tenants(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_schema_created_in_migrate_idempotently_and_static_sql():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(SAAS_SSPM_TENANTS_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.SAAS_SSPM_TENANTS_SCHEMA)
    scratch.executescript(kcontracts.SAAS_SSPM_TENANTS_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_saas_sspm_tenants)").fetchall()]
    scratch.execute("INSERT INTO k_saas_sspm_tenants(org_id, tenant_code, saas_app_name) VALUES(1, 'U-1', 'Unique One')")
    scratch.execute("INSERT INTO k_saas_sspm_tenants(org_id, tenant_code, saas_app_name) VALUES(2, 'U-1', 'Other Org')")
    try:
        scratch.execute("INSERT INTO k_saas_sspm_tenants(org_id, tenant_code, saas_app_name) VALUES(1, 'U-1', 'Unique Two')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert "{TABLE" not in block and "{table" not in block


def test_seeded_demo_six_tenants_two_fail_two_warn_two_pass_idempotent(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        assert [r["tenant_code"] for r in rows] == SEED_CODES
        assert [r["saas_app_name"] for r in rows] == SEED_APPS
        assert len(rows) == 6
        main_src = inspect.getsource(mod.main)
        assert "seed_1880_saas_sspm_demo(s, org, A)" in main_src
        assert main_src.index("seed_1850_db_security_tde_demo(s, org, A)") < main_src.index("seed_1880_saas_sspm_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["tenant_code"]: x for x in d["tenants"]}
    s = d["summary"]
    assert s["total_tenants"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["SSP-01"]["verdict"] == "fail" and m["SSP-02"]["verdict"] == "fail"
    assert m["SSP-03"]["verdict"] == "warn" and m["SSP-04"]["verdict"] == "warn"
    assert m["SSP-05"]["verdict"] == "pass" and m["SSP-06"]["verdict"] == "pass"
    assert m["SSP-01"]["sso_scim_gap"] and m["SSP-01"]["oauth_risk_gap"] and m["SSP-01"]["external_share_gap"]
    assert m["SSP-01"]["siem_log_gap"] and m["SSP-01"]["stale_admin_accounts"] == 2
    assert m["SSP-02"]["high_risk_oauth_grants"] == 4 and not m["SSP-02"]["sso_scim_gap"]
    assert m["SSP-03"]["sso_scim_gap"] and m["SSP-03"]["scim_auto_deprov"] == 0 and m["SSP-03"]["sso_mfa_enforced"] == 1
    assert m["SSP-04"]["review_overdue"] and m["SSP-04"]["days_since_sspm_review"] == 120
    assert not m["SSP-06"]["review_overdue"] and m["SSP-06"]["days_since_sspm_review"] == 90
    assert m["SSP-05"]["findings"] == [] and m["SSP-06"]["findings"] == []


def test_summary_kpis_and_crosswalk_ids(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    d = _get(TestClient(fastapi_app))
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["sso_scim_gap_count"] == 2
    assert s["oauth_risk_gap_count"] == 3
    assert s["external_share_gap_count"] == 3
    assert s["siem_log_gap_count"] == 1
    assert s["review_overdue_count"] == 2
    assert s["high_risk_oauth_grants_total"] == 11
    assert s["public_anonymous_share_links_total"] == 13
    assert s["stale_admin_accounts_total"] == 3
    assert s["avg_sspm_cis_pass_pct"] == round((62 + 85 + 92 + 97 + 98 + 96) / 6, 1)
    assert s["compliance_score_pct"] == 50.0
    assert s["crosswalk_ids"] == CROSSWALK
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_query_filters_all_six(monkeypatch):
    seen = _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    client = TestClient(fastapi_app)
    d = _get(client, app_tier="tier-0-identity-hr")
    assert [x["tenant_code"] for x in d["tenants"]] == ["SSP-01"]
    assert d["filters"]["app_tier"] == "tier-0-identity-hr"
    d = _get(client, app_tier="TIER-1-ERP-CRM")
    assert [x["tenant_code"] for x in d["tenants"]] == ["SSP-02", "SSP-03"]
    d = _get(client, app_tier="tier-2-collab")
    assert [x["tenant_code"] for x in d["tenants"]] == ["SSP-04", "SSP-05", "SSP-06"]
    d = _get(client, status="remediation")
    assert [x["tenant_code"] for x in d["tenants"]] == ["SSP-01", "SSP-02"]
    d = _get(client, status="active")
    assert [x["tenant_code"] for x in d["tenants"]] == ["SSP-03", "SSP-04", "SSP-05", "SSP-06"]
    d = _get(client, status="archived")
    assert d["tenants"] == [] and d["summary"]["total_tenants"] == 0
    d = _get(client, sso_scim_gap="true")
    assert [x["tenant_code"] for x in d["tenants"]] == ["SSP-01", "SSP-03"]
    d = _get(client, sso_scim_gap="false")
    assert len(d["tenants"]) == 4
    d = _get(client, oauth_risk_gap="true")
    assert [x["tenant_code"] for x in d["tenants"]] == ["SSP-01", "SSP-02", "SSP-04"]
    d = _get(client, oauth_risk_gap="false")
    assert len(d["tenants"]) == 3
    d = _get(client, external_share_gap="true")
    assert [x["tenant_code"] for x in d["tenants"]] == ["SSP-01", "SSP-02", "SSP-04"]
    d = _get(client, external_share_gap="false")
    assert len(d["tenants"]) == 3
    d = _get(client, siem_log_gap="true")
    assert [x["tenant_code"] for x in d["tenants"]] == ["SSP-01"]
    d = _get(client, siem_log_gap="false")
    assert len(d["tenants"]) == 5
    d = _get(client, app_tier="bogus", status="bogus", sso_scim_gap="maybe")
    assert d["filters"] == {"app_tier": None, "status": None, "sso_scim_gap": None,
                            "oauth_risk_gap": None, "external_share_gap": None, "siem_log_gap": None}
    assert d["summary"]["total_tenants"] == 6
    assert seen and seen[-1] == "compliance:read"


def test_verdict_rules_boundaries(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _tenant(c, "T-OK")
        _tenant(c, "T-SSO", sso_mfa_enforced=0)
        _tenant(c, "T-SIEM", audit_log_siem_streaming=0)
        _tenant(c, "T-OAUTH3", high_risk_oauth_grants=3)
        _tenant(c, "T-OAUTH4", high_risk_oauth_grants=4)
        _tenant(c, "T-SHARE5", public_anonymous_share_links=5)
        _tenant(c, "T-SHARE6", public_anonymous_share_links=6)
        _tenant(c, "T-STALE", stale_admin_accounts=1)
        _tenant(c, "T-CIS79", sspm_cis_pass_pct=79.9)
        _tenant(c, "T-CIS80", sspm_cis_pass_pct=80.0)
        _tenant(c, "T-CIS95", sspm_cis_pass_pct=95.0)
        _tenant(c, "T-SCIM", scim_auto_deprov=0)
        _tenant(c, "T-REV90", last_sspm_review_date=_ago(90))
        _tenant(c, "T-REV91", last_sspm_review_date=_ago(91))
        _tenant(c, "T-REV-NONE", last_sspm_review_date=None)
    d = _get(TestClient(fastapi_app))
    v = {x["tenant_code"]: x["verdict"] for x in d["tenants"]}
    for code in ("T-OK", "T-CIS95", "T-REV90"):
        assert v[code] == "pass", code
    for code in ("T-SSO", "T-SIEM", "T-OAUTH4", "T-SHARE6", "T-STALE", "T-CIS79"):
        assert v[code] == "fail", code
    for code in ("T-OAUTH3", "T-SHARE5", "T-CIS80", "T-SCIM", "T-REV91", "T-REV-NONE"):
        assert v[code] == "warn", code
    assert _one(d, "T-REV-NONE")["days_since_sspm_review"] is None
    assert _one(d, "T-SCIM")["sso_scim_gap"] is True
    assert _one(d, "T-SIEM")["siem_log_gap"] is True
    assert _one(d, "T-SHARE5")["external_share_gap"] is True


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-saas-sspm-oauth-shadow-sharing-audit.md" in r.headers.get("content-disposition", "")
    txt = r.text
    assert txt.startswith("# Enterprise SaaS Security Posture Management (SSPM)")
    assert "SaaS tenants audited: 6 (pass 2, warn 2, fail 2)" in txt
    for code in SEED_CODES:
        assert code in txt
    assert "## Findings" in txt and "saas_sso_phishing_resistant_mfa_not_enforced" in txt
    for cid in CROSSWALK:
        assert cid in txt


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_saas_sspm_tenants_table()
        c.execute("DROP TABLE IF EXISTS k_saas_sspm_tenants")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_tenants"] == 0 and s["compliance_score_pct"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("compliance_score_pct", "crosswalk_ids"))
    assert d["tenants"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_saas_sspm_tenants)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "SaaS tenants audited: 0" in r.text


def test_openapi_spec_and_single_objects_registration(monkeypatch):
    _auth(monkeypatch)
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    assert "saas-sspm-oauth-shadow-sharing-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "saas-sspm-oauth-shadow-sharing-audit" in (ROOT / "docs/api/README.md").read_text()


def test_new_sources_scrubbed(monkeypatch):
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1880_saas_sspm_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines()
                         if "contracts/saas-sspm-oauth-shadow-sharing-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1880_saas_sspm_oauth_shadow_sharing_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
