"""Tests for v18.30 Enterprise API Security (OWASP API Security Top 10 2023), Shadow-API Inventory, OAuth2/mTLS Enforcement & Rate-Limit WAF Governance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1830_apisec_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/api-security-owasp-shadow-oauth-audit"
TABLE = "k_api_security_owasp_gateways"
BANNED = "c" + "ov"
MARKER = "# ---------------- v18.30 enterprise API security"
COLUMNS = (
    "id", "org_id", "gateway_code", "gateway_name", "api_owner", "gateway_platform", "exposure_tier",
    "openapi_registered_pct", "shadow_zombie_endpoints", "unauthenticated_sensitive_endpoints",
    "oauth2_mtls_enforced", "rate_limit_waf_enforced", "schema_validation_blocking", "bola_negative_test_pass_pct",
    "open_crit_high_api_findings", "last_api_pentest_date", "status", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_gateways", "pass_count", "warn_count", "fail_count",
    "shadow_api_gap_count", "auth_mtls_gap_count", "rate_limit_gap_count", "schema_validation_gap_count",
    "bola_test_gap_count", "pentest_overdue_count", "shadow_zombie_endpoints_total",
    "unauthenticated_sensitive_total", "open_crit_high_findings_total",
    "avg_openapi_registered_pct", "avg_bola_test_pass_pct", "compliance_score_pct", "crosswalk_ids",
)
CROSSWALK = [
    "OWASP-API-Top-10-2023-API1", "OWASP-API-Top-10-2023-API2", "OWASP-API-Top-10-2023-API4",
    "OWASP-API-Top-10-2023-API8", "OWASP-API-Top-10-2023-API9", "NIST-SP-800-204", "NIST-SP-800-204B",
    "PCI-DSS-v4.0-Req-6.4", "PCI-DSS-v4.0-Req-11.6", "SOC-2-CC6.1", "SOC-2-CC6.6",
]
SEED_CODES = ["API-01", "API-02", "API-03", "API-04", "API-05", "API-06"]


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
    kcontracts.ensure_api_security_owasp_gateways_table()
    c.execute("DELETE FROM k_api_security_owasp_gateways")


def _gateway(c, code, name="Generic API Gateway", **kw):
    row = dict(
        org_id=1, gateway_code=code, gateway_name=name, api_owner="Example API Owner",
        gateway_platform="Kong Enterprise", exposure_tier="partner-b2b",
        openapi_registered_pct=98.0, shadow_zombie_endpoints=0, unauthenticated_sensitive_endpoints=0,
        oauth2_mtls_enforced=1, rate_limit_waf_enforced=1, schema_validation_blocking=1,
        bola_negative_test_pass_pct=98.0, open_crit_high_api_findings=0, last_api_pentest_date=_ago(30),
        status="active", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_api_security_owasp_gateways(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["gateways"] if p["gateway_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _listed(d):
    return sorted(x["gateway_code"] for x in d["gateways"])


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1830", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1830_api_security_owasp_demo(s, 1, {})
    mod.seed_1830_api_security_owasp_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_api_security_owasp_gateways ORDER BY gateway_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_api_security_owasp_gateways(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_schema_created_in_migrate_idempotently_and_static_sql():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(API_SECURITY_OWASP_GATEWAYS_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.API_SECURITY_OWASP_GATEWAYS_SCHEMA)
    scratch.executescript(kcontracts.API_SECURITY_OWASP_GATEWAYS_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_api_security_owasp_gateways)").fetchall()]
    scratch.execute("INSERT INTO k_api_security_owasp_gateways(org_id, gateway_code, gateway_name) VALUES(1, 'U-1', 'Unique One')")
    scratch.execute("INSERT INTO k_api_security_owasp_gateways(org_id, gateway_code, gateway_name) VALUES(2, 'U-1', 'Other Org')")
    try:
        scratch.execute("INSERT INTO k_api_security_owasp_gateways(org_id, gateway_code, gateway_name) VALUES(1, 'U-1', 'Unique Two')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert "{TABLE" not in block and "{table" not in block


def test_seeded_demo_six_gateways_two_fail_two_warn_two_pass_idempotent(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        assert [r["gateway_code"] for r in rows] == SEED_CODES
        assert len(rows) == 6
        assert all(not str(r["gateway_code"]).startswith("RS-") for r in rows)
        main_src = inspect.getsource(mod.main)
        assert "seed_1830_api_security_owasp_demo(s, org, A)" in main_src
        assert main_src.index("seed_1790_zta_cisa_ztmm_demo(s, org, A)") < main_src.index("seed_1830_api_security_owasp_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["gateway_code"]: x for x in d["gateways"]}
    s = d["summary"]
    assert s["total_gateways"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["API-01"]["verdict"] == "fail" and m["API-02"]["verdict"] == "fail"
    assert m["API-03"]["verdict"] == "warn" and m["API-04"]["verdict"] == "warn"
    assert m["API-05"]["verdict"] == "pass" and m["API-06"]["verdict"] == "pass"
    assert m["API-01"]["exposure_tier"] == "internet-public"
    assert m["API-02"]["gateway_platform"] == "AWS API Gateway + WAF"
    assert m["API-04"]["gateway_platform"] == "Envoy / Istio Ingress"
    assert m["API-05"]["findings"] == [] and m["API-06"]["findings"] == []
    assert m["API-01"]["days_since_api_pentest"] == 240 and m["API-01"]["pentest_overdue"] is True
    assert m["API-04"]["days_since_api_pentest"] == 200 and m["API-04"]["pentest_overdue"] is True
    assert _codes(d, "API-03") == {"api_shadow_zombie_endpoints_present": "high"}


def test_seeded_findings_detail(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "API-01") == {
        "api_unauthenticated_sensitive_endpoints": "critical",
        "api_oauth2_mtls_not_enforced": "critical",
        "api_rate_limit_waf_not_enforced": "critical",
        "api_shadow_zombie_endpoints_over_5": "critical",
        "api_openapi_registered_below_80": "critical",
        "api_bola_negative_tests_below_80": "critical",
        "api_open_crit_high_findings": "critical",
    }
    assert _codes(d, "API-02") == {"api_oauth2_mtls_not_enforced": "critical"}
    assert _codes(d, "API-04") == {
        "api_openapi_registered_below_95": "high",
        "api_schema_validation_not_blocking": "high",
        "api_bola_negative_tests_below_95": "high",
        "api_pentest_overdue_180d": "high",
    }


def test_summary_kpis_and_crosswalk_ids(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()
    d = _get(TestClient(fastapi_app))
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["exposure_tier_counts"] == {"internet-public": 2, "partner-b2b": 2, "internal-mesh": 2}
    assert s["shadow_api_gap_count"] == 4
    assert s["auth_mtls_gap_count"] == 2
    assert s["rate_limit_gap_count"] == 1
    assert s["schema_validation_gap_count"] == 2
    assert s["bola_test_gap_count"] == 3
    assert s["pentest_overdue_count"] == 2
    assert s["shadow_zombie_endpoints_total"] == 14
    assert s["unauthenticated_sensitive_total"] == 4
    assert s["open_crit_high_findings_total"] == 7
    assert s["avg_openapi_registered_pct"] == round((62 + 88 + 97 + 92 + 99 + 96) / 6, 1)
    assert s["avg_bola_test_pass_pct"] == round((55 + 91 + 98 + 93 + 99 + 97) / 6, 1)
    assert s["compliance_score_pct"] == 50.0
    assert d["crosswalk_ids"] == CROSSWALK and s["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()
    c = TestClient(fastapi_app)
    assert _listed(_get(c, exposure_tier="internet-public")) == ["API-01", "API-03"]
    assert _listed(_get(c, exposure_tier="partner-b2b")) == ["API-02", "API-05"]
    assert _listed(_get(c, exposure_tier="internal-mesh")) == ["API-04", "API-06"]
    assert _listed(_get(c, status="remediation")) == ["API-01", "API-02"]
    assert _listed(_get(c, status="active")) == ["API-03", "API-04", "API-05", "API-06"]
    assert _listed(_get(c, status="archived")) == []
    assert _listed(_get(c, shadow_api_gap="true")) == ["API-01", "API-02", "API-03", "API-04"]
    assert _listed(_get(c, shadow_api_gap="false")) == ["API-05", "API-06"]
    assert _listed(_get(c, auth_mtls_gap="true")) == ["API-01", "API-02"]
    assert _listed(_get(c, auth_mtls_gap="false")) == ["API-03", "API-04", "API-05", "API-06"]
    assert _listed(_get(c, rate_limit_gap="true")) == ["API-01"]
    assert _listed(_get(c, rate_limit_gap="false")) == ["API-02", "API-03", "API-04", "API-05", "API-06"]
    assert _listed(_get(c, bola_test_gap="true")) == ["API-01", "API-02", "API-04"]
    assert _listed(_get(c, bola_test_gap="false")) == ["API-03", "API-05", "API-06"]
    d = _get(c, status="active", bola_test_gap="true")
    assert _listed(d) == ["API-04"]
    assert d["filters"] == {"exposure_tier": None, "status": "active", "shadow_api_gap": None,
                            "auth_mtls_gap": None, "rate_limit_gap": None, "bola_test_gap": True}
    d = _get(c, exposure_tier="bogus", status="bogus", shadow_api_gap="maybe")
    assert d["summary"]["total_gateways"] == 6
    assert all(v is None for v in d["filters"].values())


def test_verdict_thresholds_and_boundaries(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _gateway(c, "P-EDGE", last_api_pentest_date=_ago(180), openapi_registered_pct=95.0, bola_negative_test_pass_pct=95.0)
        _gateway(c, "F-UNAUTH", unauthenticated_sensitive_endpoints=1)
        _gateway(c, "F-OAUTH", oauth2_mtls_enforced=0)
        _gateway(c, "F-RATE", rate_limit_waf_enforced=0)
        _gateway(c, "F-SHADOW6", shadow_zombie_endpoints=6)
        _gateway(c, "W-SHADOW5", shadow_zombie_endpoints=5)
        _gateway(c, "F-OPENAPI", openapi_registered_pct=79.9)
        _gateway(c, "W-OPENAPI", openapi_registered_pct=80.0)
        _gateway(c, "F-BOLA", bola_negative_test_pass_pct=79.9)
        _gateway(c, "W-BOLA", bola_negative_test_pass_pct=80.0)
        _gateway(c, "F-FIND", open_crit_high_api_findings=1)
        _gateway(c, "W-SCHEMA", schema_validation_blocking=0)
        _gateway(c, "W-PENTEST", last_api_pentest_date=_ago(181))
        _gateway(c, "W-NODATE", last_api_pentest_date=None)
    d = _get(TestClient(fastapi_app))
    want = {
        "P-EDGE": "pass", "F-UNAUTH": "fail", "F-OAUTH": "fail", "F-RATE": "fail", "F-SHADOW6": "fail",
        "W-SHADOW5": "warn", "F-OPENAPI": "fail", "W-OPENAPI": "warn", "F-BOLA": "fail", "W-BOLA": "warn",
        "F-FIND": "fail", "W-SCHEMA": "warn", "W-PENTEST": "warn", "W-NODATE": "warn",
    }
    assert {x["gateway_code"]: x["verdict"] for x in d["gateways"]} == want
    assert _codes(d, "W-NODATE") == {"api_pentest_overdue_180d": "high"}
    assert _one(d, "W-NODATE")["days_since_api_pentest"] is None
    assert _one(d, "P-EDGE")["pentest_overdue"] is False


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-api-security-owasp-shadow-oauth-audit.md" in r.headers.get("content-disposition", "")
    t = r.text
    assert t.startswith("# Enterprise API Security (OWASP API Security Top 10 2023)")
    assert "API gateways audited: 6 (pass 2, warn 2, fail 2)" in t
    for code in SEED_CODES:
        assert code in t
    assert "## Findings" in t and "api_oauth2_mtls_not_enforced" in t
    assert "## Crosswalk" in t
    for cid in CROSSWALK:
        assert cid in t
    r = TestClient(fastapi_app).get(URL, params={"format": "markdown", "status": "remediation"})
    assert r.status_code == 200, r.text
    assert "API gateways audited: 2 (pass 0, warn 0, fail 2)" in r.text
    assert "API-01" in r.text and "API-05" not in r.text


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_api_security_owasp_gateways_table()
        c.execute("DROP TABLE IF EXISTS k_api_security_owasp_gateways")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_gateways"] == 0 and s["compliance_score_pct"] == 100.0
    assert s["pass_count"] == 0 and s["warn_count"] == 0 and s["fail_count"] == 0
    assert d["gateways"] == []
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert "API gateways audited: 0" in r.text and "No findings." in r.text


def test_openapi_spec_and_single_objects_registration():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec._EXTRA_TREES
    assert set(apispec._EXTRA_TREES[key]) == {"generated_at", "as_of_date", "filters", "summary", "gateways", "crosswalk_ids", "calculation_notes"}
    assert key in apispec.SINGLE_OBJECTS
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines()
                         if "contracts/api-security-owasp-shadow-oauth-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    seed_src = inspect.getsource(_load_seed().seed_1830_api_security_owasp_demo)
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = src[src.index(MARKER):]
    test_src = (ROOT / "tests/test_v1830_api_security_owasp_shadow_oauth_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "api-security-owasp-shadow-oauth-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "api-security-owasp-shadow-oauth-audit" in (ROOT / "docs/api/README.md").read_text()
