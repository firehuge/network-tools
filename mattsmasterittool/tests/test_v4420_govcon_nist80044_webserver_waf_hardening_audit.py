"""Tests for v44.20 GovCon/Enterprise NIST SP 800-44 & OWASP Enterprise Public Web Server, Reverse-Proxy & WAF Hardening Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v4420_waf_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v4420_govcon_nist80044_webserver_waf_hardening_audits"

URL = "/api/v1/contracts/govcon-nist80044-webserver-waf-hardening-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_nist80044_webserver_waf_hardening_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "program_code", "webserver_name", "webserver_tier",
    "contract_value_usd", "inline_waf_blocking_crs_enforced", "strict_http_security_headers_enforced", "reverse_proxy_origin_shielding_enforced",
    "l7_rate_limit_bot_ddos_configured", "least_privilege_daemon_siem_logs_verified",
    "public_endpoint_count", "waf_rule_count", "last_waf_review_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist80044_webserver_waf_hardening_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = ("inline_waf_blocking_crs_enforced", "strict_http_security_headers_enforced", "reverse_proxy_origin_shielding_enforced",
             "l7_rate_limit_bot_ddos_configured", "least_privilege_daemon_siem_logs_verified")
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_NIST80044_WEBSERVER_WAF_HARDENING_CLAUSE_REFS)
CONTROLS = ["WAF-R01", "WAF-R02", "WAF-R03", "WAF-R04", "WAF-R05", "WAF-R06"]
TIERS = ["federal_public_portal_waf", "defense_dmz_reverse_proxy",
         "enterprise_customer_edge_waf", "api_ingress_reverse_proxy",
         "internal_intranet_webserver"]
SEED_KEYS = ["WAF-01", "WAF-02", "WAF-03", "WAF-04", "WAF-05", "WAF-06"]
SEVERITY_SORTED = ["WAF-05", "WAF-06", "WAF-03", "WAF-04", "WAF-01", "WAF-02"]
TODAY = dt.date.today()


def _ago(days):
    return (TODAY - dt.timedelta(days=days)).isoformat()


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _reset(c):
    kcontracts.ensure_govcon_nist80044_webserver_waf_hardening_audits_table()
    c.execute("DELETE FROM k_govcon_nist80044_webserver_waf_hardening_audits")


def _row(c, key, **kw):
    # Default: healthy federal public portal WAF tier, inline web application firewall (WAF) enforced in blocking mode
    # with OWASP Core Rule Set (CRS) against SQLi, XSS, SSRF, and path traversal,
    # strict HTTP security headers enforced (HSTS preload, CSP, X-Content-Type-Options, Referrer-Policy) with server version banners and directory listing disabled,
    # reverse-proxy origin shielding enforced so backend web servers accept ingress only from verified WAF/load-balancer IPs or mTLS origin certs,
    # L7 rate limiting, bot mitigation, and DDoS volumetric/slowloris thresholds configured and tested across public endpoints,
    # least-privilege non-root web daemon execution, read-only document roots, and immutable WAF block/access logs forwarded to SIEM verified,
    # quarterly WAF rulebase tuning, false-positive suppression, and HTTP security header compliance review 10 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, program_code=key,
        webserver_name="Test Federal Public Portal WAF",
        webserver_tier="federal_public_portal_waf",
        contract_value_usd=1000000.0,
        inline_waf_blocking_crs_enforced=1, strict_http_security_headers_enforced=1, reverse_proxy_origin_shielding_enforced=1,
        l7_rate_limit_bot_ddos_configured=1, least_privilege_daemon_siem_logs_verified=1,
        public_endpoint_count=120.0, waf_rule_count=45.0,
        last_waf_review_date=_ago(10),
        notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["records"] if x["program_code"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["program_code"] for x in d["records"]]


def _load_seed():
    if not SEED_PATH.exists():
        pytest.skip("demo seed not in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v4420_waf", SEED_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        getattr(mod, SEED_FN)(s, 1, {})


def _seeded(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    return TestClient(fastapi_app)


def _custom(monkeypatch, rows, org=1):
    with conn() as c:
        _reset(c)
        for key, kw in rows:
            _row(c, key, **kw)
    _auth(monkeypatch, org=org)
    return TestClient(fastapi_app)


def test_schema_columns_unique_index_and_defaults():
    with conn() as c:
        _reset(c)
        info = c.execute("PRAGMA table_info(k_govcon_nist80044_webserver_waf_hardening_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist80044_webserver_waf_hardening_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_nist80044_webserver_waf_hardening_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_nist80044_webserver_waf_hardening_audits_org_key)").fetchall()]
        assert cols == ["org_id", "program_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("public_endpoint_count", "waf_rule_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "public_endpoint_count", "waf_rule_count"):
            assert notnull[col] == 1, col
        for col in ("program_code", "webserver_name", "webserver_tier", "last_waf_review_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_nist80044_webserver_waf_hardening_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80044_webserver_waf_hardening_audits")
    kcontracts.ensure_govcon_nist80044_webserver_waf_hardening_audits_table()
    kcontracts.ensure_govcon_nist80044_webserver_waf_hardening_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80044_webserver_waf_hardening_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist80044_webserver_waf_hardening_audits_table()


def test_builder_returns_zeros_when_table_missing():
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80044_webserver_waf_hardening_audits")
    d = kcontracts.build_govcon_nist80044_webserver_waf_hardening_audit(None, 1)
    assert d["records"] == [] and d["summary"]["total_records"] == 0
    assert d["summary"]["portfolio_value_usd"] == 0
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist80044_webserver_waf_hardening_audits_table()


def test_unique_index_blocks_duplicate_key_per_org():
    with conn() as c:
        _reset(c)
        _row(c, "DUP-01")
        _row(c, "DUP-01", org_id=2)
        with pytest.raises(sqlite3.IntegrityError):
            _row(c, "DUP-01")


def test_empty_org_returns_zeros(monkeypatch):
    with conn() as c:
        _reset(c)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    for k in SUMMARY_KEYS:
        assert sm[k] == 0, k
    assert sm["overall_status"] == "green"
    assert [c["control"] for c in sm["control_rollup"]] == CONTROLS
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == TODAY.isoformat()
    assert d["filters"] == {"webserver_tier": None, "status": None, "program_code": None, "limit": None}


def test_report_shape_uses_report_time(monkeypatch):
    d = _get(_custom(monkeypatch, [("SHAPE", {})]))
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_NIST80044_WEBSERVER_WAF_HARDENING_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Inline Web Application Firewall (WAF) Enforced in Blocking Mode with OWASP Core Rule Set (CRS) Against SQLi, XSS, SSRF, and Path Traversal" in controls[0][1]
    assert controls[0][2] == "OWASP"
    assert "Strict HTTP Security Headers Enforced (HSTS Preload, CSP, X-Content-Type-Options, Referrer-Policy) with Server Version Banners and Directory Listing Disabled" in controls[1][1]
    assert controls[1][2] == "NIST SP 800-44"
    assert "Reverse-Proxy Origin Shielding Enforced so Backend Web Servers Accept Ingress Only from Verified WAF/Load-Balancer IPs or mTLS Origin Certs" in controls[2][1]
    assert controls[2][2] == "NIST SP 800-44"
    assert "L7 Rate Limiting, Bot Mitigation, and DDoS Volumetric/Slowloris Thresholds Configured and Tested Across Public Endpoints" in controls[3][1]
    assert controls[3][2] == "OWASP"
    assert "Quarterly WAF Rulebase Tuning, False-Positive Suppression, and HTTP Security Header Compliance Review Completed Within 90 Days" in controls[4][1]
    assert controls[4][2] == "NIST SP 800-44"
    assert "Least-Privilege Non-Root Web Daemon Execution, Read-Only Document Roots, and Immutable WAF Block/Access Logs Forwarded to SIEM Verified" in controls[5][1]
    assert controls[5][2] == "NIST SP 800-44"
    assert tuple(kcontracts.GOVCON_NIST80044_WEBSERVER_WAF_HARDENING_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_NIST80044_WEBSERVER_WAF_HARDENING_REVIEW_MAX_AGE_DAYS == 90


def test_builder_signature_matches_spec():
    params = inspect.signature(kcontracts.build_govcon_nist80044_webserver_waf_hardening_audit).parameters
    assert list(params) == ["s", "org_id", "status", "webserver_tier", "program_code", "limit"]
    for name in ("status", "webserver_tier", "program_code", "limit"):
        assert params[name].kind == inspect.Parameter.KEYWORD_ONLY
        assert params[name].default is None


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT program_code, webserver_tier, contract_value_usd "
                         "FROM k_govcon_nist80044_webserver_waf_hardening_audits WHERE org_id=1 ORDER BY program_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["federal_public_portal_waf", "defense_dmz_reverse_proxy",
                                    "enterprise_customer_edge_waf", "api_ingress_reverse_proxy",
                                    "internal_intranet_webserver", "federal_public_portal_waf"]
    assert sum(r[2] for r in rows) == 920000000.0


def test_seed_function_called_from_main():
    mod = _load_seed()
    params = list(inspect.signature(getattr(mod, SEED_FN)).parameters)
    assert params == ["s", "org", "A"]
    assert SEED_FN + "(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_rollup_math(monkeypatch):
    sm = _get(_seeded(monkeypatch))["summary"]
    assert sm["total_records"] == 6
    assert sm["compliant_count"] == 2
    assert sm["at_risk_count"] == 2
    assert sm["non_compliant_count"] == 2
    assert sm["portfolio_value_usd"] == 920000000.0
    assert sm["at_risk_value_usd"] == 520000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [180000000.0, 220000000.0]
    assert sorted(by["at_risk"]) == [140000000.0, 160000000.0]
    assert sorted(by["non_compliant"]) == [100000000.0, 120000000.0]
    assert sum(by["compliant"]) == 400000000.0
    assert sum(by["at_risk"]) == 300000000.0
    assert sum(by["non_compliant"]) == 220000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 520000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in ("WAF-R01", "WAF-R02", "WAF-R06"):
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    for cid in ("WAF-R03", "WAF-R04"):
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["WAF-R05"]["failing_count"] == 0 and roll["WAF-R05"]["at_risk_count"] == 2
    assert roll["WAF-R05"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "WAF-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["webserver_tier"] == "federal_public_portal_waf"
    assert a["waf_review_age_days"] == 20
    assert a["public_endpoint_count"] == 8.0 and a["waf_rule_count"] == 2.0
    assert a["inline_waf_blocking_crs_enforced"] == 1 and a["least_privilege_daemon_siem_logs_verified"] == 1
    assert a["contract_value_usd"] == 220000000.0
    assert "Federal Public Portal WAF" in a["webserver_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "WAF-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["webserver_tier"] == "defense_dmz_reverse_proxy"
    assert b["waf_review_age_days"] == 45
    assert b["contract_value_usd"] == 180000000.0
    assert "Defense DMZ Reverse Proxy" in b["webserver_name"]


def test_seeded_at_risk_stale_waf_review_enterprise_customer_edge_waf(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "WAF-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"WAF-R05"}
    assert "quarterly WAF rulebase tuning, false-positive suppression, and HTTP security header compliance review" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-44"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "WAF-R05"
    assert "145 days ago" in x["findings"][0]["message"]
    assert x["webserver_tier"] == "enterprise_customer_edge_waf"
    assert x["waf_review_age_days"] == 145 and x["stale_waf_review"] is True
    assert x["invalid_webserver_tier"] is False
    assert x["control_results"]["WAF-R05"] == "at_risk"
    assert x["control_results"]["WAF-R04"] == "pass"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 160000000.0


def test_seeded_at_risk_stale_waf_review_api_ingress_reverse_proxy(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "WAF-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"WAF-R05"}
    assert "quarterly WAF rulebase tuning, false-positive suppression, and HTTP security header compliance review" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-44"
    assert x["findings"][0]["control"] == "WAF-R05"
    assert "120 days ago" in x["findings"][0]["message"]
    assert x["webserver_tier"] == "api_ingress_reverse_proxy"
    assert x["waf_review_age_days"] == 120 and x["stale_waf_review"] is True
    assert x["control_results"]["WAF-R05"] == "at_risk"
    assert x["contract_value_usd"] == 140000000.0


def test_seeded_non_compliant_waf_blocking_headers_and_daemon_logs(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "WAF-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"WAF-R01", "WAF-R02", "WAF-R06"}
    assert {f["severity"] for f in x["findings"]} == {"critical", "high"}
    assert {f["control"] for f in x["findings"]} == {"WAF-R01", "WAF-R02", "WAF-R06"}
    assert x["webserver_tier"] == "internal_intranet_webserver"
    assert x["public_endpoint_count"] == 3.0 and x["waf_rule_count"] == 9.0
    assert x["control_results"]["WAF-R01"] == "fail"
    assert x["control_results"]["WAF-R02"] == "fail"
    assert x["control_results"]["WAF-R06"] == "fail"
    assert x["control_results"]["WAF-R03"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 120000000.0


def test_seeded_non_compliant_origin_shielding_and_rate_limiting(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "WAF-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"WAF-R03", "WAF-R04"}
    assert {f["control"] for f in x["findings"]} == {"WAF-R03", "WAF-R04"}
    assert x["finding_count"] == 2
    assert {f["severity"] for f in x["findings"]} == {"high"}
    assert any("reverse-proxy origin shielding is not enforced so backend web servers accept ingress only" in f["message"] for f in x["findings"])
    assert any("L7 rate limiting, bot mitigation, and DDoS volumetric/slowloris thresholds" in f["message"] for f in x["findings"])
    assert x["reverse_proxy_origin_shielding_enforced"] == 0 and x["l7_rate_limit_bot_ddos_configured"] == 0
    assert x["inline_waf_blocking_crs_enforced"] == 1 and x["strict_http_security_headers_enforced"] == 1
    assert x["least_privilege_daemon_siem_logs_verified"] == 1
    assert x["control_results"]["WAF-R03"] == "fail"
    assert x["control_results"]["WAF-R04"] == "fail"
    assert x["webserver_tier"] == "federal_public_portal_waf"
    assert x["contract_value_usd"] == 100000000.0


@pytest.mark.parametrize("col,code,control,severity", [
    ("inline_waf_blocking_crs_enforced", "WAF-R01", "WAF-R01", "critical"),
    ("strict_http_security_headers_enforced", "WAF-R02", "WAF-R02", "high"),
    ("reverse_proxy_origin_shielding_enforced", "WAF-R03", "WAF-R03", "high"),
    ("l7_rate_limit_bot_ddos_configured", "WAF-R04", "WAF-R04", "high"),
    ("least_privilege_daemon_siem_logs_verified", "WAF-R06", "WAF-R06", "high"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control, severity):
    bad = 0
    d = _get(_custom(monkeypatch, [("BAD", {col: bad}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == severity and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_public_endpoint_and_waf_rule_counts_reported_on_findings(monkeypatch):
    d = _get(_custom(monkeypatch, [("METRICS", {"inline_waf_blocking_crs_enforced": 0,
                                               "public_endpoint_count": 30.0, "waf_rule_count": 45.0,
                                               "last_waf_review_date": _ago(200)})]))
    x = _one(d, "METRICS")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"WAF-R01", "WAF-R05"}
    msgs = {f["code"]: f["message"] for f in x["findings"]}
    assert "public endpoints 30.0" in msgs["WAF-R01"]
    assert "WAF rules 45.0" in msgs["WAF-R01"]
    assert {f["clause_ref"] for f in x["findings"]} == {"OWASP", "NIST SP 800-44"}


def test_waf_review_90_day_limit_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D90", {"last_waf_review_date": _ago(90)}),
        ("D91", {"last_waf_review_date": _ago(91)}),
        ("MISSING", {"last_waf_review_date": None}),
        ("BAD", {"last_waf_review_date": "2026-13-01"}),
    ]))
    assert _one(d, "D90")["status"] == "compliant" and _one(d, "D90")["stale_waf_review"] is False
    assert _one(d, "D90")["waf_review_age_days"] == 90
    for k in ("D91", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"WAF-R05"}, k
    assert _one(d, "MISSING")["waf_review_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D91")["waf_review_age_days"] == 91
    assert _one(d, "D91")["control_results"]["WAF-R05"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_invalid_webserver_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"webserver_tier": "tier_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"webserver_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"WAF-R05"}
    assert x["invalid_webserver_tier"] is True
    assert x["control_results"]["WAF-R05"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_webserver_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"webserver_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"webserver_tier": "Api-Ingress-Reverse-Proxy"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["webserver_tier"] == "api_ingress_reverse_proxy"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"webserver_tier": "Defense-Dmz-Reverse-Proxy"})]))
    assert _one(d2, "TIER-ALT2")["webserver_tier"] == "defense_dmz_reverse_proxy"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"least_privilege_daemon_siem_logs_verified": 0, "last_waf_review_date": None, "webserver_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"WAF-R05", "WAF-R06"}
    assert x["finding_count"] == 3
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c


def test_webserver_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, webserver_tier="federal_public_portal_waf")) == ["WAF-06", "WAF-01"]
    d = _get(client, webserver_tier="api_ingress_reverse_proxy")
    assert _keys(d) == ["WAF-04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["webserver_tier"] == "api_ingress_reverse_proxy"
    assert _keys(_get(client, webserver_tier="Federal-Public-Portal-Waf")) == ["WAF-06", "WAF-01"]
    assert _get(client, webserver_tier="defense_dmz_reverse_proxy")["summary"]["total_records"] == 1
    assert _get(client, webserver_tier="enterprise_customer_edge_waf")["summary"]["total_records"] == 1
    assert _get(client, webserver_tier="internal_intranet_webserver")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["WAF-05", "WAF-06"]
    assert _keys(_get(client, status="at_risk")) == ["WAF-03", "WAF-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["WAF-01", "WAF-02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", webserver_tier="internal_intranet_webserver")["summary"]["total_records"] == 1


def test_program_code_filter(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, program_code="WAF-05")
    assert _keys(d) == ["WAF-05"] and d["filters"]["program_code"] == "WAF-05"
    assert d["summary"]["non_compliant_count"] == 1
    assert _keys(_get(client, program_code="waf-02")) == ["WAF-02"]
    assert _get(client, program_code="WAF-99")["summary"]["total_records"] == 0
    d = kcontracts.build_govcon_nist80044_webserver_waf_hardening_audit(None, 1, program_code="WAF-03")
    assert _keys(d) == ["WAF-03"] and d["summary"]["at_risk_count"] == 1


def test_limit_caps_returned_records(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, limit=2)
    assert _keys(d) == ["WAF-05", "WAF-06"]
    assert d["summary"]["total_records"] == 2 and d["summary"]["matched_records"] == 6
    assert d["filters"]["limit"] == 2
    assert len(d["findings"]) == sum(x["finding_count"] for x in d["records"])
    d = _get(client, limit=3, status="at_risk")
    assert _keys(d) == ["WAF-03", "WAF-04"] and d["summary"]["matched_records"] == 2
    for bad in ("0", "-4", "abc"):
        d = _get(client, limit=bad)
        assert d["summary"]["total_records"] == 6 and d["filters"]["limit"] is None, bad
    d = kcontracts.build_govcon_nist80044_webserver_waf_hardening_audit(None, 1, limit=1)
    assert _keys(d) == ["WAF-05"]


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", webserver_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"webserver_tier": None, "status": None, "program_code": None, "limit": None}


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_nist80044_webserver_waf_hardening_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# NIST SP 800-44 & OWASP Enterprise Public Web Server, Reverse-Proxy & WAF Hardening Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "920000000.0" in body and "520000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "WAF-01" in r2.text and "WAF-05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, reverse_proxy_origin_shielding_enforced=0)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert sorted(_keys(d)) == ["ORGB-01", "ORGB-02"]
    assert d["org_id"] == 2 and d["summary"]["portfolio_value_usd"] == 10000.0
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_value_usd"] == 6000.0
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _keys(d) == ["ORGA-01"] and d["summary"]["compliant_count"] == 1
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["summary"]["total_records"] == 0


def test_builder_without_org_returns_empty():
    d = kcontracts.build_govcon_nist80044_webserver_waf_hardening_audit(None, None)
    assert d["records"] == [] and d["org_id"] is None
    assert d["summary"]["total_records"] == 0


def test_scope_requested_is_compliance_read(monkeypatch):
    with conn() as c:
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]


def test_endpoint_requires_authentication():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def test_api_spec_presence_and_single_objects_once():
    assert KEY in apispec.PUBLIC
    assert apispec.PUBLIC[KEY]["scope"] == "compliance:read"
    assert KEY in apispec._EXTRA_TREES
    assert KEY in apispec.SINGLE_OBJECTS
    src = (ROOT / "app/p4/apispec.py").read_text()
    assert src.count("SINGLE_OBJECTS = ") == 1
    assert URL in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert URL in (ROOT / "docs/api/README.md").read_text()


def test_findings_are_flat_and_reference_clauses(monkeypatch):
    d = _get(_seeded(monkeypatch))
    assert d["findings"]
    for f in d["findings"]:
        assert set(f) == {"code", "severity", "control", "program_code", "webserver_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["program_code"] for f in d["findings"]} == {"WAF-03", "WAF-04", "WAF-05", "WAF-06"}
    assert d["findings"][0]["program_code"] == "WAF-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("NIST SP 800-44", "OWASP"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v4420_govcon_nist80044_webserver_waf_hardening_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_nist80044_webserver_waf_hardening_audit)
    src += inspect.getsource(kcontracts._waf4420_rows)
    assert "FROM k_govcon_nist80044_webserver_waf_hardening_audits WHERE org_id = ?" in src
    assert "ensure_govcon_nist80044_webserver_waf_hardening_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_nist80044_webserver_waf_hardening_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_nist80044_webserver_waf_hardening_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_nist80044_webserver_waf_hardening_audit).lower()
    block += kcontracts.GOVCON_NIST80044_WEBSERVER_WAF_HARDENING_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_NIST80044_WEBSERVER_WAF_HARDENING_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_NIST80044_WEBSERVER_WAF_HARDENING_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
