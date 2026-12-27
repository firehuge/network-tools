"""Tests for v26.10 Enterprise GovCon FedRAMP 20x Key Security Metrics (KSI), Monthly ConMon Delivery, 30/90/180-Day Vulnerability Remediation SLAs, Significant Change Request (SCR), 3PAO Annual Assessment & Machine-Readable OSCAL Package Auditor."""
import datetime as dt
import importlib.util
import os
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2610_frx_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-fedramp20x-conmon-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_fedramp20x_conmon_packages"
COLUMNS = (
    "id", "org_id", "contract_id", "pkg_ref", "cso_name", "impact_level", "fedramp_track", "annual_arr_usd",
    "ksi_pass_pct", "oscal_machine_readable_valid", "monthly_conmon_delivered", "overdue_high_vuln_count",
    "overdue_moderate_vuln_count", "unapproved_sig_change_count", "threepao_annual_due", "fips140_crypto_verified",
    "notes", "created_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_packages", "compliant_count", "at_risk_count", "non_compliant_count",
    "overdue_high_vuln_total", "overdue_moderate_vuln_total", "unapproved_scr_total", "oscal_invalid_count",
    "fips_gap_count", "avg_ksi_pass_pct", "total_annual_arr_usd", "at_risk_annual_arr_usd",
    "fedramp20x_readiness_pct",
)
CLAUSE_REFS = ["FedRAMP 20x KSI", "FedRAMP Rev 5 ConMon", "NIST SP 800-53 Rev 5", "OSCAL 1.1.2", "FIPS 140-3"]
SEED_REFS = ["FRX-01", "FRX-02", "FRX-03", "FRX-04", "FRX-05", "FRX-06"]
SEVERITY_SORTED = ["FRX-04", "FRX-05", "FRX-06", "FRX-03", "FRX-01", "FRX-02"]


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ahead(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_govcon_fedramp20x_conmon_packages_table()
    c.execute("DELETE FROM k_govcon_fedramp20x_conmon_packages")


def _row(c, ref, **kw):
    # Default: Moderate FedRAMP 20x offering, full KSI pass rate, clean checks, 3PAO assessment far ahead.
    row = dict(
        org_id=1, contract_id=None, pkg_ref=ref, cso_name="Test Mission Cloud",
        impact_level="moderate", fedramp_track="fedramp_20x", annual_arr_usd=100000.0, ksi_pass_pct=100.0,
        oscal_machine_readable_valid=1, monthly_conmon_delivered=1, overdue_high_vuln_count=0,
        overdue_moderate_vuln_count=0, unapproved_sig_change_count=0, threepao_annual_due=_ahead(300),
        fips140_crypto_verified=1, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, ref):
    return next(x for x in d["packages"] if x["pkg_ref"] == ref)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _refs(d):
    return [x["pkg_ref"] for x in d["packages"]]


def _seed_demo_rows():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2610_frx", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_fedramp20x_conmon_packages(s, 1, {})


def _seeded(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    return TestClient(fastapi_app)


def test_schema_columns_unique_index_and_empty_org(monkeypatch):
    with conn() as c:
        _reset(c)
        info = c.execute("PRAGMA table_info(k_govcon_fedramp20x_conmon_packages)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_fedramp20x_conmon_packages)").fetchall() if r[2]]
        assert "ux_k_govcon_fedramp20x_conmon_packages_org_ref" in idx
        defaults = {r[1]: r[4] for r in info}
        assert "moderate" in str(defaults["impact_level"])
        assert "fedramp_20x" in str(defaults["fedramp_track"])
        assert str(defaults["ksi_pass_pct"]) == "100.0"
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["packages"] == [] and d["findings"] == []
    sm = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in sm, k
    assert sm["total_packages"] == 0 and sm["total_annual_arr_usd"] == 0.0
    assert sm["at_risk_annual_arr_usd"] == 0.0 and sm["overdue_high_vuln_total"] == 0
    assert sm["avg_ksi_pass_pct"] == 100.0
    assert sm["fedramp20x_readiness_pct"] == 100.0
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert d["filters"] == {"impact_level": None, "fedramp_track": None, "status": None}
    for k in ("generated_at", "as_of_date", "org_id", "filters", "summary", "packages", "findings", "clause_refs"):
        assert k in d, k


def test_unique_index_blocks_duplicate_ref_per_org():
    with conn() as c:
        _reset(c)
        _row(c, "U-01")
        _row(c, "U-01", org_id=2)
        try:
            _row(c, "U-01")
            dup = False
        except Exception:
            dup = True
        assert dup
        n = c.execute("SELECT COUNT(*) FROM k_govcon_fedramp20x_conmon_packages").fetchone()[0]
    assert n == 2


def test_seed_idempotent_six_packages(monkeypatch):
    client = _seeded(monkeypatch)
    _seed_demo_rows()
    _seed_demo_rows()
    d = _get(client)
    assert sorted(_refs(d)) == SEED_REFS
    assert d["summary"]["total_packages"] == 6
    with conn() as c:
        n = c.execute("SELECT COUNT(*) FROM k_govcon_fedramp20x_conmon_packages WHERE org_id=1").fetchone()[0]
    assert n == 6
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "def seed_govcon_fedramp20x_conmon_packages(s, org, A):" in src
    assert "        seed_govcon_fedramp20x_conmon_packages(s, org, A)" in src


def test_seeded_summary_rollup_avg_ksi_and_arr_math(monkeypatch):
    d = _get(_seeded(monkeypatch))
    assert _refs(d) == SEVERITY_SORTED
    sm = d["summary"]
    assert sm["total_packages"] == 6
    assert sm["compliant_count"] == 2 and sm["at_risk_count"] == 1 and sm["non_compliant_count"] == 3
    assert sm["overdue_high_vuln_total"] == 5
    assert sm["overdue_moderate_vuln_total"] == 3
    assert sm["unapproved_scr_total"] == 1
    assert sm["oscal_invalid_count"] == 1
    assert sm["fips_gap_count"] == 1
    # (99.4 + 98.8 + 94.5 + 84.0 + 100.0 + 100.0) / 6 = 576.7 / 6
    assert sm["avg_ksi_pass_pct"] == 96.12
    assert sm["total_annual_arr_usd"] == 38400000.0
    # 4,500,000 + 9,200,000 + 3,600,000 + 1,900,000
    assert sm["at_risk_annual_arr_usd"] == 19200000.0
    assert sm["fedramp20x_readiness_pct"] == 33.3
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["org_id"] == 1
    assert len(d["findings"]) == sum(x["finding_count"] for x in d["packages"])
    assert {f["code"] for f in d["findings"]} == {
        "ksi_pass_rate_watch", "overdue_moderate_vuln_sla_90d", "threepao_annual_due_soon",
        "ksi_pass_rate_below_90pct", "overdue_high_vuln_sla_30d", "unapproved_significant_change",
        "oscal_schema_invalid", "monthly_conmon_missed", "fips140_boundary_gap", "threepao_annual_overdue",
    }
    for f in d["findings"]:
        assert f["clause_ref"].startswith(("FedRAMP", "OSCAL", "FIPS"))
        assert f["severity"] in ("critical", "high", "medium", "low")
        assert f["pkg_ref"] in SEED_REFS


def test_compliant_packages_have_no_findings(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x1, x2 = _one(d, "FRX-01"), _one(d, "FRX-02")
    assert _codes(x1) == set() and x1["status"] == "compliant"
    assert x1["impact_level"] == "moderate" and x1["fedramp_track"] == "fedramp_20x"
    assert x1["annual_arr_usd"] == 6800000.0 and x1["ksi_pass_pct"] == 99.4
    assert x1["days_until_threepao_annual_due"] == 210
    assert _codes(x2) == set() and x2["status"] == "compliant"
    assert x2["impact_level"] == "high" and x2["fedramp_track"] == "rev5_agency"
    assert x2["annual_arr_usd"] == 12400000.0 and x2["ksi_pass_pct"] == 98.8
    assert x2["days_until_threepao_annual_due"] == 240
    for x in (x1, x2):
        assert x["oscal_machine_readable_valid"] == 1 and x["monthly_conmon_delivered"] == 1
        assert x["fips140_crypto_verified"] == 1
        assert x["days_until_threepao_annual_due"] > 180
        assert x["finding_count"] == 0


def test_at_risk_ksi_watch_moderate_sla_and_3pao_due_soon(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "FRX-03")
    assert _codes(x) == {"ksi_pass_rate_watch", "overdue_moderate_vuln_sla_90d", "threepao_annual_due_soon"}
    assert x["status"] == "at_risk"
    assert x["impact_level"] == "moderate" and x["fedramp_track"] == "fedramp_20x"
    assert x["annual_arr_usd"] == 4500000.0 and x["ksi_pass_pct"] == 94.5
    assert x["overdue_moderate_vuln_count"] == 3 and x["days_until_threepao_annual_due"] == 25


def test_non_compliant_ksi_below_90_high_sla_and_unapproved_scr(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "FRX-04")
    assert _codes(x) == {"ksi_pass_rate_below_90pct", "overdue_high_vuln_sla_30d", "unapproved_significant_change"}
    assert x["status"] == "non_compliant"
    assert x["impact_level"] == "high" and x["fedramp_track"] == "fedramp_20x"
    assert x["annual_arr_usd"] == 9200000.0 and x["ksi_pass_pct"] == 84.0
    assert x["overdue_high_vuln_count"] == 4 and x["unapproved_sig_change_count"] == 1


def test_non_compliant_oscal_conmon_and_fips_gaps(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "FRX-05")
    assert _codes(x) == {"oscal_schema_invalid", "monthly_conmon_missed", "fips140_boundary_gap"}
    assert x["status"] == "non_compliant"
    assert x["impact_level"] == "moderate" and x["fedramp_track"] == "rev5_agency"
    assert x["annual_arr_usd"] == 3600000.0
    assert x["oscal_machine_readable_valid"] == 0 and x["monthly_conmon_delivered"] == 0
    assert x["fips140_crypto_verified"] == 0


def test_non_compliant_3pao_overdue_and_high_sla(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "FRX-06")
    assert _codes(x) == {"threepao_annual_overdue", "overdue_high_vuln_sla_30d"}
    assert x["status"] == "non_compliant"
    assert x["impact_level"] == "low" and x["fedramp_track"] == "fedramp_20x"
    assert x["annual_arr_usd"] == 1900000.0 and x["overdue_high_vuln_count"] == 1
    assert x["days_until_threepao_annual_due"] == -14


def test_finding_rules_ksi_and_3pao_window_edges(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "T-KSI-8999", ksi_pass_pct=89.99)
        _row(c, "T-KSI-90", ksi_pass_pct=90.0)
        _row(c, "T-KSI-9799", ksi_pass_pct=97.99)
        _row(c, "T-KSI-98", ksi_pass_pct=98.0)
        _row(c, "T-3PAO-TODAY", threepao_annual_due=_ahead(0))
        _row(c, "T-3PAO-45", threepao_annual_due=_ahead(45))
        _row(c, "T-3PAO-46", threepao_annual_due=_ahead(46))
        _row(c, "T-3PAO-OVERDUE", threepao_annual_due=_ahead(-1))
        _row(c, "T-3PAO-NONE", threepao_annual_due=None)
        _row(c, "T-OSCAL", oscal_machine_readable_valid=0)
        _row(c, "T-CONMON", monthly_conmon_delivered=0)
        _row(c, "T-HIGH", overdue_high_vuln_count=1)
        _row(c, "T-MOD", overdue_moderate_vuln_count=2)
        _row(c, "T-SCR", unapproved_sig_change_count=1)
        _row(c, "T-FIPS", fips140_crypto_verified=0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    x = _one(d, "T-KSI-8999")
    assert _codes(x) == {"ksi_pass_rate_below_90pct"} and x["status"] == "non_compliant"
    for ref in ("T-KSI-90", "T-KSI-9799"):
        assert _codes(_one(d, ref)) == {"ksi_pass_rate_watch"} and _one(d, ref)["status"] == "at_risk", ref
    assert _codes(_one(d, "T-KSI-98")) == set() and _one(d, "T-KSI-98")["status"] == "compliant"
    for ref in ("T-3PAO-TODAY", "T-3PAO-45"):
        assert _codes(_one(d, ref)) == {"threepao_annual_due_soon"} and _one(d, ref)["status"] == "at_risk", ref
    for ref in ("T-3PAO-46", "T-3PAO-NONE"):
        assert _codes(_one(d, ref)) == set() and _one(d, ref)["status"] == "compliant", ref
    assert _one(d, "T-3PAO-NONE")["days_until_threepao_annual_due"] is None
    x = _one(d, "T-3PAO-OVERDUE")
    assert _codes(x) == {"threepao_annual_overdue"} and x["status"] == "non_compliant"
    for ref, code in (("T-OSCAL", "oscal_schema_invalid"), ("T-CONMON", "monthly_conmon_missed"),
                      ("T-HIGH", "overdue_high_vuln_sla_30d"), ("T-SCR", "unapproved_significant_change"),
                      ("T-FIPS", "fips140_boundary_gap")):
        assert _codes(_one(d, ref)) == {code} and _one(d, ref)["status"] == "non_compliant", ref
    x = _one(d, "T-MOD")
    assert _codes(x) == {"overdue_moderate_vuln_sla_90d"} and x["status"] == "at_risk"


def test_filter_impact_level(monkeypatch):
    client = _seeded(monkeypatch)
    assert sorted(_refs(_get(client, impact_level="moderate"))) == ["FRX-01", "FRX-03", "FRX-05"]
    assert sorted(_refs(_get(client, impact_level="HIGH"))) == ["FRX-02", "FRX-04"]
    d = _get(client, impact_level="low")
    assert _refs(d) == ["FRX-06"] and d["filters"]["impact_level"] == "low"
    assert d["summary"]["total_annual_arr_usd"] == 1900000.0
    assert _get(client, impact_level="li-saas")["packages"] == []
    assert _get(client, impact_level="bogus")["filters"]["impact_level"] is None


def test_filter_fedramp_track(monkeypatch):
    client = _seeded(monkeypatch)
    assert sorted(_refs(_get(client, fedramp_track="fedramp_20x"))) == ["FRX-01", "FRX-03", "FRX-04", "FRX-06"]
    d = _get(client, fedramp_track="rev5-agency")
    assert sorted(_refs(d)) == ["FRX-02", "FRX-05"] and d["filters"]["fedramp_track"] == "rev5_agency"
    assert d["summary"]["total_annual_arr_usd"] == 16000000.0


def test_filter_status(monkeypatch):
    client = _seeded(monkeypatch)
    assert _refs(_get(client, status="compliant")) == ["FRX-01", "FRX-02"]
    assert _refs(_get(client, status="at_risk")) == ["FRX-03"]
    d = _get(client, status="non-compliant")
    assert _refs(d) == ["FRX-04", "FRX-05", "FRX-06"] and d["filters"]["status"] == "non_compliant"
    assert d["summary"]["fedramp20x_readiness_pct"] == 0.0
    assert _refs(_get(client, impact_level="moderate", status="non_compliant")) == ["FRX-05"]


def test_multi_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    with conn() as c:
        _row(c, "ORG2-01", org_id=2, annual_arr_usd=500000.0, ksi_pass_pct=50.0)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert _refs(d) == ["ORG2-01"] and d["org_id"] == 2
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["total_annual_arr_usd"] == 500000.0
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert sorted(_refs(d)) == SEED_REFS
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["packages"] == []
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["packages"] == []


def test_scope_is_compliance_read(monkeypatch):
    seen = _auth(monkeypatch, org=1)
    _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]


def test_unauthenticated_and_wrong_scope_rejected():
    import hashlib
    import time

    client = TestClient(fastapi_app)
    r = client.get(URL)
    assert r.status_code == 401, r.text
    with conn() as c:
        c.execute("CREATE TABLE IF NOT EXISTS api_tokens(token_hash TEXT PRIMARY KEY, client_id TEXT, org_id INTEGER, "
                  "scopes TEXT, exp REAL)")
        cols = {row[1] for row in c.execute("PRAGMA table_info(api_tokens)").fetchall()}
        for col, decl in (("kind", "TEXT"), ("revoked", "INTEGER"), ("allow_ips", "TEXT")):
            if col not in cols:
                c.execute("ALTER TABLE api_tokens ADD COLUMN " + col + " " + decl)
        for raw, scopes in (("v2610-frx-wrong-scope", "assets:read"),):
            c.execute("INSERT OR REPLACE INTO api_tokens(token_hash, client_id, org_id, scopes, exp) VALUES(?,?,?,?,?)",
                      (hashlib.sha256(raw.encode()).hexdigest(), "v2610-test", 1, scopes, time.time() + 3600))
    r = client.get(URL, headers={"Authorization": "Bearer not-a-real-token"})
    assert r.status_code == 401, r.text
    r = client.get(URL, headers={"Authorization": "Bearer v2610-frx-wrong-scope"})
    assert r.status_code == 403, r.text


def test_api_spec_presence():
    assert KEY in apispec.PUBLIC
    assert apispec.PUBLIC[KEY]["scope"] == "compliance:read"
    assert KEY in apispec._EXTRA_TREES
    assert KEY in apispec.SINGLE_OBJECTS
    src = (ROOT / "app/p4/apispec.py").read_text()
    assert src.count("SINGLE_OBJECTS = ") == 1
    spec = (ROOT / "docs/api/openapi-v1.json").read_text()
    assert URL in spec
    assert URL in (ROOT / "docs/api/README.md").read_text()
