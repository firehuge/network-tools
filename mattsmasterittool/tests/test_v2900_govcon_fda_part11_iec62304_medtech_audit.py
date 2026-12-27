"""Tests for v29.00 GovCon FDA 21 CFR Part 11, IEC 62304 & FD&C Section 524B Medical-Device & Life-Sciences Cyber Compliance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2900_fda_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_fda_part11_iec62304_medtech_audits"

URL = "/api/v1/contracts/govcon-fda-part11-iec62304-medtech-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_fda_part11_iec62304_medtech_audits"
COLUMNS = (
    "id", "org_id", "medtech_key", "contract_id", "system_name", "iec62304_class",
    "part11_audit_trail_immutable", "part11_esig_unique_mfa", "csv_iq_oq_pq_current", "sec524b_sbom_published",
    "last_cyber_pen_test_date", "open_critical_cves_over_30d", "contract_value_usd", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_fda_part11_iec62304_medtech_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_systems", "compliant", "at_risk", "non_compliant", "missing_audit_trail_count", "missing_esig_mfa_count",
    "stale_csv_count", "missing_sec524b_sbom_count", "stale_pen_test_count", "total_open_critical_cves_over_30d",
    "total_contract_value_usd", "at_risk_or_non_compliant_usd", "readiness_pct",
)
CLAUSE_REFS = ["21 CFR 11.10(a)", "21 CFR 11.10(e)", "21 CFR 11.200", "IEC 62304", "FD&C Section 524B"]
SEED_KEYS = ["FDA-01", "FDA-02", "FDA-03", "FDA-04", "FDA-05", "FDA-06"]
SEVERITY_SORTED = ["FDA-05", "FDA-06", "FDA-03", "FDA-04", "FDA-01", "FDA-02"]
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
    kcontracts.ensure_govcon_fda_part11_iec62304_medtech_audits_table()
    c.execute("DELETE FROM k_govcon_fda_part11_iec62304_medtech_audits")


def _row(c, key, **kw):
    # Default: healthy class C system, immutable Part 11 audit trail, unique 2-component e-sig, CSV IQ/OQ/PQ
    # current, Section 524B SBOM published, cyber pen test 30 days ago, no open critical CVEs, 1,000,000 USD.
    row = dict(
        org_id=1, medtech_key=key, contract_id=None, system_name="Test Medical Device System",
        iec62304_class="class_c", part11_audit_trail_immutable=1, part11_esig_unique_mfa=1,
        csv_iq_oq_pq_current=1, sec524b_sbom_published=1, last_cyber_pen_test_date=_ago(30),
        open_critical_cves_over_30d=0, contract_value_usd=1000000.0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["systems"] if x["medtech_key"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["medtech_key"] for x in d["systems"]]


def _load_seed():
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2900_fda", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_fda_part11_iec62304_medtech_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_fda_part11_iec62304_medtech_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_fda_part11_iec62304_medtech_audits_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        for col in ("part11_audit_trail_immutable", "part11_esig_unique_mfa", "csv_iq_oq_pq_current",
                    "sec524b_sbom_published"):
            assert float(defaults[col]) == 1.0, col
        assert float(defaults["open_critical_cves_over_30d"]) == 0.0
        assert float(defaults["contract_value_usd"]) == 0.0
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "medtech_key", "system_name", "iec62304_class"):
            assert notnull[col] == 1, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_fda_part11_iec62304_medtech_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_fda_part11_iec62304_medtech_audits")
    kcontracts.ensure_govcon_fda_part11_iec62304_medtech_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_fda_part11_iec62304_medtech_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["systems"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_fda_part11_iec62304_medtech_audits_table()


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
    assert d["systems"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    for k in SUMMARY_KEYS:
        assert sm[k] == 0, k
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == TODAY.isoformat()
    assert d["filters"] == {"iec62304_class": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "systems", "findings", "clause_refs"):
        assert k in d, k
    assert "generated" + "_at" not in d


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT medtech_key, iec62304_class, contract_value_usd "
                         "FROM k_govcon_fda_part11_iec62304_medtech_audits WHERE org_id=1 ORDER BY medtech_key").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["class_c", "class_b", "class_b", "class_a", "class_c", "class_b"]
    assert sum(r[2] for r in rows) == 600000000.0


def test_seed_function_called_from_main():
    mod = _load_seed()
    params = list(inspect.signature(getattr(mod, SEED_FN)).parameters)
    assert params == ["s", "org", "A"]
    assert SEED_FN + "(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_rollup_math(monkeypatch):
    sm = _get(_seeded(monkeypatch))["summary"]
    assert sm["total_systems"] == 6
    assert sm["compliant"] == 2
    assert sm["at_risk"] == 2
    assert sm["non_compliant"] == 2
    assert sm["missing_audit_trail_count"] == 1
    assert sm["missing_esig_mfa_count"] == 1
    assert sm["stale_csv_count"] == 1
    assert sm["missing_sec524b_sbom_count"] == 2
    assert sm["stale_pen_test_count"] == 1
    assert sm["total_open_critical_cves_over_30d"] == 2
    assert sm["total_contract_value_usd"] == 600000000.0
    assert sm["at_risk_or_non_compliant_usd"] == 360000000.0
    assert sm["readiness_pct"] == 33.3


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_fda01_infusion_pump_and_fda02_edc(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "FDA-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["iec62304_class"] == "class_c" and a["part11_audit_trail_immutable"] == 1
    assert a["cyber_pen_test_age_days"] == 90 and a["contract_value_usd"] == 145000000.0
    assert "Smart Infusion Pump Fleet" in a["system_name"]
    b = _one(d, "FDA-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["iec62304_class"] == "class_b" and b["cyber_pen_test_age_days"] == 130
    assert b["sec524b_sbom_published"] == 1 and b["contract_value_usd"] == 95000000.0
    assert "EDC" in b["system_name"]


def test_seeded_at_risk_fda03_stale_pen_test(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "FDA-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_pen_test"}
    assert x["findings"][0]["clause_ref"] == "FD&C Section 524B"
    assert x["findings"][0]["severity"] == "medium"
    assert "420 days ago" in x["findings"][0]["message"]
    assert x["cyber_pen_test_age_days"] == 420 and x["stale_pen_test"] is True
    assert "MRI Console" in x["system_name"]
    assert x["contract_value_usd"] == 80000000.0


def test_seeded_at_risk_fda04_class_a_missing_sbom(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "FDA-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"missing_sec524b_sbom"}
    assert x["findings"][0]["clause_ref"] == "FD&C Section 524B"
    assert x["findings"][0]["severity"] == "medium"
    assert x["iec62304_class"] == "class_a" and x["sec524b_sbom_published"] == 0
    assert x["cyber_pen_test_age_days"] == 110 and x["stale_pen_test"] is False
    assert x["contract_value_usd"] == 40000000.0


def test_seeded_non_compliant_fda05_audit_trail_sbom_and_cves(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "FDA-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_audit_trail", "missing_sec524b_sbom", "open_critical_cves_over_30d"}
    assert {f["clause_ref"] for f in x["findings"]} == {"21 CFR 11.10(e)", "FD&C Section 524B"}
    assert x["part11_audit_trail_immutable"] == 0 and x["sec524b_sbom_published"] == 0
    assert x["open_critical_cves_over_30d"] == 2 and x["part11_esig_unique_mfa"] == 1
    assert x["cyber_pen_test_age_days"] == 100 and x["contract_value_usd"] == 130000000.0
    assert "Cardiac Telemetry Hub" in x["system_name"]


def test_seeded_non_compliant_fda06_esig_and_csv(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "FDA-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_esig_mfa", "stale_csv"}
    assert {f["clause_ref"] for f in x["findings"]} == {"21 CFR 11.200", "21 CFR 11.10(a)"}
    assert x["part11_esig_unique_mfa"] == 0 and x["csv_iq_oq_pq_current"] == 0
    assert x["part11_audit_trail_immutable"] == 1 and x["sec524b_sbom_published"] == 1
    assert x["cyber_pen_test_age_days"] == 85 and x["contract_value_usd"] == 110000000.0


def test_part11_audit_trail_not_immutable_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("TRAIL-BAD", {"part11_audit_trail_immutable": 0}), ("TRAIL-OK", {})]))
    x = _one(d, "TRAIL-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_audit_trail"}
    assert x["findings"][0]["clause_ref"] == "21 CFR 11.10(e)"
    assert x["findings"][0]["severity"] == "high"
    assert _one(d, "TRAIL-OK")["status"] == "compliant"
    assert d["summary"]["missing_audit_trail_count"] == 1


def test_part11_esig_unique_mfa_missing_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("ESIG-BAD", {"part11_esig_unique_mfa": 0}), ("ESIG-OK", {})]))
    x = _one(d, "ESIG-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_esig_mfa"}
    assert x["findings"][0]["clause_ref"] == "21 CFR 11.200"
    assert "2 distinct" in x["findings"][0]["message"]
    assert _one(d, "ESIG-OK")["status"] == "compliant"
    assert d["summary"]["missing_esig_mfa_count"] == 1


def test_csv_iq_oq_pq_not_current_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("CSV-BAD", {"csv_iq_oq_pq_current": 0, "iec62304_class": "class_a"}),
        ("CSV-OK", {}),
    ]))
    x = _one(d, "CSV-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"stale_csv"}
    assert x["findings"][0]["clause_ref"] == "21 CFR 11.10(a)"
    assert "IQ/OQ/PQ" in x["findings"][0]["message"]
    assert _one(d, "CSV-OK")["status"] == "compliant"
    assert d["summary"]["stale_csv_count"] == 1


def test_sec524b_sbom_class_c_b_vs_class_a_distinction(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("SBOM-C", {"sec524b_sbom_published": 0, "iec62304_class": "class_c"}),
        ("SBOM-B", {"sec524b_sbom_published": 0, "iec62304_class": "Class B"}),
        ("SBOM-A", {"sec524b_sbom_published": 0, "iec62304_class": "class-a"}),
        ("SBOM-OK", {}),
    ]))
    for k in ("SBOM-C", "SBOM-B"):
        x = _one(d, k)
        assert x["status"] == "non_compliant" and _codes(x) == {"missing_sec524b_sbom"}, k
        assert x["findings"][0]["severity"] == "high"
        assert x["findings"][0]["clause_ref"] == "FD&C Section 524B"
    a = _one(d, "SBOM-A")
    assert a["status"] == "at_risk" and _codes(a) == {"missing_sec524b_sbom"}
    assert a["findings"][0]["severity"] == "medium"
    assert _one(d, "SBOM-OK")["status"] == "compliant"
    assert d["summary"]["missing_sec524b_sbom_count"] == 3
    assert d["summary"]["non_compliant"] == 2 and d["summary"]["at_risk"] == 1


def test_open_critical_cves_over_30d_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("CVE-1", {"open_critical_cves_over_30d": 1}),
        ("CVE-3", {"open_critical_cves_over_30d": 3, "iec62304_class": "class_a"}),
        ("CVE-0", {}),
    ]))
    x = _one(d, "CVE-1")
    assert x["status"] == "non_compliant" and _codes(x) == {"open_critical_cves_over_30d"}
    assert "1 open critical CVE(s)" in x["findings"][0]["message"]
    assert "30-day" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "FD&C Section 524B"
    assert _one(d, "CVE-3")["status"] == "non_compliant"
    assert _one(d, "CVE-0")["status"] == "compliant"
    assert d["summary"]["total_open_critical_cves_over_30d"] == 4


def test_pen_test_staleness_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("P365", {"last_cyber_pen_test_date": _ago(365)}),
        ("P366", {"last_cyber_pen_test_date": _ago(366)}),
        ("MISSING", {"last_cyber_pen_test_date": None}),
        ("BAD", {"last_cyber_pen_test_date": "not-a-date"}),
    ]))
    assert _one(d, "P365")["status"] == "compliant" and _one(d, "P365")["stale_pen_test"] is False
    for k in ("P366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_pen_test"}, k
        assert x["findings"][0]["clause_ref"] == "FD&C Section 524B"
    assert _one(d, "MISSING")["cyber_pen_test_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "P366")["cyber_pen_test_age_days"] == 366
    assert d["summary"]["stale_pen_test_count"] == 3


def test_invalid_iec62304_class_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("CLS-BAD", {"iec62304_class": "class_d"}), ("CLS-OK", {})]))
    x = _one(d, "CLS-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_iec62304_class"}
    assert x["findings"][0]["clause_ref"] == "IEC 62304"
    assert _one(d, "CLS-OK")["status"] == "compliant"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"part11_audit_trail_immutable": 0, "last_cyber_pen_test_date": None,
                   "sec524b_sbom_published": 0, "iec62304_class": "class_a"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_audit_trail", "stale_pen_test", "missing_sec524b_sbom"}
    assert d["summary"]["non_compliant"] == 1 and d["summary"]["at_risk"] == 0
    assert d["summary"]["at_risk_or_non_compliant_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NULLS", {"part11_audit_trail_immutable": None, "part11_esig_unique_mfa": None,
                   "csv_iq_oq_pq_current": None, "sec524b_sbom_published": None,
                   "open_critical_cves_over_30d": None}),
    ]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    assert x["part11_audit_trail_immutable"] == 1 and x["part11_esig_unique_mfa"] == 1
    assert x["csv_iq_oq_pq_current"] == 1 and x["sec524b_sbom_published"] == 1
    assert x["open_critical_cves_over_30d"] == 0


def test_iec62304_class_filter(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, iec62304_class="class_c")
    assert sorted(_keys(d)) == ["FDA-01", "FDA-05"]
    assert d["summary"]["total_systems"] == 2 and d["filters"]["iec62304_class"] == "class_c"
    assert d["summary"]["total_contract_value_usd"] == 275000000.0
    assert sorted(_keys(_get(client, iec62304_class="CLASS-B"))) == ["FDA-02", "FDA-03", "FDA-06"]
    assert _keys(_get(client, iec62304_class="class_a")) == ["FDA-04"]


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["FDA-05", "FDA-06"]
    assert _keys(_get(client, status="at_risk")) == ["FDA-03", "FDA-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["FDA-01", "FDA-02"] and d["summary"]["readiness_pct"] == 100.0
    assert _get(client, status="non-compliant", iec62304_class="class_b")["summary"]["total_systems"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", iec62304_class="class_z")
    assert d["summary"]["total_systems"] == 6
    assert d["filters"] == {"iec62304_class": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, part11_audit_trail_immutable=0)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert sorted(_keys(d)) == ["ORGB-01", "ORGB-02"]
    assert d["org_id"] == 2 and d["summary"]["total_contract_value_usd"] == 10000.0
    assert d["summary"]["non_compliant"] == 1
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _keys(d) == ["ORGA-01"] and d["summary"]["compliant"] == 1
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["summary"]["total_systems"] == 0


def test_missing_org_claim_returns_zeros(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
    monkeypatch.setattr(apiq, "authenticate", lambda req, scope: {"client_id": "test", "scopes": [scope]})
    d = _get(TestClient(fastapi_app))
    assert d["systems"] == [] and d["summary"]["total_systems"] == 0


def test_scope_requested_is_compliance_read(monkeypatch):
    with conn() as c:
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]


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
        assert set(f) == {"code", "severity", "medtech_key", "system_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
    assert {f["medtech_key"] for f in d["findings"]} == {"FDA-03", "FDA-04", "FDA-05", "FDA-06"}
    assert d["findings"][0]["medtech_key"] == "FDA-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v2900_govcon_fda_part11_iec62304_medtech_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_fda_part11_iec62304_medtech_audit)
    assert "FROM k_govcon_fda_part11_iec62304_medtech_audits WHERE org_id = ?" in src
    assert "ensure_govcon_fda_part11_iec62304_medtech_audits_table()" not in src
