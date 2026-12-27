"""Tests for v26.60 Enterprise GovCon ITAR (22 CFR Parts 120-130) & EAR (15 CFR Parts 730-774) DDTC Registration Currency, Technology Control Plan (TCP), Foreign-Person Deemed Export, TAA/MLA & BIS ECCN License, Part 130 Disclosure & Voluntary Self-Disclosure (VSD) Auditor."""
import datetime as dt
import hashlib
import importlib.util
import os
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2660_itar_ear_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"

URL = "/api/v1/contracts/govcon-itar-ear-export-control-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_itar_ear_export_programs"
COLUMNS = (
    "id", "org_id", "contract_id", "export_ref", "program_name", "control_regime", "jurisdiction_code",
    "contract_value_usd", "ddtc_registration_expires", "tcp_signed_and_current",
    "unlicensed_deemed_export_count", "license_or_taa_expires", "part130_disclosure_required",
    "part130_disclosure_filed", "open_vsd_count", "notes", "created_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_itar_ear_export_programs(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_programs", "compliant_count", "at_risk_count", "non_compliant_count", "ddtc_lapsed_count",
    "tcp_gap_count", "unlicensed_deemed_export_total", "expired_license_count", "open_vsd_total",
    "total_contract_value_usd", "at_risk_contract_value_usd", "export_control_readiness_pct",
)
CLAUSE_REFS = ["22 CFR Parts 120-130 (ITAR)", "22 CFR Part 122 (DDTC)", "22 CFR Part 130",
               "15 CFR Parts 730-774 (EAR)", "15 CFR 734.13 (Deemed Export)"]
SEED_REFS = ["EXP-01", "EXP-02", "EXP-03", "EXP-04", "EXP-05", "EXP-06"]
SEVERITY_SORTED = ["EXP-04", "EXP-05", "EXP-06", "EXP-03", "EXP-01", "EXP-02"]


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
    kcontracts.ensure_govcon_itar_ear_export_programs_table()
    c.execute("DELETE FROM k_govcon_itar_ear_export_programs")


def _row(c, ref, **kw):
    # Default: ITAR regime, DDTC registration and TAA valid well beyond the watch windows, TCP current,
    # no unlicensed foreign-person access, no Part 130 disclosure gap and no open Voluntary Self-Disclosure.
    row = dict(
        org_id=1, contract_id=None, export_ref=ref, program_name="Test Export Program", control_regime="itar",
        jurisdiction_code="USML-Cat-XI", contract_value_usd=100000.0, ddtc_registration_expires=_ahead(300),
        tcp_signed_and_current=1, unlicensed_deemed_export_count=0, license_or_taa_expires=_ahead(300),
        part130_disclosure_required=0, part130_disclosure_filed=1, open_vsd_count=0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, ref):
    return next(x for x in d["programs"] if x["export_ref"] == ref)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _refs(d):
    return [x["export_ref"] for x in d["programs"]]


def _seed_demo_rows():
    if not SEED_PATH.exists():
        pytest.skip("scripts/seed_full_demo.py is not part of this tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2660_itar_ear", SEED_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_itar_ear_export_programs(s, 1, {})


def _seeded(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    return TestClient(fastapi_app)


def test_schema_columns_unique_index_and_empty_org(monkeypatch):
    with conn() as c:
        _reset(c)
        info = c.execute("PRAGMA table_info(k_govcon_itar_ear_export_programs)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_itar_ear_export_programs)").fetchall() if r[2]]
        assert "ux_k_govcon_itar_ear_export_programs_org_ref" in idx
        defaults = {r[1]: r[4] for r in info}
        assert "itar" in str(defaults["control_regime"])
        assert str(defaults["tcp_signed_and_current"]) == "1"
        assert str(defaults["unlicensed_deemed_export_count"]) == "0"
        assert str(defaults["part130_disclosure_required"]) == "0"
        assert str(defaults["part130_disclosure_filed"]) == "1"
        assert str(defaults["open_vsd_count"]) == "0"
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["programs"] == [] and d["findings"] == []
    sm = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in sm, k
    assert sm["total_programs"] == 0 and sm["compliant_count"] == 0
    assert sm["ddtc_lapsed_count"] == 0 and sm["open_vsd_total"] == 0
    assert sm["total_contract_value_usd"] == 0.0 and sm["at_risk_contract_value_usd"] == 0.0
    assert sm["export_control_readiness_pct"] == 100.0
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert d["org_id"] == 1
    assert d["filters"] == {"control_regime": None, "status": None}
    for k in ("generated_at", "as_of_date", "org_id", "filters", "summary", "programs", "findings", "clause_refs"):
        assert k in d, k


def test_migrate_calls_ensure_and_ensure_creates_table():
    import inspect
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_itar_ear_export_programs_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_itar_ear_export_programs")
    kcontracts.ensure_govcon_itar_ear_export_programs_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_unique_index_blocks_duplicate_ref_per_org():
    import sqlite3
    with conn() as c:
        _reset(c)
        _row(c, "DUP-01")
        _row(c, "DUP-01", org_id=2)
        try:
            _row(c, "DUP-01")
            raised = False
        except sqlite3.IntegrityError:
            raised = True
        assert raised


def test_seed_idempotent_six_programs():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT export_ref, control_regime, jurisdiction_code, contract_value_usd FROM "
                         "k_govcon_itar_ear_export_programs WHERE org_id=1 ORDER BY export_ref").fetchall()
        total = c.execute("SELECT COUNT(*) FROM k_govcon_itar_ear_export_programs").fetchone()[0]
    assert [r[0] for r in rows] == SEED_REFS
    assert total == 6
    assert [r[1] for r in rows] == ["itar", "ear", "dual_itar_ear", "itar", "itar", "ear"]
    assert [r[2] for r in rows] == ["USML-Cat-XI", "ECCN-5A002", "USML-Cat-XV", "USML-Cat-IV",
                                    "USML-Cat-VIII", "ECCN-3A611"]
    assert round(sum(r[3] for r in rows), 2) == 64500000.0


def test_seeded_summary_rollup_and_contract_value_math(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client)
    sm = d["summary"]
    assert _refs(d) == SEVERITY_SORTED
    assert sm["total_programs"] == 6
    assert sm["compliant_count"] == 2
    assert sm["at_risk_count"] == 1
    assert sm["non_compliant_count"] == 3
    assert sm["ddtc_lapsed_count"] == 1
    assert sm["tcp_gap_count"] == 1
    assert sm["unlicensed_deemed_export_total"] == 2
    assert sm["expired_license_count"] == 1
    assert sm["open_vsd_total"] == 1
    assert sm["total_contract_value_usd"] == 64500000.0
    assert sm["at_risk_contract_value_usd"] == 43800000.0
    assert sm["export_control_readiness_pct"] == 33.3
    assert len(d["findings"]) == sum(x["finding_count"] for x in d["programs"])
    assert d["clause_refs"] == CLAUSE_REFS


def test_compliant_itar_and_ear_programs_have_no_findings(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client)
    a = _one(d, "EXP-01")
    b = _one(d, "EXP-02")
    for x in (a, b):
        assert x["status"] == "compliant" and x["findings"] == []
        assert x["tcp_signed_and_current"] == 1
        assert x["unlicensed_deemed_export_count"] == 0 and x["open_vsd_count"] == 0
    assert a["control_regime"] == "itar" and a["jurisdiction_code"] == "USML-Cat-XI"
    assert a["contract_value_usd"] == 14500000.0
    assert a["ddtc_registration_expires"] == _ahead(240) and a["days_to_ddtc_registration_expiry"] == 240
    assert a["days_to_license_or_taa_expiry"] == 300
    assert b["control_regime"] == "ear" and b["jurisdiction_code"] == "ECCN-5A002"
    assert b["contract_value_usd"] == 6200000.0
    assert b["ddtc_registration_expires"] is None
    assert b["days_to_license_or_taa_expiry"] == 210


def test_at_risk_dual_regime_ddtc_taa_expiring_and_open_vsd(monkeypatch):
    client = _seeded(monkeypatch)
    x = _one(_get(client), "EXP-03")
    assert x["status"] == "at_risk"
    assert x["control_regime"] == "dual_itar_ear"
    assert _codes(x) == {"ddtc_registration_expiring_soon", "export_license_or_taa_expiring_soon",
                         "open_voluntary_self_disclosure"}
    assert x["days_to_ddtc_registration_expiry"] == 30
    assert x["days_to_license_or_taa_expiry"] == 45
    assert x["open_vsd_count"] == 1
    assert x["contract_value_usd"] == 9800000.0


def test_non_compliant_deemed_export_and_tcp_gap(monkeypatch):
    client = _seeded(monkeypatch)
    x = _one(_get(client), "EXP-04")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"unlicensed_deemed_export_exposure", "tcp_missing_or_outdated"}
    assert x["unlicensed_deemed_export_count"] == 2
    assert x["tcp_signed_and_current"] == 0
    assert x["contract_value_usd"] == 18000000.0


def test_non_compliant_ddtc_lapsed_and_missing_part130(monkeypatch):
    client = _seeded(monkeypatch)
    x = _one(_get(client), "EXP-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"ddtc_registration_lapsed", "missing_itar_part130_disclosure"}
    assert x["ddtc_registration_expires"] == _ahead(-12)
    assert x["days_to_ddtc_registration_expiry"] == -12
    assert x["part130_disclosure_required"] == 1 and x["part130_disclosure_filed"] == 0
    assert x["contract_value_usd"] == 11400000.0


def test_non_compliant_ear_bis_license_expired(monkeypatch):
    client = _seeded(monkeypatch)
    x = _one(_get(client), "EXP-06")
    assert x["status"] == "non_compliant"
    assert x["control_regime"] == "ear"
    assert _codes(x) == {"export_license_or_taa_expired"}
    assert x["license_or_taa_expires"] == _ahead(-19)
    assert x["days_to_license_or_taa_expiry"] == -19
    assert x["contract_value_usd"] == 4600000.0


def test_pure_ear_programs_skip_ddtc_registration_rules(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "EAR-NONE", control_regime="ear", ddtc_registration_expires=None)
        _row(c, "EAR-OLD", control_regime="EAR", ddtc_registration_expires=_ahead(-90))
        _row(c, "EAR-SOON", control_regime="ear", ddtc_registration_expires=_ahead(10))
        _row(c, "ITAR-NONE", control_regime="itar", ddtc_registration_expires=None)
        _row(c, "DUAL-NONE", control_regime="dual-itar-ear", ddtc_registration_expires=None)
        _row(c, "ITAR-BAD", control_regime="itar", ddtc_registration_expires="not-a-date")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for ref in ("EAR-NONE", "EAR-OLD", "EAR-SOON"):
        x = _one(d, ref)
        assert x["control_regime"] == "ear"
        assert x["status"] == "compliant" and x["findings"] == [], ref
        assert x["ddtc_registration_lapsed"] is False
    for ref in ("ITAR-NONE", "DUAL-NONE", "ITAR-BAD"):
        x = _one(d, ref)
        assert x["status"] == "non_compliant" and _codes(x) == {"ddtc_registration_lapsed"}, ref
    assert _one(d, "DUAL-NONE")["control_regime"] == "dual_itar_ear"
    assert d["summary"]["ddtc_lapsed_count"] == 3


def test_ddtc_registration_window_boundaries(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "DD-00", ddtc_registration_expires=_ahead(0))
        _row(c, "DD-45", ddtc_registration_expires=_ahead(45))
        _row(c, "DD-46", ddtc_registration_expires=_ahead(46))
        _row(c, "DD-M1", ddtc_registration_expires=_ahead(-1))
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for ref in ("DD-00", "DD-45"):
        x = _one(d, ref)
        assert x["status"] == "at_risk" and _codes(x) == {"ddtc_registration_expiring_soon"}, ref
    x = _one(d, "DD-46")
    assert x["status"] == "compliant" and x["findings"] == []
    x = _one(d, "DD-M1")
    assert x["status"] == "non_compliant" and _codes(x) == {"ddtc_registration_lapsed"}


def test_license_or_taa_window_boundaries(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "LIC-00", license_or_taa_expires=_ahead(0))
        _row(c, "LIC-60", license_or_taa_expires=_ahead(60))
        _row(c, "LIC-61", license_or_taa_expires=_ahead(61))
        _row(c, "LIC-M1", license_or_taa_expires=_ahead(-1))
        _row(c, "LIC-NONE", license_or_taa_expires=None)
        _row(c, "LIC-BAD", license_or_taa_expires="2026/01/01")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for ref in ("LIC-00", "LIC-60"):
        x = _one(d, ref)
        assert x["status"] == "at_risk" and _codes(x) == {"export_license_or_taa_expiring_soon"}, ref
    for ref in ("LIC-61", "LIC-NONE", "LIC-BAD"):
        x = _one(d, ref)
        assert x["status"] == "compliant" and x["findings"] == [], ref
    x = _one(d, "LIC-M1")
    assert x["status"] == "non_compliant" and _codes(x) == {"export_license_or_taa_expired"}
    assert d["summary"]["expired_license_count"] == 1


def test_tcp_part130_deemed_export_and_vsd_rules(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "TCP-0", tcp_signed_and_current=0)
        _row(c, "P130-GAP", part130_disclosure_required=1, part130_disclosure_filed=0)
        _row(c, "P130-OK", part130_disclosure_required=1, part130_disclosure_filed=1)
        _row(c, "P130-NA", part130_disclosure_required=0, part130_disclosure_filed=0)
        _row(c, "DX-1", unlicensed_deemed_export_count=1)
        _row(c, "VSD-2", open_vsd_count=2)
        _row(c, "VSD-TCP", open_vsd_count=1, tcp_signed_and_current=0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _codes(_one(d, "TCP-0")) == {"tcp_missing_or_outdated"}
    assert _one(d, "TCP-0")["status"] == "non_compliant"
    assert _codes(_one(d, "P130-GAP")) == {"missing_itar_part130_disclosure"}
    assert _one(d, "P130-GAP")["status"] == "non_compliant"
    for ref in ("P130-OK", "P130-NA"):
        assert _one(d, ref)["status"] == "compliant", ref
    assert _codes(_one(d, "DX-1")) == {"unlicensed_deemed_export_exposure"}
    assert _one(d, "DX-1")["status"] == "non_compliant"
    vsd = _one(d, "VSD-2")
    assert vsd["status"] == "at_risk" and _codes(vsd) == {"open_voluntary_self_disclosure"}
    # A non-compliant flag outranks an at-risk flag on the same program.
    both = _one(d, "VSD-TCP")
    assert both["status"] == "non_compliant"
    assert _codes(both) == {"open_voluntary_self_disclosure", "tcp_missing_or_outdated"}
    sm = d["summary"]
    assert sm["open_vsd_total"] == 3 and sm["tcp_gap_count"] == 2 and sm["unlicensed_deemed_export_total"] == 1


def test_filter_control_regime(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, control_regime="ear")
    assert _refs(d) == ["EXP-06", "EXP-02"] and d["filters"]["control_regime"] == "ear"
    assert d["summary"]["total_programs"] == 2 and d["summary"]["total_contract_value_usd"] == 10800000.0
    assert _refs(_get(client, control_regime="ITAR")) == ["EXP-04", "EXP-05", "EXP-01"]
    d = _get(client, control_regime="dual-itar-ear")
    assert _refs(d) == ["EXP-03"] and d["filters"]["control_regime"] == "dual_itar_ear"
    assert _get(client, control_regime="bogus")["filters"]["control_regime"] is None
    assert _get(client, control_regime="bogus")["summary"]["total_programs"] == 6


def test_filter_status(monkeypatch):
    client = _seeded(monkeypatch)
    assert _refs(_get(client, status="compliant")) == ["EXP-01", "EXP-02"]
    assert _refs(_get(client, status="at_risk")) == ["EXP-03"]
    d = _get(client, status="non-compliant")
    assert _refs(d) == ["EXP-04", "EXP-05", "EXP-06"] and d["filters"]["status"] == "non_compliant"
    assert d["summary"]["at_risk_contract_value_usd"] == 34000000.0
    assert d["summary"]["export_control_readiness_pct"] == 0.0
    d = _get(client, control_regime="itar", status="non_compliant")
    assert _refs(d) == ["EXP-04", "EXP-05"]
    assert _get(client, status="bogus")["filters"]["status"] is None


def test_multi_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    with conn() as c:
        _row(c, "ORG2-01", org_id=2, contract_value_usd=500000.0, tcp_signed_and_current=0)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert _refs(d) == ["ORG2-01"] and d["org_id"] == 2
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["total_contract_value_usd"] == 500000.0
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert sorted(_refs(d)) == SEED_REFS
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["programs"] == []
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["programs"] == []


def test_scope_is_compliance_read(monkeypatch):
    seen = _auth(monkeypatch, org=1)
    _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]


def test_unauthenticated_and_wrong_scope_rejected():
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
        c.execute("INSERT OR REPLACE INTO api_tokens(token_hash, client_id, org_id, scopes, exp) VALUES(?,?,?,?,?)",
                  (hashlib.sha256(b"v2660-itar-wrong-scope").hexdigest(), "v2660-test", 1, "assets:read",
                   time.time() + 3600))
    r = client.get(URL, headers={"Authorization": "Bearer not-a-real-token"})
    assert r.status_code == 401, r.text
    r = client.get(URL, headers={"Authorization": "Bearer v2660-itar-wrong-scope"})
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


def test_findings_are_flat_and_reference_clauses(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client)
    assert len(d["findings"]) == 8
    for f in d["findings"]:
        assert set(f) == {"code", "severity", "export_ref", "program_name", "message", "clause_ref"}
        assert f["export_ref"] in SEED_REFS
    assert [f["export_ref"] for f in d["findings"]][:2] == ["EXP-04", "EXP-04"]
    assert {f["export_ref"] for f in d["findings"]} == {"EXP-03", "EXP-04", "EXP-05", "EXP-06"}
