"""Tests for v30.20 GovCon EU NIS2 Directive (2022/2555) & DORA (2022/2554) Multinational Enterprise & ICT-Provider Resilience Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3020_nis2dora_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_eu_nis2_dora_ict_resilience_audits"

URL = "/api/v1/contracts/govcon-eu-nis2-dora-ict-resilience-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_eu_nis2_dora_ict_resilience_audits"
COLUMNS = (
    "id", "org_id", "entity_key", "contract_id", "entity_name", "entity_class",
    "ict_third_party_register_current", "supply_chain_clauses_enforced", "management_body_training_done",
    "continuity_failover_plan_verified", "last_tlpt_resilience_test_date", "last_ict_risk_framework_review_date",
    "overdue_24h_early_warning_incidents", "contract_value_usd", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_eu_nis2_dora_ict_resilience_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_entities", "compliant", "at_risk", "non_compliant", "missing_ict_register_count",
    "missing_supply_chain_clauses_count", "missing_mgmt_training_count", "missing_continuity_plan_count",
    "stale_tlpt_test_count", "stale_ict_framework_count", "total_overdue_early_warnings",
    "total_contract_value_usd", "at_risk_or_non_compliant_usd", "readiness_pct",
)
REF_REGISTER = "DORA Art. 28(3)"
REF_SUPPLY = "NIS2 Art. 21(2)(d)"
REF_MGMT = "NIS2 Art. 20(2)"
REF_CONTINUITY = "DORA Art. 11"
REF_TLPT = "DORA Art. 26"
REF_FRAMEWORK = "DORA Art. 6(5)"
REF_EARLY = "NIS2 Art. 23(4)(a)"
CLAUSE_REFS = [REF_REGISTER, REF_SUPPLY, REF_MGMT, REF_CONTINUITY, REF_TLPT, REF_FRAMEWORK, REF_EARLY]
CLASSES = ["essential_entity", "important_entity", "dora_financial_entity", "critical_ict_third_party", "managed_cloud_msp"]
SEED_KEYS = ["NSD-01", "NSD-02", "NSD-03", "NSD-04", "NSD-05", "NSD-06"]
SEVERITY_SORTED = ["NSD-05", "NSD-06", "NSD-03", "NSD-04", "NSD-01", "NSD-02"]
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
    kcontracts.ensure_govcon_eu_nis2_dora_ict_resilience_audits_table()
    c.execute("DELETE FROM k_govcon_eu_nis2_dora_ict_resilience_audits")


def _row(c, key, **kw):
    # Default: healthy DORA financial entity, ICT third-party register current, supply-chain clauses
    # enforced, management-body training done, continuity and failover plan verified,
    # TLPT resilience test 100 days ago, ICT risk framework review 30 days ago, no overdue early warnings, 1,000,000 USD.
    row = dict(
        org_id=1, entity_key=key, contract_id=None, entity_name="Test EU Entity",
        entity_class="dora_financial_entity", ict_third_party_register_current=1, supply_chain_clauses_enforced=1,
        management_body_training_done=1, continuity_failover_plan_verified=1, last_tlpt_resilience_test_date=_ago(100),
        last_ict_risk_framework_review_date=_ago(30), overdue_24h_early_warning_incidents=0, contract_value_usd=1000000.0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["entities"] if x["entity_key"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["entity_key"] for x in d["entities"]]


def _load_seed():
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3020_nis2dora", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_eu_nis2_dora_ict_resilience_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_eu_nis2_dora_ict_resilience_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_eu_nis2_dora_ict_resilience_audits_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        for col in ("ict_third_party_register_current", "supply_chain_clauses_enforced", "management_body_training_done",
                    "continuity_failover_plan_verified"):
            assert float(defaults[col]) == 1.0, col
        assert float(defaults["overdue_24h_early_warning_incidents"]) == 0.0
        assert float(defaults["contract_value_usd"]) == 0.0
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "entity_key", "entity_name", "entity_class"):
            assert notnull[col] == 1, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_eu_nis2_dora_ict_resilience_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_eu_nis2_dora_ict_resilience_audits")
    kcontracts.ensure_govcon_eu_nis2_dora_ict_resilience_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_eu_nis2_dora_ict_resilience_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["entities"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_eu_nis2_dora_ict_resilience_audits_table()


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
    assert d["entities"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    for k in SUMMARY_KEYS:
        assert sm[k] == 0, k
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == TODAY.isoformat()
    assert d["filters"] == {"entity_class": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "entities", "findings", "clause_refs"):
        assert k in d, k
    assert "generated" + "_at" not in d


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT entity_key, entity_class, contract_value_usd "
                         "FROM k_govcon_eu_nis2_dora_ict_resilience_audits WHERE org_id=1 ORDER BY entity_key").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["dora_financial_entity", "critical_ict_third_party", "essential_entity",
                                    "important_entity", "managed_cloud_msp", "dora_financial_entity"]
    assert sum(r[2] for r in rows) == 820000000.0


def test_seed_function_called_from_main():
    mod = _load_seed()
    params = list(inspect.signature(getattr(mod, SEED_FN)).parameters)
    assert params == ["s", "org", "A"]
    assert SEED_FN + "(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_rollup_math(monkeypatch):
    sm = _get(_seeded(monkeypatch))["summary"]
    assert sm["total_entities"] == 6
    assert sm["compliant"] == 2
    assert sm["at_risk"] == 2
    assert sm["non_compliant"] == 2
    assert sm["missing_ict_register_count"] == 1
    assert sm["missing_supply_chain_clauses_count"] == 1
    assert sm["missing_mgmt_training_count"] == 1
    assert sm["missing_continuity_plan_count"] == 1
    assert sm["stale_tlpt_test_count"] == 1
    assert sm["stale_ict_framework_count"] == 1
    assert sm["total_overdue_early_warnings"] == 2
    assert sm["total_contract_value_usd"] == 820000000.0
    assert sm["at_risk_or_non_compliant_usd"] == 470000000.0
    assert sm["readiness_pct"] == 33.3


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_nsd01_sepa_bank_and_nsd02_sovereign_cloud(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "NSD-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["entity_class"] == "dora_financial_entity" and a["ict_third_party_register_current"] == 1
    assert a["tlpt_test_age_days"] == 310 and a["ict_framework_review_age_days"] == 100
    assert a["contract_value_usd"] == 190000000.0
    assert "Pan-European SEPA Clearing & Settlement Bank" in a["entity_name"]
    b = _one(d, "NSD-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["entity_class"] == "critical_ict_third_party"
    assert b["tlpt_test_age_days"] == 420 and b["ict_framework_review_age_days"] == 140
    assert b["continuity_failover_plan_verified"] == 1 and b["contract_value_usd"] == 160000000.0
    assert "Sovereign EU Cloud & Managed SOC Provider" in b["entity_name"]


def test_seeded_at_risk_nsd03_stale_tlpt_energy_grid(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "NSD-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_tlpt_test"}
    assert x["findings"][0]["clause_ref"] == REF_TLPT
    assert x["findings"][0]["severity"] == "medium"
    assert "1150 days ago" in x["findings"][0]["message"]
    assert x["entity_class"] == "essential_entity"
    assert x["tlpt_test_age_days"] == 1150 and x["stale_tlpt_test"] is True
    assert x["stale_ict_framework"] is False
    assert "Cross-Border Energy Transmission Grid" in x["entity_name"]
    assert x["contract_value_usd"] == 110000000.0


def test_seeded_at_risk_nsd04_stale_ict_framework_pharma_logistics(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "NSD-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_ict_framework"}
    assert x["findings"][0]["clause_ref"] == REF_FRAMEWORK
    assert "410 days ago" in x["findings"][0]["message"]
    assert x["entity_class"] == "important_entity"
    assert x["ict_framework_review_age_days"] == 410 and x["stale_ict_framework"] is True
    assert x["stale_tlpt_test"] is False
    assert "European Pharma Logistics & Cold-Chain" in x["entity_name"]
    assert x["contract_value_usd"] == 95000000.0


def test_seeded_non_compliant_nsd05_missing_register_and_mgmt_training(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "NSD-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_ict_register", "missing_mgmt_training"}
    assert {f["clause_ref"] for f in x["findings"]} == {REF_REGISTER, REF_MGMT}
    assert x["ict_third_party_register_current"] == 0 and x["management_body_training_done"] == 0
    assert x["supply_chain_clauses_enforced"] == 1 and x["continuity_failover_plan_verified"] == 1
    assert x["entity_class"] == "managed_cloud_msp"
    assert x["tlpt_test_age_days"] == 280 and x["contract_value_usd"] == 120000000.0
    assert "Multi-Region Managed Kubernetes MSP" in x["entity_name"]


def test_seeded_non_compliant_nsd06_supply_chain_continuity_and_early_warnings(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "NSD-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_supply_chain_clauses", "missing_continuity_plan", "overdue_early_warnings"}
    assert {f["clause_ref"] for f in x["findings"]} == {REF_SUPPLY, REF_CONTINUITY, REF_EARLY}
    assert x["supply_chain_clauses_enforced"] == 0 and x["continuity_failover_plan_verified"] == 0
    assert x["overdue_24h_early_warning_incidents"] == 2 and x["ict_third_party_register_current"] == 1
    assert x["entity_class"] == "dora_financial_entity"
    assert x["ict_framework_review_age_days"] == 85 and x["contract_value_usd"] == 145000000.0
    assert "EU Digital Banking Core & Payment Switch" in x["entity_name"]


def test_missing_ict_third_party_register_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("REG-BAD", {"ict_third_party_register_current": 0}), ("REG-OK", {})]))
    x = _one(d, "REG-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_ict_register"}
    assert x["findings"][0]["clause_ref"] == REF_REGISTER
    assert x["findings"][0]["severity"] == "high"
    assert "Register of Information" in x["findings"][0]["message"]
    assert _one(d, "REG-OK")["status"] == "compliant"
    assert d["summary"]["missing_ict_register_count"] == 1


def test_missing_supply_chain_clauses_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("SC-BAD", {"supply_chain_clauses_enforced": 0, "entity_class": "essential_entity"}),
                                   ("SC-OK", {})]))
    x = _one(d, "SC-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_supply_chain_clauses"}
    assert x["findings"][0]["clause_ref"] == REF_SUPPLY
    assert "supply-chain" in x["findings"][0]["message"]
    assert _one(d, "SC-OK")["status"] == "compliant"
    assert d["summary"]["missing_supply_chain_clauses_count"] == 1


def test_missing_management_body_training_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("MGMT-BAD", {"management_body_training_done": 0,
                                                 "entity_class": "important_entity"}),
                                   ("MGMT-OK", {})]))
    x = _one(d, "MGMT-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_mgmt_training"}
    assert x["findings"][0]["clause_ref"] == REF_MGMT
    assert "management-body" in x["findings"][0]["message"]
    assert _one(d, "MGMT-OK")["status"] == "compliant"
    assert d["summary"]["missing_mgmt_training_count"] == 1


def test_missing_continuity_failover_plan_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("CONT-BAD", {"continuity_failover_plan_verified": 0}), ("CONT-OK", {})]))
    x = _one(d, "CONT-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_continuity_plan"}
    assert x["findings"][0]["clause_ref"] == REF_CONTINUITY
    assert "continuity" in x["findings"][0]["message"]
    assert _one(d, "CONT-OK")["status"] == "compliant"
    assert d["summary"]["missing_continuity_plan_count"] == 1


def test_overdue_24h_early_warning_incidents_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("LATE-1", {"overdue_24h_early_warning_incidents": 1}),
        ("LATE-3", {"overdue_24h_early_warning_incidents": 3, "entity_class": "managed_cloud_msp"}),
        ("LATE-0", {}),
    ]))
    x = _one(d, "LATE-1")
    assert x["status"] == "non_compliant" and _codes(x) == {"overdue_early_warnings"}
    assert "1 significant incident(s)" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == REF_EARLY
    y = _one(d, "LATE-3")
    assert y["status"] == "non_compliant" and y["overdue_24h_early_warning_incidents"] == 3
    assert _one(d, "LATE-0")["status"] == "compliant"
    assert d["summary"]["total_overdue_early_warnings"] == 4


def test_tlpt_1095_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("T1095", {"last_tlpt_resilience_test_date": _ago(1095)}),
        ("T1096", {"last_tlpt_resilience_test_date": _ago(1096)}),
        ("MISSING", {"last_tlpt_resilience_test_date": None}),
        ("BAD", {"last_tlpt_resilience_test_date": "2026-13-01"}),
    ]))
    assert _one(d, "T1095")["status"] == "compliant" and _one(d, "T1095")["stale_tlpt_test"] is False
    for k in ("T1096", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_tlpt_test"}, k
        assert x["findings"][0]["clause_ref"] == REF_TLPT
    assert _one(d, "MISSING")["tlpt_test_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "T1096")["tlpt_test_age_days"] == 1096
    assert d["summary"]["stale_tlpt_test_count"] == 3


def test_ict_framework_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("F365", {"last_ict_risk_framework_review_date": _ago(365)}),
        ("F366", {"last_ict_risk_framework_review_date": _ago(366)}),
        ("MISSING", {"last_ict_risk_framework_review_date": None}),
        ("BAD", {"last_ict_risk_framework_review_date": "not-a-date"}),
    ]))
    assert _one(d, "F365")["status"] == "compliant" and _one(d, "F365")["stale_ict_framework"] is False
    for k in ("F366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_ict_framework"}, k
        assert x["findings"][0]["clause_ref"] == REF_FRAMEWORK
    assert _one(d, "MISSING")["ict_framework_review_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "F366")["ict_framework_review_age_days"] == 366
    assert d["summary"]["stale_ict_framework_count"] == 3


def test_invalid_entity_class_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("CLASS-BAD", {"entity_class": "shadow_unknown"}), ("CLASS-OK", {})]))
    x = _one(d, "CLASS-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_entity_class"}
    assert x["findings"][0]["clause_ref"] == REF_FRAMEWORK
    assert _one(d, "CLASS-OK")["status"] == "compliant"


def test_all_recognized_entity_classes_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"CLASS-{i}", {"entity_class": m}) for i, m in enumerate(CLASSES)]
                     + [("CLASS-ALT", {"entity_class": "Essential-Entity"})]))
    assert d["summary"]["compliant"] == 6 and d["summary"]["total_entities"] == 6
    assert _one(d, "CLASS-ALT")["entity_class"] == "essential_entity"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"ict_third_party_register_current": 0, "last_tlpt_resilience_test_date": None,
                   "last_ict_risk_framework_review_date": None, "entity_class": "class_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_ict_register", "stale_tlpt_test", "stale_ict_framework", "invalid_entity_class"}
    assert d["summary"]["non_compliant"] == 1 and d["summary"]["at_risk"] == 0
    assert d["summary"]["at_risk_or_non_compliant_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NULLS", {"ict_third_party_register_current": None, "supply_chain_clauses_enforced": None,
                   "management_body_training_done": None, "continuity_failover_plan_verified": None,
                   "overdue_24h_early_warning_incidents": None}),
    ]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    assert x["ict_third_party_register_current"] == 1 and x["supply_chain_clauses_enforced"] == 1
    assert x["management_body_training_done"] == 1 and x["continuity_failover_plan_verified"] == 1
    assert x["overdue_24h_early_warning_incidents"] == 0


def test_entity_class_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, entity_class="dora_financial_entity")) == ["NSD-06", "NSD-01"]
    d = _get(client, entity_class="essential_entity")
    assert _keys(d) == ["NSD-03"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["entity_class"] == "essential_entity"
    assert _keys(_get(client, entity_class="Dora Financial Entity")) == ["NSD-06", "NSD-01"]
    assert _get(client, entity_class="critical_ict_third_party")["summary"]["total_entities"] == 1
    assert _get(client, entity_class="important_entity")["summary"]["total_entities"] == 1
    assert _get(client, entity_class="managed_cloud_msp")["summary"]["total_entities"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["NSD-05", "NSD-06"]
    assert _keys(_get(client, status="at_risk")) == ["NSD-03", "NSD-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["NSD-01", "NSD-02"] and d["summary"]["readiness_pct"] == 100.0
    assert _get(client, status="non-compliant", entity_class="managed_cloud_msp")["summary"]["total_entities"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", entity_class="class_9")
    assert d["summary"]["total_entities"] == 6
    assert d["filters"] == {"entity_class": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, ict_third_party_register_current=0)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert sorted(_keys(d)) == ["ORGB-01", "ORGB-02"]
    assert d["org_id"] == 2 and d["summary"]["total_contract_value_usd"] == 10000.0
    assert d["summary"]["non_compliant"] == 1
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _keys(d) == ["ORGA-01"] and d["summary"]["compliant"] == 1
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["summary"]["total_entities"] == 0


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
        assert set(f) == {"code", "severity", "entity_key", "entity_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
    assert {f["entity_key"] for f in d["findings"]} == {"NSD-03", "NSD-04", "NSD-05", "NSD-06"}
    assert d["findings"][0]["entity_key"] == "NSD-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3020_govcon_eu_nis2_dora_ict_resilience_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_eu_nis2_dora_ict_resilience_audit)
    assert "FROM k_govcon_eu_nis2_dora_ict_resilience_audits WHERE org_id = ?" in src
    assert "ensure_govcon_eu_nis2_dora_ict_resilience_audits_table()" not in src
