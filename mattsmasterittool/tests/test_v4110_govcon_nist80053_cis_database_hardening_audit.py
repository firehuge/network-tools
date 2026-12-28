"""Tests for v41.10 GovCon/Enterprise NIST SP 800-53 Rev 5 & CIS Enterprise Database Hardening, TDE Encryption, Row-Level Isolation & Audit-Log Hygiene Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v4110_dbh_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_nist80053_cis_database_hardening_audits"

URL = "/api/v1/contracts/govcon-nist80053-cis-database-hardening-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_nist80053_cis_database_hardening_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "record_code", "database_program_name", "db_tier",
    "contract_value_usd", "transparent_data_encryption_fips_140_3_hsm_kms_managed_keys_enforced", "tls_1_3_client_replica_transport_encryption_enforced",
    "least_privilege_rbac_row_level_tenant_isolation_rls_enforced", "zero_default_shared_dba_accounts_or_public_network_listeners_enforced",
    "database_activity_monitoring_dam_enforced", "immutable_siem_forwarding_ddl_privilege_grant_bulk_export_queries_enforced",
    "parameterized_query_enforcement_verified", "xp_cmdshell_unsafe_extensions_disabled_verified",
    "encrypted_point_in_time_backup_archive_verified", "quarterly_restore_integrity_checksum_test_verified",
    "database_instance_count", "open_database_finding_count",
    "last_automated_patch_date", "last_cis_database_benchmark_scan_date", "last_dba_privilege_and_key_rotation_review_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist80053_cis_database_hardening_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = ("transparent_data_encryption_fips_140_3_hsm_kms_managed_keys_enforced", "tls_1_3_client_replica_transport_encryption_enforced",
             "least_privilege_rbac_row_level_tenant_isolation_rls_enforced", "zero_default_shared_dba_accounts_or_public_network_listeners_enforced",
             "database_activity_monitoring_dam_enforced", "immutable_siem_forwarding_ddl_privilege_grant_bulk_export_queries_enforced",
             "parameterized_query_enforcement_verified", "xp_cmdshell_unsafe_extensions_disabled_verified",
             "encrypted_point_in_time_backup_archive_verified",
             "quarterly_restore_integrity_checksum_test_verified")
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_NIST80053_CIS_DATABASE_HARDENING_CLAUSE_REFS)
CONTROLS = ["DBH-01", "DBH-02", "DBH-03", "DBH-04", "DBH-05", "DBH-06"]
TIERS = ["defense_cui_postgres_cluster", "federal_oracle_sql_core",
         "enterprise_rds_aurora_tier", "analytics_warehouse_db",
         "nosql_document_cluster"]
SEED_KEYS = ["DBH-R01", "DBH-R02", "DBH-R03", "DBH-R04", "DBH-R05", "DBH-R06"]
SEVERITY_SORTED = ["DBH-R05", "DBH-R06", "DBH-R03", "DBH-R04", "DBH-R01", "DBH-R02"]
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
    kcontracts.ensure_govcon_nist80053_cis_database_hardening_audits_table()
    c.execute("DELETE FROM k_govcon_nist80053_cis_database_hardening_audits")


def _row(c, key, **kw):
    # Default: healthy defense CUI Postgres cluster tier, transparent data encryption (TDE) with FIPS 140-3 HSM/KMS-managed keys enforced
    # and TLS 1.3 client/replica transport encryption enforced, least-privilege RBAC and row-level tenant isolation (RLS) and zero default/shared DBA accounts or public network listeners enforced,
    # database activity monitoring (DAM) and immutable SIEM forwarding for DDL, privilege-grant and bulk-export queries enforced,
    # parameterized query enforcement and disabled xp_cmdshell/unsafe extensions verified,
    # encrypted point-in-time backup archive and quarterly restore-integrity checksum test verified,
    # automated patch 5 days ago,
    # CIS database benchmark scan 10 days ago,
    # DBA privilege and key-rotation review 40 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, record_code=key,
        database_program_name="Test Defense CUI Postgres Cluster",
        db_tier="defense_cui_postgres_cluster",
        contract_value_usd=1000000.0,
        transparent_data_encryption_fips_140_3_hsm_kms_managed_keys_enforced=1, tls_1_3_client_replica_transport_encryption_enforced=1,
        least_privilege_rbac_row_level_tenant_isolation_rls_enforced=1, zero_default_shared_dba_accounts_or_public_network_listeners_enforced=1,
        database_activity_monitoring_dam_enforced=1, immutable_siem_forwarding_ddl_privilege_grant_bulk_export_queries_enforced=1,
        parameterized_query_enforcement_verified=1, xp_cmdshell_unsafe_extensions_disabled_verified=1,
        encrypted_point_in_time_backup_archive_verified=1,
        quarterly_restore_integrity_checksum_test_verified=1,
        database_instance_count=120.0, open_database_finding_count=45.0,
        last_automated_patch_date=_ago(5), last_cis_database_benchmark_scan_date=_ago(10),
        last_dba_privilege_and_key_rotation_review_date=_ago(40),
        notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["records"] if x["record_code"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["record_code"] for x in d["records"]]


def _load_seed():
    if not SEED_PATH.exists():
        pytest.skip("demo seed not in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v4110_dbh", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_nist80053_cis_database_hardening_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist80053_cis_database_hardening_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_nist80053_cis_database_hardening_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_nist80053_cis_database_hardening_audits_org_key)").fetchall()]
        assert cols == ["org_id", "record_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("database_instance_count", "open_database_finding_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "database_instance_count", "open_database_finding_count"):
            assert notnull[col] == 1, col
        for col in ("record_code", "database_program_name", "db_tier", "last_dba_privilege_and_key_rotation_review_date",
                    "last_cis_database_benchmark_scan_date", "last_automated_patch_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_nist80053_cis_database_hardening_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80053_cis_database_hardening_audits")
    kcontracts.ensure_govcon_nist80053_cis_database_hardening_audits_table()
    kcontracts.ensure_govcon_nist80053_cis_database_hardening_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80053_cis_database_hardening_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist80053_cis_database_hardening_audits_table()


def test_builder_returns_zeros_when_table_missing():
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80053_cis_database_hardening_audits")
    d = kcontracts.build_govcon_nist80053_cis_database_hardening_audit(None, 1)
    assert d["records"] == [] and d["summary"]["total_records"] == 0
    assert d["summary"]["portfolio_value_usd"] == 0
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist80053_cis_database_hardening_audits_table()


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
    assert d["filters"] == {"db_tier": None, "status": None}


def test_report_shape_uses_report_time(monkeypatch):
    d = _get(_custom(monkeypatch, [("SHAPE", {})]))
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_NIST80053_CIS_DATABASE_HARDENING_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Transparent Data Encryption (TDE) with FIPS 140-3 HSM/KMS-Managed Keys and TLS 1.3 Client/Replica Transport Encryption Enforced" in controls[0][1]
    assert controls[0][2] == "NIST SP 800-53 Rev 5 SC-28"
    assert "Least-Privilege RBAC, Row-Level Tenant Isolation (RLS) and Zero Default/Shared DBA Accounts or Public Network Listeners Enforced" in controls[1][1]
    assert controls[1][2] == "NIST SP 800-53 Rev 5 AC-6"
    assert "Database Activity Monitoring (DAM) and Immutable SIEM Forwarding for DDL, Privilege-Grant and Bulk-Export Queries Enforced" in controls[2][1]
    assert controls[2][2] == "NIST SP 800-53 Rev 5 AU-2"
    assert "Parameterized Query Enforcement, Disabled xp_cmdshell/Unsafe Extensions and Automated Patch Currency (At Most 30 Days) Verified" in controls[3][1]
    assert controls[3][2] == "NIST SP 800-53 Rev 5 SI-2"
    assert "Encrypted Point-in-Time Backup Archive and Quarterly Restore-Integrity Checksum Test Verified" in controls[4][1]
    assert controls[4][2] == "NIST SP 800-53 Rev 5 CP-9"
    assert "Periodic CIS Database Benchmark Scan, DBA Privilege and Key-Rotation Review Currency and Database Tier Checks" in controls[5][1]
    assert controls[5][2] == "CIS Database Benchmarks"
    assert tuple(kcontracts.GOVCON_NIST80053_CIS_DATABASE_HARDENING_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_NIST80053_CIS_DATABASE_HARDENING_PATCH_MAX_AGE_DAYS == 30
    assert kcontracts.GOVCON_NIST80053_CIS_DATABASE_HARDENING_REVIEW_MAX_AGE_DAYS == 365
    assert kcontracts.GOVCON_NIST80053_CIS_DATABASE_HARDENING_SCAN_MAX_AGE_DAYS == 180


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT record_code, db_tier, contract_value_usd "
                         "FROM k_govcon_nist80053_cis_database_hardening_audits WHERE org_id=1 ORDER BY record_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["defense_cui_postgres_cluster", "federal_oracle_sql_core",
                                    "enterprise_rds_aurora_tier", "analytics_warehouse_db",
                                    "nosql_document_cluster", "defense_cui_postgres_cluster"]
    assert sum(r[2] for r in rows) == 930000000.0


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
    assert sm["portfolio_value_usd"] == 930000000.0
    assert sm["at_risk_value_usd"] == 525000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [190000000.0, 215000000.0]
    assert sorted(by["at_risk"]) == [140000000.0, 150000000.0]
    assert sorted(by["non_compliant"]) == [105000000.0, 130000000.0]
    assert sum(by["compliant"]) == 405000000.0
    assert sum(by["at_risk"]) == 290000000.0
    assert sum(by["non_compliant"]) == 235000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 525000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in CONTROLS[:3]:
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["DBH-04"]["failing_count"] == 1 and roll["DBH-04"]["at_risk_count"] == 0
    assert roll["DBH-04"]["passing_count"] == 5
    assert roll["DBH-05"]["failing_count"] == 1 and roll["DBH-05"]["at_risk_count"] == 0
    assert roll["DBH-05"]["passing_count"] == 5
    assert roll["DBH-06"]["failing_count"] == 0 and roll["DBH-06"]["at_risk_count"] == 2
    assert roll["DBH-06"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "DBH-R01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["db_tier"] == "defense_cui_postgres_cluster"
    assert a["automated_patch_age_days"] == 7
    assert a["cis_database_benchmark_scan_age_days"] == 20 and a["dba_privilege_and_key_rotation_review_age_days"] == 60
    assert a["database_instance_count"] == 28.0 and a["open_database_finding_count"] == 0.0
    assert a["tls_1_3_client_replica_transport_encryption_enforced"] == 1 and a["quarterly_restore_integrity_checksum_test_verified"] == 1
    assert a["contract_value_usd"] == 215000000.0
    assert "Defense CUI Postgres Cluster" in a["database_program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "DBH-R02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["db_tier"] == "federal_oracle_sql_core"
    assert b["cis_database_benchmark_scan_age_days"] == 45 and b["dba_privilege_and_key_rotation_review_age_days"] == 120
    assert b["contract_value_usd"] == 190000000.0
    assert "Federal Oracle SQL Core" in b["database_program_name"]


def test_seeded_at_risk_stale_dba_privilege_and_key_rotation_review(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "DBH-R03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"DBH-06"}
    assert "DBA privilege and key-rotation review" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "CIS Database Benchmarks"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "DBH-06"
    assert "420 days ago" in x["findings"][0]["message"]
    assert x["db_tier"] == "enterprise_rds_aurora_tier"
    assert x["dba_privilege_and_key_rotation_review_age_days"] == 420 and x["stale_dba_privilege_and_key_rotation_review"] is True
    assert x["stale_cis_database_benchmark_scan"] is False
    assert x["control_results"]["DBH-06"] == "at_risk"
    assert x["control_results"]["DBH-05"] == "pass"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 150000000.0


def test_seeded_at_risk_stale_cis_database_benchmark_scan(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "DBH-R04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"DBH-06"}
    assert "CIS database benchmark scan" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "CIS Database Benchmarks"
    assert x["findings"][0]["control"] == "DBH-06"
    assert "240 days ago" in x["findings"][0]["message"]
    assert x["db_tier"] == "analytics_warehouse_db"
    assert x["cis_database_benchmark_scan_age_days"] == 240 and x["stale_cis_database_benchmark_scan"] is True
    assert x["stale_dba_privilege_and_key_rotation_review"] is False
    assert x["control_results"]["DBH-06"] == "at_risk"
    assert x["contract_value_usd"] == 140000000.0


def test_seeded_non_compliant_tde_rls_and_dam(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "DBH-R05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"DBH-01", "DBH-02", "DBH-03"}
    assert {f["severity"] for f in x["findings"]} == {"critical", "high"}
    assert {f["control"] for f in x["findings"]} == {"DBH-01", "DBH-02", "DBH-03"}
    assert x["db_tier"] == "nosql_document_cluster"
    assert x["database_instance_count"] == 9.0 and x["open_database_finding_count"] == 6.0
    assert x["control_results"]["DBH-01"] == "fail"
    assert x["control_results"]["DBH-02"] == "fail"
    assert x["control_results"]["DBH-03"] == "fail"
    assert x["control_results"]["DBH-04"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 130000000.0


def test_seeded_non_compliant_patch_currency_and_backup(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "DBH-R06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"DBH-04", "DBH-05"}
    assert {f["control"] for f in x["findings"]} == {"DBH-04", "DBH-05"}
    assert x["finding_count"] == 2
    assert {f["severity"] for f in x["findings"]} == {"high"}
    assert any("automated patch currency (at most 30 days) is not verified" in f["message"] for f in x["findings"])
    assert any("75 days ago" in f["message"] for f in x["findings"])
    assert any("encrypted point-in-time backup archive " in f["message"] for f in x["findings"])
    assert x["automated_patch_age_days"] == 75 and x["automated_patch_currency_not_verified"] is True
    assert x["encrypted_point_in_time_backup_archive_verified"] == 0
    assert x["quarterly_restore_integrity_checksum_test_verified"] == 1
    assert x["parameterized_query_enforcement_verified"] == 1
    assert x["xp_cmdshell_unsafe_extensions_disabled_verified"] == 1
    assert x["control_results"]["DBH-05"] == "fail"
    assert x["control_results"]["DBH-04"] == "fail"
    assert x["db_tier"] == "defense_cui_postgres_cluster"
    assert x["contract_value_usd"] == 105000000.0


@pytest.mark.parametrize("col,code,control,severity", [
    ("transparent_data_encryption_fips_140_3_hsm_kms_managed_keys_enforced", "DBH-01", "DBH-01", "critical"),
    ("least_privilege_rbac_row_level_tenant_isolation_rls_enforced", "DBH-02", "DBH-02", "high"),
    ("database_activity_monitoring_dam_enforced", "DBH-03", "DBH-03", "high"),
    ("parameterized_query_enforcement_verified", "DBH-04", "DBH-04", "high"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control, severity):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == severity and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_database_instance_and_finding_counts_reported_on_findings(monkeypatch):
    d = _get(_custom(monkeypatch, [("METRICS", {"transparent_data_encryption_fips_140_3_hsm_kms_managed_keys_enforced": 0,
                                               "database_instance_count": 30.0, "open_database_finding_count": 45.0,
                                               "last_cis_database_benchmark_scan_date": _ago(200)})]))
    x = _one(d, "METRICS")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"DBH-01", "DBH-06"}
    msgs = {f["code"]: f["message"] for f in x["findings"]}
    assert "database instances 30.0" in msgs["DBH-01"]
    assert "open database findings 45.0" in msgs["DBH-01"]
    assert {f["clause_ref"] for f in x["findings"]} == {"NIST SP 800-53 Rev 5 SC-28", "CIS Database Benchmarks"}
    d2 = _get(_custom(monkeypatch, [("ROTATE", {"tls_1_3_client_replica_transport_encryption_enforced": 0}),
                                    ("RECORD", {"encrypted_point_in_time_backup_archive_verified": 0})]))
    y = _one(d2, "ROTATE")
    assert y["status"] == "non_compliant" and _codes(y) == {"DBH-01"}
    assert y["finding_count"] == 1 and y["findings"][0]["severity"] == "high"
    assert "TLS 1.3 client/replica transport encryption" in y["findings"][0]["message"]
    assert y["control_results"]["DBH-01"] == "fail"
    y = _one(d2, "RECORD")
    assert y["status"] == "non_compliant" and _codes(y) == {"DBH-05"}
    assert y["finding_count"] == 1 and y["findings"][0]["severity"] == "high"
    assert y["control_results"]["DBH-05"] == "fail"
    d3 = _get(_custom(monkeypatch, [("LEASE", {"zero_default_shared_dba_accounts_or_public_network_listeners_enforced": 0}),
                                    ("SOCALERT", {"immutable_siem_forwarding_ddl_privilege_grant_bulk_export_queries_enforced": 0}),
                                    ("EXT", {"xp_cmdshell_unsafe_extensions_disabled_verified": 0}),
                                    ("CHECKSUM", {"quarterly_restore_integrity_checksum_test_verified": 0})]))
    y = _one(d3, "LEASE")
    assert y["status"] == "non_compliant" and _codes(y) == {"DBH-02"}
    assert y["finding_count"] == 1 and "zero default/shared DBA accounts or public network listeners" in y["findings"][0]["message"]
    assert y["control_results"]["DBH-02"] == "fail"
    y = _one(d3, "SOCALERT")
    assert y["status"] == "non_compliant" and _codes(y) == {"DBH-03"}
    assert y["finding_count"] == 1 and "immutable SIEM forwarding for DDL, privilege-grant and bulk-export queries" in y["findings"][0]["message"]
    assert y["control_results"]["DBH-03"] == "fail"
    y = _one(d3, "EXT")
    assert y["status"] == "non_compliant" and _codes(y) == {"DBH-04"}
    assert y["finding_count"] == 1 and "disabled xp_cmdshell/unsafe extensions" in y["findings"][0]["message"]
    y = _one(d3, "CHECKSUM")
    assert y["status"] == "non_compliant" and _codes(y) == {"DBH-05"}
    assert y["finding_count"] == 1 and "quarterly restore-integrity checksum test" in y["findings"][0]["message"]


def test_automated_patch_currency_30_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("P30", {"last_automated_patch_date": _ago(30)}),
        ("P31", {"last_automated_patch_date": _ago(31)}),
        ("MISSING", {"last_automated_patch_date": None}),
        ("BAD", {"last_automated_patch_date": "2026-13-01"}),
    ]))
    assert _one(d, "P30")["status"] == "compliant" and _one(d, "P30")["automated_patch_currency_not_verified"] is False
    for k in ("P31", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "non_compliant" and _codes(x) == {"DBH-04"}, k
        assert x["findings"][0]["severity"] == "high"
    assert _one(d, "MISSING")["automated_patch_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "P31")["automated_patch_age_days"] == 31
    assert _one(d, "P31")["control_results"]["DBH-04"] == "fail"
    assert d["summary"]["overall_status"] == "red"


def test_cis_database_benchmark_scan_180_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D180", {"last_cis_database_benchmark_scan_date": _ago(180)}),
        ("D181", {"last_cis_database_benchmark_scan_date": _ago(181)}),
        ("MISSING", {"last_cis_database_benchmark_scan_date": None}),
        ("BAD", {"last_cis_database_benchmark_scan_date": "2026-13-01"}),
    ]))
    assert _one(d, "D180")["status"] == "compliant" and _one(d, "D180")["stale_cis_database_benchmark_scan"] is False
    for k in ("D181", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"DBH-06"}, k
    assert _one(d, "MISSING")["cis_database_benchmark_scan_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D181")["cis_database_benchmark_scan_age_days"] == 181
    assert _one(d, "D181")["control_results"]["DBH-06"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_dba_privilege_and_key_rotation_review_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("E365", {"last_dba_privilege_and_key_rotation_review_date": _ago(365)}),
        ("E366", {"last_dba_privilege_and_key_rotation_review_date": _ago(366)}),
        ("MISSING", {"last_dba_privilege_and_key_rotation_review_date": None}),
        ("BAD", {"last_dba_privilege_and_key_rotation_review_date": "not-a-date"}),
    ]))
    assert _one(d, "E365")["status"] == "compliant" and _one(d, "E365")["stale_dba_privilege_and_key_rotation_review"] is False
    for k in ("E366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"DBH-06"}, k
    assert _one(d, "E366")["dba_privilege_and_key_rotation_review_age_days"] == 366
    assert _one(d, "E366")["control_results"]["DBH-06"] == "at_risk"


def test_invalid_db_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"db_tier": "tier_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"db_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"DBH-06"}
    assert x["invalid_db_tier"] is True
    assert x["control_results"]["DBH-06"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_db_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"db_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"db_tier": "Analytics-Warehouse-DB"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["db_tier"] == "analytics_warehouse_db"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"db_tier": "Federal-Oracle-SQL-Core"})]))
    assert _one(d2, "TIER-ALT2")["db_tier"] == "federal_oracle_sql_core"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"quarterly_restore_integrity_checksum_test_verified": 0, "last_dba_privilege_and_key_rotation_review_date": None,
                   "last_cis_database_benchmark_scan_date": None, "db_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"DBH-05", "DBH-06"}
    assert x["finding_count"] == 4
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c


def test_db_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, db_tier="defense_cui_postgres_cluster")) == ["DBH-R06", "DBH-R01"]
    d = _get(client, db_tier="analytics_warehouse_db")
    assert _keys(d) == ["DBH-R04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["db_tier"] == "analytics_warehouse_db"
    assert _keys(_get(client, db_tier="Defense-CUI-Postgres-Cluster")) == ["DBH-R06", "DBH-R01"]
    assert _get(client, db_tier="federal_oracle_sql_core")["summary"]["total_records"] == 1
    assert _get(client, db_tier="enterprise_rds_aurora_tier")["summary"]["total_records"] == 1
    assert _get(client, db_tier="nosql_document_cluster")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["DBH-R05", "DBH-R06"]
    assert _keys(_get(client, status="at_risk")) == ["DBH-R03", "DBH-R04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["DBH-R01", "DBH-R02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", db_tier="nosql_document_cluster")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", db_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"db_tier": None, "status": None}


def test_as_of_parameter_shifts_date_comparison(monkeypatch):
    client = _custom(monkeypatch, [("ASOF", {"last_automated_patch_date": _ago(5),
                                            "last_cis_database_benchmark_scan_date": _ago(10),
                                            "last_dba_privilege_and_key_rotation_review_date": _ago(40)})])
    assert _one(_get(client), "ASOF")["status"] == "compliant"
    future = (TODAY + dt.timedelta(days=180)).isoformat()
    x = _one(_get(client, as_of=future), "ASOF")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"DBH-04", "DBH-06"}
    assert x["stale_cis_database_benchmark_scan"] is True
    assert _get(client, as_of=future)["as_of_date"] == future
    assert _get(client, as_of="garbage")["as_of_date"] == TODAY.isoformat()
    d = kcontracts.build_govcon_nist80053_cis_database_hardening_audit(
        None, 1, as_of=TODAY + dt.timedelta(days=400))
    y = _one(d, "ASOF")
    assert _codes(y) == {"DBH-04", "DBH-06"} and y["finding_count"] == 3
    assert y["stale_dba_privilege_and_key_rotation_review"] is True and y["stale_cis_database_benchmark_scan"] is True
    assert y["automated_patch_currency_not_verified"] is True


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_nist80053_cis_database_hardening_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# NIST SP 800-53 Rev 5 & CIS Enterprise Database Hardening, TDE Encryption, Row-Level Isolation & Audit-Log Hygiene Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "930000000.0" in body and "525000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "DBH-R01" in r2.text and "DBH-R05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, database_activity_monitoring_dam_enforced=0)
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
    d = kcontracts.build_govcon_nist80053_cis_database_hardening_audit(None, None)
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
        assert set(f) == {"code", "severity", "control", "record_code", "database_program_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["record_code"] for f in d["findings"]} == {"DBH-R03", "DBH-R04", "DBH-R05", "DBH-R06"}
    assert d["findings"][0]["record_code"] == "DBH-R05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("NIST SP 800-53 Rev 5 SC-28", "NIST SP 800-53 Rev 5 AC-6", "NIST SP 800-53 Rev 5 AU-2",
                       "NIST SP 800-53 Rev 5 SI-2", "NIST SP 800-53 Rev 5 CP-9", "CIS Database Benchmarks"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v4110_govcon_nist80053_cis_database_hardening_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_nist80053_cis_database_hardening_audit)
    src += inspect.getsource(kcontracts._dbh4110_rows)
    assert "FROM k_govcon_nist80053_cis_database_hardening_audits WHERE org_id = ?" in src
    assert "ensure_govcon_nist80053_cis_database_hardening_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_nist80053_cis_database_hardening_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_nist80053_cis_database_hardening_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_nist80053_cis_database_hardening_audit).lower()
    block += kcontracts.GOVCON_NIST80053_CIS_DATABASE_HARDENING_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_NIST80053_CIS_DATABASE_HARDENING_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_NIST80053_CIS_DATABASE_HARDENING_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
