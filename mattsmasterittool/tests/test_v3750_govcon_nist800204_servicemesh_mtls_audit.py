"""Tests for v37.50 GovCon/Enterprise NIST SP 800-204 Microservices, Service-Mesh mTLS & East-West Workload Authorization Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3750_msh_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_nist800204_servicemesh_mtls_audits"

URL = "/api/v1/contracts/govcon-nist800204-servicemesh-mtls-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_nist800204_servicemesh_mtls_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "record_code", "service_mesh_name", "mesh_tier",
    "contract_value_usd", "strict_mtls_east_west_short_lived_spiffe_spire_svids_enforced", "default_deny_l7_east_west_authorization_policy_jwt_spiffe_id_binding_enforced",
    "egress_gateway_ingress_api_gateway_schema_rate_limit_zero_plaintext_bypass_enforced", "signed_mesh_control_plane_configuration_envoy_proxy_cve_pinning_tamper_evident_l7_access_telemetry_export_enforced",
    "protected_mesh_workload_count", "open_east_west_authorization_gap_count",
    "last_automated_mtls_certificate_rotation_east_west_policy_drift_audit_date", "last_mesh_control_plane_ca_failover_lateral_movement_chaos_test_review_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist800204_servicemesh_mtls_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = ("strict_mtls_east_west_short_lived_spiffe_spire_svids_enforced", "default_deny_l7_east_west_authorization_policy_jwt_spiffe_id_binding_enforced",
             "egress_gateway_ingress_api_gateway_schema_rate_limit_zero_plaintext_bypass_enforced", "signed_mesh_control_plane_configuration_envoy_proxy_cve_pinning_tamper_evident_l7_access_telemetry_export_enforced")
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_NIST800204_SERVICEMESH_MTLS_CLAUSE_REFS)
CONTROLS = ["MSH-C01", "MSH-C02", "MSH-C03", "MSH-C04", "MSH-C05", "MSH-C06"]
TIERS = ["istio_envoy_strict_mtls_mesh", "linkerd_rust_proxy_mesh",
         "cilium_ebpf_l7_workload_mesh", "consul_connect_spiffe_mesh",
         "federal_api_gateway_ingress_mesh"]
SEED_KEYS = ["MSH-01", "MSH-02", "MSH-03", "MSH-04", "MSH-05", "MSH-06"]
SEVERITY_SORTED = ["MSH-05", "MSH-06", "MSH-03", "MSH-04", "MSH-01", "MSH-02"]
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
    kcontracts.ensure_govcon_nist800204_servicemesh_mtls_audits_table()
    c.execute("DELETE FROM k_govcon_nist800204_servicemesh_mtls_audits")


def _row(c, key, **kw):
    # Default: healthy Istio Envoy strict mTLS mesh, strict mTLS (STRICT mode) on all east-west service-to-service hops
    # with short-lived SPIFFE/SPIRE SVIDs enforced, default-deny L7 east-west authorization policy
    # (AuthorizationPolicy / JWT + SPIFFE ID binding) per microservice enforced,
    # egress gateway and ingress API-gateway schema and rate-limit enforcement with zero plaintext bypass paths enforced,
    # signed control-plane configuration, Envoy/proxy CVE pinning and tamper-evident L7 access telemetry export enforced,
    # automated mTLS certificate-rotation and east-west policy-drift audit 5 days ago,
    # mesh control-plane CA failover and lateral-movement chaos-test review 40 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, record_code=key,
        service_mesh_name="Test Istio Envoy Strict mTLS Mesh",
        mesh_tier="istio_envoy_strict_mtls_mesh",
        contract_value_usd=1000000.0,
        strict_mtls_east_west_short_lived_spiffe_spire_svids_enforced=1, default_deny_l7_east_west_authorization_policy_jwt_spiffe_id_binding_enforced=1,
        egress_gateway_ingress_api_gateway_schema_rate_limit_zero_plaintext_bypass_enforced=1, signed_mesh_control_plane_configuration_envoy_proxy_cve_pinning_tamper_evident_l7_access_telemetry_export_enforced=1,
        protected_mesh_workload_count=120.0, open_east_west_authorization_gap_count=45.0,
        last_automated_mtls_certificate_rotation_east_west_policy_drift_audit_date=_ago(5), last_mesh_control_plane_ca_failover_lateral_movement_chaos_test_review_date=_ago(40),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3750_msh", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_nist800204_servicemesh_mtls_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist800204_servicemesh_mtls_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_nist800204_servicemesh_mtls_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_nist800204_servicemesh_mtls_audits_org_key)").fetchall()]
        assert cols == ["org_id", "record_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("protected_mesh_workload_count", "open_east_west_authorization_gap_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "protected_mesh_workload_count", "open_east_west_authorization_gap_count"):
            assert notnull[col] == 1, col
        for col in ("record_code", "service_mesh_name", "mesh_tier", "last_mesh_control_plane_ca_failover_lateral_movement_chaos_test_review_date",
                    "last_automated_mtls_certificate_rotation_east_west_policy_drift_audit_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_nist800204_servicemesh_mtls_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800204_servicemesh_mtls_audits")
    kcontracts.ensure_govcon_nist800204_servicemesh_mtls_audits_table()
    kcontracts.ensure_govcon_nist800204_servicemesh_mtls_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800204_servicemesh_mtls_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist800204_servicemesh_mtls_audits_table()


def test_builder_returns_zeros_when_table_missing():
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800204_servicemesh_mtls_audits")
    d = kcontracts.build_govcon_nist800204_servicemesh_mtls_audit(None, 1)
    assert d["records"] == [] and d["summary"]["total_records"] == 0
    assert d["summary"]["portfolio_value_usd"] == 0
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist800204_servicemesh_mtls_audits_table()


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
    assert d["filters"] == {"mesh_tier": None, "status": None}


def test_report_shape_uses_report_time(monkeypatch):
    d = _get(_custom(monkeypatch, [("SHAPE", {})]))
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_NIST800204_SERVICEMESH_MTLS_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Strict mTLS (STRICT Mode) on All East-West Service-to-Service Hops with Short-Lived SPIFFE/SPIRE SVIDs" in controls[0][1]
    assert controls[0][2] == "NIST SP 800-204A / 800-204B"
    assert "Default-Deny L7 East-West Authorization Policy (AuthorizationPolicy / JWT + SPIFFE ID Binding) per Microservice" in controls[1][1]
    assert controls[1][2] == "NIST SP 800-204B"
    assert "Egress Gateway and Ingress API-Gateway Schema and Rate-Limit Enforcement with Zero Plaintext Bypass Paths" in controls[2][1]
    assert controls[2][2] == "NIST SP 800-204"
    assert "Signed Control-Plane Configuration, Envoy/Proxy CVE Pinning and Tamper-Evident L7 Access Telemetry Export" in controls[3][1]
    assert controls[3][2] == "NIST SP 800-204A"
    assert "Automated mTLS Certificate-Rotation and East-West Policy-Drift Audit Current (30 Days or Less)" in controls[4][1]
    assert controls[4][2] == "NIST SP 800-204"
    assert "Mesh Control-Plane CA Failover and Lateral-Movement Chaos-Test Review Current (90 Days or Less)" in controls[5][1]
    assert controls[5][2] == "NIST SP 800-204"
    assert tuple(kcontracts.GOVCON_NIST800204_SERVICEMESH_MTLS_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_NIST800204_SERVICEMESH_MTLS_CA_FAILOVER_CHAOS_REVIEW_MAX_AGE_DAYS == 90
    assert kcontracts.GOVCON_NIST800204_SERVICEMESH_MTLS_ROTATION_DRIFT_AUDIT_MAX_AGE_DAYS == 30
    assert kcontracts.GOVCON_NIST800204_SERVICEMESH_MTLS_CA_FAILOVER_CHAOS_REVIEW_MAX_AGE_DAYS == 90


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT record_code, mesh_tier, contract_value_usd "
                         "FROM k_govcon_nist800204_servicemesh_mtls_audits WHERE org_id=1 ORDER BY record_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["istio_envoy_strict_mtls_mesh", "linkerd_rust_proxy_mesh",
                                    "cilium_ebpf_l7_workload_mesh", "consul_connect_spiffe_mesh",
                                    "federal_api_gateway_ingress_mesh", "istio_envoy_strict_mtls_mesh"]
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
    assert sorted(by["compliant"]) == [180000000.0, 225000000.0]
    assert sorted(by["at_risk"]) == [135000000.0, 145000000.0]
    assert sorted(by["non_compliant"]) == [115000000.0, 130000000.0]
    assert sum(by["compliant"]) == 405000000.0
    assert sum(by["at_risk"]) == 280000000.0
    assert sum(by["non_compliant"]) == 245000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 525000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in CONTROLS[:3]:
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["MSH-C04"]["failing_count"] == 1 and roll["MSH-C04"]["passing_count"] == 5
    for cid in ("MSH-C05", "MSH-C06"):
        assert roll[cid]["failing_count"] == 0 and roll[cid]["at_risk_count"] == 1, cid
        assert roll[cid]["passing_count"] == 5, cid
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "MSH-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["mesh_tier"] == "istio_envoy_strict_mtls_mesh"
    assert a["automated_mtls_certificate_rotation_east_west_policy_drift_audit_age_days"] == 5 and a["mesh_control_plane_ca_failover_lateral_movement_chaos_test_review_age_days"] == 30
    assert a["protected_mesh_workload_count"] == 360.0 and a["open_east_west_authorization_gap_count"] == 0.0
    assert a["default_deny_l7_east_west_authorization_policy_jwt_spiffe_id_binding_enforced"] == 1 and a["egress_gateway_ingress_api_gateway_schema_rate_limit_zero_plaintext_bypass_enforced"] == 1
    assert a["contract_value_usd"] == 225000000.0
    assert "Istio Envoy Strict mTLS Mesh" in a["service_mesh_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "MSH-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["mesh_tier"] == "linkerd_rust_proxy_mesh"
    assert b["automated_mtls_certificate_rotation_east_west_policy_drift_audit_age_days"] == 10 and b["mesh_control_plane_ca_failover_lateral_movement_chaos_test_review_age_days"] == 45
    assert b["contract_value_usd"] == 180000000.0
    assert "Linkerd Rust Proxy Mesh" in b["service_mesh_name"]


def test_seeded_at_risk_stale_mesh_control_plane_ca_failover_lateral_movement_chaos_test_review(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "MSH-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_mesh_control_plane_ca_failover_lateral_movement_chaos_test_review"}
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-204"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "MSH-C06"
    assert "140 days ago" in x["findings"][0]["message"]
    assert x["mesh_tier"] == "cilium_ebpf_l7_workload_mesh"
    assert x["mesh_control_plane_ca_failover_lateral_movement_chaos_test_review_age_days"] == 140 and x["stale_mesh_control_plane_ca_failover_lateral_movement_chaos_test_review"] is True
    assert x["stale_automated_mtls_certificate_rotation_east_west_policy_drift_audit"] is False
    assert x["control_results"]["MSH-C06"] == "at_risk"
    assert x["control_results"]["MSH-C05"] == "pass"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 145000000.0


def test_seeded_at_risk_stale_automated_mtls_certificate_rotation_east_west_policy_drift_audit(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "MSH-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_automated_mtls_certificate_rotation_east_west_policy_drift_audit"}
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-204"
    assert x["findings"][0]["control"] == "MSH-C05"
    assert "75 days ago" in x["findings"][0]["message"]
    assert x["mesh_tier"] == "consul_connect_spiffe_mesh"
    assert x["automated_mtls_certificate_rotation_east_west_policy_drift_audit_age_days"] == 75 and x["stale_automated_mtls_certificate_rotation_east_west_policy_drift_audit"] is True
    assert x["stale_mesh_control_plane_ca_failover_lateral_movement_chaos_test_review"] is False
    assert x["control_results"]["MSH-C05"] == "at_risk"
    assert x["contract_value_usd"] == 135000000.0


def test_seeded_non_compliant_strict_mtls_default_deny_and_gateway_limits(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "MSH-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"strict_mtls_east_west_short_lived_spiffe_spire_svids_not_enforced", "default_deny_l7_east_west_authorization_policy_jwt_spiffe_id_binding_not_enforced",
                         "egress_gateway_ingress_api_gateway_schema_rate_limit_zero_plaintext_bypass_not_enforced"}
    assert {f["control"] for f in x["findings"]} == {"MSH-C01", "MSH-C02", "MSH-C03"}
    assert x["mesh_tier"] == "federal_api_gateway_ingress_mesh"
    assert x["protected_mesh_workload_count"] == 130.0 and x["open_east_west_authorization_gap_count"] == 9.0
    assert x["control_results"]["MSH-C01"] == "fail"
    assert x["control_results"]["MSH-C02"] == "fail"
    assert x["control_results"]["MSH-C03"] == "fail"
    assert x["control_results"]["MSH-C04"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 130000000.0


def test_seeded_non_compliant_signed_control_plane_configuration_telemetry(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "MSH-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"signed_mesh_control_plane_configuration_envoy_proxy_cve_pinning_tamper_evident_l7_access_telemetry_export_not_enforced"}
    assert {f["control"] for f in x["findings"]} == {"MSH-C04"}
    assert x["signed_mesh_control_plane_configuration_envoy_proxy_cve_pinning_tamper_evident_l7_access_telemetry_export_enforced"] == 0
    assert x["mesh_tier"] == "istio_envoy_strict_mtls_mesh"
    assert x["contract_value_usd"] == 115000000.0


@pytest.mark.parametrize("col,code,control", [
    ("strict_mtls_east_west_short_lived_spiffe_spire_svids_enforced", "strict_mtls_east_west_short_lived_spiffe_spire_svids_not_enforced", "MSH-C01"),
    ("default_deny_l7_east_west_authorization_policy_jwt_spiffe_id_binding_enforced", "default_deny_l7_east_west_authorization_policy_jwt_spiffe_id_binding_not_enforced", "MSH-C02"),
    ("egress_gateway_ingress_api_gateway_schema_rate_limit_zero_plaintext_bypass_enforced", "egress_gateway_ingress_api_gateway_schema_rate_limit_zero_plaintext_bypass_not_enforced", "MSH-C03"),
    ("signed_mesh_control_plane_configuration_envoy_proxy_cve_pinning_tamper_evident_l7_access_telemetry_export_enforced", "signed_mesh_control_plane_configuration_envoy_proxy_cve_pinning_tamper_evident_l7_access_telemetry_export_not_enforced", "MSH-C04"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_mesh_workload_and_authorization_gap_counts_reported_on_findings(monkeypatch):
    d = _get(_custom(monkeypatch, [("METRICS", {"strict_mtls_east_west_short_lived_spiffe_spire_svids_enforced": 0,
                                               "protected_mesh_workload_count": 30.0, "open_east_west_authorization_gap_count": 45.0,
                                               "last_automated_mtls_certificate_rotation_east_west_policy_drift_audit_date": _ago(45)})]))
    x = _one(d, "METRICS")
    assert x["status"] == "non_compliant"
    msgs = {f["code"]: f["message"] for f in x["findings"]}
    assert "protected mesh workloads 30.0" in msgs["strict_mtls_east_west_short_lived_spiffe_spire_svids_not_enforced"]
    assert "open east-west authorization gaps 45.0" in msgs["strict_mtls_east_west_short_lived_spiffe_spire_svids_not_enforced"]
    assert {f["clause_ref"] for f in x["findings"]} == {"NIST SP 800-204A / 800-204B", "NIST SP 800-204"}


def test_automated_mtls_certificate_rotation_east_west_policy_drift_audit_30_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D30", {"last_automated_mtls_certificate_rotation_east_west_policy_drift_audit_date": _ago(30)}),
        ("D31", {"last_automated_mtls_certificate_rotation_east_west_policy_drift_audit_date": _ago(31)}),
        ("MISSING", {"last_automated_mtls_certificate_rotation_east_west_policy_drift_audit_date": None}),
        ("BAD", {"last_automated_mtls_certificate_rotation_east_west_policy_drift_audit_date": "2026-13-01"}),
    ]))
    assert _one(d, "D30")["status"] == "compliant" and _one(d, "D30")["stale_automated_mtls_certificate_rotation_east_west_policy_drift_audit"] is False
    for k in ("D31", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_automated_mtls_certificate_rotation_east_west_policy_drift_audit"}, k
    assert _one(d, "MISSING")["automated_mtls_certificate_rotation_east_west_policy_drift_audit_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D31")["automated_mtls_certificate_rotation_east_west_policy_drift_audit_age_days"] == 31
    assert _one(d, "D31")["control_results"]["MSH-C05"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_mesh_control_plane_ca_failover_lateral_movement_chaos_test_review_90_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("E90", {"last_mesh_control_plane_ca_failover_lateral_movement_chaos_test_review_date": _ago(90)}),
        ("E91", {"last_mesh_control_plane_ca_failover_lateral_movement_chaos_test_review_date": _ago(91)}),
        ("MISSING", {"last_mesh_control_plane_ca_failover_lateral_movement_chaos_test_review_date": None}),
        ("BAD", {"last_mesh_control_plane_ca_failover_lateral_movement_chaos_test_review_date": "not-a-date"}),
    ]))
    assert _one(d, "E90")["status"] == "compliant" and _one(d, "E90")["stale_mesh_control_plane_ca_failover_lateral_movement_chaos_test_review"] is False
    for k in ("E91", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_mesh_control_plane_ca_failover_lateral_movement_chaos_test_review"}, k
    assert _one(d, "E91")["mesh_control_plane_ca_failover_lateral_movement_chaos_test_review_age_days"] == 91
    assert _one(d, "E91")["control_results"]["MSH-C06"] == "at_risk"


def test_invalid_mesh_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"mesh_tier": "tier_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"mesh_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_mesh_tier"}
    assert x["control_results"]["MSH-C06"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_mesh_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"mesh_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"mesh_tier": "Cilium-eBPF-L7-Workload-Mesh"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["mesh_tier"] == "cilium_ebpf_l7_workload_mesh"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"mesh_tier": "Linkerd-Rust-Proxy-Mesh"})]))
    assert _one(d2, "TIER-ALT2")["mesh_tier"] == "linkerd_rust_proxy_mesh"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"egress_gateway_ingress_api_gateway_schema_rate_limit_zero_plaintext_bypass_enforced": 0, "last_mesh_control_plane_ca_failover_lateral_movement_chaos_test_review_date": None,
                   "last_automated_mtls_certificate_rotation_east_west_policy_drift_audit_date": None, "mesh_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"egress_gateway_ingress_api_gateway_schema_rate_limit_zero_plaintext_bypass_not_enforced", "stale_mesh_control_plane_ca_failover_lateral_movement_chaos_test_review",
                         "stale_automated_mtls_certificate_rotation_east_west_policy_drift_audit", "invalid_mesh_tier"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c


def test_mesh_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, mesh_tier="istio_envoy_strict_mtls_mesh")) == ["MSH-06", "MSH-01"]
    d = _get(client, mesh_tier="consul_connect_spiffe_mesh")
    assert _keys(d) == ["MSH-04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["mesh_tier"] == "consul_connect_spiffe_mesh"
    assert _keys(_get(client, mesh_tier="Istio-Envoy-Strict-mTLS-Mesh")) == ["MSH-06", "MSH-01"]
    assert _get(client, mesh_tier="linkerd_rust_proxy_mesh")["summary"]["total_records"] == 1
    assert _get(client, mesh_tier="cilium_ebpf_l7_workload_mesh")["summary"]["total_records"] == 1
    assert _get(client, mesh_tier="federal_api_gateway_ingress_mesh")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["MSH-05", "MSH-06"]
    assert _keys(_get(client, status="at_risk")) == ["MSH-03", "MSH-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["MSH-01", "MSH-02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", mesh_tier="federal_api_gateway_ingress_mesh")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", mesh_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"mesh_tier": None, "status": None}


def test_as_of_parameter_shifts_date_comparison(monkeypatch):
    client = _custom(monkeypatch, [("ASOF", {"last_automated_mtls_certificate_rotation_east_west_policy_drift_audit_date": _ago(5),
                                            "last_mesh_control_plane_ca_failover_lateral_movement_chaos_test_review_date": _ago(40)})])
    assert _one(_get(client), "ASOF")["status"] == "compliant"
    future = (TODAY + dt.timedelta(days=30)).isoformat()
    x = _one(_get(client, as_of=future), "ASOF")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_automated_mtls_certificate_rotation_east_west_policy_drift_audit"}
    assert _get(client, as_of=future)["as_of_date"] == future
    assert _get(client, as_of="garbage")["as_of_date"] == TODAY.isoformat()
    d = kcontracts.build_govcon_nist800204_servicemesh_mtls_audit(
        None, 1, as_of=TODAY + dt.timedelta(days=300))
    assert _codes(_one(d, "ASOF")) == {"stale_mesh_control_plane_ca_failover_lateral_movement_chaos_test_review", "stale_automated_mtls_certificate_rotation_east_west_policy_drift_audit"}


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_nist800204_servicemesh_mtls_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# NIST SP 800-204 Microservices, Service-Mesh mTLS & East-West Workload Authorization Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "930000000.0" in body and "525000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "MSH-01" in r2.text and "MSH-05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, signed_mesh_control_plane_configuration_envoy_proxy_cve_pinning_tamper_evident_l7_access_telemetry_export_enforced=0)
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
    d = kcontracts.build_govcon_nist800204_servicemesh_mtls_audit(None, None)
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
        assert set(f) == {"code", "severity", "control", "record_code", "service_mesh_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["record_code"] for f in d["findings"]} == {"MSH-03", "MSH-04", "MSH-05", "MSH-06"}
    assert d["findings"][0]["record_code"] == "MSH-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("NIST SP 800-204A / 800-204B",
                       "NIST SP 800-204B",
                       "NIST SP 800-204",
                       "NIST SP 800-204A"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3750_govcon_nist800204_servicemesh_mtls_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_nist800204_servicemesh_mtls_audit)
    src += inspect.getsource(kcontracts._msh3750_rows)
    assert "FROM k_govcon_nist800204_servicemesh_mtls_audits WHERE org_id = ?" in src
    assert "ensure_govcon_nist800204_servicemesh_mtls_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_nist800204_servicemesh_mtls_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_nist800204_servicemesh_mtls_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_nist800204_servicemesh_mtls_audit).lower()
    block += kcontracts.GOVCON_NIST800204_SERVICEMESH_MTLS_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_NIST800204_SERVICEMESH_MTLS_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_NIST800204_SERVICEMESH_MTLS_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
