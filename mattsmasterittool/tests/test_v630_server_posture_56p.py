import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

os.environ.setdefault("ITOPS_POLLER", "0")
os.environ.setdefault("ITOPS_SCANNER", "0")
os.environ.setdefault("ITOPS_RUNNER", "0")
os.environ.setdefault("ITOPS_P4", "0")

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import app.db as adb
from app.main import app as fastapi_app
from app.p4 import dr_exercises as p4_dr, mcp_hub as p4_mcp, pia_register as p4_pia, ssp_workbench as p4_ssp


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_v630_56p.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        yield db_path


def test_clean_empty_pillars_53_to_56_score_100(isolated_db):
    for fn in (p4_pia.audit_pia_sorn_privacy, p4_dr.audit_dr_tabletop_cadence, p4_ssp.audit_ssp_ato_freshness, p4_mcp.audit_mcp_tool_governance):
        res = fn()
        assert res["summary"]["score"] == 100
        assert res["summary"]["findings_total"] == 0


def test_pia_sorn_privacy_findings(isolated_db):
    adb.ex(
        "INSERT INTO pia_records(id, org_id, system_name, data_classes, encryption_at_rest, encryption_in_transit, privacy_risk_level, mitigations, next_review_due, submitted_by, submitted_at, decided_by, updated_at) "
        "VALUES(1, 1, 'HR Portal', 'PII', 'no', 'yes', 'high', '', '2026-01-01', 'svc-ops', '2025-01-01T00:00:00Z', 'svc-ops', '2026-01-01T00:00:00Z')"
    )
    codes = {f["code"] for f in p4_pia.audit_pia_sorn_privacy()["findings"]}
    assert {"PIA_ENCRYPTION_MISSING", "PIA_REVIEW_OVERDUE", "PIA_HIGH_RISK_NO_MITIGATIONS", "PIA_SOD_SELF_APPROVAL"} <= codes


def test_dr_tabletop_cadence_findings(isolated_db):
    adb.ex(
        "INSERT INTO dr_service_targets(id, org_id, service_name, target_rto_minutes, target_rpo_minutes, test_cadence_days, recovery_site, status, created_at, updated_at) "
        "VALUES(1, 1, 'Core ERP', 30, 5, 90, '', 'active', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
    )
    adb.ex(
        "INSERT INTO dr_exercises(id, org_id, target_id, exercise_type, executed_at, actual_rto_minutes, actual_rpo_minutes, sla_status, outcome, created_at) "
        "VALUES(1, 1, 1, 'failover', '2026-01-01T00:00:00Z', 120, 30, 'breached', 'failed', '2026-01-01T00:00:00Z')"
    )
    codes = {f["code"] for f in p4_dr.audit_dr_tabletop_cadence()["findings"]}
    assert {"DR_TARGET_NO_RECOVERY_SITE", "DR_EXERCISE_OVERDUE", "DR_RTO_RPO_SLA_BREACH"} <= codes


def test_ssp_ato_freshness_findings(isolated_db):
    adb.ex("INSERT INTO ssp_system_profiles(id, org_id, system_name, authorization_boundary, isso_owner, updated_at) VALUES(1, 1, 'Mission Cloud', '', '', '2026-12-25T00:00:00Z')")
    adb.ex("INSERT INTO ssp_control_narratives(id, org_id, control_id, implementation_status, narrative_text, linked_poam_ids, updated_at) VALUES(1, 1, 'AC-2', 'implemented', 'todo', '[]', '2026-12-25T00:00:00Z')")
    adb.ex("INSERT INTO ssp_control_narratives(id, org_id, control_id, implementation_status, narrative_text, linked_poam_ids, updated_at) VALUES(2, 1, 'SC-7', 'planned', 'Planned firewall rollout', '[]', '2026-12-25T00:00:00Z')")
    codes = {f["code"] for f in p4_ssp.audit_ssp_ato_freshness()["findings"]}
    assert {"SSP_PROFILE_INCOMPLETE", "SSP_NARRATIVE_STUB", "SSP_GAP_UNLINKED_POAM"} <= codes


def test_mcp_tool_governance_findings(isolated_db):
    adb.ex("INSERT INTO mcp_outbound_servers(id, org_id, name, endpoint_url, auth_type, enabled, last_status) VALUES(1, 1, 'Unsecured MCP', 'http://192.0.2.50:8080/mcp', 'none', 1, 'error')")
    codes = {f["code"] for f in p4_mcp.audit_mcp_tool_governance()["findings"]}
    assert {"MCP_PLAINTEXT_HTTP_ENDPOINT", "MCP_UNAUTHENTICATED_SERVER", "MCP_SERVER_SYNC_ERROR"} <= codes


def test_http_endpoints_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    admin = {"id": 1, "username": "admin", "role": "admin", "is_admin": 1}
    with patch.object(p4_pia, "user", return_value=admin), patch.object(p4_pia, "require", return_value=None), \
         patch.object(p4_dr, "user", return_value=admin), patch.object(p4_ssp, "user", return_value=admin), \
         patch.object(p4_ssp, "require", return_value=None), patch.object(p4_mcp, "user", return_value=admin), \
         patch("app.main.require", return_value=None):
        for ep in (
            "/api/v1/compliance/pia-sorn-privacy-audit",
            "/api/v1/compliance/dr-tabletop-cadence-audit",
            "/api/v1/compliance/ssp-ato-freshness-audit",
            "/api/v1/compliance/mcp-tool-governance-audit",
        ):
            assert client.get(ep).status_code == 200
            assert client.get(f"{ep}?format=md").status_code == 200
