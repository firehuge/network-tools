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
from app.p4 import access_reviews as p4_ar, config_baselines as p4_cb, risk_waivers as p4_rw, security_training as p4_st


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_v640_60p.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        yield db_path


def test_clean_empty_pillars_57_to_60_score_100(isolated_db):
    for fn in (p4_ar.audit_quarterly_access_review_sod, p4_cb.audit_config_baseline_drift, p4_st.audit_security_awareness_training, p4_rw.audit_risk_waiver_expiry_sod):
        res = fn()
        assert res["summary"]["score"] == 100
        assert res["summary"]["findings_total"] == 0


def test_access_review_sod_findings(isolated_db):
    adb.ex("INSERT INTO access_review_campaigns(id, org_id, title, due_date, status, created_at) VALUES(1, 1, 'Q1 Review', '2026-04-01', 'open', '2026-01-01T00:00:00Z')")
    adb.ex("INSERT INTO access_review_items(id, campaign_id, org_id, subject_type, subject_id, subject_name, principal_username, decision, decided_by, applied) VALUES(1, 1, 1, 'user', '10', 'svc-ops', 'svc-ops', 'revoke', 'svc-ops', 0)")
    codes = {f["code"] for f in p4_ar.audit_quarterly_access_review_sod()["findings"]}
    assert {"ACCESS_REVIEW_CAMPAIGN_OVERDUE", "ACCESS_REVIEW_SOD_SELF_CERT", "ACCESS_REVIEW_REVOKE_UNAPPLIED"} <= codes


def test_config_baseline_drift_findings(isolated_db):
    adb.ex("INSERT INTO config_baselines(id, org_id, name, pinned_sha256, created_at, updated_at) VALUES(1, 1, 'RHEL9-Gold', '', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')")
    adb.ex("INSERT INTO config_baselines(id, org_id, name, pinned_sha256, created_at, updated_at) VALUES(2, 1, 'Nginx-Gold', 'aaaa', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')")
    adb.ex("INSERT INTO config_baseline_checks(id, org_id, baseline_id, observed_sha256, drift_status, ack_by, checked_at) VALUES(1, 1, 2, 'bbbb', 'drifted', '', '2026-12-25T00:00:00Z')")
    adb.ex("INSERT INTO config_baseline_checks(id, org_id, baseline_id, observed_sha256, drift_status, ack_by, checked_at) VALUES(2, 1, 2, 'cccc', 'aligned', '', '2026-12-25T00:00:00Z')")
    codes = {f["code"] for f in p4_cb.audit_config_baseline_drift()["findings"]}
    assert {"CONFIG_BASELINE_UNPINNED", "CONFIG_BASELINE_UNACKED_DRIFT", "CONFIG_BASELINE_HASH_MISMATCH"} <= codes


def test_security_training_findings(isolated_db):
    adb.ex("INSERT INTO training_courses(id, org_id, course_code, title, required, status, created_at, updated_at) VALUES(1, 1, 'AT-201', 'Annual Security Awareness', 1, 'active', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')")
    adb.ex("INSERT INTO training_courses(id, org_id, course_code, title, required, status, created_at, updated_at) VALUES(2, 1, 'AT-301', 'Privileged Admin Training', 1, 'active', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')")
    adb.ex("INSERT INTO training_completions(id, org_id, course_id, learner_name, completed_at, expires_at, created_at) VALUES(1, 1, 1, 'svc-ops', '2025-01-01', '2026-01-01', '2025-01-01T00:00:00Z')")
    codes = {f["code"] for f in p4_st.audit_security_awareness_training()["findings"]}
    assert {"TRAINING_COURSE_NO_COMPLETIONS", "TRAINING_COMPLETION_EXPIRED"} <= codes


def test_risk_waiver_expiry_sod_findings(isolated_db):
    adb.ex("INSERT INTO risk_waivers(id, org_id, title, policy_or_control_ref, risk_severity, compensating_controls, expires_at, status, requested_by, requested_at, decided_by, updated_at) VALUES(1, 1, 'Legacy TLS Exception', 'SC-8', 'high', '', '2026-01-01', 'approved', 'svc-ops', '2025-01-01T00:00:00Z', 'svc-ops', '2026-01-01T00:00:00Z')")
    codes = {f["code"] for f in p4_rw.audit_risk_waiver_expiry_sod()["findings"]}
    assert {"RISK_WAIVER_EXPIRED", "RISK_WAIVER_SOD_SELF_APPROVAL", "RISK_WAIVER_NO_COMPENSATING_CONTROLS"} <= codes


def test_http_endpoints_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    admin = {"id": 1, "username": "admin", "role": "admin", "is_admin": 1}
    with patch("app.main.user", return_value=admin), patch("app.main.require", return_value=None):
        for ep in (
            "/api/v1/compliance/quarterly-access-review-audit",
            "/api/v1/compliance/config-baseline-drift-audit",
            "/api/v1/compliance/security-training-audit",
            "/api/v1/compliance/risk-waiver-expiry-audit",
        ):
            assert client.get(ep).status_code == 200
            assert client.get(f"{ep}?format=md").status_code == 200
