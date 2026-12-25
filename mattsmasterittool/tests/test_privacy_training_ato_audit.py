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
from app.p4 import grc as p4_grc
from app.p4 import pia_register, security_training


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_privacy_training_ato.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        pia_register.migrate()
        security_training.migrate()
        p4_grc.migrate()
        yield db_path


def test_clean_empty_governance_scores_100(isolated_db):
    res = p4_grc.audit_privacy_training_ato()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0
    assert res["findings"] == []


def test_detects_pia_training_and_ato_gaps(isolated_db):
    # 1. High-risk unapproved PIA, overdue review, unencrypted PII
    adb.ex(
        "INSERT INTO pia_records(org_id, pia_code, system_name, data_classes, encryption_at_rest, encryption_in_transit, privacy_risk_level, next_review_due, status, submitted_at, updated_at) "
        "VALUES(1, 'PIA-001', 'Benefits Portal', 'PII,SSN', 'no', 'yes', 'high', '2025-01-15', 'in_review', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z')"
    )
    # 2. Active required training courses: one with expired + low-score completion, one with zero completions
    c1 = adb.ex(
        "INSERT INTO training_courses(org_id, course_code, title, control_id, required, status, created_at, updated_at) "
        "VALUES(1, 'SEC-101', 'Annual Security Awareness', 'AT-2', 1, 'active', '2025-01-01T00:00:00Z', '2025-01-01T00:00:00Z')"
    )
    adb.ex(
        "INSERT INTO training_courses(org_id, course_code, title, control_id, required, status, created_at, updated_at) "
        "VALUES(1, 'PRIV-201', 'Role-Based Privacy Training', 'AT-3', 1, 'active', '2025-01-01T00:00:00Z', '2025-01-01T00:00:00Z')"
    )
    adb.ex(
        "INSERT INTO training_completions(org_id, course_id, learner_name, completed_at, expires_at, score_pct, created_at) "
        "VALUES(1, ?, 'Alex Rivera', '2024-01-10T00:00:00Z', '2025-01-10T00:00:00Z', 65, '2024-01-10T00:00:00Z')",
        (c1,),
    )
    # 3. ATO systems: expired ATO + missing ISSO/AO + zero controls; plus low-coverage system
    adb.ex(
        "INSERT INTO grc_systems(name, acronym, baseline, isso, ao, ato_date, ato_exp, state, org_id, created) "
        "VALUES('Core ERP', 'ERP', 'MODERATE', '', '', '2022-01-01', '2025-01-01', 'operational', 1, '2022-01-01')"
    )
    s2 = adb.ex(
        "INSERT INTO grc_systems(name, acronym, baseline, isso, ao, ato_date, ato_exp, state, org_id, created) "
        "VALUES('HR App', 'HRAPP', 'MODERATE', 'Sam Lee', 'Pat Chen', '2025-01-01', '2028-01-01', 'operational', 1, '2025-01-01')"
    )
    adb.ex(
        "INSERT INTO grc_impl(system_id, control_id, status, updated, by) VALUES(?, 'AC-1', 'Implemented', '2025-01-01', 'admin')",
        (s2,),
    )
    adb.ex(
        "INSERT INTO grc_impl(system_id, control_id, status, updated, by) VALUES(?, 'AC-2', 'Planned', '2025-01-01', 'admin')",
        (s2,),
    )
    adb.ex(
        "INSERT INTO grc_impl(system_id, control_id, status, updated, by) VALUES(?, 'AC-3', 'Planned', '2025-01-01', 'admin')",
        (s2,),
    )

    res = p4_grc.audit_privacy_training_ato()
    codes = {f["code"] for f in res["findings"]}
    assert "PIA_UNAPPROVED_HIGH_RISK" in codes
    assert "PIA_REVIEW_OVERDUE" in codes
    assert "PIA_PII_UNENCRYPTED" in codes
    assert "TRAINING_COMPLETION_EXPIRED" in codes
    assert "TRAINING_BELOW_PASSING_SCORE" in codes
    assert "TRAINING_COURSE_ZERO_COMPLETIONS" in codes
    assert "ATO_EXPIRED" in codes
    assert "ATO_MISSING_ISSO_OR_AO" in codes
    assert "ATO_NO_CONTROLS_MAPPED" in codes
    assert "ATO_LOW_CONTROL_COVERAGE" in codes
    assert res["summary"]["score"] < 50


def test_healthy_governance_passes_cleanly(isolated_db):
    adb.ex(
        "INSERT INTO pia_records(org_id, pia_code, system_name, data_classes, encryption_at_rest, encryption_in_transit, privacy_risk_level, next_review_due, status, decided_by, submitted_at, updated_at) "
        "VALUES(1, 'PIA-002', 'Public Docs', 'Contact', 'yes', 'yes', 'high', '2028-06-01', 'approved', 'DPO', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
    )
    c1 = adb.ex(
        "INSERT INTO training_courses(org_id, course_code, title, control_id, required, status, created_at, updated_at) "
        "VALUES(1, 'SEC-101', 'Annual Security Awareness', 'AT-2', 1, 'active', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
    )
    adb.ex(
        "INSERT INTO training_completions(org_id, course_id, learner_name, completed_at, expires_at, score_pct, created_at) "
        "VALUES(1, ?, 'Jordan Kim', '2026-06-01T00:00:00Z', '2027-06-01T00:00:00Z', 95, '2026-06-01T00:00:00Z')",
        (c1,),
    )
    s1 = adb.ex(
        "INSERT INTO grc_systems(name, acronym, baseline, isso, ao, ato_date, ato_exp, state, org_id, created) "
        "VALUES('Core Ops', 'OPS', 'MODERATE', 'Sam Lee', 'Pat Chen', '2026-01-01', '2029-01-01', 'operational', 1, '2026-01-01')"
    )
    adb.ex(
        "INSERT INTO grc_impl(system_id, control_id, status, updated, by) VALUES(?, 'AC-1', 'Implemented', '2026-01-01', 'admin')",
        (s1,),
    )
    res = p4_grc.audit_privacy_training_ato()
    assert res["summary"]["score"] == 100
    assert res["summary"]["findings_total"] == 0


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_grc, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch.object(p4_grc, "require", return_value=None):
        r_json = client.get("/api/v1/compliance/privacy-training-ato-audit")
        assert r_json.status_code == 200
        body = r_json.json()
        assert body["summary"]["score"] == 100
        assert "audited_at" in body

        r_md = client.get("/api/v1/compliance/privacy-training-ato-audit?format=md")
        assert r_md.status_code == 200
        assert "Privacy Impact Assessment (PIA), Security Training & ATO Readiness Audit" in r_md.text
