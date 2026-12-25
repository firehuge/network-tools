"""Tests for NIST SP 800-53 CP-2/CP-4/CP-10 & ISO 22301 DR & RTO/RPO Readiness Auditor."""
import os
import tempfile
from datetime import datetime, timedelta, timezone


def test_dr_readiness_audit_detects_breaches_and_exports_markdown(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_file = os.path.join(td, "itops_dr.db")
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setenv("DATA_DIR", td)

        from app import db as dbmod
        from app.p4 import cmppack, dr_exercises, grc

        monkeypatch.setattr(dbmod, "DB_PATH", db_file)
        dbmod.init()
        with dbmod.conn() as c:
            c.executescript(dr_exercises.SCHEMA)
            c.executescript(cmppack.SCHEMA)

        now_dt = datetime.now(timezone.utc)
        old_ts = (now_dt - timedelta(days=400)).strftime("%Y-%m-%dT%H:%M:%SZ")
        recent_ts = (now_dt - timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ")

        with dbmod.conn() as c:
            c.execute(
                "INSERT INTO dr_service_targets(id, org_id, service_name, tier, target_rto_minutes, target_rpo_minutes, "
                "test_cadence_days, recovery_site, owner_name, status, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (1, 1, "ERP-Core", "tier1_high", 60, 15, 180, "", "", "active", old_ts, old_ts),
            )
            c.execute(
                "INSERT INTO dr_exercises(org_id, target_id, exercise_type, executed_at, actual_rto_minutes, actual_rpo_minutes, sla_status, outcome, created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (1, 1, "tabletop", old_ts, 120, 45, "breached", "failed", old_ts),
            )
            c.execute(
                "INSERT INTO dr_service_targets(id, org_id, service_name, tier, target_rto_minutes, target_rpo_minutes, "
                "test_cadence_days, recovery_site, owner_name, status, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (2, 1, "Billing-API", "tier1_high", 30, 5, 180, "us-east-dr", "ops-lead", "active", recent_ts, recent_ts),
            )
            c.execute(
                "INSERT INTO cmp_dr_plans(id, org_id, name, rto_min, rpo_min, tier, failover_steps, owner, review_days, last_reviewed) "
                "VALUES(?,?,?,?,?,?,?,?,?,?)",
                (10, 1, "Primary DC Failover", 60, 15, "tier1", "", "ops", 365, old_ts),
            )
            c.execute(
                "INSERT INTO cmp_dr_tests(plan_id, test_date, test_type, actual_rto_min, actual_rpo_min, result) "
                "VALUES(?,?,?,?,?,?)",
                (10, old_ts[:10], "failover", 95, 30, "failed"),
            )

        rep = grc.audit_dr_readiness_cp4()
        codes = {f["code"] for f in rep["findings"]}
        assert "DR_MISSING_RECOVERY_SITE" in codes
        assert "DR_MISSING_OWNER" in codes
        assert "DR_TEST_OVERDUE" in codes
        assert "DR_EXERCISE_FAILED" in codes
        assert "DR_RTO_BREACH" in codes
        assert "DR_RPO_BREACH" in codes
        assert "DR_TIER1_TABLETOP_ONLY" in codes
        assert "DR_NEVER_TESTED" in codes
        assert "DR_PLAN_MISSING_RUNBOOK" in codes
        assert "DR_PLAN_REVIEW_OVERDUE" in codes
        assert "DR_PLAN_TEST_FAILED" in codes
        assert "DR_PLAN_RTO_BREACH" in codes
        assert "DR_PLAN_RPO_BREACH" in codes
        assert rep["summary"]["score"] == 0
        assert rep["summary"]["grade"] == "F"

        md = grc._dr_readiness_cp4_markdown(rep)
        assert "Server Disaster Recovery & RTO/RPO Readiness Audit" in md
        assert "DR_RTO_BREACH" in md


def test_dr_readiness_audit_clean_state_scores_100(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_file = os.path.join(td, "itops_dr_clean.db")
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setenv("DATA_DIR", td)

        from app import db as dbmod
        from app.p4 import cmppack, dr_exercises, grc

        monkeypatch.setattr(dbmod, "DB_PATH", db_file)
        dbmod.init()
        with dbmod.conn() as c:
            c.executescript(dr_exercises.SCHEMA)
            c.executescript(cmppack.SCHEMA)

        recent_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with dbmod.conn() as c:
            c.execute(
                "INSERT INTO dr_service_targets(id, org_id, service_name, tier, target_rto_minutes, target_rpo_minutes, "
                "test_cadence_days, recovery_site, owner_name, status, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (1, 1, "Auth-Cluster", "tier1_high", 60, 15, 180, "ashburn-dr", "sre-lead", "active", recent_ts, recent_ts),
            )
            c.execute(
                "INSERT INTO dr_exercises(org_id, target_id, exercise_type, executed_at, actual_rto_minutes, actual_rpo_minutes, sla_status, outcome, created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (1, 1, "failover", recent_ts, 35, 10, "met", "passed", recent_ts),
            )
            c.execute(
                "INSERT INTO cmp_dr_plans(id, org_id, name, rto_min, rpo_min, tier, failover_steps, owner, review_days, last_reviewed) "
                "VALUES(?,?,?,?,?,?,?,?,?,?)",
                (10, 1, "Auth DR Plan", 60, 15, "tier1", "1. Promote replica 2. Flip DNS", "sre-lead", 365, recent_ts),
            )
            c.execute(
                "INSERT INTO cmp_dr_tests(plan_id, test_date, test_type, actual_rto_min, actual_rpo_min, result) "
                "VALUES(?,?,?,?,?,?)",
                (10, recent_ts[:10], "failover", 40, 8, "passed"),
            )

        rep = grc.audit_dr_readiness_cp4()
        assert rep["summary"]["score"] == 100
        assert rep["summary"]["grade"] == "A"
        assert rep["summary"]["total_findings"] == 0
