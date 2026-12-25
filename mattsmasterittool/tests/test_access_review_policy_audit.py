"""Tests for NIST SP 800-53 AC-2(3)/CA-5/PL-1 & SOC 2 Access Review, Policy & CAPA Auditor."""
import os
import tempfile
from datetime import datetime, timedelta, timezone


def test_access_review_policy_audit_detects_findings_and_exports_markdown(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_file = os.path.join(td, "itops_ar.db")
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setenv("DATA_DIR", td)

        from app import db as dbmod
        from app.p4 import cmppack, grc

        monkeypatch.setattr(dbmod, "DB_PATH", db_file)
        dbmod.init()
        with dbmod.conn() as c:
            c.executescript(cmppack.SCHEMA)
            for tbl in ('cmp_ar_items','cmp_ar_campaigns','cmp_policy_acks','cmp_policies','cmp_capa'):
                c.execute(f'DELETE FROM {tbl}')

        now_dt = datetime.now(timezone.utc)
        old_ts = (now_dt - timedelta(days=420)).strftime("%Y-%m-%d")
        past_due = (now_dt - timedelta(days=15)).strftime("%Y-%m-%d")

        with dbmod.conn() as c:
            c.execute(
                "INSERT INTO cmp_ar_campaigns(id, org_id, name, period, due_date, status) VALUES(?,?,?,?,?,?)",
                (1, 1, "Q3 Privileged Access Review", "2026-Q3", past_due, "Open"),
            )
            c.execute(
                "INSERT INTO cmp_ar_items(campaign_id, username, person_status, decision) VALUES(?,?,?,?)",
                (1, "former.admin", "Terminated", "Approved"),
            )
            c.execute(
                "INSERT INTO cmp_ar_items(campaign_id, username, person_status, decision) VALUES(?,?,?,?)",
                (1, "active.ops", "Active", ""),
            )
            c.execute(
                "INSERT INTO cmp_policies(id, org_id, name, kind, version, effective_date, renewal_days, active) VALUES(?,?,?,?,?,?,?,?)",
                (1, 1, "Information Security Policy", "Policy", "1.0", old_ts, 365, 1),
            )
            c.execute(
                "INSERT INTO cmp_capa(org_id, capa_key, title, due_date, status, effectiveness_check) VALUES(?,?,?,?,?,?)",
                (1, "CAPA-001", "Remediate SSH key drift", past_due, "Open", ""),
            )
            c.execute(
                "INSERT INTO cmp_capa(org_id, capa_key, title, due_date, status, effectiveness_check) VALUES(?,?,?,?,?,?)",
                (1, "CAPA-002", "Patch log rotation", past_due, "Closed", ""),
            )

        rep = grc.audit_access_review_policy_ac2()
        codes = {f["code"] for f in rep["findings"]}
        assert "ACCESS_REVIEW_CAMPAIGN_OVERDUE" in codes
        assert "TERMINATED_USER_ACCESS_RETAINED" in codes
        assert "ACCESS_REVIEW_ITEMS_PENDING" in codes
        assert "POLICY_RENEWAL_OVERDUE" in codes
        assert "POLICY_ZERO_ACKNOWLEDGEMENTS" in codes
        assert "CAPA_CLOSURE_OVERDUE" in codes
        assert "CAPA_MISSING_EFFECTIVENESS_CHECK" in codes
        assert rep["summary"]["score"] < 50

        md = grc._access_review_policy_ac2_markdown(rep)
        assert "Access Review, Security Policy & CAPA Governance Audit" in md
        assert "TERMINATED_USER_ACCESS_RETAINED" in md


def test_access_review_policy_audit_clean_state_scores_100(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_file = os.path.join(td, "itops_ar_clean.db")
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setenv("DATA_DIR", td)

        from app import db as dbmod
        from app.p4 import cmppack, grc

        monkeypatch.setattr(dbmod, "DB_PATH", db_file)
        dbmod.init()
        with dbmod.conn() as c:
            c.executescript(cmppack.SCHEMA)
            for tbl in ('cmp_ar_items','cmp_ar_campaigns','cmp_policy_acks','cmp_policies','cmp_capa'):
                c.execute(f'DELETE FROM {tbl}')

        now_dt = datetime.now(timezone.utc)
        recent = (now_dt - timedelta(days=10)).strftime("%Y-%m-%d")
        future = (now_dt + timedelta(days=30)).strftime("%Y-%m-%d")

        with dbmod.conn() as c:
            c.execute(
                "INSERT INTO cmp_ar_campaigns(id, org_id, name, period, due_date, status) VALUES(?,?,?,?,?,?)",
                (1, 1, "Q4 Access Review", "2026-Q4", future, "Closed"),
            )
            c.execute(
                "INSERT INTO cmp_ar_items(campaign_id, username, person_status, decision) VALUES(?,?,?,?)",
                (1, "former.user", "Terminated", "Revoked"),
            )
            c.execute(
                "INSERT INTO cmp_policies(id, org_id, name, kind, version, effective_date, renewal_days, active) VALUES(?,?,?,?,?,?,?,?)",
                (1, 1, "Acceptable Use Policy", "Policy", "2.0", recent, 365, 1),
            )
            c.execute(
                "INSERT INTO cmp_policy_acks(policy_id, username, version, ts) VALUES(?,?,?,?)",
                (1, "ops.lead", "2.0", recent),
            )
            c.execute(
                "INSERT INTO cmp_capa(org_id, capa_key, title, due_date, status, effectiveness_check) VALUES(?,?,?,?,?,?)",
                (1, "CAPA-010", "Harden TLS ciphers", recent, "Closed", "Verified via SSL scan"),
            )

        rep = grc.audit_access_review_policy_ac2()
        assert rep["summary"]["score"] == 100
        assert rep["summary"]["grade"] == "A"
        assert rep["summary"]["total_findings"] == 0
