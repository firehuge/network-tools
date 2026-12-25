import os
import tempfile


def test_change_control_cm3_audit(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-cm3-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import init13, grc
        init13()

        db_mod.ex("INSERT INTO changes(title, change_type, risk, requester, status, backout, ticket_id) VALUES('Patch kernel', 'Emergency', 'High', 'ops', 'Completed', '', NULL)")
        db_mod.ex("INSERT INTO ansible_jobs(change_id, playbook, status, check_mode, ts) VALUES(NULL, 'hardening.yml', 'Failed', 0, '2026-12-24T22:00:00Z')")

        rep = grc.audit_change_control_cm3()
        s = rep["summary"]
        assert s["total_changes"] == 1
        assert s["missing_backout_count"] == 1
        assert s["high_risk_unlinked_count"] == 1
        assert s["failed_automation_jobs"] == 1
        assert s["unlinked_live_jobs"] == 1
        codes = {f["code"] for f in rep["findings"]}
        assert {"MISSING_BACKOUT_PLAN", "HIGH_RISK_UNLINKED_CHANGE", "FAILED_AUTOMATION_JOBS", "UNLINKED_LIVE_AUTOMATION"}.issubset(codes)

        md = grc._change_control_cm3_markdown(rep)
        assert "NIST CM-3 / SOC 2 CC8.1" in md
        assert "UNLINKED_LIVE_AUTOMATION" in md
