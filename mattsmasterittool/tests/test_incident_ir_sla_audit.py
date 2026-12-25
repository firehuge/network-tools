import os
import tempfile
from datetime import datetime, timedelta, timezone


def test_incident_ir_sla_audit(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-irsla-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import init13, grc
        init13()

        now = datetime.now(timezone.utc)
        old_96h = (now - timedelta(hours=96)).strftime("%Y-%m-%dT%H:%M:%SZ")
        past_due = (now - timedelta(hours=12)).strftime("%Y-%m-%dT%H:%M:%SZ")
        old_20d = (now - timedelta(days=20)).strftime("%Y-%m-%dT%H:%M:%SZ")

        db_mod.ex(
            "INSERT INTO tickets(title, group_name, priority, status, created, due) "
            "VALUES('Suspicious lateral movement', 'SOC', 'Critical', 'Open', ?, ?)",
            (old_96h, past_due),
        )
        db_mod.ex(
            "INSERT INTO findings(asset_id, source, title, severity, status, cve, ts) "
            "VALUES(1, 'trivy', 'OpenSSL RCE', 'Critical', 'Open', 'CVE-2026-0001', ?)",
            (old_20d,),
        )

        rep = grc.audit_incident_ir_sla(circia_hours=72, crit_vuln_days=15, high_vuln_days=30)
        s = rep["summary"]
        assert s["circia_72h_compliant"] is False
        assert s["circia_72h_breaches"] == 1
        assert s["sla_overdue_tickets"] == 1
        assert s["overdue_critical_findings"] == 1
        codes = {f["code"] for f in rep["findings"]}
        assert {"CIRCIA_72H_BREACH", "INCIDENT_SLA_OVERDUE", "CRITICAL_VULN_SLA_BREACH"}.issubset(codes)

        md = grc._incident_ir_sla_markdown(rep)
        assert "DFARS 7012 / CISA CIRCIA" in md
        assert "CIRCIA_72H_BREACH" in md
