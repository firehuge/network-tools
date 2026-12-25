import os
import tempfile
from datetime import datetime, timedelta, timezone


def test_audit_log_retention_au11(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-au11-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import init13, grc
        init13()

        now = datetime.now(timezone.utc)
        old = (now - timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        recent = (now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")

        db_mod.ex("INSERT INTO audit(ts, who, action) VALUES(?, 'admin', 'login ok')", (old,))
        db_mod.ex("INSERT INTO audit(ts, who, action) VALUES(?, '', 'unattributed write')", (recent,))

        rep = grc.audit_log_retention_au11(min_active_days=365, fti_years=7)
        s = rep["summary"]
        assert s["total_events"] >= 2
        assert s["unattributed_events"] >= 1
        assert s["observed_span_days"] >= 9
        codes = {f["code"] for f in rep["findings"]}
        assert "UNATTRIBUTED_AUDIT_EVENTS" in codes

        md = grc._audit_log_retention_au11_markdown(rep)
        assert "OMB M-21-31" in md
        assert "UNATTRIBUTED_AUDIT_EVENTS" in md
