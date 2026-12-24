import os
import tempfile


def test_backup_restore_verification_cp9(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-cp9-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import grc

        res = grc.run_backup_restore_test("lab-sqlite", rpo_target_hours=12, rto_target_ms=60000, tested_by="pytest")
        assert res["status"] == "pass"
        assert res["integrity_ok"] is True
        assert res["tables_verified"] > 0
        assert len(res["snapshot_sha256"]) == 64
        rows = db_mod.q("SELECT status, target_label FROM cp9_backup_restore_verifications")
        assert len(rows) == 1 and rows[0]["status"] == "pass"
