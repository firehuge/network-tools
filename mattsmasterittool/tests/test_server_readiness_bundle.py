import os
import tempfile


def test_server_readiness_bundle(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-srb-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import init13, grc
        init13()

        # Run a live CP-9 backup restore test so CP-9 pillar is green
        grc.run_backup_restore_test(target_label="primary-sqlite", tested_by="pytest")

        bundle = grc.build_server_readiness_bundle()
        s = bundle["summary"]
        assert s["cp9_compliant"] is True
        assert 0 <= s["composite_score"] <= 100
        assert set(bundle["pillars"].keys()) == {"fleet_drift", "pki_tls", "containers_800190", "identity_zt", "backup_cp9"}
        assert bundle["pillars"]["backup_cp9"]["score"] == 100

        md = grc._server_readiness_bundle_markdown(bundle)
        assert "Enterprise Server & Infrastructure Audit Readiness Bundle" in md
        assert "Backup Restore Verification" in md
