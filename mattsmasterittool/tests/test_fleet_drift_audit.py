import os
import tempfile


def test_fleet_drift_audit_scoring(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-drift-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import init13, sbom
        init13()

        db_mod.ex("INSERT INTO assets(name, ip, type) VALUES('web-01', '192.0.2.21', 'server')")
        res = sbom.compute_fleet_drift_audit()
        assert res["hosts_total"] == 1
        assert res["hosts"][0]["name"] == "web-01"
        assert 0 <= res["fleet_score"] <= 100
        assert res["fleet_grade"] in ("A", "B", "C", "D", "F")
