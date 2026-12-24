import os
import tempfile
import pytest


def test_compliance_evidence_pack(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-evpack-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import grc

        with pytest.raises(ValueError):
            grc.build_compliance_evidence_pack("INVALID-FW")

        db_mod.ex("INSERT INTO assets(name, ip, type) VALUES('srv-01', '192.0.2.10', 'server')")
        pack = grc.build_compliance_evidence_pack("CMMC-L2")
        assert pack["framework"] == "CMMC-L2"
        assert pack["domains_total"] == 4
        assert pack["domains_with_evidence"] >= 1
        assert pack["domains"][0]["metrics"]["cmdb_assets"] == 1
