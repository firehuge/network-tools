import os
import tempfile
import pytest


def test_parse_os_product_cycle():
    import app.main  # noqa: F401
    from app.p4 import agent_telemetry as at

    assert at.parse_os_product_cycle("Ubuntu 24.04.5 LTS") == ("ubuntu", "24.04")
    assert at.parse_os_product_cycle("Rocky Linux 9.4") == ("rocky-linux", "9")
    assert at.parse_os_product_cycle("Fedora 45") == ("fedora", "45")
    assert at.parse_os_product_cycle("Windows Server 2025") == ("windows-server", "2025")
    assert at.parse_os_product_cycle("Red Hat Enterprise Linux 8.10") == ("rhel", "8")
    assert at.parse_os_product_cycle("Unknown Custom OS") is None


def test_sync_fleet_os_eol_and_allowlist(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-eol-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import init13, agent_telemetry as at
        init13()

        with pytest.raises(ValueError):
            at.fetch_eol_product("ubuntu", base_url="https://172.16.0.10")

        org1 = db_mod.ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,?)", ("EOL Org", None, db_mod.now()))
        db_mod.ex("INSERT INTO assets(name, type, os_version, ip, org_id) VALUES(?,?,?,?,?)", ("srv-old", "Server", "Ubuntu 18.04.6 LTS", "192.0.2.60", org1))
        db_mod.ex("INSERT INTO assets(name, type, os_version, ip, org_id) VALUES(?,?,?,?,?)", ("srv-new", "Server", "Ubuntu 24.04.5 LTS", "192.0.2.61", org1))

        def fake_fetch(prod):
            return [
                {"cycle": "18.04", "eol": "2023-05-31", "latest": "18.04.6"},
                {"cycle": "24.04", "eol": "2029-05-31", "latest": "24.04.5"},
            ]

        res = at.sync_fleet_os_eol({org1}, fetcher=fake_fetch)
        assert res["assets_checked"] == 2
        assert res["summary"]["eol"] == 1
        assert res["summary"]["supported"] == 1
