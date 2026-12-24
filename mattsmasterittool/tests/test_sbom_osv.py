"""Tests for Agent 2.5.0 SBOM snapshot -> OSV.dev /v1/querybatch vulnerability scanning."""
from __future__ import annotations

import json
import os
import re
import tempfile

import pytest


def test_ecosystem_mapping_and_ssrf_guard():
    import app.main  # noqa: F401
    from app.p4 import sbom

    assert sbom.map_pkg_manager_to_osv_ecosystem("dpkg", "Ubuntu 24.04.5 LTS") == "Ubuntu:24.04:LTS"
    assert sbom.map_pkg_manager_to_osv_ecosystem("rpm", "Fedora Linux 45") == ""
    assert sbom.map_pkg_manager_to_osv_ecosystem("windows-registry", "Windows Server 2025") == ""
    assert sbom.map_pkg_manager_to_osv_ecosystem("rpm", "Rocky Linux 9.4") == "Rocky Linux"
    assert sbom.map_pkg_manager_to_osv_ecosystem("pip", "") == "PyPI"

    with pytest.raises(ValueError):
        sbom._osv_querybatch([], base_url="http://api.osv.dev")
    with pytest.raises(ValueError):
        sbom._osv_querybatch([], base_url="https://172.16.0.10")


def test_scan_agent_sboms_osv_persists_and_respects_tenancy(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-sbom-osv-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import init13, sbom
        init13()

        org1 = db_mod.ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,?)", ("Org One", None, db_mod.now()))
        org2 = db_mod.ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,?)", ("Org Two", None, db_mod.now()))
        a1 = db_mod.ex(
            "INSERT INTO assets(name, type, os_version, ip, org_id) VALUES(?,?,?,?,?)",
            ("ubuntu-host-1", "Server", "Ubuntu 24.04.5 LTS", "192.0.2.10", org1),
        )
        a2 = db_mod.ex(
            "INSERT INTO assets(name, type, os_version, ip, org_id) VALUES(?,?,?,?,?)",
            ("fedora-host-2", "Server", "Fedora Linux 45", "192.0.2.20", org2),
        )
        db_mod.ex(
            "INSERT INTO agent_sbom_snapshots(org_id, asset_id, pkg_manager, pkg_count, top_packages_json, collected_ts) VALUES(?,?,?,?,?,?)",
            (org1, a1, "dpkg", 2, json.dumps([{"name": "openssl", "version": "3.0.13-0ubuntu3"}, {"name": "bash", "version": "5.2.21-2ubuntu4"}]), db_mod.now()),
        )
        db_mod.ex(
            "INSERT INTO agent_sbom_snapshots(org_id, asset_id, pkg_manager, pkg_count, top_packages_json, collected_ts) VALUES(?,?,?,?,?,?)",
            (org2, a2, "rpm", 1, json.dumps([{"name": "curl", "version": "8.5.0-1.fc45"}]), db_mod.now()),
        )

        def fake_batch(queries):
            out = []
            for q in queries:
                if q["package"]["name"] == "openssl":
                    out.append({"vulns": [{"id": "UBUNTU-CVE-2024-5535"}, {"id": "USN-6999-1"}]})
                else:
                    out.append({})
            return {"results": out}

        res = sbom.scan_agent_sboms_osv({org1}, fetcher=fake_batch)
        assert res["assets_scanned"] == 1
        assert res["packages_queried"] == 2
        assert res["vulnerable_packages"] == 1
        assert res["total_advisories"] == 2

        rows = db_mod.q("SELECT org_id, asset_id, pkg_name, vuln_count, osv_ids_json FROM sbom_osv_findings ORDER BY pkg_name")
        assert len(rows) == 2
        assert all(int(r["org_id"]) == org1 for r in rows)
        ssl_row = next(r for r in rows if r["pkg_name"] == "openssl")
        assert ssl_row["vuln_count"] == 2
        assert "UBUNTU-CVE-2024-5535" in ssl_row["osv_ids_json"]

    tpl = open(os.path.join(os.path.dirname(__file__), "..", "app", "templates", "sbom.html"), encoding="utf-8").read()
    assert "style=" not in tpl
    assert "<script" not in tpl
    for th in re.findall(r"<th\b[^>]*>", tpl):
        assert 'scope="col"' in th or 'scope="row"' in th
