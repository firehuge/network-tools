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


def test_enrich_sbom_osv_with_epss_kev(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-sbom-epss-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import init13, sbom
        init13()

        org1 = db_mod.ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,?)", ("EPSS Org", None, db_mod.now()))
        a1 = db_mod.ex("INSERT INTO assets(name, type, os_version, ip, org_id) VALUES(?,?,?,?,?)", ("srv-epss", "Server", "Ubuntu 24.04.5 LTS", "192.0.2.40", org1))
        db_mod.ex(
            "INSERT INTO sbom_osv_findings(org_id, asset_id, pkg_manager, ecosystem, pkg_name, pkg_version, osv_ids_json, vuln_count, scanned_at) VALUES(?,?,?,?,?,?,?,?,?)",
            (org1, a1, "dpkg", "Ubuntu:24.04:LTS", "openssl", "3.0.13", json.dumps(["UBUNTU-CVE-2024-5535", "CVE-2021-44228"]), 2, db_mod.now()),
        )

        with pytest.raises(ValueError):
            sbom._fetch_epss_scores(["CVE-2024-5535"], base_url="https://172.16.0.10")

        res = sbom.enrich_sbom_osv_with_epss_kev(
            {org1},
            fetcher=lambda cves: {"CVE-2024-5535": 0.042, "CVE-2021-44228": 0.943},
        )
        assert res["findings_enriched"] == 1
        assert res["unique_cves"] == 2
        assert res["high_epss_packages"] == 1

        row = db_mod.q("SELECT max_epss, cve_ids_json FROM sbom_osv_findings WHERE pkg_name='openssl'", one=True)
        assert row["max_epss"] == 0.943
        assert "CVE-2021-44228" in row["cve_ids_json"]


def test_openssf_scorecard_audit_and_allowlist(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-openssf-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import init13, sbom
        init13()

        with pytest.raises(ValueError):
            sbom.fetch_openssf_scorecard("bad repo!!")
        with pytest.raises(ValueError):
            sbom.fetch_openssf_scorecard("tiangolo/fastapi", base_url="https://172.16.0.10")

        res = sbom.audit_openssf_repo(
            "tiangolo/fastapi",
            fetcher=lambda slug: {
                "date": "2026-12-20",
                "score": 7.6,
                "checks": [
                    {"name": "Branch-Protection", "score": 9, "reason": "protected"},
                    {"name": "Signed-Releases", "score": 0, "reason": "no signed releases"},
                ],
            },
        )
        assert res["repo"] == "tiangolo/fastapi"
        assert res["score"] == 7.6
        assert res["grade"] == "B"
        assert "Signed-Releases (0/10)" in res["top_risks"]


def test_registry_drift_pypi_npm_and_allowlist(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-drift-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import init13, sbom
        init13()

        import httpx

        def no_network(*args, **kwargs):
            raise AssertionError("Rejected registry lookups must not make network calls")

        monkeypatch.setattr(httpx, "Client", no_network)
        with pytest.raises(ValueError, match="ecosystem must be one of"):
            sbom.fetch_registry_latest("unsupported_ecosystem", "serde")
        with pytest.raises(ValueError, match="not allow-listed"):
            sbom.fetch_registry_latest("pypi", "fastapi", base_url="https://172.16.0.10")

        r1 = sbom.check_registry_drift(
            "pypi",
            "fastapi",
            "0.110.0",
            fetcher=lambda eco, pkg: {"latest_version": "0.115.6", "license": "MIT"},
        )
        assert r1["status"] == "outdated"
        assert r1["license"] == "MIT"

        r2 = sbom.check_registry_drift(
            "npm",
            "lodash",
            "4.17.21",
            fetcher=lambda eco, pkg: {"latest_version": "4.17.21", "license": "MIT"},
        )
        assert r2["status"] == "up_to_date"


def test_cisa_kev_live_sync_and_sbom_crosswalk(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-kev-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import init13, sbom
        init13()

        with pytest.raises(ValueError):
            sbom.fetch_cisa_kev_feed(url="https://172.16.0.10/kev.json")

        res = sbom.sync_cisa_kev_catalog(
            fetcher=lambda: {
                "catalogVersion": "2026.12.24",
                "dateReleased": "2026-12-24T00:00:00Z",
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2021-44228",
                        "vendorProject": "Apache",
                        "product": "Log4j2",
                        "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
                        "dateAdded": "2021-12-10",
                        "dueDate": "2021-12-24",
                        "knownRansomwareCampaignUse": "Known",
                    }
                ],
            }
        )
        assert res["entries_synced"] == 1
        assert res["ransomware_known"] == 1

        org1 = db_mod.ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,?)", ("KEV Org", None, db_mod.now()))
        a1 = db_mod.ex("INSERT INTO assets(name, type, os_version, ip, org_id) VALUES(?,?,?,?,?)", ("srv-kev", "Server", "Ubuntu 24.04.5 LTS", "192.0.2.88", org1))
        db_mod.ex(
            "INSERT INTO sbom_osv_findings(org_id, asset_id, pkg_manager, ecosystem, pkg_name, pkg_version, osv_ids_json, vuln_count, scanned_at) VALUES(?,?,?,?,?,?,?,?,?)",
            (org1, a1, "dpkg", "Ubuntu:24.04:LTS", "log4j", "2.14.1", json.dumps(["CVE-2021-44228"]), 1, db_mod.now()),
        )
        enr = sbom.enrich_sbom_osv_with_epss_kev({org1}, fetcher=lambda cves: {"CVE-2021-44228": 0.99999})
        assert enr["kev_matched_packages"] == 1


def test_depsdev_v3_lookup_and_allowlist(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-depsdev-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import init13, sbom
        init13()

        with pytest.raises(ValueError):
            sbom.fetch_depsdev_package("rubygems", "rails")
        with pytest.raises(ValueError):
            sbom.fetch_depsdev_package("cargo", "serde", base_url="https://172.16.0.10")

        res = sbom.sync_depsdev_package(
            "cargo",
            "serde",
            fetcher=lambda s, p: {
                "versions": [
                    {"versionKey": {"version": "1.0.200"}, "publishedAt": "2024-05-01T00:00:00Z", "isDefault": False},
                    {"versionKey": {"version": "1.0.215"}, "publishedAt": "2025-01-10T00:00:00Z", "isDefault": True},
                ]
            },
        )
        assert res["default_version"] == "1.0.215"
        assert res["versions_count"] == 2
