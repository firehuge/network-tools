"""Tests for Executive / CTO Enterprise Readiness Posture API & FastAPI lifespan migration."""
from __future__ import annotations

import os
import tempfile


def test_compute_executive_posture_scoring_and_tenancy(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-exec-posture-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import init13, agent_telemetry as at
        init13()

        o1 = db_mod.ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,?)", ("Exec Org 1", None, db_mod.now()))
        o2 = db_mod.ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,?)", ("Exec Org 2", None, db_mod.now()))
        a1 = db_mod.ex("INSERT INTO assets(name, type, ip, org_id) VALUES(?,?,?,?)", ("prod-srv-1", "Server", "192.0.2.10", o1))
        db_mod.ex(
            "INSERT INTO agent_sbom_snapshots(org_id, asset_id, pkg_manager, pkg_count, top_packages_json, collected_ts) VALUES(?,?,?,?,?,?)",
            (o1, a1, "dpkg", 10, "[]", db_mod.now()),
        )
        db_mod.ex(
            "INSERT INTO sbom_osv_findings(org_id, asset_id, pkg_manager, ecosystem, pkg_name, pkg_version, osv_ids_json, vuln_count, scanned_at) VALUES(?,?,?,?,?,?,?,?,?)",
            (o1, a1, "dpkg", "Ubuntu:24.04:LTS", "openssl", "3.0.13", '["USN-1"]', 3, db_mod.now()),
        )
        # Org 2 has no assets/vulns -> should stay 100 / A when scoped to {o2}
        p1 = at.compute_executive_posture({o1})
        assert p1["pillars"]["fleet"]["assets_total"] == 1
        assert p1["pillars"]["supply_chain"]["vulnerable_packages"] == 1
        assert p1["pillars"]["supply_chain"]["total_advisories"] == 3
        assert p1["score"] < 100
        assert any("Patch 1 vulnerable" in a for a in p1["top_actions"])

        p2 = at.compute_executive_posture({o2})
        assert p2["pillars"]["fleet"]["assets_total"] == 0
        assert p2["score"] == 100
        assert p2["grade"] == "A"
