"""Tests for NIST CM-8/SA-22, ISO 19770-1 & FinOps Software License & CMDB Lifecycle Auditor."""
import os
import tempfile
from datetime import datetime, timedelta, timezone


def test_software_license_cmdb_audit_detects_findings_and_exports_markdown(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_file = os.path.join(td, "itops_sam.db")
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setenv("DATA_DIR", td)

        from app import db as dbmod
        from app.p4 import cmdbsync, licenses, lifecycle, sbom

        monkeypatch.setattr(dbmod, "DB_PATH", db_file)
        dbmod.init()
        with dbmod.conn() as c:
            c.executescript(licenses.SCHEMA)
            c.executescript(licenses.ORG_SCHEMA)
            c.executescript(cmdbsync.SCHEMA)
            c.executescript(lifecycle.SCHEMA)

        now_dt = datetime.now(timezone.utc)
        past = (now_dt - timedelta(days=30)).strftime("%Y-%m-%d")
        soon = (now_dt + timedelta(days=20)).strftime("%Y-%m-%d")
        stale_ts = (now_dt - timedelta(days=25)).strftime("%Y-%m-%dT%H:%M:%SZ")

        with dbmod.conn() as c:
            c.execute("INSERT INTO sam_products(id, name, publisher, prohibited) VALUES(?,?,?,?)", (1, "ShadowTool", "Unknown", 1))
            c.execute("INSERT INTO sam_assign(product_id, org_id, username) VALUES(?,?,?)", (1, 1, "alice"))

            c.execute("INSERT INTO sam_products(id, name, publisher, prohibited) VALUES(?,?,?,?)", (2, "CAD-Pro", "VendorA", 0))
            c.execute("INSERT INTO sam_entitlements(id, product_id, qty, unit_cost, end_date) VALUES(?,?,?,?,?)", (10, 2, 2, 500.0, past))
            for u in ("u1", "u2", "u3", "u4"):
                c.execute("INSERT INTO sam_assign(product_id, org_id, username) VALUES(?,?,?)", (2, 1, u))

            c.execute("INSERT INTO sam_products(id, name, publisher, prohibited) VALUES(?,?,?,?)", (3, "BI-Suite", "VendorB", 0))
            c.execute("INSERT INTO sam_entitlements(id, product_id, qty, unit_cost, end_date) VALUES(?,?,?,?,?)", (11, 3, 20, 100.0, soon))
            c.execute("INSERT INTO sam_assign(product_id, org_id, username) VALUES(?,?,?)", (3, 1, "u1"))

            c.execute("INSERT INTO cmdb_sync_runs(started, finished, status, errors) VALUES(?,?,?,?)", (stale_ts, stale_ts, "failed", 3))
            c.execute("INSERT INTO asset_lifecycle(asset_id, org_id, scope, field, date) VALUES(?,?,?,?,?)", (50, 1, "os", "eol", past))
            c.execute("INSERT INTO asset_lifecycle(asset_id, org_id, scope, field, date) VALUES(?,?,?,?,?)", (51, 1, "hw", "eos", soon))

        rep = sbom.audit_software_license_cmdb_cm8()
        codes = {f["code"] for f in rep["findings"]}
        assert "PROHIBITED_SOFTWARE_INSTALLED" in codes
        assert "LICENSE_ENTITLEMENT_EXPIRED" in codes
        assert "LICENSE_ENTITLEMENT_EXPIRING_SOON" in codes
        assert "LICENSE_OVERDEPLOYED_TRUEUP_RISK" in codes
        assert "LICENSE_SHELFWARE_WASTE" in codes
        assert "CMDB_SYNC_ERRORS" in codes
        assert "CMDB_SYNC_STALE" in codes
        assert "ASSET_LIFECYCLE_PAST_EOL" in codes
        assert "ASSET_LIFECYCLE_EOL_SOON" in codes
        assert rep["summary"]["trueup_exposure_usd"] == 1000.0
        assert rep["summary"]["shelfware_waste_usd"] == 1900.0

        md = sbom._software_license_cmdb_cm8_markdown(rep)
        assert "Software License (SAM), FinOps & CMDB Lifecycle Audit" in md
        assert "LICENSE_OVERDEPLOYED_TRUEUP_RISK" in md


def test_software_license_cmdb_audit_clean_state_scores_100(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_file = os.path.join(td, "itops_sam_clean.db")
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setenv("DATA_DIR", td)

        from app import db as dbmod
        from app.p4 import cmdbsync, licenses, lifecycle, sbom

        monkeypatch.setattr(dbmod, "DB_PATH", db_file)
        dbmod.init()
        with dbmod.conn() as c:
            c.executescript(licenses.SCHEMA)
            c.executescript(licenses.ORG_SCHEMA)
            c.executescript(cmdbsync.SCHEMA)
            c.executescript(lifecycle.SCHEMA)

        now_dt = datetime.now(timezone.utc)
        future = (now_dt + timedelta(days=300)).strftime("%Y-%m-%d")
        recent_ts = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

        with dbmod.conn() as c:
            c.execute("INSERT INTO sam_products(id, name, publisher, prohibited) VALUES(?,?,?,?)", (1, "IDE-Enterprise", "VendorC", 0))
            c.execute("INSERT INTO sam_entitlements(id, product_id, qty, unit_cost, end_date) VALUES(?,?,?,?,?)", (1, 1, 10, 200.0, future))
            for i in range(8):
                c.execute("INSERT INTO sam_assign(product_id, org_id, username) VALUES(?,?,?)", (1, 1, f"dev{i}"))
            c.execute("INSERT INTO cmdb_sync_runs(started, finished, status, errors) VALUES(?,?,?,?)", (recent_ts, recent_ts, "completed", 0))
            c.execute("INSERT INTO asset_lifecycle(asset_id, org_id, scope, field, date) VALUES(?,?,?,?,?)", (60, 1, "os", "eol", future))

        rep = sbom.audit_software_license_cmdb_cm8()
        assert rep["summary"]["score"] == 100
        assert rep["summary"]["grade"] == "A"
        assert rep["summary"]["total_findings"] == 0
