"""Tests for NIST SP 800-53 CM-2/CM-6/CM-7 & CIS v8 #4 OS Hardening Baseline Auditor."""
import os
import tempfile
from datetime import datetime, timedelta, timezone


def test_os_hardening_baseline_audit_detects_findings_and_exports_markdown(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_file = os.path.join(td, "itops_harden.db")
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setenv("DATA_DIR", td)

        from app import db as dbmod
        from app import scanner
        from app.p4 import agent_telemetry, harden, profiles, sbom

        monkeypatch.setattr(dbmod, "DB_PATH", db_file)
        dbmod.init()
        scanner.init9()
        with dbmod.conn() as c:
            c.executescript(agent_telemetry.SCHEMA)
            c.executescript(profiles.SCHEMA)
            c.executescript(harden.SCHEMA)

        now_dt = datetime.now(timezone.utc)
        old_ts = (now_dt - timedelta(days=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
        recent_ts = (now_dt - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")

        with dbmod.conn() as c:
            c.execute(
                "INSERT INTO agent_listeners(org_id, asset_id, proto, bind_addr, port, process_name, collected_ts) VALUES(?,?,?,?,?,?,?)",
                (1, 10, "tcp", "0.0.0.0", 23, "in.telnetd", recent_ts),
            )
            c.execute(
                "INSERT INTO agent_listeners(org_id, asset_id, proto, bind_addr, port, process_name, collected_ts) VALUES(?,?,?,?,?,?,?)",
                (1, 10, "tcp", "127.0.0.1", 6379, "redis-server", recent_ts),
            )
            c.execute(
                "INSERT INTO agent_hygiene(org_id, asset_id, kind, principal, detail, severity, collected_ts) VALUES(?,?,?,?,?,?,?)",
                (1, 10, "sudo_nopasswd", "ops", "NOPASSWD ALL detected", "High", recent_ts),
            )
            c.execute(
                "INSERT INTO profile_drift(run_id, setting_key, expected, actual, status) VALUES(?,?,?,?,?)",
                (1, "PermitRootLogin", "no", "yes", "drift"),
            )
            c.execute(
                "INSERT INTO harden_runs(asset_id, vendor, mode, action, status, ts) VALUES(?,?,?,?,?,?)",
                (10, "linux", "apply", "cis-l1", "failed", recent_ts),
            )
            c.execute(
                "INSERT INTO asset_scan(asset_id, last_scan, os, profile, score) VALUES(?,?,?,?,?)",
                (10, old_ts, "Ubuntu 24.04", "CIS-L1", 55),
            )

        rep = sbom.audit_os_hardening_baseline_cm6(min_scan_score=80, max_scan_age_days=30)
        codes = {f["code"] for f in rep["findings"]}
        assert "RISKY_EXPOSED_LISTENER" in codes
        assert "OS_HYGIENE_CRITICAL_OR_HIGH" in codes
        assert "HARDENING_PROFILE_DRIFT" in codes
        assert "HARDENING_RUN_FAILED" in codes
        assert "ASSET_SCAN_BELOW_BASELINE" in codes
        assert "ASSET_SCAN_STALE" in codes
        assert rep["summary"]["listeners_risky"] == 1
        assert rep["summary"]["score"] < 50

        md = sbom._os_hardening_baseline_cm6_markdown(rep)
        assert "Server OS Hardening Baseline & Attack-Surface Audit" in md
        assert "RISKY_EXPOSED_LISTENER" in md


def test_os_hardening_baseline_audit_clean_state_scores_100(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_file = os.path.join(td, "itops_harden_clean.db")
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setenv("DATA_DIR", td)

        from app import db as dbmod
        from app import scanner
        from app.p4 import agent_telemetry, harden, profiles, sbom

        monkeypatch.setattr(dbmod, "DB_PATH", db_file)
        dbmod.init()
        scanner.init9()
        with dbmod.conn() as c:
            c.executescript(agent_telemetry.SCHEMA)
            c.executescript(profiles.SCHEMA)
            c.executescript(harden.SCHEMA)

        recent_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with dbmod.conn() as c:
            c.execute(
                "INSERT INTO agent_listeners(org_id, asset_id, proto, bind_addr, port, process_name, collected_ts) VALUES(?,?,?,?,?,?,?)",
                (1, 20, "tcp", "0.0.0.0", 443, "nginx", recent_ts),
            )
            c.execute(
                "INSERT INTO profile_drift(run_id, setting_key, expected, actual, status) VALUES(?,?,?,?,?)",
                (2, "PermitRootLogin", "no", "no", "match"),
            )
            c.execute(
                "INSERT INTO asset_scan(asset_id, last_scan, os, profile, score) VALUES(?,?,?,?,?)",
                (20, recent_ts, "Ubuntu 24.04", "CIS-L1", 96),
            )

        rep = sbom.audit_os_hardening_baseline_cm6()
        assert rep["summary"]["score"] == 100
        assert rep["summary"]["grade"] == "A"
        assert rep["summary"]["total_findings"] == 0
