from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient


def _boot(tmp_path, monkeypatch):
    monkeypatch.setenv("ITOPS_DB", str(tmp_path / "itops.db"))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    monkeypatch.setenv("ITOPS_P4", "0")
    import importlib
    from app import db
    importlib.reload(db)
    db.init()
    from app.p4 import backups, cfgchanges, certmon, svcmon, syslogd, grc
    for m in (backups, cfgchanges, certmon, svcmon, syslogd, grc):
        if hasattr(m, "init"):
            m.init()
    return db, {
        "backups": backups,
        "cfgchanges": cfgchanges,
        "certmon": certmon,
        "svcmon": svcmon,
        "syslogd": syslogd,
        "grc": grc,
    }


def test_85_pillar_server_posture_milestone(tmp_path, monkeypatch):
    db, mods = _boot(tmp_path, monkeypatch)
    now = datetime.now(timezone.utc)
    old_ts = (now - timedelta(days=10)).isoformat()
    exp_ts = (now - timedelta(days=2)).isoformat()
    soon_ts = (now + timedelta(days=10)).isoformat()

    # Pillar 81 fixtures
    db.ex(
        "INSERT INTO backup_sources(name, vendor, url, verify_tls, enabled, last_error, org_id) VALUES ('bkp-src-1', 'veeam', 'https://192.0.2.70', 0, 1, 'timeout', 1)",
        (),
    )
    db.ex(
        "INSERT INTO backup_jobs(source_id, ext_id, name, target, status, last_success, rpo_hours, failing_since, org_id) VALUES (1, 'j1', 'nightly-db', 'srv-db-01', 'failed', ?, 24, ?, 1)",
        (old_ts, now.isoformat()),
    )
    db.ex(
        "INSERT INTO backup_runs(job_id, ts, status, detail) VALUES (1, ?, 'failed', 'io error')",
        (now.isoformat(),),
    )

    # Pillar 82 fixtures
    db.ex(
        "INSERT INTO cfg_change_checks(asset_id, org_id, version_id, prev_id, ts, status, who, decided_by, version_sha) VALUES (1, 1, 2, 1, ?, 'Unapproved', 'svc-ops', 'svc-ops', '')",
        (now.isoformat(),),
    )

    # Pillar 83 fixtures
    db.ex("INSERT INTO asset_cert_watch(asset_id, ports, paths) VALUES (1, '443', '')", ())
    db.ex(
        "INSERT INTO certs(name, host, port, subject, issuer, key_type, key_size, sig_alg, not_after, status) VALUES ('web-exp', '192.0.2.71', 443, 'CN=web', 'CN=web', 'RSA', 1024, 'sha1WithRSA', ?, 'ok')",
        (exp_ts,),
    )
    db.ex(
        "INSERT INTO certs(name, host, port, subject, issuer, key_type, key_size, sig_alg, not_after, status) VALUES ('web-soon', '192.0.2.72', 443, 'CN=api', 'CN=corp-ca', 'RSA', 2048, 'sha256WithRSA', ?, 'ok')",
        (soon_ts,),
    )

    # Pillar 84 fixtures
    db.ex("INSERT INTO asset_watch_services(asset_id, names) VALUES (1, 'sshd,postgresql')", ())
    db.ex(
        "INSERT INTO asset_services(asset_id, name, display, status, start_type, last_seen) VALUES (1, 'postgresql', 'PostgreSQL', 'stopped', 'auto', ?)",
        (old_ts,),
    )

    # Pillar 85 fixtures
    db.ex(
        "INSERT INTO log_rules(name, pattern, min_sev, alert_sev, enabled) VALUES ('crit-auth', 'auth fail', 3, 'High', 0)",
        (),
    )
    for i in range(12):
        db.ex(
            "INSERT INTO logs(ts, host, src_ip, severity, app, msg) VALUES (?, ?, '192.0.2.73', 2, 'kernel', 'disk fault')",
            (now.isoformat(), "" if i == 0 else "srv-app-01"),
        )

    app = FastAPI()
    for m in mods.values():
        app.include_router(m.router)

    fake_tok = {"org_id": 1, "scopes": ["compliance:read"], "user": "svc-ops"}
    with patch("app.p4.tenancy.api_auth", return_value=fake_tok):
        client = TestClient(app)

        r81 = client.get("/api/v1/compliance/backup-job-health-audit")
        assert r81.status_code == 200
        d81 = r81.json()
        assert d81["summary"]["failing_jobs"] == 1
        assert d81["summary"]["rpo_breach_jobs"] == 1
        assert d81["summary"]["insecure_tls_sources"] == 1
        assert client.get("/api/v1/compliance/backup-job-health-audit?format=md").status_code == 200

        r82 = client.get("/api/v1/compliance/cfg-change-integrity-audit")
        assert r82.status_code == 200
        d82 = r82.json()
        assert d82["summary"]["unapproved_changes"] == 1
        assert d82["summary"]["sod_violations"] == 1
        assert d82["summary"]["missing_sha_digests"] == 1
        assert client.get("/api/v1/compliance/cfg-change-integrity-audit?format=md").status_code == 200

        r83 = client.get("/api/v1/compliance/server-cert-watch-audit")
        assert r83.status_code == 200
        d83 = r83.json()
        assert d83["summary"]["expired_certs"] == 1
        assert d83["summary"]["expiring_within_30d"] == 1
        assert d83["summary"]["weak_crypto_certs"] == 1
        assert d83["summary"]["self_signed_certs"] == 1
        assert client.get("/api/v1/compliance/server-cert-watch-audit?format=md").status_code == 200

        r84 = client.get("/api/v1/compliance/server-service-watch-audit")
        assert r84.status_code == 200
        d84 = r84.json()
        assert d84["summary"]["watched_services_down"] == 1
        assert d84["summary"]["stale_telemetry_records"] == 1
        assert client.get("/api/v1/compliance/server-service-watch-audit?format=md").status_code == 200

        r85 = client.get("/api/v1/compliance/server-syslog-hygiene-audit")
        assert r85.status_code == 200
        d85 = r85.json()
        assert d85["summary"]["disabled_rules"] == 1
        assert d85["summary"]["critical_severity_events"] == 12
        assert d85["summary"]["unattributed_host_events"] == 1
        assert client.get("/api/v1/compliance/server-syslog-hygiene-audit?format=md").status_code == 200

        dall = mods["grc"].audit_enterprise_server_posture(top_n=10)
        assert dall["summary"]["pillars_total"] >= 85
        pillar_ids = {p["key"] for p in dall["pillars"]}
        for key in (
            "backup_job_health",
            "cfg_change_integrity",
            "server_cert_watch",
            "server_service_watch",
            "server_syslog_hygiene",
        ):
            assert key in pillar_ids
