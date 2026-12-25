"""Tests for NIST SP 800-53 SC-12/SC-13/SC-28 & FIPS 140-3 Cryptographic Posture Auditor."""
import os
import tempfile
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient


def test_crypto_posture_audit_detects_findings_and_exports_markdown(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_file = os.path.join(td, "itops.db")
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setenv("DATA_DIR", td)
        monkeypatch.setenv("ITOPS_POLLER", "0")
        monkeypatch.setenv("ITOPS_SCANNER", "0")
        monkeypatch.setenv("ITOPS_RUNNER", "0")

        from app import db as dbmod
        from app import keyvault, scanner, sshpin
        from app.p4 import agent_telemetry, sbom

        monkeypatch.setattr(dbmod, "DB_PATH", db_file)
        dbmod.init()
        scanner.init9()
        with dbmod.conn() as c:
            c.executescript(keyvault.SCHEMA)
            c.execute(sshpin._SCHEMA)
            c.executescript(agent_telemetry.SCHEMA)

        now_dt = datetime.now(timezone.utc)
        old_ts = (now_dt - timedelta(days=240)).strftime("%Y-%m-%dT%H:%M:%SZ")
        recent_ts = (now_dt - timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ")

        with dbmod.conn() as c:
            c.execute(
                "INSERT INTO crypto_rotations(kind, started, finished, who, from_keys, to_key, to_format, status, scanned, reencrypted, failed, tables_done, note) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("vault", old_ts, old_ts, "admin", "k1", "k2", "legacy-rc4", "failed", 10, 8, 2, "vault_creds", "test"),
            )
            c.execute(
                "INSERT INTO ssh_hostkeys(host, port, key_type, fp, key_b64, first_seen, last_seen, pinned_by, pending_fp) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                ("192.0.2.10", 22, "ssh-dss", "SHA256:aaa", "AAA", old_ts, recent_ts, "admin", "SHA256:bbb"),
            )
            c.execute(
                "INSERT INTO ssh_hostkeys(host, port, key_type, fp, key_b64, first_seen, last_seen, pinned_by, pending_fp) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                ("192.0.2.11", 22, "ssh-ed25519", "SHA256:ccc", "CCC", recent_ts, recent_ts, "admin", ""),
            )
            c.execute(
                "INSERT INTO agent_local_certs(org_id, asset_id, path, subject, issuer, not_after, days_left, collected_ts) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (1, 101, "/etc/ssl/expired.pem", "CN=app.example", "CN=app.example", old_ts, -4, recent_ts),
            )
            c.execute(
                "INSERT INTO agent_local_certs(org_id, asset_id, path, subject, issuer, not_after, days_left, collected_ts) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (1, 101, "/etc/ssl/soon.pem", "CN=web.example", "CN=CorpCA", recent_ts, 12, recent_ts),
            )
            c.execute(
                "INSERT INTO vault_creds(name, kind, username, secret_enc, port, sudo, note, created, who, last_used) "
                "VALUES(?,?,?,?,?,?,?,?,?,?)",
                ("legacy-ssh", "ssh", "ops", "v2:enc", 22, 1, "old cred", old_ts, "admin", recent_ts),
            )

        rep = sbom.audit_crypto_posture_sc13(max_rotation_days=180, cert_warning_days=30, max_cred_age_days=180)
        codes = {f["code"] for f in rep["findings"]}
        assert "KEY_ROTATION_FAILURE" in codes
        assert "KEY_ROTATION_OVERDUE" in codes
        assert "NON_FIPS_CIPHER_FORMAT" in codes
        assert "SSH_HOSTKEY_DRIFT_PENDING" in codes
        assert "WEAK_SSH_HOSTKEY_ALGO" in codes
        assert "LOCAL_CERT_EXPIRED" in codes
        assert "LOCAL_CERT_EXPIRING_SOON" in codes
        assert "LOCAL_CERT_SELF_SIGNED" in codes
        assert "VAULT_CRED_ROTATION_OVERDUE" in codes
        assert rep["summary"]["score"] < 50
        assert rep["summary"]["grade"] == "F"

        md = sbom._crypto_posture_sc13_markdown(rep)
        assert "Cryptographic & Encryption-at-Rest Posture Audit" in md
        assert "SSH_HOSTKEY_DRIFT_PENDING" in md
        assert "LOCAL_CERT_EXPIRED" in md


def test_crypto_posture_audit_clean_state_scores_100(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_file = os.path.join(td, "itops_clean.db")
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setenv("DATA_DIR", td)

        from app import db as dbmod
        from app import keyvault, scanner, sshpin
        from app.p4 import agent_telemetry, sbom

        monkeypatch.setattr(dbmod, "DB_PATH", db_file)
        dbmod.init()
        scanner.init9()
        with dbmod.conn() as c:
            c.executescript(keyvault.SCHEMA)
            c.execute(sshpin._SCHEMA)
            c.executescript(agent_telemetry.SCHEMA)

        recent_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with dbmod.conn() as c:
            c.execute(
                "INSERT INTO crypto_rotations(kind, started, finished, who, from_keys, to_key, to_format, status, scanned, reencrypted, failed, tables_done, note) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("vault", recent_ts, recent_ts, "admin", "k1", "k2", "v2-aes-gcm", "completed", 5, 5, 0, "vault_creds", "ok"),
            )
            c.execute(
                "INSERT INTO ssh_hostkeys(host, port, key_type, fp, key_b64, first_seen, last_seen, pinned_by, pending_fp) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                ("192.0.2.20", 22, "ssh-ed25519", "SHA256:ok", "OK", recent_ts, recent_ts, "admin", ""),
            )
            c.execute(
                "INSERT INTO agent_local_certs(org_id, asset_id, path, subject, issuer, not_after, days_left, collected_ts) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (1, 202, "/etc/ssl/valid.pem", "CN=api.example", "CN=EnterpriseCA", recent_ts, 120, recent_ts),
            )
            c.execute(
                "INSERT INTO vault_creds(name, kind, username, secret_enc, port, sudo, note, created, who, last_used) "
                "VALUES(?,?,?,?,?,?,?,?,?,?)",
                ("fresh-ssh", "ssh", "ops", "v2:enc", 22, 1, "fresh", recent_ts, "admin", recent_ts),
            )

        rep = sbom.audit_crypto_posture_sc13()
        assert rep["summary"]["score"] == 100
        assert rep["summary"]["grade"] == "A"
        assert rep["summary"]["total_findings"] == 0
