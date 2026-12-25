import os
import tempfile
from datetime import datetime, timedelta, timezone


def test_pki_tls_lifecycle_audit(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-pki-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import init13, grc
        init13()

        now = datetime.now(timezone.utc)
        iso = lambda d: (now + timedelta(days=d)).strftime("%Y-%m-%dT%H:%M:%SZ")

        # 1. Clean PQC-ready short-lived automated cert
        db_mod.ex(
            "INSERT INTO certs(name, host, port, issuer, key_type, key_size, sig_alg, not_before, not_after, auto_renew) "
            "VALUES('pqc-edge', 'edge.example.org', 443, 'Lab PQC Root', 'ML-DSA-65', 65, 'ml-dsa-65', ?, ?, 1)",
            (iso(-5), iso(35)),
        )
        # 2. Weak expired manual cert (RFC 5737 host)
        db_mod.ex(
            "INSERT INTO certs(name, host, port, issuer, key_type, key_size, sig_alg, not_before, not_after, auto_renew) "
            "VALUES('legacy-portal', '192.0.2.44', 443, 'Legacy CA', 'RSA', 1024, 'sha1WithRSAEncryption', ?, ?, 0)",
            (iso(-400), iso(-10)),
        )

        rep = grc.audit_pki_tls_lifecycle(warning_days=30, max_lifetime_days=47)
        s = rep["summary"]
        assert s["total_certs"] == 2
        assert s["expired_count"] == 1
        assert s["weak_crypto_count"] == 1
        assert s["unautomated_count"] == 1
        assert s["cab_47day_ready_count"] == 1
        assert s["pqc_ready_count"] == 1

        md = grc._pki_tls_audit_markdown(rep)
        assert "PKI & TLS Certificate Lifecycle Compliance Audit" in md
        assert "WEAK_RSA_KEY" in md
        assert "CERT_EXPIRED" in md
