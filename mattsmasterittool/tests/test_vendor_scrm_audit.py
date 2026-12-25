import os
import tempfile
from datetime import datetime, timedelta, timezone


def test_vendor_scrm_800161_audit(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-scrm-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import init13, sbom
        init13()

        now = datetime.now(timezone.utc)
        expired = (now - timedelta(days=20)).strftime("%Y-%m-%d")
        valid = (now + timedelta(days=180)).strftime("%Y-%m-%d")

        db_mod.ex("INSERT INTO vendors(id, name) VALUES(101, 'Example Cloud Storage')")
        db_mod.ex("INSERT INTO vrisk(vendor_id, criticality, data_access, cert, cert_expiry) VALUES(101, 4, 'CUI', 'FedRAMP Moderate', ?)", (expired,))
        db_mod.ex("INSERT INTO contracts(name, vendor, cost) VALUES('Cloud Storage FY26', 'Example Cloud Storage', 125000.0)")

        db_mod.ex("INSERT INTO vendors(id, name) VALUES(102, 'Example Unattested SaaS')")
        db_mod.ex("INSERT INTO vrisk(vendor_id, criticality, data_access, cert, cert_expiry) VALUES(102, 3, 'PII', '', '')")

        db_mod.ex("INSERT INTO vendors(id, name) VALUES(103, 'Example Compliant IdP')")
        db_mod.ex("INSERT INTO vrisk(vendor_id, criticality, data_access, cert, cert_expiry) VALUES(103, 4, 'prod', 'SOC 2 Type II', ?)", (valid,))

        rep = sbom.audit_vendor_scrm_800161(warning_days=60)
        s = rep["summary"]
        assert s["total_vendors"] >= 3
        assert s["expired_attestations"] >= 1
        assert s["missing_high_risk_cert"] >= 1
        assert s["exposed_contract_spend"] >= 125000.0

        md = sbom._vendor_scrm_800161_markdown(rep)
        assert "NIST SP 800-161" in md
        assert "ATTESTATION_EXPIRED" in md
        assert "MISSING_SECURITY_ATTESTATION" in md
