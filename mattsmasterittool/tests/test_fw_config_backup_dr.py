"""Unit tests for Network Config Backup, Drift & Ransomware Recovery Auditor."""
import pytest
from app.p4 import fw_config_backup_dr as BK


def test_config_backup_dr_hardened_and_tftp_plaintext():
    good = BK.audit_config_backup_dr(
        "archive\n"
        " path sftp://198.51.100.80/backups/$h\n"
        " write-memory\n"
        " time-period 1440\n"
        "service password-encryption\n"
        "password encryption aes\n"
        "# S3 object-lock immutable offsite git vault\n"
        "# golden-baseline config-drift alert enabled\n"
        "# quarterly dr-drill restore-test rpo 15m rto 1h\n"
    )
    assert good["vendor"] == "cisco"
    assert good["backup_dr_score"] == 100
    assert good["backup_dr_grade"] == "A"
    assert good["ransomware_recovery_ready"] is True

    bad = BK.audit_config_backup_dr(
        "no archive\n"
        "copy running-config tftp://198.51.100.90/cfg.txt\n"
        "no service password-encryption\n"
    )
    assert bad["ransomware_recovery_ready"] is False
    assert bad["backup_dr_score"] == 0
    assert bad["backup_dr_grade"] == "F"
    md = BK.render_config_backup_dr_markdown(bad)
    assert "NIST CP-9/CM-2" in md
    assert "encrypted_backup_transport_and_storage" in md


def test_config_backup_empty_raises():
    with pytest.raises(ValueError):
        BK.audit_config_backup_dr("")
