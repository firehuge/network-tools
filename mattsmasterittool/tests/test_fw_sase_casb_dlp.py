"""Unit tests for SASE, SSE, CASB & Inline Cloud-DLP Auditor."""
import pytest
from app.p4 import fw_sase_casb_dlp as SASE


def test_sase_casb_dlp_hardened_and_disabled():
    good = SASE.audit_sase_casb_dlp(
        "zscaler zia\n"
        " inline-casb tenant-restriction block-personal-cloud\n"
        " dlp-policy cui-dlp exact-data-match block-upload\n"
        " browser-isolation newly-registered-domain\n"
        " saml device-posture managed-device\n"
        " cloud-sandbox phishing-block\n"
        " nanolog nss siem log-streaming\n"
    )
    assert good["vendor"] == "zscaler_sse"
    assert good["sase_dlp_score"] == 100
    assert good["sase_dlp_grade"] == "A"
    assert good["ztmm_sse_ready"] is True

    bad = SASE.audit_sase_casb_dlp("allow-all-saas\ndlp disable\n")
    assert bad["ztmm_sse_ready"] is False
    assert bad["sase_dlp_score"] == 0
    assert bad["sase_dlp_grade"] == "F"
    md = SASE.render_sase_casb_dlp_markdown(bad)
    assert "ZTMM" in md
    assert "inline_cloud_dlp_cui_pii_exfil_blocking" in md


def test_sase_casb_dlp_empty_raises():
    with pytest.raises(ValueError):
        SASE.audit_sase_casb_dlp(" ")
