"""Unit tests for Multi-Vendor Zero-Trust Micro-Segmentation & Zone-Matrix Auditor."""
from app.p4 import fw_segmentation as S


def test_zero_trust_segmentation_scoring_and_markdown():
    clean = S.audit_zero_trust_segmentation(
        vendor="panos",
        rules=[
            {"name": "web-to-app", "action": "allow", "src_zones": ["dmz"], "dst_zones": ["app"], "src_addrs": ["192.0.2.10/32"], "dst_addrs": ["198.51.100.10/32"], "services": ["tcp/443"]},
            {"name": "app-to-db", "action": "allow", "src_zones": ["app"], "dst_zones": ["data"], "src_addrs": ["198.51.100.10/32"], "dst_addrs": ["203.0.113.10/32"], "services": ["tcp/8443"]},
        ],
    )
    assert clean["segmentation_score"] == 100 and clean["segmentation_grade"] == "A"
    assert clean["ztmm_maturity"] == "optimal" and clean["unique_zones"] == 3
    assert clean["lateral_risks"] == []

    risky = S.audit_zero_trust_segmentation(
        vendor="fortigate",
        rules=[
            {"name": "bad-any-in", "action": "allow", "src_zones": ["untrust"], "dst_zones": ["trust"], "src_addrs": ["any"], "dst_addrs": ["any"], "services": ["any"]},
            {"name": "lateral-smb", "action": "allow", "src_zones": ["corp"], "dst_zones": ["prod"], "src_addrs": ["10.0.0.0/8"], "dst_addrs": ["10.1.0.0/16"], "services": ["tcp/445", "tcp/3389"]},
        ],
    )
    assert risky["segmentation_score"] < 70
    assert any(r["risk_type"] == "untrust_to_internal_any" for r in risky["lateral_risks"])
    assert any(r["risk_type"] == "lateral_movement_exposure" for r in risky["lateral_risks"])
    md = S.render_segmentation_markdown(risky)
    assert "NIST SP 800-207" in md and "bad-any-in" in md and "SMB/445" in md
