"""Unit tests for unified CMMC L2 / FedRAMP Network & Firewall Evidence Bundle."""
from app.p4 import fw_evidence as F


def test_evidence_bundle_pass_and_poam_generation():
    clean = F.build_network_evidence_bundle(
        org_id=1,
        hygiene_report={"summary": {"devices_analyzed": 2, "rules_analyzed": 20}, "items": []},
        perimeter_scoreboard={"total_domains": 2, "avg_score": 98, "nist_800_52_pass_count": 2, "bod_18_01_pass_count": 2},
        intel_summary={"counts": {"iocs": 10, "bgp_origin": 3, "mitre_catalog": 3}},
    )
    assert clean["overall_score"] == 100 and clean["overall_grade"] == "A"
    assert clean["cmmc_l2_ready"] is True and clean["fedramp_ready"] is True
    assert clean["poam_items"] == []
    assert clean["bundle_id"].startswith("EV-")

    degraded = F.build_network_evidence_bundle(
        org_id=1,
        hygiene_report={
            "summary": {"devices_analyzed": 1, "rules_analyzed": 10},
            "items": [
                {"device_name": "fw-1", "vendor": "panos", "finding_type": "overly_permissive", "severity": "critical"},
                {"device_name": "fw-1", "vendor": "panos", "finding_type": "exposed_admin_port", "severity": "critical"},
            ],
        },
        perimeter_scoreboard={"total_domains": 1, "avg_score": 50, "nist_800_52_pass_count": 0, "bod_18_01_pass_count": 0},
        intel_summary={"counts": {"iocs": 0, "bgp_origin": 0, "mitre_catalog": 0}},
    )
    assert degraded["cmmc_l2_ready"] is False and degraded["fedramp_ready"] is False
    assert len(degraded["poam_items"]) >= 3
    md = F.render_evidence_bundle_markdown(degraded)
    assert "CMMC Level 2 & FedRAMP" in md and "SC.L2-3.13.1" in md and "POAM-NET-" in md
