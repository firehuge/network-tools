"""Unit tests for Network Telemetry, NetFlow/IPFIX, sFlow, SPAN/TAP & NDR Readiness Auditor."""
import pytest
from app.p4 import fw_netflow_ndr as NF


def test_netflow_ndr_hardened_and_v5_legacy():
    good = NF.audit_netflow_ndr(
        "flow exporter SIEM-IPFIX\n"
        " destination 198.51.100.50\n"
        " source Loopback0\n"
        " export-protocol ipfix\n"
        " template data timeout 60\n"
        "flow monitor EDGE-MON\n"
        " cache timeout active 60\n"
        "interface GigabitEthernet0/0/0\n"
        " ip flow monitor EDGE-MON input\n"
        " ip flow monitor EDGE-MON output\n"
        "monitor session 1 type erspan-source\n"
        " description Corelight Zeek NDR sensor\n"
    )
    assert good["vendor"] == "cisco"
    assert good["telemetry_score"] == 100
    assert good["telemetry_grade"] == "A"
    assert good["ndr_visibility_ready"] is True

    bad = NF.audit_netflow_ndr(
        "ip flow-export version 5\n"
    )
    assert bad["ndr_visibility_ready"] is False
    assert bad["telemetry_score"] == 0
    assert bad["telemetry_grade"] == "F"
    md = NF.render_netflow_ndr_markdown(bad)
    assert "OMB M-21-31" in md
    assert "ipfix_or_netflow_v9_enabled" in md
    assert "ingress_and_egress_flow_capture" in md


def test_netflow_empty_raises():
    with pytest.raises(ValueError):
        NF.audit_netflow_ndr("  ")
