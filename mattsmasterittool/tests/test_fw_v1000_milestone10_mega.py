"""Unit tests for v10.0.0 Milestone Firewall Mega-Suite (SIEM Syslog-TLS, eBPF Container Net, M&A Quarantine DMZ, DNS RPZ/AXFR)."""
from app.p4.fw_siem_soar_syslog_tls_ingestion_perimeter_auditor import audit_siem_syslog_perimeter, render_markdown as md_siem
from app.p4.fw_container_image_egress_runtime_ebpf_network_auditor import audit_ebpf_runtime_network, render_markdown as md_ebpf
from app.p4.fw_mergers_acquisitions_ma_untrusted_interconnect_auditor import audit_ma_interconnect_quarantine, render_markdown as md_mna
from app.p4.fw_enterprise_dns_rpz_split_horizon_zone_transfer_auditor import audit_dns_rpz_split_horizon, render_markdown as md_rpz


def test_siem_syslog_perimeter_auditor():
    rep = audit_siem_syslog_perimeter()
    assert rep["total_pipelines"] == 2
    assert rep["critical_pipelines"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# SIEM / SOAR Log Pipeline & Syslog-over-TLS Ingestion Audit" in md_siem(rep)


def test_ebpf_runtime_network_auditor():
    rep = audit_ebpf_runtime_network()
    assert rep["total_clusters"] == 2
    assert rep["critical_clusters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# eBPF Container Runtime Network & L7 Process-Identity Audit" in md_ebpf(rep)


def test_ma_interconnect_quarantine_auditor():
    rep = audit_ma_interconnect_quarantine()
    assert rep["total_interconnects"] == 2
    assert rep["critical_interconnects"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# M&A / Divestiture Untrusted Network Interconnect & Quarantine Audit" in md_mna(rep)


def test_dns_rpz_split_horizon_auditor():
    rep = audit_dns_rpz_split_horizon()
    assert rep["total_planes"] == 2
    assert rep["critical_planes"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise DNS RPZ, Split-Horizon & AXFR/TSIG Hardening Audit" in md_rpz(rep)
