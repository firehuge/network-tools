"""Unit tests for K8s CNI NetworkPolicy, Enterprise Wi-Fi 802.1X/WIPS & SOC Telemetry Auditors."""
from __future__ import annotations

from app.p4.fw_enterprise_wifi_8021x_wips_auditor import audit_enterprise_wifi, render_enterprise_wifi_markdown
from app.p4.fw_k8s_cni_networkpolicy_auditor import audit_k8s_cni_networkpolicies, render_k8s_cni_markdown
from app.p4.fw_soc_netflow_siem_coverage_auditor import audit_soc_network_telemetry, render_soc_telemetry_markdown


def test_k8s_cni_flags_imds_and_unenforced_cni():
    res = audit_k8s_cni_networkpolicies([
        {"name": "payments-prod", "default_deny_ingress": False, "default_deny_egress": False, "cni_ebpf_enforced": False, "egress_fqdn_restricted": False, "kube_system_isolated": False, "metadata_imds_blocked": False},
    ])
    assert res["nsa_cisa_compliant"] is False
    assert res["imds_exposed_namespaces"] == 1
    assert "payments-prod" in render_k8s_cni_markdown(res)


def test_enterprise_wifi_flags_psk_corp_ssid():
    res = audit_enterprise_wifi([
        {"ssid": "Corp-Legacy", "role": "corp", "wpa3_or_8021x_eap_tls": False, "pmf_required": False, "client_isolation": False, "vlan_segmented": True, "rogue_ap_wips_enabled": False, "open_or_psk_on_corp": True},
    ])
    assert res["wireless_compliant"] is False
    assert res["weak_corp_auth_ssids"] == 1
    assert "Corp-Legacy" in render_enterprise_wifi_markdown(res)


def test_soc_telemetry_flags_missing_syslog_tls_and_el0():
    res = audit_soc_network_telemetry([
        {"name": "edge-fw-01", "role": "firewall", "syslog_tls_siem": False, "netflow_ipfix_enabled": False, "ntp_authenticated": False, "log_retention_days": 30, "threat_logs_enabled": False, "config_change_alerting": False},
    ])
    assert res["m2131_tier"] == "EL0"
    assert res["missing_syslog_tls"] == 1
    assert "edge-fw-01" in render_soc_telemetry_markdown(res)
