"""Unit tests for v11.6.0 Firewall Suite (SASE/ZTNA Connectors, NetFlow/IPFIX, K8s CNI Default-Deny, External TLS 1.3/HSTS/CT)."""
from app.p4.fw_enterprise_sase_ztna_private_app_connector_auditor import audit_sase_ztna_connectors, render_markdown as md_ztna
from app.p4.fw_enterprise_netflow_ipfix_sflow_east_west_collector_auditor import audit_netflow_ipfix_telemetry, render_markdown as md_flow
from app.p4.fw_enterprise_k8s_cni_networkpolicy_default_deny_egress_auditor import audit_k8s_cni_networkpolicy, render_markdown as md_cni
from app.p4.fw_enterprise_tls13_cipher_hsts_certificate_transparency_auditor import audit_external_tls13_hsts_ct, render_markdown as md_tls


def test_sase_ztna_connectors_auditor():
    rep = audit_sase_ztna_connectors()
    assert rep["total_segments"] == 2
    assert rep["critical_segments"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise SASE / ZTNA Private-App Connector & Device-Posture Gate Audit" in md_ztna(rep)


def test_netflow_ipfix_telemetry_auditor():
    rep = audit_netflow_ipfix_telemetry()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise NetFlow v9 / IPFIX / sFlow Collector & East-West Telemetry Audit" in md_flow(rep)


def test_k8s_cni_networkpolicy_auditor():
    rep = audit_k8s_cni_networkpolicy()
    assert rep["total_clusters"] == 2
    assert rep["critical_clusters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Kubernetes CNI NetworkPolicy Default-Deny & Pod-Egress Audit" in md_cni(rep)


def test_external_tls13_hsts_ct_auditor():
    rep = audit_external_tls13_hsts_ct()
    assert rep["total_endpoints"] == 2
    assert rep["critical_endpoints"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise External TLS 1.3 Cipher Suite, HSTS Preload & CT Monitor Audit" in md_tls(rep)
