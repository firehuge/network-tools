"""Unit tests for v9.3.0 Firewall Suite (Secrets Vault KMS, ERP Financial Enclave, OTel Metrics, IPv6 RA-Guard)."""
from app.p4.fw_secrets_vault_kms_network_perimeter_auditor import audit_secrets_vault_perimeter, render_markdown as md_vault
from app.p4.fw_erp_sap_oracle_financial_enclave_auditor import audit_erp_financial_enclave, render_markdown as md_erp
from app.p4.fw_observability_otel_prometheus_telemetry_auditor import audit_otel_metrics_perimeter, render_markdown as md_otel
from app.p4.fw_ipv6_ndp_ra_guard_slaac_hardening_auditor import audit_ipv6_ra_guard_ndp, render_markdown as md_v6ra


def test_secrets_vault_perimeter_auditor():
    rep = audit_secrets_vault_perimeter()
    assert rep["total_clusters"] == 2
    assert rep["critical_clusters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Secrets Vault & KMS Network Perimeter Audit" in md_vault(rep)


def test_erp_financial_enclave_auditor():
    rep = audit_erp_financial_enclave()
    assert rep["total_enclaves"] == 2
    assert rep["critical_enclaves"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise ERP Financial Enclave Network Audit" in md_erp(rep)


def test_otel_metrics_perimeter_auditor():
    rep = audit_otel_metrics_perimeter()
    assert rep["total_stacks"] == 2
    assert rep["critical_stacks"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Observability Pipeline (OTel / Prometheus / Grafana) Network Audit" in md_otel(rep)


def test_ipv6_ra_guard_ndp_auditor():
    rep = audit_ipv6_ra_guard_ndp()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# IPv6 First-Hop Security (RA-Guard, DHCPv6-Guard & NDP) Audit" in md_v6ra(rep)
