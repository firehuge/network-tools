"""Unit tests for v9.5.0 Milestone Firewall Mega-Suite (Artifact Registry, IMDSv2/SSRF, Mainframe Enclave, ZT Policy Drift)."""
from app.p4.fw_supply_chain_artifact_registry_egress_auditor import audit_artifact_registry_egress, render_markdown as md_artf
from app.p4.fw_cloud_iam_metadata_imds_ssrf_egress_auditor import audit_cloud_imds_ssrf_guard, render_markdown as md_imds
from app.p4.fw_mainframe_tn3270_mq_legacy_enclave_auditor import audit_mainframe_enclave_perimeter, render_markdown as md_mfrm
from app.p4.fw_zero_trust_microperimeter_policy_drift_auditor import audit_zt_microperimeter_drift, render_markdown as md_ztpd


def test_artifact_registry_egress_auditor():
    rep = audit_artifact_registry_egress()
    assert rep["total_zones"] == 2
    assert rep["critical_zones"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Software Supply-Chain & Artifact Registry Egress Audit" in md_artf(rep)


def test_cloud_imds_ssrf_guard_auditor():
    rep = audit_cloud_imds_ssrf_guard()
    assert rep["total_workloads"] == 2
    assert rep["critical_workloads"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Cloud Metadata (IMDSv2) & SSRF Egress Guard Audit" in md_imds(rep)


def test_mainframe_enclave_perimeter_auditor():
    rep = audit_mainframe_enclave_perimeter()
    assert rep["total_lpars"] == 2
    assert rep["critical_lpars"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Mainframe (z/OS TN3270E / IBM MQ / CICS) Enclave Perimeter Audit" in md_mfrm(rep)


def test_zt_microperimeter_drift_auditor():
    rep = audit_zt_microperimeter_drift()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Zero-Trust Micro-Perimeter & Shadow-Rule Policy Drift Audit" in md_ztpd(rep)
