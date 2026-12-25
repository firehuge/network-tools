"""Unit tests for v10.6.0 Firewall Suite (Mesh VPN ACL, VDI/DaaS Perimeter, Self-Hosted CI/CD Signing, Wi-Fi 6E WIPS)."""
from app.p4.fw_enterprise_wireguard_tailscale_mesh_vpn_acl_auditor import audit_mesh_vpn_acl, render_markdown as md_mesh
from app.p4.fw_enterprise_vdi_daas_citrix_avd_rdp_clipboard_perimeter_auditor import audit_vdi_daas_perimeter, render_markdown as md_vdi
from app.p4.fw_enterprise_ci_cd_github_gitlab_runner_network_egress_auditor import audit_cicd_runner_signing_perimeter, render_markdown as md_cicd
from app.p4.fw_enterprise_wifi6e_wpa3_enterprise_rogue_ap_wips_auditor import audit_wifi6e_wpa3_wips, render_markdown as md_wifi


def test_mesh_vpn_acl_auditor():
    rep = audit_mesh_vpn_acl()
    assert rep["total_meshes"] == 2
    assert rep["critical_meshes"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Overlay Mesh VPN (WireGuard / Tailscale / NetBird) ACL & Key-Expiry Audit" in md_mesh(rep)


def test_vdi_daas_perimeter_auditor():
    rep = audit_vdi_daas_perimeter()
    assert rep["total_pools"] == 2
    assert rep["critical_pools"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise VDI / DaaS (Citrix / Horizon / AVD) Network & Exfil Audit" in md_vdi(rep)


def test_cicd_runner_signing_perimeter_auditor():
    rep = audit_cicd_runner_signing_perimeter()
    assert rep["total_pools"] == 2
    assert rep["critical_pools"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Self-Hosted CI/CD Runner & Artifact Signing Network Perimeter Audit" in md_cicd(rep)


def test_wifi6e_wpa3_wips_auditor():
    rep = audit_wifi6e_wpa3_wips()
    assert rep["total_sites"] == 2
    assert rep["critical_sites"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Wi-Fi 6E / WPA3-Enterprise, PMF & Rogue-AP WIPS Audit" in md_wifi(rep)
