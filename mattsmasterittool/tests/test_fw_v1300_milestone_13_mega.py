"""Unit tests for v13.0.0 Milestone Firewall Mega-Suite (Deception/Canary Traps, Cloud Direct Connect/ExpressRoute MACsec, Service Mesh STRICT mTLS/L7, Edge NAT/PAT Exhaustion & DNAT)."""
from app.p4.fw_enterprise_network_honeypot_deception_canary_lateral_trap_auditor import audit_deception_honeypot_canaries, render_markdown as md_dec
from app.p4.fw_enterprise_intercloud_directconnect_expressroute_macsec_peering_auditor import audit_cloud_dx_er_interconnect, render_markdown as md_dx
from app.p4.fw_enterprise_container_service_mesh_istio_cilium_mtls_l7_authz_auditor import audit_service_mesh_mtls_l7, render_markdown as md_mesh
from app.p4.fw_enterprise_firewall_nat_pat_port_exhaustion_hairpin_exposure_auditor import audit_fw_nat_pat_exhaustion_dnat, render_markdown as md_nat


def test_deception_honeypot_canaries_auditor():
    rep = audit_deception_honeypot_canaries()
    assert rep["total_zones"] == 2
    assert rep["critical_zones"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Network Deception, Honeypot Canary & Lateral-Movement Trap Audit" in md_dec(rep)


def test_cloud_dx_er_interconnect_auditor():
    rep = audit_cloud_dx_er_interconnect()
    assert rep["total_circuits"] == 2
    assert rep["critical_circuits"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Cloud Interconnect (Direct Connect / ExpressRoute) MACsec & Peering Audit" in md_dx(rep)


def test_service_mesh_mtls_l7_auditor():
    rep = audit_service_mesh_mtls_l7()
    assert rep["total_clusters"] == 2
    assert rep["critical_clusters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Service Mesh (Istio / Cilium / Linkerd) Strict mTLS & L7 AuthZ Audit" in md_mesh(rep)


def test_fw_nat_pat_exhaustion_dnat_auditor():
    rep = audit_fw_nat_pat_exhaustion_dnat()
    assert rep["total_gateways"] == 2
    assert rep["critical_gateways"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Edge NAT / PAT Port-Exhaustion, Hairpin & Shadow-DNAT Exposure Audit" in md_nat(rep)
