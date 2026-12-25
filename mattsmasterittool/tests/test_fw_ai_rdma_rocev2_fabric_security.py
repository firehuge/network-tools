"""Unit tests for AI / HPC Data-Center RDMA (RoCEv2) & InfiniBand Fabric Security Auditor."""
import pytest
from app.p4 import fw_ai_rdma_rocev2_fabric_security as RDMA


def test_ai_rdma_fabric_hardened_and_weak():
    hardened = (
        "spectrum-x bluefield pfc-watchdog dcqcn ecn-marking\n"
        "tenant-vrf p_key-isolation vxlan-evpn\n"
        "psp-encrypt macsec aes-256-gcm\n"
        "dpu-isolated host-restricted-mode\n"
        "separate-storage-fabric dedicated-gpu-fabric\n"
        "gnmi telemetry siem ufm-alert\n"
    )
    res = RDMA.audit_ai_rdma_rocev2_fabric(hardened)
    assert res["vendor"] == "nvidia_spectrum_x"
    assert res["rdma_fabric_score"] == 100
    assert res["rdma_fabric_grade"] == "A"
    assert res["ai_fabric_ready"] is True
    md = RDMA.render_ai_rdma_fabric_markdown(res)
    assert "AI / HPC Data-Center RDMA (RoCEv2) & InfiniBand Fabric Security Audit" in md

    weak = "spectrum-x no pfc-watchdog\n"
    bad = RDMA.audit_ai_rdma_rocev2_fabric(weak)
    assert bad["rdma_fabric_score"] < 40
    assert bad["ai_fabric_ready"] is False


def test_ai_rdma_fabric_empty_raises():
    with pytest.raises(ValueError):
        RDMA.audit_ai_rdma_rocev2_fabric("")
