"""Unit tests for Cloud-Native eBPF / Cilium Host-Firewall & Tetragon Runtime Network Auditor."""
import pytest
from app.p4 import fw_ebpf_cilium_runtime_network as EBPF


def test_ebpf_cilium_hardened_and_weak():
    hardened = (
        "cilium kubeProxyReplacement=true hostFirewall=true\n"
        "ciliumnetworkpolicy toFQDNs l7-policy\n"
        "encryption wireguard nodeencryption\n"
        "tetragon tracingpolicy sigkill\n"
        "hubble-mtls flow-export siem\n"
        "kernel.unprivileged_bpf_disabled=1\n"
    )
    res = EBPF.audit_ebpf_cilium_runtime(hardened)
    assert res["vendor"] == "cilium_tetragon_ebpf"
    assert res["ebpf_network_score"] == 100
    assert res["ebpf_network_grade"] == "A"
    assert res["ebpf_runtime_ready"] is True
    md = EBPF.render_ebpf_cilium_markdown(res)
    assert "Cloud-Native eBPF / Cilium Host-Firewall & Tetragon Runtime Network Audit" in md

    weak = "cilium hostFirewall=false policyEnforcement=never\n"
    bad = EBPF.audit_ebpf_cilium_runtime(weak)
    assert bad["ebpf_network_score"] < 40
    assert bad["ebpf_runtime_ready"] is False


def test_ebpf_cilium_empty_raises():
    with pytest.raises(ValueError):
        EBPF.audit_ebpf_cilium_runtime("")
