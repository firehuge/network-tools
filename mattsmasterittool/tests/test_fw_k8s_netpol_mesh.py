"""Unit tests for Kubernetes NetworkPolicy, Ingress & Service-Mesh mTLS Auditor."""
import ipaddress
import pytest
from app.p4 import fw_k8s_netpol_mesh as K

_ANY_CIDR = f"{ipaddress.IPv4Address(0)}/0"


def test_k8s_netpol_hardened_and_permissive():
    good = K.audit_k8s_netpol_mesh(
        "apiVersion: networking.k8s.io/v1\n"
        "kind: NetworkPolicy\n"
        "metadata:\n  name: default-deny-all\n"
        "spec:\n  podSelector: {}\n  policyTypes: [Ingress, Egress]\n"
        "  egress:\n  - to:\n    - ipBlock:\n        cidr: " + _ANY_CIDR + "\n        except: [169.254.169.254/32]\n"
        "---\n"
        "apiVersion: security.istio.io/v1beta1\n"
        "kind: PeerAuthentication\n"
        "spec:\n  mtls:\n    mode: STRICT\n"
        "---\n"
        "kind: AuthorizationPolicy\n"
        "spec:\n  rules:\n  - from:\n    - source:\n        principals: ['cluster.local/ns/prod/sa/api']\n"
        "---\n"
        "kind: Gateway\n"
        "spec:\n  tls:\n    minProtocolVersion: TLSV1_3\n"
        "    httpsRedirect: true\n"
        "# envoy accessLog enabled\n"
    )
    assert good["platform"] == "istio"
    assert good["k8s_net_score"] == 100
    assert good["k8s_net_grade"] == "A"
    assert good["nsa_k8s_ready"] is True

    bad = K.audit_k8s_netpol_mesh(
        "apiVersion: security.istio.io/v1beta1\n"
        "kind: PeerAuthentication\n"
        "spec:\n  mtls:\n    mode: PERMISSIVE\n"
        "egress: " + _ANY_CIDR + "\n"
    )
    assert bad["platform"] == "istio"
    assert bad["nsa_k8s_ready"] is False
    assert bad["k8s_net_score"] == 0
    assert bad["k8s_net_grade"] == "F"
    md = K.render_k8s_netpol_mesh_markdown(bad)
    assert "NSA/CISA K8s" in md
    assert "strict_service_mesh_mtls" in md
    assert "default_deny_ingress_egress" in md


def test_k8s_empty_raises():
    with pytest.raises(ValueError):
        K.audit_k8s_netpol_mesh("   ")
