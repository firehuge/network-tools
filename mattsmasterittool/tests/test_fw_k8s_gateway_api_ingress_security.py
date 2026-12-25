"""Unit tests for Kubernetes Gateway API & Ingress Edge Security Auditor."""
from __future__ import annotations

from app.p4.fw_k8s_gateway_api_ingress_security import (
    audit_k8s_gateway_api_ingress,
    render_k8s_gateway_markdown,
)


def test_k8s_gateway_api_ingress_hardened_and_weak():
    hardened = """
    apiVersion: gateway.networking.k8s.io/v1
    kind: Gateway
    allowedRoutes: { namespaces: { from: Same } }
    backendTLSPolicy: true
    RequestRedirect: https-redirect
    RateLimitFilter: 100rpm
    access-log: json-log siem
    """
    res_good = audit_k8s_gateway_api_ingress(hardened)
    assert res_good["score"] == 100
    assert res_good["k8s_gateway_hardened"] is True
    assert res_good["vendor_detected"] == "k8s_gateway_api"

    weak = """
    kind: Gateway
    from: All
    protocol: HTTP
    allow-snippet-annotations: "true"
    """
    res_bad = audit_k8s_gateway_api_ingress(weak)
    assert res_bad["score"] < 40
    assert {"K8GW-001", "K8GW-002", "K8GW-003"} <= {f["id"] for f in res_bad["findings"]}
    assert "K8GW-001" in render_k8s_gateway_markdown(res_bad)
