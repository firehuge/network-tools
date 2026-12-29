"""Tests for Firewall v3950 (FWV280A-FWV280D): live CF DoH NIMLOC + Moto sandbox AWS App Mesh egress, Cloud Map public namespaces, SSM document sharing."""
from __future__ import annotations

import json
import sys
import types
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_appmesh_egress_sim as mod_mesh,
    fw_enterprise_aws_cloudmap_public_ns_sim as mod_cm,
    fw_enterprise_aws_ssm_document_share_sim as mod_ssm,
    fw_enterprise_cf_doh_nimloc_audit as mod_nl,
)

ACCOUNT = "123456789012"


def _client_with_stub_auth(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    app = FastAPI()
    for mod in (mod_nl, mod_mesh, mod_cm, mod_ssm):
        mod.register(app)
    existing = sys.modules.get("app.p4.apiq")
    if existing is not None:
        monkeypatch.setattr(existing, "authenticate", lambda req, scope: {"sub": "tester", "scope": scope})
        monkeypatch.setattr(existing, "allowed_orgs", lambda tok: ["org-1"])
    else:
        stub = types.ModuleType("app.p4.apiq")
        stub.authenticate = lambda req, scope: {"sub": "tester", "scope": scope}  # type: ignore[attr-defined]
        stub.allowed_orgs = lambda tok: ["org-1"]  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "app.p4.apiq", stub)
    return TestClient(app)


def test_cf_doh_nimloc_live_and_evaluator() -> None:
    rep = mod_nl.audit_domains_nimloc(["cloudflare.com"])
    assert rep["mode"] == "live-public-api"
    assert rep["domain_count"] == 1
    assert rep["results"][0]["dns_status"] == 0
    assert rep["results"][0]["dnssec_ad"] is True
    assert rep["results"][0]["nimloc_record_count"] == 0
    assert rep["results"][0]["risk_level"] == "pass"

    flagged = mod_nl.evaluate_nimloc_response(
        "legacy.example.org",
        {"Status": 0, "AD": False, "Answer": [{"name": "legacy.example.org.", "type": 32, "data": "nimloc"}]},
    )
    assert flagged["nimloc_record_count"] == 1
    assert flagged["risk_level"] == "high"


def test_aws_appmesh_egress_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        mesh = boto3.client("appmesh", region_name="us-east-1")
        mesh.create_mesh(meshName="mesh-allow", spec={"egressFilter": {"type": "ALLOW_ALL"}})
        mesh.create_mesh(meshName="mesh-drop", spec={"egressFilter": {"type": "DROP_ALL"}})
        rep = mod_mesh.audit_aws_appmesh_egress(mesh)
        assert rep["mode"] == "sandbox"
        assert rep["mesh_count"] == 2
        assert rep["unrestricted_egress_count"] == 1
        by_name = {r["mesh_name"]: r for r in rep["results"]}
        assert by_name["mesh-allow"]["risk_level"] == "medium"
        assert by_name["mesh-drop"]["risk_level"] == "pass"


def test_aws_cloudmap_public_ns_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.10.0.0/16")["Vpc"]["VpcId"]
        sd = boto3.client("servicediscovery", region_name="us-east-1")
        sd.create_public_dns_namespace(Name="public.example.com")
        sd.create_private_dns_namespace(Name="private.example.com", Vpc=vpc)
        rep = mod_cm.audit_aws_cloudmap_namespaces(sd)
        assert rep["mode"] == "sandbox"
        assert rep["namespace_count"] == 2
        assert rep["public_namespace_count"] == 1
        by_name = {r["namespace_name"]: r for r in rep["results"]}
        assert by_name["public.example.com"]["risk_level"] == "medium"
        assert by_name["private.example.com"]["risk_level"] == "pass"


def test_aws_ssm_document_share_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    content = json.dumps({
        "schemaVersion": "2.2",
        "description": "d",
        "mainSteps": [{"action": "aws:runShellScript", "name": "s", "inputs": {"runCommand": ["echo hi"]}}],
    })
    with moto.mock_aws():
        ssm = boto3.client("ssm", region_name="us-east-1")
        ssm.create_document(Content=content, Name="doc-public", DocumentType="Command")
        ssm.modify_document_permission(Name="doc-public", PermissionType="Share", AccountIdsToAdd=["All"])
        ssm.create_document(Content=content, Name="doc-private", DocumentType="Command")
        rep = mod_ssm.audit_aws_ssm_document_share(ssm)
        assert rep["mode"] == "sandbox"
        assert rep["document_count"] == 2
        assert rep["public_share_count"] == 1
        assert rep["high_risk_count"] == 1
        by_name = {r["document_name"]: r for r in rep["results"]}
        assert by_name["doc-public"]["risk_level"] == "high"
        assert by_name["doc-private"]["risk_level"] == "pass"
        assert ACCOUNT == "123456789012"


def test_v3950_api_and_markdown_routes(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client_with_stub_auth(monkeypatch)
    r1 = client.post("/api/v1/network/cf-doh-nimloc/audit", json={"responses": [{"domain": "example.org", "response": {"Status": 0, "AD": True, "Answer": []}}]})
    assert r1.status_code == 200 and r1.json()["high_risk_count"] == 0
    r2 = client.post("/api/v1/network/aws-appmesh-egress/audit", json={"meshes": [{"meshName": "m", "spec": {"egressFilter": {"type": "ALLOW_ALL"}}}]})
    assert r2.status_code == 200 and r2.json()["unrestricted_egress_count"] == 1
    r3 = client.post("/api/v1/network/aws-cloudmap-public-ns/audit", json={"namespaces": [{"Name": "public.example.com", "Type": "DNS_PUBLIC"}]})
    assert r3.status_code == 200 and r3.json()["public_namespace_count"] == 1
    r4 = client.post("/api/v1/network/aws-ssm-document-share/audit", json={"documents": [{"Name": "doc", "AccountIds": ["All"]}]})
    assert r4.status_code == 200 and r4.json()["high_risk_count"] == 1
    for md_path in (
        "/network/cf-doh-nimloc/report.md",
        "/network/aws-appmesh-egress/report.md",
        "/network/aws-cloudmap-public-ns/report.md",
        "/network/aws-ssm-document-share/report.md",
    ):
        assert client.get(md_path).status_code == 200
