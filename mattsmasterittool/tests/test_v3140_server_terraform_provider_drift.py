"""Tests for v3140 Live Zero-Key Terraform Registry v1 Server Provider Drift Auditor."""
from __future__ import annotations

import pytest

from app.p4.patching import (
    audit_server_terraform_providers_drift,
    fetch_terraform_registry_provider,
)


def test_fetch_terraform_registry_provider_rejects_ssrf_and_invalid_ids():
    for bad in ("", "hashicorp", "../etc/passwd", "http://172.16.0.10/a/b", "hashicorp/aws?x=1"):
        with pytest.raises(ValueError):
            fetch_terraform_registry_provider(bad, http_get=lambda _u: {})


def test_fetch_terraform_registry_provider_parses_metadata():
    mock = {
        "namespace": "hashicorp",
        "name": "aws",
        "version": "6.75.0",
        "published_at": "2026-12-20T18:00:00Z",
        "tier": "official",
        "downloads": 5100000000,
        "warning": "",
    }
    res = fetch_terraform_registry_provider("HashiCorp/AWS", http_get=lambda _u: mock)
    assert res["provider"] == "hashicorp/aws"
    assert res["latest_version"] == "6.75.0"
    assert res["tier"] == "official"
    assert res["source_url"] == "https://registry.terraform.io/v1/providers/hashicorp/aws"


def test_audit_server_terraform_providers_drift_flags_all_tiers():
    fake_meta = {
        "hashicorp/aws": {
            "provider": "hashicorp/aws",
            "latest_version": "6.75.0",
            "tier": "official",
            "warning": "",
        },
        "legacy/cloud": {
            "provider": "legacy/cloud",
            "latest_version": "2.4.0",
            "tier": "community",
            "warning": "Provider archived by maintainer",
        },
    }
    items = [
        {"stack": "prod-vpc-01", "provider": "hashicorp/aws", "version": "6.75.0"},
        {"stack": "prod-vpc-01", "provider": "hashicorp/aws", "version": "5.80.0"},
        {"stack": "prod-k8s-02", "provider": "hashicorp/aws", "version": "6.70.0"},
        {"stack": "staging-03", "provider": "hashicorp/aws", "version": "6.76.0-rc1"},
        {"stack": "legacy-04", "provider": "legacy/cloud", "version": "2.4.0"},
    ]
    report = audit_server_terraform_providers_drift(items, fetcher=lambda pid: fake_meta[pid])
    assert report["schema"] == "mmit.server.terraform_provider_drift.v1"
    assert report["providers_audited"] == 5
    types = {f["type"] for f in report["findings"]}
    assert types == {
        "major_terraform_provider_drift",
        "minor_or_patch_terraform_provider_drift",
        "prerelease_terraform_provider_pinned",
        "terraform_provider_registry_warning",
    }
    assert report["score"] < 40
    assert report["grade"] == "F"
