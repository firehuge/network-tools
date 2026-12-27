"""Tests for v3210 Live Zero-Key kernel.org Linux Kernel LTS & Mainline Fleet Auditor."""
from __future__ import annotations

import pytest

from app.p4.sbom import (
    audit_linux_server_kernel_currency,
    fetch_kernel_org_releases,
)


def test_fetch_kernel_org_releases_validates_payload():
    with pytest.raises(ValueError):
        fetch_kernel_org_releases(http_get=lambda _u: {"releases": []})


def test_fetch_kernel_org_releases_parses_active_and_eol():
    mock = {
        "releases": [
            {"moniker": "mainline", "version": "7.4", "iseol": False},
            {"moniker": "longterm", "version": "6.12.25", "iseol": False},
            {"moniker": "longterm", "version": "6.6.88", "iseol": False},
            {"moniker": "longterm", "version": "5.15.170", "iseol": True},
        ]
    }
    res = fetch_kernel_org_releases(http_get=lambda _u: mock)
    assert res["mainline"] == "7.4"
    assert res["longterm_branches"] == {"6.12": "6.12.25", "6.6": "6.6.88"}
    assert res["eol_branches"] == ["5.15"]
    assert res["source_url"] == "https://www.kernel.org/releases.json"


def test_audit_linux_server_kernel_currency_flags_all_tiers():
    fake_meta = {
        "mainline": "7.4",
        "active_branches": {"7.4": "7.4", "6.12": "6.12.25", "6.6": "6.6.88"},
        "longterm_branches": {"6.12": "6.12.25", "6.6": "6.6.88"},
        "eol_branches": ["5.15"],
    }
    servers = [
        {"host": "k8s-node-01.example", "kernel": "6.12.25"},
        {"host": "k8s-node-02.example", "kernel": "6.12.20"},
        {"host": "k8s-node-03.example", "kernel": "6.6.50"},
        {"host": "dev-edge-04.example", "kernel": "7.5-rc2"},
        {"host": "legacy-db-05.example", "kernel": "5.15.160"},
    ]
    report = audit_linux_server_kernel_currency(servers, fetcher=lambda: fake_meta)
    assert report["schema"] == "mmit.server.kernel_org_lts_currency.v1"
    assert report["servers_audited"] == 5
    types = {f["type"] for f in report["findings"]}
    assert types == {
        "eol_linux_kernel_branch",
        "rc_kernel_deployed_in_fleet",
        "outdated_linux_kernel_point_release",
    }
    sevs = {f["host"]: f["severity"] for f in report["findings"]}
    assert sevs["k8s-node-02.example"] == "medium"
    assert sevs["k8s-node-03.example"] == "high"
    assert report["score"] < 40
    assert report["grade"] == "F"
