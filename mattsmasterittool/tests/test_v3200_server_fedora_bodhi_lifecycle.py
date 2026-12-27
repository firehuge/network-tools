"""Tests for v3200 Live Zero-Key Fedora & EPEL Bodhi Linux Release-Lifecycle Auditor."""
from __future__ import annotations

import pytest

from app.p4.patching import (
    audit_fedora_epel_server_fleet_lifecycle,
    fetch_fedora_bodhi_current_releases,
)


def test_fetch_fedora_bodhi_current_releases_validates_payload():
    with pytest.raises(ValueError):
        fetch_fedora_bodhi_current_releases(http_get=lambda _u: {"releases": []})


def test_fetch_fedora_bodhi_current_releases_parses_fedora_and_epel():
    mock = {
        "releases": [
            {"name": "F45", "id_prefix": "FEDORA", "version": "45", "state": "current"},
            {"name": "F44", "id_prefix": "FEDORA", "version": "44", "state": "current"},
            {"name": "F45C", "id_prefix": "FEDORA-CONTAINER", "version": "45", "state": "current"},
            {"name": "EPEL-10.3", "id_prefix": "FEDORA-EPEL", "version": "10.3", "state": "current"},
            {"name": "EPEL-9", "id_prefix": "FEDORA-EPEL", "version": "9", "state": "current"},
        ]
    }
    res = fetch_fedora_bodhi_current_releases(http_get=lambda _u: mock)
    assert res["fedora_current_versions"] == ["45", "44"]
    assert "10.3" in res["epel_current_versions"]
    assert "10" in res["epel_current_versions"]
    assert "9" in res["epel_current_versions"]
    assert res["source_url"] == "https://bodhi.fedoraproject.org/releases/?state=current"


def test_audit_fedora_epel_server_fleet_lifecycle_flags_eol_and_lag():
    fake_meta = {
        "fedora_current_versions": ["45", "44"],
        "epel_current_versions": ["10.3", "10", "9"],
    }
    servers = [
        {"host": "fed-edge-01.example", "family": "fedora", "version": "45"},
        {"host": "fed-edge-02.example", "family": "fedora", "version": "44"},
        {"host": "fed-old-03.example", "family": "fedora", "version": "39"},
        {"host": "rocky-app-04.example", "family": "rocky", "version": "9.5"},
        {"host": "centos-legacy-05.example", "family": "centos", "version": "7.9"},
    ]
    report = audit_fedora_epel_server_fleet_lifecycle(servers, fetcher=lambda: fake_meta)
    assert report["schema"] == "mmit.server.fedora_epel_bodhi_lifecycle.v1"
    assert report["servers_audited"] == 5
    types = {f["type"] for f in report["findings"]}
    assert types == {
        "eol_fedora_release_deployed",
        "non_latest_fedora_release_deployed",
        "eol_epel_release_deployed",
    }
    assert report["score"] < 40
    assert report["grade"] == "F"
