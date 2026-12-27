"""Tests for v3230 Live Zero-Key Canonical Ubuntu meta-release-lts Server Fleet Auditor."""
from __future__ import annotations

import pytest

from app.p4.sbom import (
    audit_ubuntu_lts_server_fleet_lifecycle,
    fetch_ubuntu_lts_meta_releases,
)


def test_fetch_ubuntu_lts_meta_releases_validates_payload():
    with pytest.raises(ValueError):
        fetch_ubuntu_lts_meta_releases(http_get=lambda _u: "")


def test_fetch_ubuntu_lts_meta_releases_parses_stanzas():
    sample = (
        "Dist: focal\nName: Focal Fossa\nVersion: 20.04.6 LTS\nSupported: 0\n\n"
        "Dist: jammy\nName: Jammy Jellyfish\nVersion: 22.04.5 LTS\nSupported: 1\n\n"
        "Dist: noble\nName: Noble Numbat\nVersion: 24.04.5 LTS\nSupported: 1\n"
    )
    res = fetch_ubuntu_lts_meta_releases(http_get=lambda _u: sample)
    assert res["latest_lts_series"] == "24.04"
    assert res["supported_lts_series"] == ["24.04", "22.04"]
    assert res["eol_lts_series"] == ["20.04"]
    assert res["source_url"] == "https://changelogs.ubuntu.com/meta-release-lts"


def test_audit_ubuntu_lts_server_fleet_lifecycle_flags_all_tiers():
    fake_meta = {
        "latest_lts_series": "24.04",
        "supported_lts_series": ["24.04", "22.04"],
        "supported_lts": {
            "24.04": {"series": "24.04", "dist": "noble", "version": "24.04.5 LTS"},
            "22.04": {"series": "22.04", "dist": "jammy", "version": "22.04.5 LTS"},
        },
        "eol_lts_series": ["20.04", "18.04"],
    }
    servers = [
        {"host": "ubu-prod-01.example", "version": "24.04.5"},
        {"host": "ubu-prod-02.example", "version": "24.04.1"},
        {"host": "ubu-prod-03.example", "version": "22.04.5"},
        {"host": "ubu-dev-04.example", "version": "25.10"},
        {"host": "ubu-old-05.example", "version": "20.04.6"},
    ]
    report = audit_ubuntu_lts_server_fleet_lifecycle(servers, fetcher=lambda: fake_meta)
    assert report["schema"] == "mmit.server.ubuntu_lts_metarelease.v1"
    assert report["servers_audited"] == 5
    types = {f["type"] for f in report["findings"]}
    assert types == {
        "outdated_ubuntu_lts_point_release",
        "older_supported_ubuntu_lts_series",
        "non_lts_ubuntu_release_on_server",
        "eol_ubuntu_lts_release_deployed",
    }
    assert report["score"] < 40
    assert report["grade"] == "F"
