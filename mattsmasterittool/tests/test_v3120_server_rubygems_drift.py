"""Tests for v3120 Live Zero-Key RubyGems Server Dependency Drift Auditor."""
from __future__ import annotations

import pytest

from app.p4.patching import (
    audit_server_rubygems_dependencies_drift,
    fetch_rubygems_gem_metadata,
)


def test_fetch_rubygems_gem_metadata_rejects_ssrf_and_traversal():
    for bad in ("", "../evil", "rails/../../etc", "http://172.16.0.10/x", "rails?foo=bar"):
        with pytest.raises(ValueError):
            fetch_rubygems_gem_metadata(bad, http_get=lambda _u: {})


def test_fetch_rubygems_gem_metadata_parses_mock_and_live():
    mock = {
        "name": "puma",
        "version": "8.2.1",
        "version_created_at": "2026-12-23T14:47:55.968Z",
        "yanked": False,
        "licenses": ["BSD-3-Clause"],
        "downloads": 450000000,
        "sha": "abc123",
    }
    res = fetch_rubygems_gem_metadata("puma", http_get=lambda _u: mock)
    assert res["name"] == "puma"
    assert res["latest_version"] == "8.2.1"
    assert res["yanked"] is False
    assert res["source_url"] == "https://rubygems.org/api/v1/gems/puma.json"


def test_audit_server_rubygems_dependencies_drift_flags_all_tiers():
    fake_meta = {
        "puma": {"name": "puma", "latest_version": "8.2.1", "yanked": False},
        "rails": {"name": "rails", "latest_version": "8.1.4.1", "yanked": False},
        "oldgem": {"name": "oldgem", "latest_version": "1.0.0", "yanked": True},
    }
    deps = [
        {"host": "ruby-app-01.example", "gem": "puma", "version": "8.2.1"},
        {"host": "ruby-app-01.example", "gem": "puma", "version": "7.4.0"},
        {"host": "ruby-app-02.example", "gem": "rails", "version": "8.1.0"},
        {"host": "ruby-app-02.example", "gem": "rails", "version": "8.2.0.rc1"},
        {"host": "ruby-app-03.example", "gem": "oldgem", "version": "1.0.0"},
    ]
    report = audit_server_rubygems_dependencies_drift(deps, fetcher=lambda g: fake_meta[g])
    assert report["schema"] == "mmit.server.rubygems_drift.v1"
    assert report["dependencies_audited"] == 5
    types = {f["type"] for f in report["findings"]}
    assert types == {
        "major_rubygem_version_drift",
        "minor_or_patch_rubygem_drift",
        "prerelease_rubygem_deployed",
        "yanked_rubygem_deployed",
    }
    assert report["score"] < 40
    assert report["grade"] == "F"
