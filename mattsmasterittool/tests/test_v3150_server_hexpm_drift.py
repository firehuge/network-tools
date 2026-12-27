"""Tests for v3150 Live Zero-Key Hex.pm (Elixir/Erlang/OTP) Server Package Auditor."""
from __future__ import annotations

import pytest

from app.p4.sbom import (
    audit_server_hexpm_dependencies_drift,
    fetch_hexpm_package_metadata,
)


def test_fetch_hexpm_package_metadata_rejects_ssrf_and_invalid_names():
    for bad in ("", "1bad", "../etc/passwd", "http://172.16.0.10/x", "phoenix?a=1", "phoenix-bad"):
        with pytest.raises(ValueError):
            fetch_hexpm_package_metadata(bad, http_get=lambda _u: {})


def test_fetch_hexpm_package_metadata_parses_retirements():
    mock = {
        "name": "phoenix",
        "latest_stable_version": "1.8.19",
        "latest_version": "1.8.19",
        "releases": [{"version": "1.8.19"}, {"version": "1.7.0"}],
        "retirements": {"1.7.0": {"reason": "security", "message": "Upgrade immediately"}},
    }
    res = fetch_hexpm_package_metadata("Phoenix", http_get=lambda _u: mock)
    assert res["package"] == "phoenix"
    assert res["latest_stable"] == "1.8.19"
    assert res["total_releases"] == 2
    assert "1.7.0" in res["retirements"]
    assert res["source_url"] == "https://hex.pm/api/packages/phoenix"


def test_audit_server_hexpm_dependencies_drift_flags_all_tiers():
    fake_meta = {
        "phoenix": {
            "package": "phoenix",
            "latest_stable": "2.1.0",
            "retirements": {"1.7.0": {"reason": "security", "message": "CVE fix"}},
        },
    }
    deps = [
        {"host": "otp-node-01.example", "package": "phoenix", "version": "2.1.0"},
        {"host": "otp-node-01.example", "package": "phoenix", "version": "1.7.0"},
        {"host": "otp-node-02.example", "package": "phoenix", "version": "1.8.19"},
        {"host": "otp-node-02.example", "package": "phoenix", "version": "2.0.5"},
        {"host": "otp-node-03.example", "package": "phoenix", "version": "2.2.0-rc.1"},
    ]
    report = audit_server_hexpm_dependencies_drift(deps, fetcher=lambda pkg: fake_meta[pkg])
    assert report["schema"] == "mmit.server.hexpm_elixir_drift.v1"
    assert report["dependencies_audited"] == 5
    types = {f["type"] for f in report["findings"]}
    assert types == {
        "retired_hexpm_release_deployed",
        "prerelease_hexpm_release_deployed",
        "major_hexpm_version_drift",
        "minor_or_patch_hexpm_drift",
    }
    assert report["score"] < 40
    assert report["grade"] == "F"
