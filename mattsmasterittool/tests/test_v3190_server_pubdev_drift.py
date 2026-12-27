"""Tests for v3190 Live Zero-Key Dart/Flutter pub.dev Server Package Auditor."""
from __future__ import annotations

import pytest

from app.p4.sbom import (
    audit_server_pubdev_dependencies_drift,
    fetch_pubdev_package_metadata,
)


def test_fetch_pubdev_package_metadata_rejects_ssrf_and_invalid_names():
    for bad in ("", "1bad", "../etc/passwd", "http://172.16.0.10/x", "http?a=1", "bad-dash"):
        with pytest.raises(ValueError):
            fetch_pubdev_package_metadata(bad, http_get=lambda _u: {})


def test_fetch_pubdev_package_metadata_parses_discontinued_and_retracted():
    mock = {
        "name": "http",
        "isDiscontinued": True,
        "replacedBy": "cronet_http",
        "latest": {"version": "1.7.0", "published": "2026-12-10T00:00:00Z"},
        "versions": [
            {"version": "1.7.0", "retracted": False},
            {"version": "1.6.1", "retracted": True},
        ],
    }
    res = fetch_pubdev_package_metadata("HTTP", http_get=lambda _u: mock)
    assert res["package"] == "http"
    assert res["latest_version"] == "1.7.0"
    assert res["is_discontinued"] is True
    assert res["replaced_by"] == "cronet_http"
    assert res["retracted_versions"] == ["1.6.1"]
    assert res["source_url"] == "https://pub.dev/api/packages/http"


def test_audit_server_pubdev_dependencies_drift_flags_all_tiers():
    fake_meta = {
        "http": {
            "package": "http",
            "latest_version": "2.4.0",
            "is_discontinued": False,
            "replaced_by": "",
            "retracted_versions": ["2.3.1"],
        },
        "old_pkg": {
            "package": "old_pkg",
            "latest_version": "1.2.0",
            "is_discontinued": True,
            "replaced_by": "new_pkg",
            "retracted_versions": [],
        },
    }
    deps = [
        {"host": "dart-api-01.example", "package": "http", "version": "2.4.0"},
        {"host": "dart-api-01.example", "package": "http", "version": "2.3.1"},
        {"host": "dart-api-02.example", "package": "http", "version": "1.7.0"},
        {"host": "dart-api-02.example", "package": "http", "version": "2.2.0"},
        {"host": "dart-api-03.example", "package": "http", "version": "2.5.0-dev.1"},
        {"host": "dart-api-04.example", "package": "old_pkg", "version": "1.2.0"},
    ]
    report = audit_server_pubdev_dependencies_drift(deps, fetcher=lambda pkg: fake_meta[pkg])
    assert report["schema"] == "mmit.server.pubdev_dart_drift.v1"
    assert report["dependencies_audited"] == 6
    types = {f["type"] for f in report["findings"]}
    assert types == {
        "retracted_pubdev_version_deployed",
        "discontinued_pubdev_package_deployed",
        "prerelease_pubdev_version_deployed",
        "major_pubdev_version_drift",
        "minor_or_patch_pubdev_drift",
    }
    assert report["score"] < 40
    assert report["grade"] == "F"
