"""Tests for v3130 Live Zero-Key Packagist v2 (PHP Composer) Server Dependency Auditor."""
from __future__ import annotations

import pytest

from app.p4.sbom import (
    audit_server_packagist_dependencies_drift,
    fetch_packagist_v2_metadata,
)


def test_fetch_packagist_v2_metadata_rejects_ssrf_and_invalid_names():
    for bad in ("", "no-vendor", "../etc/passwd", "http://172.16.0.10/a/b", "symfony/http-kernel?x=1"):
        with pytest.raises(ValueError):
            fetch_packagist_v2_metadata(bad, http_get=lambda _u: {})


def test_fetch_packagist_v2_metadata_parses_stable_and_abandoned():
    mock = {
        "minified": "composer/2.0",
        "packages": {
            "swiftmailer/swiftmailer": [
                {"name": "swiftmailer/swiftmailer", "version": "v6.3.1-RC1", "abandoned": "symfony/mailer"},
                {"version": "v6.3.0", "time": "2024-11-15T00:00:00+00:00"},
            ]
        },
    }
    res = fetch_packagist_v2_metadata("SwiftMailer/SwiftMailer", http_get=lambda _u: mock)
    assert res["package"] == "swiftmailer/swiftmailer"
    assert res["latest_stable"] == "v6.3.0"
    assert res["abandoned"] is True
    assert res["replacement"] == "symfony/mailer"
    assert res["source_url"] == "https://repo.packagist.org/p2/swiftmailer/swiftmailer.json"


def test_audit_server_packagist_dependencies_drift_flags_all_tiers():
    fake_meta = {
        "symfony/http-kernel": {
            "package": "symfony/http-kernel",
            "latest_stable": "v8.2.2",
            "abandoned": False,
            "replacement": "",
        },
        "swiftmailer/swiftmailer": {
            "package": "swiftmailer/swiftmailer",
            "latest_stable": "v6.3.0",
            "abandoned": True,
            "replacement": "symfony/mailer",
        },
    }
    deps = [
        {"host": "php-web-01.example", "package": "symfony/http-kernel", "version": "v8.2.2"},
        {"host": "php-web-01.example", "package": "symfony/http-kernel", "version": "v7.4.0"},
        {"host": "php-web-02.example", "package": "symfony/http-kernel", "version": "v8.1.0"},
        {"host": "php-web-02.example", "package": "symfony/http-kernel", "version": "v8.2.3-RC1"},
        {"host": "php-web-03.example", "package": "swiftmailer/swiftmailer", "version": "v6.3.0"},
    ]
    report = audit_server_packagist_dependencies_drift(deps, fetcher=lambda pkg: fake_meta[pkg])
    assert report["schema"] == "mmit.server.packagist_composer_drift.v1"
    assert report["dependencies_audited"] == 5
    types = {f["type"] for f in report["findings"]}
    assert types == {
        "abandoned_packagist_package_deployed",
        "prerelease_packagist_package_deployed",
        "major_packagist_version_drift",
        "minor_or_patch_packagist_drift",
    }
    assert report["score"] < 40
    assert report["grade"] == "F"
