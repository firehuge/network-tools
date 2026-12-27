"""Tests for v3220 Live Zero-Key Arch Linux Package Search v2 Server/Container Auditor."""
from __future__ import annotations

import pytest

from app.p4.patching import (
    audit_archlinux_server_packages_drift,
    fetch_archlinux_package_metadata,
)


def test_fetch_archlinux_package_metadata_rejects_ssrf_and_invalid_names():
    for bad in ("", "../etc/passwd", "openssl/../../x", "http://172.16.0.10/x", "openssl?a=1"):
        with pytest.raises(ValueError):
            fetch_archlinux_package_metadata(bad, http_get=lambda _u: {})


def test_fetch_archlinux_package_metadata_parses_results():
    mock = {
        "version": 2,
        "valid": True,
        "results": [
            {
                "pkgname": "openssl",
                "repo": "core",
                "arch": "x86_64",
                "pkgver": "4.1.1",
                "pkgrel": "1",
                "flag_date": None,
                "last_update": "2026-12-10T00:00:00Z",
            }
        ],
    }
    res = fetch_archlinux_package_metadata("OpenSSL", http_get=lambda _u: mock)
    assert res["package"] == "openssl"
    assert res["repo"] == "core"
    assert res["pkgver"] == "4.1.1"
    assert res["latest_version"] == "4.1.1-1"
    assert res["flag_date"] == ""
    assert res["source_url"] == "https://archlinux.org/packages/search/json/?name=openssl"


def test_audit_archlinux_server_packages_drift_flags_all_tiers():
    fake_meta = {
        "openssl": {"package": "openssl", "pkgver": "4.1.1", "latest_version": "4.1.1-1", "flag_date": ""},
        "nginx": {"package": "nginx", "pkgver": "1.28.0", "latest_version": "1.28.0-1", "flag_date": "2026-12-20T00:00:00Z"},
    }
    pkgs = [
        {"host": "arch-ctr-01.example", "package": "openssl", "version": "4.1.1-1"},
        {"host": "arch-ctr-01.example", "package": "openssl", "version": "3.5.0-1"},
        {"host": "arch-ctr-02.example", "package": "openssl", "version": "4.0.2-1"},
        {"host": "arch-ctr-03.example", "package": "nginx", "version": "1.28.0-1"},
    ]
    report = audit_archlinux_server_packages_drift(pkgs, fetcher=lambda p: fake_meta[p])
    assert report["schema"] == "mmit.server.archlinux_pkg_drift.v1"
    assert report["packages_audited"] == 4
    types = {f["type"] for f in report["findings"]}
    assert types == {
        "archlinux_package_flagged_out_of_date",
        "major_archlinux_package_drift",
        "minor_or_patch_archlinux_package_drift",
    }
    assert report["score"] < 50
    assert report["grade"] == "F"
