"""Tests for v3180 Live Zero-Key WordPress.org Core Version-Check Server Fleet Auditor."""
from __future__ import annotations

import pytest

from app.p4.patching import (
    audit_wordpress_server_fleet_currency,
    fetch_wordpress_core_releases,
)


def test_fetch_wordpress_core_releases_validates_payload():
    with pytest.raises(ValueError):
        fetch_wordpress_core_releases(http_get=lambda _u: {"offers": []})


def test_fetch_wordpress_core_releases_parses_offers():
    mock = {
        "offers": [
            {"response": "upgrade", "current": "7.2", "php_version": "7.4", "mysql_version": "5.5.5"},
            {"response": "autoupdate", "current": "7.1.3", "php_version": "7.4", "mysql_version": "5.5.5"},
        ]
    }
    res = fetch_wordpress_core_releases(http_get=lambda _u: mock)
    assert res["latest_version"] == "7.2"
    assert res["min_php_version"] == "7.4"
    assert res["min_mysql_version"] == "5.5.5"
    assert res["supported_branches"] == ["7.2", "7.1"]
    assert res["source_url"] == "https://api.wordpress.org/core/version-check/1.7/"


def test_audit_wordpress_server_fleet_currency_flags_all_tiers():
    fake_meta = {
        "latest_version": "7.2.1",
        "min_php_version": "7.4",
        "min_mysql_version": "8.0",
        "supported_branches": ["7.2", "7.1"],
        "branch_latest": {"7.2": "7.2.1", "7.1": "7.1.4"},
    }
    sites = [
        {"host": "wp-prod-01.example", "version": "7.2.1", "php_version": "8.4.0", "mysql_version": "8.4.0"},
        {"host": "wp-prod-02.example", "version": "7.1.2", "php_version": "8.3.0", "mysql_version": "8.0.39"},
        {"host": "wp-legacy-03.example", "version": "5.9.8", "php_version": "7.2.34", "mysql_version": "5.7.44"},
    ]
    report = audit_wordpress_server_fleet_currency(sites, fetcher=lambda: fake_meta)
    assert report["schema"] == "mmit.server.wordpress_core_currency.v1"
    assert report["sites_audited"] == 3
    types = {f["type"] for f in report["findings"]}
    assert types == {
        "unsupported_wordpress_core_branch",
        "outdated_wordpress_core_patch",
        "unsupported_php_for_wordpress_core",
        "unsupported_mysql_for_wordpress_core",
    }
    assert report["score"] < 40
    assert report["grade"] == "F"
