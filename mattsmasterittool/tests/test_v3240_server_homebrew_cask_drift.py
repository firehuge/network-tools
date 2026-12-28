"""Tests for v3240 Live Zero-Key Homebrew Cask macOS Enterprise Endpoint App Auditor."""
from __future__ import annotations

import pytest

from app.p4.patching import (
    audit_endpoint_homebrew_casks_drift,
    fetch_homebrew_cask_metadata,
)


def test_fetch_homebrew_cask_metadata_rejects_ssrf_and_invalid_tokens():
    for bad in ("", "../etc/passwd", "firefox/../../x", "http://172.16.0.10/x", "firefox?a=1"):
        with pytest.raises(ValueError):
            fetch_homebrew_cask_metadata(bad, http_get=lambda _u: {})


def test_fetch_homebrew_cask_metadata_parses_cask_json():
    mock = {
        "token": "firefox",
        "version": "148.0.2,1234",
        "auto_updates": True,
        "deprecated": False,
        "deprecation_reason": None,
        "disabled": False,
        "disable_reason": None,
    }
    res = fetch_homebrew_cask_metadata("Firefox", http_get=lambda _u: mock)
    assert res["token"] == "firefox"
    assert res["latest_version"] == "148.0.2"
    assert res["auto_updates"] is True
    assert res["source_url"] == "https://formulae.brew.sh/api/cask/firefox.json"


def test_audit_endpoint_homebrew_casks_drift_flags_all_tiers():
    fake_meta = {
        "firefox": {"token": "firefox", "latest_version": "148.0.2", "deprecated": False, "disabled": False},
        "old-vpn": {"token": "old-vpn", "latest_version": "3.1.0", "deprecated": True, "deprecation_reason": "discontinued", "disabled": False},
        "dead-app": {"token": "dead-app", "latest_version": "1.0.0", "deprecated": True, "disabled": True, "disable_reason": "unmaintained"},
    }
    apps = [
        {"host": "mac-exec-01.example", "cask": "firefox", "version": "148.0.2"},
        {"host": "mac-exec-01.example", "cask": "firefox", "version": "140.0.0"},
        {"host": "mac-exec-02.example", "cask": "firefox", "version": "148.0.0"},
        {"host": "mac-exec-02.example", "cask": "old-vpn", "version": "3.1.0"},
        {"host": "mac-exec-03.example", "cask": "dead-app", "version": "1.0.0"},
    ]
    report = audit_endpoint_homebrew_casks_drift(apps, fetcher=lambda t: fake_meta[t])
    assert report["schema"] == "mmit.server.homebrew_cask_drift.v1"
    assert report["apps_audited"] == 5
    types = {f["type"] for f in report["findings"]}
    assert types == {
        "disabled_homebrew_cask_installed",
        "deprecated_homebrew_cask_installed",
        "major_homebrew_cask_drift",
        "minor_or_patch_homebrew_cask_drift",
    }
    assert report["score"] < 40
    assert report["grade"] == "F"
