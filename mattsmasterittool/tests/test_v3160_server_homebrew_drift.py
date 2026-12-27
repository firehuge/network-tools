"""Tests for v3160 Live Zero-Key Homebrew Formulae Server/Workstation Package Auditor."""
from __future__ import annotations

import pytest

from app.p4.patching import (
    audit_server_homebrew_formulae_drift,
    fetch_homebrew_formula_metadata,
)


def test_fetch_homebrew_formula_metadata_rejects_ssrf_and_invalid_names():
    for bad in ("", "../etc/passwd", "openssl/../../x", "http://172.16.0.10/x", "openssl@3?a=1"):
        with pytest.raises(ValueError):
            fetch_homebrew_formula_metadata(bad, http_get=lambda _u: {})


def test_fetch_homebrew_formula_metadata_parses_formula_json():
    mock = {
        "name": "openssl@3",
        "versions": {"stable": "3.5.4"},
        "license": "Apache-2.0",
        "deprecated": False,
        "deprecation_reason": None,
        "disabled": False,
        "disable_reason": None,
    }
    res = fetch_homebrew_formula_metadata("OpenSSL@3", http_get=lambda _u: mock)
    assert res["formula"] == "openssl@3"
    assert res["stable_version"] == "3.5.4"
    assert res["deprecated"] is False
    assert res["disabled"] is False
    assert res["source_url"] == "https://formulae.brew.sh/api/formula/openssl@3.json"


def test_audit_server_homebrew_formulae_drift_flags_all_tiers():
    fake_meta = {
        "openssl@3": {
            "formula": "openssl@3",
            "stable_version": "3.5.4",
            "deprecated": False,
            "disabled": False,
        },
        "openssl@1.1": {
            "formula": "openssl@1.1",
            "stable_version": "1.1.1w",
            "deprecated": True,
            "deprecation_reason": "unsupported",
            "disabled": True,
            "disable_reason": "unsupported",
        },
        "node@20": {
            "formula": "node@20",
            "stable_version": "20.19.0",
            "deprecated": True,
            "deprecation_reason": "unsupported",
            "disabled": False,
        },
    }
    pkgs = [
        {"host": "mac-build-01.example", "formula": "openssl@3", "version": "3.5.4"},
        {"host": "mac-build-01.example", "formula": "openssl@3", "version": "2.9.0"},
        {"host": "mac-build-02.example", "formula": "openssl@3", "version": "3.4.0"},
        {"host": "mac-build-02.example", "formula": "node@20", "version": "20.19.0"},
        {"host": "mac-build-03.example", "formula": "openssl@1.1", "version": "1.1.1w"},
    ]
    report = audit_server_homebrew_formulae_drift(pkgs, fetcher=lambda f: fake_meta[f])
    assert report["schema"] == "mmit.server.homebrew_formula_drift.v1"
    assert report["packages_audited"] == 5
    types = {f["type"] for f in report["findings"]}
    assert types == {
        "disabled_homebrew_formula_installed",
        "deprecated_homebrew_formula_installed",
        "major_homebrew_formula_drift",
        "minor_or_patch_homebrew_formula_drift",
    }
    assert report["score"] < 40
    assert report["grade"] == "F"
