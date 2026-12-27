"""Tests for v3170 Live Zero-Key MetaCPAN v1 (Perl CPAN) Server Dependency Auditor."""
from __future__ import annotations

import pytest

from app.p4.sbom import (
    audit_server_metacpan_dependencies_drift,
    fetch_metacpan_release_metadata,
)


def test_fetch_metacpan_release_metadata_rejects_ssrf_and_invalid_names():
    for bad in ("", "../etc/passwd", "Mojolicious/../../x", "http://172.16.0.10/x", "Mojolicious?a=1"):
        with pytest.raises(ValueError):
            fetch_metacpan_release_metadata(bad, http_get=lambda _u: {})


def test_fetch_metacpan_release_metadata_parses_release():
    mock = {
        "distribution": "Mojolicious",
        "version": "9.57",
        "date": "2026-12-01T12:00:00",
        "authorized": True,
        "deprecated": False,
        "status": "latest",
        "checksum_sha256": "deadbeef",
    }
    res = fetch_metacpan_release_metadata("Mojolicious", http_get=lambda _u: mock)
    assert res["distribution"] == "Mojolicious"
    assert res["latest_version"] == "9.57"
    assert res["authorized"] is True
    assert res["deprecated"] is False
    assert res["source_url"] == "https://fastapi.metacpan.org/v1/release/Mojolicious"


def test_audit_server_metacpan_dependencies_drift_flags_all_tiers():
    fake_meta = {
        "Mojolicious": {"distribution": "Mojolicious", "latest_version": "9.57", "authorized": True, "deprecated": False},
        "Legacy-Old": {"distribution": "Legacy-Old", "latest_version": "2.00", "authorized": True, "deprecated": True},
        "Rogue-Mod": {"distribution": "Rogue-Mod", "latest_version": "1.00", "authorized": False, "deprecated": False},
    }
    deps = [
        {"host": "mon-srv-01.example", "distribution": "Mojolicious", "version": "9.57"},
        {"host": "mon-srv-01.example", "distribution": "Mojolicious", "version": "8.70"},
        {"host": "mon-srv-02.example", "distribution": "Mojolicious", "version": "9.40"},
        {"host": "mon-srv-02.example", "distribution": "Mojolicious", "version": "9.57_01"},
        {"host": "mon-srv-03.example", "distribution": "Legacy-Old", "version": "2.00"},
        {"host": "mon-srv-04.example", "distribution": "Rogue-Mod", "version": "1.00"},
    ]
    report = audit_server_metacpan_dependencies_drift(deps, fetcher=lambda d: fake_meta[d])
    assert report["schema"] == "mmit.server.metacpan_perl_drift.v1"
    assert report["dependencies_audited"] == 6
    types = {f["type"] for f in report["findings"]}
    assert types == {
        "unauthorized_metacpan_release",
        "deprecated_metacpan_distribution",
        "dev_trial_metacpan_release_deployed",
        "major_metacpan_version_drift",
        "minor_or_patch_metacpan_drift",
    }
    assert report["score"] < 40
    assert report["grade"] == "F"
