"""v3250: Live zero-key CRANDB (R/data-science) server package drift auditor tests."""
from __future__ import annotations

import json
import httpx
import pytest

from app.p4 import sbom


def test_crandb_rejects_invalid_package_name():
    with pytest.raises(ValueError):
        sbom.fetch_crandb_package_metadata("../etc/passwd")
    with pytest.raises(ValueError):
        sbom.fetch_crandb_package_metadata("1badname")


def test_fetch_crandb_parses_payload(monkeypatch):
    class _Resp:
        content = json.dumps({
            "Package": "ggplot2",
            "Version": "4.0.5",
            "Title": "Create Elegant Data Visualisations",
            "License": "MIT + file LICENSE",
            "Date/Publication": "2026-12-03 13:50:12 UTC",
            "NeedsCompilation": "no",
            "Depends": {"R": ">= 4.1"},
        }).encode("utf-8")

        def raise_for_status(self):
            return None

    monkeypatch.setattr(httpx, "get", lambda *a, **kw: _Resp())
    meta = sbom.fetch_crandb_package_metadata("ggplot2")
    assert meta["schema"] == "mmit.server.crandb_package.v1"
    assert meta["package"] == "ggplot2"
    assert meta["latest_version"] == "4.0.5"
    assert meta["needs_compilation"] is False
    assert meta["r_depends"] == ">= 4.1"


def test_audit_server_crandb_r_packages_drift():
    snaps = {
        "ggplot2": {"latest_version": "4.0.5", "license": "MIT + file LICENSE"},
        "dplyr": {"latest_version": "1.2.0", "license": "MIT + file LICENSE"},
        "data.table": {"latest_version": "1.17.0", "license": ""},
    }
    installed = [
        {"host": "192.0.2.50", "package": "ggplot2", "installed_version": "3.5.1"},
        {"host": "192.0.2.50", "package": "dplyr", "installed_version": "1.1.4"},
        {"host": "192.0.2.51", "package": "data.table", "installed_version": "1.17.0"},
        {"host": "192.0.2.51", "package": "legacyPkg", "installed_version": "0.9.0"},
    ]
    res = sbom.audit_server_crandb_r_packages_drift(installed, snaps)
    assert res["schema"] == "mmit.server.crandb_r_drift.v1"
    assert res["packages_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert "major_crandb_r_package_drift" in types
    assert "minor_or_patch_crandb_r_package_drift" in types
    assert "crandb_r_package_license_missing" in types
    assert "crandb_package_metadata_missing" in types
    assert res["score"] < 100
