"""v3300: Live zero-key Conda-Forge AI/ML server package drift auditor tests."""
from __future__ import annotations

import json
import httpx
import pytest

from app.p4 import patching


def test_conda_forge_rejects_invalid_package():
    with pytest.raises(ValueError):
        patching.fetch_conda_forge_package_metadata("../etc/passwd")
    with pytest.raises(ValueError):
        patching.fetch_conda_forge_package_metadata("bad pkg!")


def test_fetch_conda_forge_parses_payload(monkeypatch):
    class _Resp:
        content = json.dumps({
            "name": "numpy",
            "latest_version": "2.6.0",
            "license": "BSD-3-Clause",
            "public": True,
            "versions": ["1.26.4", "2.0.0", "2.6.0"],
        }).encode("utf-8")

        def raise_for_status(self):
            return None

    monkeypatch.setattr(httpx, "get", lambda *a, **kw: _Resp())
    meta = patching.fetch_conda_forge_package_metadata("numpy")
    assert meta["schema"] == "mmit.server.conda_forge_package.v1"
    assert meta["package"] == "numpy"
    assert meta["latest_version"] == "2.6.0"
    assert meta["license"] == "BSD-3-Clause"
    assert meta["versions_count"] == 3


def test_audit_server_conda_forge_packages_drift():
    snaps = {
        "numpy": {"latest_version": "2.6.0", "license": "BSD-3-Clause"},
        "scipy": {"latest_version": "1.15.2", "license": "BSD-3-Clause"},
        "pytorch": {"latest_version": "2.6.0", "license": ""},
    }
    installed = [
        {"host": "192.0.2.100", "package": "numpy", "installed_version": "1.26.4"},
        {"host": "192.0.2.100", "package": "scipy", "installed_version": "1.14.1"},
        {"host": "192.0.2.101", "package": "pytorch", "installed_version": "2.6.0"},
        {"host": "192.0.2.101", "package": "legacy-ml", "installed_version": "0.5.0"},
    ]
    res = patching.audit_server_conda_forge_packages_drift(installed, snaps)
    assert res["schema"] == "mmit.server.conda_forge_drift.v1"
    assert res["packages_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert "major_conda_forge_package_drift" in types
    assert "minor_or_patch_conda_forge_package_drift" in types
    assert "conda_forge_package_license_missing" in types
    assert "conda_forge_package_metadata_missing" in types
    assert res["score"] < 100
