"""v3290: Live zero-key OpenVSX dev-server extension auditor tests."""
from __future__ import annotations

import json
import httpx
import pytest

from app.p4 import sbom


def test_openvsx_rejects_invalid_ids():
    with pytest.raises(ValueError):
        sbom.fetch_openvsx_extension_metadata("..evil", "vscode-yaml")
    with pytest.raises(ValueError):
        sbom.fetch_openvsx_extension_metadata("redhat", "bad ext!")


def test_fetch_openvsx_parses_payload(monkeypatch):
    class _Resp:
        content = json.dumps({
            "namespace": "redhat",
            "name": "vscode-yaml",
            "version": "2.1.2026122508",
            "verified": True,
            "deprecated": False,
            "license": "MIT",
            "downloadCount": 9731529,
        }).encode("utf-8")

        def raise_for_status(self):
            return None

    monkeypatch.setattr(httpx, "get", lambda *a, **kw: _Resp())
    meta = sbom.fetch_openvsx_extension_metadata("redhat", "vscode-yaml")
    assert meta["schema"] == "mmit.server.openvsx_extension.v1"
    assert meta["extension_id"] == "redhat.vscode-yaml"
    assert meta["latest_version"] == "2.1.2026122508"
    assert meta["verified"] is True
    assert meta["deprecated"] is False


def test_audit_server_openvsx_extensions_drift():
    snaps = {
        "redhat.vscode-yaml": {"latest_version": "2.1.0", "verified": True, "deprecated": False},
        "legacy.old-ext": {"latest_version": "1.2.0", "verified": False, "deprecated": True},
        "ms-python.python": {"latest_version": "2026.4.0", "verified": True, "deprecated": False},
    }
    installed = [
        {"host": "192.0.2.90", "namespace": "redhat", "name": "vscode-yaml", "installed_version": "1.15.0"},
        {"host": "192.0.2.90", "namespace": "legacy", "name": "old-ext", "installed_version": "1.2.0"},
        {"host": "192.0.2.91", "namespace": "ms-python", "name": "python", "installed_version": "2026.2.0"},
        {"host": "192.0.2.91", "namespace": "unknown", "name": "unlisted", "installed_version": "0.1.0"},
    ]
    res = sbom.audit_server_openvsx_extensions_drift(installed, snaps)
    assert res["schema"] == "mmit.server.openvsx_extensions_drift.v1"
    assert res["extensions_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert "major_openvsx_extension_drift" in types
    assert "deprecated_openvsx_extension_installed" in types
    assert "unverified_openvsx_publisher_extension" in types
    assert "minor_or_patch_openvsx_extension_drift" in types
    assert "openvsx_extension_metadata_missing" in types
    assert res["score"] < 100
