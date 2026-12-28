"""v3330: Live zero-key Flathub v2 Linux endpoint Flatpak auditor tests."""
from __future__ import annotations

import json
import httpx
import pytest

from app.p4 import sbom


def test_flathub_rejects_invalid_app_id():
    with pytest.raises(ValueError):
        sbom.fetch_flathub_appstream_metadata("../etc/passwd")
    with pytest.raises(ValueError):
        sbom.fetch_flathub_appstream_metadata("nodotname")


def test_fetch_flathub_parses_payload(monkeypatch):
    class _Resp:
        content = json.dumps({
            "id": "org.mozilla.firefox",
            "name": "Firefox",
            "developer_name": "Mozilla",
            "project_license": "MPL-2.0",
            "is_free_license": True,
            "releases": [{"version": "162.0.2", "timestamp": "1797552000", "type": "stable"}],
        }).encode("utf-8")

        def raise_for_status(self):
            return None

    monkeypatch.setattr(httpx, "get", lambda *a, **kw: _Resp())
    meta = sbom.fetch_flathub_appstream_metadata("org.mozilla.firefox")
    assert meta["schema"] == "mmit.server.flathub_app.v1"
    assert meta["app_id"] == "org.mozilla.firefox"
    assert meta["latest_version"] == "162.0.2"
    assert meta["is_free_license"] is True


def test_audit_linux_endpoint_flathub_apps_drift():
    snaps = {
        "org.mozilla.firefox": {"latest_version": "162.0.2", "is_free_license": True, "license": "MPL-2.0"},
        "org.libreoffice.LibreOffice": {"latest_version": "26.2.4", "is_free_license": True, "license": "MPL-2.0"},
        "com.vendor.ProprietaryTool": {"latest_version": "4.1.0", "is_free_license": False, "license": "LicenseRef-proprietary"},
    }
    installed = [
        {"host": "192.0.2.130", "app_id": "org.mozilla.firefox", "installed_version": "160.0.1"},
        {"host": "192.0.2.130", "app_id": "org.libreoffice.LibreOffice", "installed_version": "26.2.1"},
        {"host": "192.0.2.131", "app_id": "com.vendor.ProprietaryTool", "installed_version": "4.1.0"},
        {"host": "192.0.2.131", "app_id": "com.legacy.Unlisted", "installed_version": "1.0.0"},
    ]
    res = sbom.audit_linux_endpoint_flathub_apps_drift(installed, snaps)
    assert res["schema"] == "mmit.server.flathub_flatpak_drift.v1"
    assert res["apps_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert "major_flathub_flatpak_drift" in types
    assert "minor_or_patch_flathub_flatpak_drift" in types
    assert "proprietary_flathub_flatpak_license" in types
    assert "flathub_app_metadata_missing" in types
    assert res["score"] < 100
