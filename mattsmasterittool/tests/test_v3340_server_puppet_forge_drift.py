"""v3340: Live zero-key Puppet Forge v3 server config-management module auditor tests."""
from __future__ import annotations

import json
import httpx
import pytest

from app.p4 import patching


def test_puppet_forge_rejects_invalid_slug():
    with pytest.raises(ValueError):
        patching.fetch_puppet_forge_module_metadata("../etc/passwd")
    with pytest.raises(ValueError):
        patching.fetch_puppet_forge_module_metadata("nohyphen")


def test_fetch_puppet_forge_parses_payload(monkeypatch):
    class _Resp:
        content = json.dumps({
            "slug": "puppetlabs-stdlib",
            "supported": True,
            "deprecated_at": None,
            "deprecated_for": None,
            "superseded_by": None,
            "downloads": 120735657,
            "current_release": {"version": "10.2.0"},
        }).encode("utf-8")

        def raise_for_status(self):
            return None

    monkeypatch.setattr(httpx, "get", lambda *a, **kw: _Resp())
    meta = patching.fetch_puppet_forge_module_metadata("puppetlabs/stdlib")
    assert meta["schema"] == "mmit.server.puppet_forge_module.v1"
    assert meta["slug"] == "puppetlabs-stdlib"
    assert meta["latest_version"] == "10.2.0"
    assert meta["supported"] is True
    assert meta["deprecated"] is False


def test_audit_server_puppet_forge_modules_drift():
    snaps = {
        "puppetlabs-stdlib": {"latest_version": "10.2.0", "deprecated": False, "superseded_by": ""},
        "puppetlabs-apt": {"latest_version": "9.4.0", "deprecated": False, "superseded_by": ""},
        "legacy-firewall": {"latest_version": "3.0.0", "deprecated": True, "superseded_by": "puppetlabs-firewall"},
    }
    installed = [
        {"host": "192.0.2.140", "slug": "puppetlabs/stdlib", "installed_version": "9.7.0"},
        {"host": "192.0.2.140", "slug": "puppetlabs-apt", "installed_version": "9.2.0"},
        {"host": "192.0.2.141", "slug": "legacy-firewall", "installed_version": "3.0.0"},
        {"host": "192.0.2.141", "slug": "custom-unlisted", "installed_version": "1.0.0"},
    ]
    res = patching.audit_server_puppet_forge_modules_drift(installed, snaps)
    assert res["schema"] == "mmit.server.puppet_forge_drift.v1"
    assert res["modules_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert "major_puppet_forge_module_drift" in types
    assert "minor_or_patch_puppet_forge_module_drift" in types
    assert "deprecated_or_superseded_puppet_module" in types
    assert "puppet_forge_module_metadata_missing" in types
    assert res["score"] < 100
