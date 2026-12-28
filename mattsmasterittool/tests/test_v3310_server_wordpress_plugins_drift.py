"""v3310: Live zero-key WordPress.org Plugins v1.2 web-server auditor tests."""
from __future__ import annotations

import json
import httpx
import pytest

from app.p4 import sbom


def test_wordpress_plugin_rejects_invalid_slug():
    with pytest.raises(ValueError):
        sbom.fetch_wordpress_plugin_metadata("../wp-config")
    with pytest.raises(ValueError):
        sbom.fetch_wordpress_plugin_metadata("bad slug!")


def test_fetch_wordpress_plugin_parses_payload(monkeypatch):
    class _Resp:
        content = json.dumps({
            "slug": "wordfence",
            "name": "Wordfence Security",
            "version": "8.1.4",
            "requires": "5.9",
            "tested": "7.2",
            "requires_php": "7.4",
            "last_updated": "2026-12-10 10:00am GMT",
            "active_installs": 5000000,
        }).encode("utf-8")

        def raise_for_status(self):
            return None

    monkeypatch.setattr(httpx, "get", lambda *a, **kw: _Resp())
    meta = sbom.fetch_wordpress_plugin_metadata("wordfence")
    assert meta["schema"] == "mmit.server.wordpress_plugin.v1"
    assert meta["slug"] == "wordfence"
    assert meta["latest_version"] == "8.1.4"
    assert meta["requires_php"] == "7.4"
    assert meta["active_installs"] == 5000000


def test_audit_wordpress_server_plugins_drift():
    snaps = {
        "wordfence": {"latest_version": "8.1.4", "requires_php": "8.1"},
        "akismet": {"latest_version": "5.3.5", "requires_php": "7.4"},
    }
    installed = [
        {"host": "192.0.2.110", "slug": "wordfence", "installed_version": "7.11.7", "php_version": "7.4"},
        {"host": "192.0.2.110", "slug": "akismet", "installed_version": "5.3.1", "php_version": "8.2"},
        {"host": "192.0.2.111", "slug": "abandoned-plugin", "installed_version": "1.0.0", "php_version": "8.2"},
    ]
    res = sbom.audit_wordpress_server_plugins_drift(installed, snaps)
    assert res["schema"] == "mmit.server.wordpress_plugins_drift.v1"
    assert res["plugins_audited"] == 3
    types = {f["type"] for f in res["findings"]}
    assert "major_wordpress_plugin_drift" in types
    assert "wordpress_plugin_php_requirement_unmet" in types
    assert "minor_or_patch_wordpress_plugin_drift" in types
    assert "wordpress_plugin_closed_or_unlisted" in types
    assert res["score"] < 100
