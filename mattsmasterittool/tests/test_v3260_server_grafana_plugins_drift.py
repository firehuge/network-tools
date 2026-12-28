"""v3260: Live zero-key Grafana Plugins Registry observability-server auditor tests."""
from __future__ import annotations

import json
import httpx
import pytest

from app.p4 import patching


def test_grafana_plugin_rejects_invalid_slug():
    with pytest.raises(ValueError):
        patching.fetch_grafana_plugin_metadata("../admin")
    with pytest.raises(ValueError):
        patching.fetch_grafana_plugin_metadata("bad slug!")


def test_fetch_grafana_plugin_parses_payload(monkeypatch):
    class _Resp:
        content = json.dumps({
            "slug": "grafana-clock-panel",
            "name": "Clock",
            "typeCode": "panel",
            "status": "active",
            "version": "3.2.5",
            "versionStatus": "active",
            "versionSignatureType": "grafana",
            "versionSignedByOrgName": "Grafana Labs",
        }).encode("utf-8")

        def raise_for_status(self):
            return None

    monkeypatch.setattr(httpx, "get", lambda *a, **kw: _Resp())
    meta = patching.fetch_grafana_plugin_metadata("grafana-clock-panel")
    assert meta["schema"] == "mmit.server.grafana_plugin.v1"
    assert meta["slug"] == "grafana-clock-panel"
    assert meta["latest_version"] == "3.2.5"
    assert meta["signature_type"] == "grafana"
    assert meta["signed_by_org"] == "Grafana Labs"


def test_audit_server_grafana_plugins_drift():
    snaps = {
        "grafana-clock-panel": {
            "latest_version": "3.2.5",
            "status": "active",
            "signature_type": "grafana",
        },
        "legacy-pie-panel": {
            "latest_version": "1.6.0",
            "status": "deprecated",
            "signature_type": "unsigned",
        },
        "prometheus-app": {
            "latest_version": "2.4.0",
            "status": "active",
            "signature_type": "community",
        },
    }
    installed = [
        {"host": "192.0.2.60", "slug": "grafana-clock-panel", "installed_version": "2.1.0"},
        {"host": "192.0.2.60", "slug": "legacy-pie-panel", "installed_version": "1.6.0"},
        {"host": "192.0.2.61", "slug": "prometheus-app", "installed_version": "2.3.1"},
        {"host": "192.0.2.61", "slug": "custom-internal-panel", "installed_version": "0.1.0"},
    ]
    res = patching.audit_server_grafana_plugins_drift(installed, snaps)
    assert res["schema"] == "mmit.server.grafana_plugins_drift.v1"
    assert res["plugins_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert "major_grafana_plugin_drift" in types
    assert "inactive_or_deprecated_grafana_plugin" in types
    assert "unsigned_or_unverified_grafana_plugin" in types
    assert "minor_or_patch_grafana_plugin_drift" in types
    assert "grafana_plugin_metadata_missing" in types
    assert res["score"] < 100
