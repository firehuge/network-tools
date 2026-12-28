"""v3320: Live zero-key JSR Deno/TypeScript server package auditor tests."""
from __future__ import annotations

import json
import httpx
import pytest

from app.p4 import patching


def test_jsr_rejects_invalid_identifiers():
    with pytest.raises(ValueError):
        patching.fetch_jsr_package_metadata("../evil", "http")
    with pytest.raises(ValueError):
        patching.fetch_jsr_package_metadata("std", "bad pkg!")


def test_fetch_jsr_parses_payload(monkeypatch):
    class _Resp:
        content = json.dumps({
            "scope": "std",
            "name": "http",
            "latest": "1.1.4",
            "versions": {
                "1.1.4": {"createdAt": "2026-11-01T00:00:00Z"},
                "1.0.2": {"createdAt": "2025-06-01T00:00:00Z", "yanked": True},
            },
        }).encode("utf-8")

        def raise_for_status(self):
            return None

    monkeypatch.setattr(httpx, "get", lambda *a, **kw: _Resp())
    meta = patching.fetch_jsr_package_metadata("@std", "http")
    assert meta["schema"] == "mmit.server.jsr_package.v1"
    assert meta["package"] == "@std/http"
    assert meta["latest_version"] == "1.1.4"
    assert meta["yanked_versions"] == ["1.0.2"]


def test_audit_server_jsr_packages_drift():
    snaps = {
        "@std/http": {"latest_version": "1.1.4", "yanked_versions": ["1.0.2"]},
        "@hono/hono": {"latest_version": "4.8.0", "yanked_versions": []},
    }
    installed = [
        {"host": "192.0.2.120", "scope": "std", "name": "http", "installed_version": "1.0.2"},
        {"host": "192.0.2.120", "scope": "hono", "name": "hono", "installed_version": "3.12.0"},
        {"host": "192.0.2.121", "scope": "internal", "name": "unlisted", "installed_version": "0.1.0"},
    ]
    res = patching.audit_server_jsr_packages_drift(installed, snaps)
    assert res["schema"] == "mmit.server.jsr_packages_drift.v1"
    assert res["packages_audited"] == 3
    types = {f["type"] for f in res["findings"]}
    assert "yanked_jsr_package_version_installed" in types
    assert "minor_or_patch_jsr_package_drift" in types
    assert "major_jsr_package_drift" in types
    assert "jsr_package_metadata_missing" in types
    assert res["score"] < 100
