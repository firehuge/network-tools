"""v3270: Live zero-key Maven Central JVM server dependency drift auditor tests."""
from __future__ import annotations

import json
import httpx
import pytest

from app.p4 import sbom


def test_maven_central_rejects_invalid_coordinates():
    with pytest.raises(ValueError):
        sbom.fetch_maven_central_artifact_metadata("org.apache..evil", "log4j-core")
    with pytest.raises(ValueError):
        sbom.fetch_maven_central_artifact_metadata("org.apache", "bad artifact!")


def test_fetch_maven_central_parses_payload(monkeypatch):
    class _Resp:
        content = json.dumps({
            "response": {
                "numFound": 1,
                "docs": [{
                    "g": "org.apache.logging.log4j",
                    "a": "log4j-core",
                    "latestVersion": "2.25.3",
                    "p": "jar",
                    "versionCount": 95,
                    "timestamp": 1764000000000,
                }],
            }
        }).encode("utf-8")

        def raise_for_status(self):
            return None

    monkeypatch.setattr(httpx, "get", lambda *a, **kw: _Resp())
    meta = sbom.fetch_maven_central_artifact_metadata("org.apache.logging.log4j", "log4j-core")
    assert meta["schema"] == "mmit.server.maven_central_artifact.v1"
    assert meta["coordinate"] == "org.apache.logging.log4j:log4j-core"
    assert meta["latest_version"] == "2.25.3"
    assert meta["packaging"] == "jar"
    assert meta["version_count"] == 95


def test_audit_server_maven_central_dependencies_drift():
    snaps = {
        "org.apache.logging.log4j:log4j-core": {"latest_version": "2.25.3"},
        "org.springframework:spring-core": {"latest_version": "6.2.1"},
        "com.fasterxml.jackson.core:jackson-databind": {"latest_version": "2.18.2"},
    }
    installed = [
        {"host": "192.0.2.70", "group_id": "org.apache.logging.log4j", "artifact_id": "log4j-core", "installed_version": "2.14.1"},
        {"host": "192.0.2.70", "group_id": "org.springframework", "artifact_id": "spring-core", "installed_version": "5.3.39"},
        {"host": "192.0.2.71", "group_id": "com.fasterxml.jackson.core", "artifact_id": "jackson-databind", "installed_version": "2.18.2"},
        {"host": "192.0.2.71", "group_id": "com.example.legacy", "artifact_id": "unknown-lib", "installed_version": "1.0.0"},
    ]
    res = sbom.audit_server_maven_central_dependencies_drift(installed, snaps)
    assert res["schema"] == "mmit.server.maven_central_drift.v1"
    assert res["artifacts_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert "major_maven_central_dependency_drift" in types
    assert "minor_or_patch_maven_central_dependency_drift" in types
    assert "maven_central_artifact_metadata_missing" in types
    assert res["score"] < 100
