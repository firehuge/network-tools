"""v3350: Live zero-key Red Hat Quay.io v1 OCI container tag & digest auditor tests."""
from __future__ import annotations

import json
import httpx
import pytest

from app.p4 import sbom


def test_quayio_rejects_invalid_repo():
    with pytest.raises(ValueError):
        sbom.fetch_quayio_repository_tags("../evil", "prometheus")
    with pytest.raises(ValueError):
        sbom.fetch_quayio_repository_tags("prometheus", "bad repo!")


def test_fetch_quayio_parses_payload(monkeypatch):
    class _Resp:
        content = json.dumps({
            "tags": [
                {
                    "name": "v3.2.0",
                    "manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "last_modified": "Sun, 27 Dec 2026 15:56:50 -0000",
                    "is_manifest_list": True,
                }
            ]
        }).encode("utf-8")

        def raise_for_status(self):
            return None

    monkeypatch.setattr(httpx, "get", lambda *a, **kw: _Resp())
    meta = sbom.fetch_quayio_repository_tags("prometheus", "prometheus", limit=5)
    assert meta["schema"] == "mmit.server.quayio_repo_tags.v1"
    assert meta["repository"] == "prometheus/prometheus"
    assert meta["tags_count"] == 1
    assert "v3.2.0" in meta["tag_digests"]


def test_audit_server_quayio_oci_images_drift():
    snaps = {
        "prometheus/prometheus": {
            "tag_digests": {
                "v3.2.0": {"manifest_digest": "sha256:newdigest111"},
                "latest": {"manifest_digest": "sha256:latestdigest222"},
            }
        }
    }
    deployed = [
        {"host": "192.0.2.150", "repository": "prometheus/prometheus", "tag": "latest", "digest": ""},
        {"host": "192.0.2.150", "repository": "prometheus/prometheus", "tag": "v3.2.0", "digest": "sha256:olddigest000"},
        {"host": "192.0.2.151", "repository": "prometheus/prometheus", "tag": "v1.0.0-deleted", "digest": ""},
    ]
    res = sbom.audit_server_quayio_oci_images_drift(deployed, snaps)
    assert res["schema"] == "mmit.server.quayio_oci_drift.v1"
    assert res["images_audited"] == 3
    types = {f["type"] for f in res["findings"]}
    assert "mutable_unpinned_quayio_image_tag" in types
    assert "quayio_oci_manifest_digest_drift" in types
    assert "quayio_image_tag_missing_or_expired" in types
    assert res["score"] < 100
