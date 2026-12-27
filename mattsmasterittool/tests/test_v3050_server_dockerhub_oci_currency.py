"""v3050: Live zero-key Docker Hub v2 official OCI base-image tag & SHA-256 digest currency auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import container_agent

ROOT = Path(__file__).resolve().parent.parent


def test_v3050_dockerhub_oci_audit_flags_latest_unpinned_and_digest_drift():
    fixture = {
        "count": 2,
        "results": [
            {"name": "3.25.1", "digest": "sha256:aaaa1111", "tag_status": "active", "tag_last_pushed": "2026-12-20T00:00:00Z"},
            {"name": "latest", "digest": "sha256:aaaa1111", "tag_status": "active", "tag_last_pushed": "2026-12-20T00:00:00Z"},
        ],
    }
    res = container_agent.audit_container_base_image_digest_currency(
        [
            {"service": "api-gw", "image_repo": "alpine", "tag": "3.25.1", "pinned_digest": "sha256:aaaa1111"},
            {"service": "worker-drift", "image_repo": "alpine", "tag": "3.25.1", "pinned_digest": "sha256:old00000"},
            {"service": "web-unpinned", "image_repo": "alpine", "tag": "3.25.1", "pinned_digest": ""},
            {"service": "cron-latest", "image_repo": "alpine", "tag": "latest", "pinned_digest": ""},
        ],
        http_get=lambda url: json.dumps(fixture),
    )
    assert res["schema"] == "mmit.server.oci_base_image_currency.v1"
    assert res["workloads_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "stale_base_image_digest_drift",
        "missing_oci_sha256_digest_pin",
        "unpinned_mutable_latest_tag",
    }
    assert res["score"] == 40


def test_v3050_container_agent_bandit_zero_and_no_nosec():
    rel = "app/p4/container_agent.py"
    bandit_bin = Path("/workspace/b84-work/scanvenv/bin/bandit")
    if bandit_bin.exists():
        proc = subprocess.run(
            [str(bandit_bin), "-q", "-ll", "-f", "json", rel],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        data = json.loads(proc.stdout or "{}")
        assert len(data.get("results") or []) == 0, f"Bandit findings: {data.get('results')}"
    src = (ROOT / rel).read_text()
    assert "# nosec" not in src and "#nosec" not in src
