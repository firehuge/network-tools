"""v2870: Live zero-key Alpine Linux SecDB container base-image CVE auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import container_agent

ROOT = Path(__file__).resolve().parent.parent


def test_v2870_alpine_secdb_flags_unpatched_and_passes_patched_packages():
    fixture = {
        "distroversion": "v3.21",
        "reponame": "main",
        "packages": [
            {
                "pkg": {
                    "name": "openssl",
                    "secfixes": {
                        "3.3.2-r1": ["CVE-2026-40001", "CVE-2026-40002", "CVE-2026-40003"],
                    },
                }
            },
            {
                "pkg": {
                    "name": "busybox",
                    "secfixes": {
                        "1.37.0-r8": ["CVE-2026-40010"],
                    },
                }
            },
        ],
    }
    res = container_agent.audit_alpine_container_packages(
        [
            {"image": "registry.example.test/api:1.2", "package": "openssl", "version": "3.3.1-r0"},
            {"image": "registry.example.test/api:1.2", "package": "busybox", "version": "1.37.0-r8"},
        ],
        release="v3.21",
        repo="main",
        http_get=lambda url: json.dumps(fixture),
    )
    assert res["schema"] == "mmit.server.alpine_secdb_audit.v1"
    assert res["secdb_packages_indexed"] == 2
    assert res["vulnerable_packages"] == 1
    assert res["findings"][0]["package"] == "openssl"
    assert res["findings"][0]["fixed_version"] == "3.3.2-r1"
    assert res["findings"][0]["severity"] == "critical"
    assert res["findings"][0]["cve_count"] == 3


def test_v2870_container_agent_bandit_zero_and_no_nosec():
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
