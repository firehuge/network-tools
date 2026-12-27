"""v2940: Live zero-key CNCF & Linux core server daemon release drift auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import patching

ROOT = Path(__file__).resolve().parent.parent


def test_v2940_cncf_daemon_drift_flags_major_minor_and_patch():
    fixtures = {
        "https://api.github.com/repos/prometheus/prometheus/releases/latest": {
            "tag_name": "v3.17.0",
            "published_at": "2026-12-11T09:08:54Z",
        },
        "https://api.github.com/repos/etcd-io/etcd/releases/latest": {
            "tag_name": "v3.7.5",
            "published_at": "2026-12-16T00:38:52Z",
        },
    }
    res = patching.audit_cncf_server_daemon_drift(
        [
            {"host": "mon01.example.test", "daemon": "prometheus", "version": "2.55.0"},
            {"host": "mon02.example.test", "daemon": "prometheus", "version": "3.17.0"},
            {"host": "cp01.example.test", "daemon": "etcd", "version": "3.5.14"},
            {"host": "cp02.example.test", "daemon": "etcd", "version": "3.7.2"},
        ],
        http_get=lambda url: json.dumps(fixtures[url]),
    )
    assert res["schema"] == "mmit.server.cncf_daemon_drift.v1"
    assert res["nodes_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert types == {"daemon_major_version_drift", "daemon_minor_version_lag", "daemon_patch_version_lag"}
    assert res["score"] <= 50


def test_v2940_patching_bandit_zero_and_no_nosec():
    rel = "app/p4/patching.py"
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
