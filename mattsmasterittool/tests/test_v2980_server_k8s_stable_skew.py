"""v2980: Live zero-key CNCF Kubernetes stable release support-window & kubelet skew auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import container_agent

ROOT = Path(__file__).resolve().parent.parent


def test_v2980_k8s_cluster_skew_flags_eol_and_kubelet_violations():
    res = container_agent.audit_kubernetes_cluster_version_skew(
        [
            {"cluster": "prod-east", "control_plane_version": "v1.37.2", "kubelet_version": "v1.36.4"},
            {"cluster": "legacy-west", "control_plane_version": "v1.32.9", "kubelet_version": "v1.32.9"},
            {"cluster": "skew-lab", "control_plane_version": "v1.37.0", "kubelet_version": "v1.33.1"},
            {"cluster": "ahead-lab", "control_plane_version": "v1.36.0", "kubelet_version": "v1.37.0"},
        ],
        max_support_minor_lag=3,
        max_kubelet_skew=3,
        http_get=lambda url: "v1.38.0\n",
    )
    assert res["schema"] == "mmit.server.k8s_cluster_skew.v1"
    assert res["clusters_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "eol_k8s_control_plane_beyond_support_window",
        "unsupported_kubelet_version_skew",
        "invalid_kubelet_newer_than_control_plane",
    }
    assert res["score"] == 25


def test_v2980_container_agent_bandit_zero_and_no_nosec():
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
