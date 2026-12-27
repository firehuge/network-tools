"""v2930: Live zero-key CNCF Artifact Hub v1 Kubernetes Helm chart security & drift auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import container_agent

ROOT = Path(__file__).resolve().parent.parent


def test_v2930_artifacthub_helm_audit_flags_deprecated_cves_unsigned_and_drift():
    fixtures = {
        "https://artifacthub.io/api/v1/packages/helm/cert-manager/cert-manager": {
            "version": "1.22.0",
            "app_version": "v1.22.0",
            "signed": True,
            "deprecated": False,
            "security_report_summary": {"critical": 0, "high": 0},
        },
        "https://artifacthub.io/api/v1/packages/helm/legacy/old-ingress": {
            "version": "4.12.0",
            "app_version": "1.12.0",
            "signed": False,
            "deprecated": True,
            "security_report_summary": {"critical": 2, "high": 3},
        },
    }
    res = container_agent.audit_k8s_helm_charts_artifacthub(
        [
            {"cluster": "prod-k8s-01", "repo": "cert-manager", "chart": "cert-manager", "installed_version": "1.22.0"},
            {"cluster": "prod-k8s-01", "repo": "legacy", "chart": "old-ingress", "installed_version": "4.9.0"},
        ],
        http_get=lambda url: json.dumps(fixtures[url]),
    )
    assert res["schema"] == "mmit.server.artifacthub_helm_audit.v1"
    assert res["charts_audited"] == 2
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "deprecated_helm_chart",
        "helm_chart_container_cves",
        "unsigned_helm_chart",
        "helm_chart_version_drift",
    }
    assert res["score"] <= 40


def test_v2930_container_agent_bandit_zero_and_no_nosec():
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
