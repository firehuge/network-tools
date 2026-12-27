"""v3110: Live zero-key official Microsoft NuGet v3 server dependency drift auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import sbom

ROOT = Path(__file__).resolve().parent.parent


def test_v3110_nuget_v3_audit_flags_prerelease_major_and_minor_drift():
    fixture = {"versions": ["10.0.3", "12.0.3", "13.0.1", "13.0.4", "14.0.0-beta1"]}
    res = sbom.audit_server_nuget_dependencies_drift(
        [
            {"host": "win-cur01.example.test", "package_id": "Newtonsoft.Json", "version": "13.0.4"},
            {"host": "win-old02.example.test", "package_id": "Newtonsoft.Json", "version": "10.0.3"},
            {"host": "win-pre03.example.test", "package_id": "Newtonsoft.Json", "version": "14.0.0-beta1"},
            {"host": "win-min04.example.test", "package_id": "Newtonsoft.Json", "version": "13.0.1"},
        ],
        http_get=lambda url: json.dumps(fixture),
    )
    assert res["schema"] == "mmit.server.nuget_v3_drift.v1"
    assert res["dependencies_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "major_nuget_version_drift",
        "prerelease_nuget_package_deployed",
        "minor_or_patch_nuget_drift",
    }
    assert res["score"] == 47


def test_v3110_sbom_bandit_zero_and_no_nosec():
    rel = "app/p4/sbom.py"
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
