"""v2920: Live zero-key HashiCorp Releases v1 Vault/Terraform/Consul/Nomad server fleet drift auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import patching

ROOT = Path(__file__).resolve().parent.parent


def test_v2920_hashicorp_drift_flags_major_minor_and_prerelease():
    fixtures = {
        "vault": [
            {"version": "2.2.3", "is_prerelease": False, "timestamp_created": "2026-12-20T00:00:00Z"},
            {"version": "2.2.2", "is_prerelease": False, "timestamp_created": "2026-12-01T00:00:00Z"},
        ],
        "terraform": [
            {"version": "1.17.3", "is_prerelease": False, "timestamp_created": "2026-12-18T00:00:00Z"},
        ],
    }

    def fake_get(url: str):
        prod = "vault" if "/vault?" in url else "terraform"
        return json.dumps(fixtures[prod])

    res = patching.audit_hashicorp_server_fleet_drift(
        [
            {"host": "vault01.example.test", "product": "vault", "version": "1.18.0"},
            {"host": "vault02.example.test", "product": "vault", "version": "2.2.3"},
            {"host": "ci-runner01.example.test", "product": "terraform", "version": "1.14.0"},
            {"host": "ci-runner02.example.test", "product": "terraform", "version": "1.18.0-rc1"},
        ],
        http_get=fake_get,
    )
    assert res["schema"] == "mmit.server.hashicorp_release_drift.v1"
    assert res["nodes_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert types == {"major_version_drift", "minor_version_lag", "prerelease_binary_in_production"}
    assert res["score"] <= 45


def test_v2920_patching_bandit_zero_and_no_nosec():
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
