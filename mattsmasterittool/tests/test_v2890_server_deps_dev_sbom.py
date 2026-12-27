"""v2890: Live zero-key Google deps.dev v3 server SBOM license, deprecation & advisory auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import sbom

ROOT = Path(__file__).resolve().parent.parent


def test_v2890_deps_dev_sbom_audit_flags_forbidden_license_deprecated_and_advisories():
    fixtures = {
        "https://api.deps.dev/v3/systems/pypi/packages/safe-pkg/versions/1.2.0": {
            "licenses": ["Apache-2.0"],
            "isDeprecated": False,
            "advisoryKeys": [],
        },
        "https://api.deps.dev/v3/systems/npm/packages/risky-pkg/versions/0.9.0": {
            "licenses": ["AGPL-3.0"],
            "isDeprecated": True,
            "advisoryKeys": [{"id": "GHSA-0001"}, {"id": "GHSA-0002"}, {"id": "GHSA-0003"}],
        },
    }
    res = sbom.audit_server_sbom_deps_dev_licenses_and_advisories(
        [
            {"system": "pypi", "package": "safe-pkg", "version": "1.2.0"},
            {"system": "npm", "package": "risky-pkg", "version": "0.9.0"},
        ],
        forbidden_licenses=["AGPL-3.0"],
        http_get=lambda url: json.dumps(fixtures[url]),
    )
    assert res["schema"] == "mmit.server.deps_dev_sbom_audit.v1"
    assert res["packages_audited"] == 2
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "forbidden_spdx_license",
        "deprecated_package_version",
        "active_deps_dev_security_advisories",
    }
    assert res["score"] <= 55


def test_v2890_sbom_bandit_zero_and_no_nosec():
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
