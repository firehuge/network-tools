"""v2860: Live zero-key GitHub Global Security Advisory (GHSA) server package exposure auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import patching

ROOT = Path(__file__).resolve().parent.parent


def test_v2860_ghsa_correlates_pip_and_npm_server_packages():
    fixtures = {
        "pip": [
            {
                "ghsa_id": "GHSA-test-pip-0001",
                "cve_id": "CVE-2026-30001",
                "severity": "critical",
                "summary": "Critical RCE in example-wsgi",
                "vulnerabilities": [
                    {"package": {"ecosystem": "pip", "name": "example-wsgi"}, "first_patched_version": "2.4.1"}
                ],
            }
        ],
        "npm": [
            {
                "ghsa_id": "GHSA-test-npm-0002",
                "cve_id": "CVE-2026-30002",
                "severity": "critical",
                "summary": "Prototype pollution in example-router",
                "vulnerabilities": [
                    {"package": {"ecosystem": "npm", "name": "example-router"}, "first_patched_version": "5.1.0"}
                ],
            }
        ],
    }

    def fake_get(url: str):
        eco = "pip" if "ecosystem=pip" in url else "npm"
        return json.dumps(fixtures[eco])

    res = patching.correlate_server_packages_with_ghsa(
        [
            {"host": "app01.example.test", "ecosystem": "pip", "package": "example-wsgi", "version": "2.3.0"},
            {"host": "web02.example.test", "ecosystem": "npm", "package": "example-router", "version": "5.0.2"},
            {"host": "clean03.example.test", "ecosystem": "pip", "package": "safe-lib", "version": "1.0.0"},
        ],
        severity="critical",
        http_get=fake_get,
    )
    assert res["schema"] == "mmit.server.ghsa_package_exposure.v1"
    assert res["ecosystems_checked"] == ["npm", "pip"]
    assert res["matched_count"] == 2
    assert res["critical_count"] == 2
    assert res["score"] == 50
    by_host = {f["host"]: f for f in res["findings"]}
    assert by_host["app01.example.test"]["ghsa_id"] == "GHSA-test-pip-0001"
    assert by_host["app01.example.test"]["first_patched_version"] == "2.4.1"
    assert by_host["web02.example.test"]["ghsa_id"] == "GHSA-test-npm-0002"


def test_v2860_patching_bandit_zero_and_no_nosec():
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
