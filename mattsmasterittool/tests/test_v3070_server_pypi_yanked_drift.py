"""v3070: Live zero-key official PyPI JSON server dependency yanked-release & drift auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import sbom

ROOT = Path(__file__).resolve().parent.parent


def test_v3070_pypi_audit_flags_yanked_and_major_minor_drift():
    fixture = {
        "info": {"name": "cryptography", "version": "51.0.1", "requires_python": ">=3.9"},
        "releases": {
            "51.0.1": [{"yanked": False}],
            "51.0.0": [{"yanked": False}],
            "44.0.0": [{"yanked": True, "yanked_reason": "security regression"}],
            "43.0.3": [{"yanked": False}],
        },
    }
    res = sbom.audit_server_pypi_dependencies_yanked_and_drift(
        [
            {"host": "app-cur01.example.test", "package": "cryptography", "version": "51.0.1"},
            {"host": "app-yank02.example.test", "package": "cryptography", "version": "44.0.0"},
            {"host": "app-maj03.example.test", "package": "cryptography", "version": "43.0.3"},
            {"host": "app-min04.example.test", "package": "cryptography", "version": "51.0.0"},
        ],
        http_get=lambda url: json.dumps(fixture),
    )
    assert res["schema"] == "mmit.server.pypi_yanked_drift.v1"
    assert res["dependencies_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "yanked_pypi_release_deployed",
        "major_pypi_version_drift",
        "minor_pypi_version_drift",
    }
    assert res["score"] == 47


def test_v3070_sbom_bandit_zero_and_no_nosec():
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
