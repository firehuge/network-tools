"""v2850: Live zero-key OpenSSF Scorecard v2 server dependency supply-chain auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import sbom

ROOT = Path(__file__).resolve().parent.parent


def test_v2850_openssf_scorecard_audit_flags_low_score_unmaintained_and_vulns():
    fixtures = {
        "https://api.securityscorecards.dev/projects/github.com/example/healthy-srv": {
            "date": "2026-12-26",
            "score": 8.4,
            "checks": [
                {"name": "Maintained", "score": 10, "reason": "Active commits"},
                {"name": "Vulnerabilities", "score": 10, "reason": "0 open CVEs"},
            ],
        },
        "https://api.securityscorecards.dev/projects/github.com/example/stale-pkg": {
            "date": "2026-12-26",
            "score": 3.8,
            "checks": [
                {"name": "Maintained", "score": 0, "reason": "Archived"},
                {"name": "Vulnerabilities", "score": 0, "reason": "Unfixed critical CVEs"},
            ],
        },
    }
    res = sbom.audit_server_dependencies_openssf_scorecard(
        ["example/healthy-srv", "example/stale-pkg"],
        min_score=6.0,
        http_get=lambda url: json.dumps(fixtures[url]),
    )
    assert res["schema"] == "mmit.server.openssf_scorecard_audit.v1"
    assert res["repos_audited"] == 2
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "openssf_score_below_threshold",
        "unmaintained_upstream_dependency",
        "upstream_unfixed_vulnerabilities",
    }
    assert res["score"] <= 45


def test_v2850_sbom_bandit_zero_and_no_nosec():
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
