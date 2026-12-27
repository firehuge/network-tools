"""v2900: Live zero-key MITRE CVE Services 5.0 CNA & CISA ADP SSVC server enrichment auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import cveposture

ROOT = Path(__file__).resolve().parent.parent


def test_v2900_mitre_cve5_enrichment_flags_critical_ssvc_and_rejected():
    fixtures = {
        "https://cveawg.mitre.org/api/cve/CVE-2026-50001": {
            "cveMetadata": {"cveId": "CVE-2026-50001", "state": "PUBLISHED", "assignerShortName": "apache"},
            "containers": {
                "cna": {
                    "metrics": [{"cvssV3_1": {"baseScore": 9.8}}],
                    "problemTypes": [{"descriptions": [{"cweId": "CWE-502"}]}],
                },
                "adp": [
                    {"metrics": [{"other": {"type": "ssvc", "content": {"options": [{"Exploitation": "active"}]}}}]}
                ],
            },
        },
        "https://cveawg.mitre.org/api/cve/CVE-2026-50002": {
            "cveMetadata": {"cveId": "CVE-2026-50002", "state": "REJECTED", "assignerShortName": "mitre"},
            "containers": {"cna": {}},
        },
    }
    res = cveposture.enrich_server_cves_with_mitre_cna(
        ["CVE-2026-50001", "CVE-2026-50002"],
        http_get=lambda url: json.dumps(fixtures[url]),
    )
    assert res["schema"] == "mmit.server.mitre_cve5_enrichment.v1"
    assert res["cves_enriched"] == 2
    assert res["critical_count"] == 1
    types = {f["type"] for f in res["findings"]}
    assert types == {"critical_or_actively_exploited_cve", "rejected_cve_false_positive"}


def test_v2900_cveposture_bandit_zero_and_no_nosec():
    rel = "app/p4/cveposture.py"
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
