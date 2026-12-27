"""v2810: Live zero-key FIRST EPSS & KEV server patch queue prioritization gate."""
import json
import subprocess
from pathlib import Path

from app.p4 import patching

ROOT = Path(__file__).resolve().parent.parent


def test_v2810_epss_validation_and_priority_ranking():
    assert patching.fetch_first_epss_scores(["not-a-cve", "../../etc/passwd"]) == {}

    fixture = {
        "status": "OK",
        "data": [
            {"cve": "CVE-2024-3094", "epss": "0.909", "percentile": "0.998", "date": "2026-12-26"},
            {"cve": "CVE-2023-44487", "epss": "0.58", "percentile": "0.97", "date": "2026-12-26"},
            {"cve": "CVE-2024-0001", "epss": "0.18", "percentile": "0.85", "date": "2026-12-26"},
            {"cve": "CVE-2024-0002", "epss": "0.01", "percentile": "0.25", "date": "2026-12-26"},
        ],
    }
    res = patching.prioritize_patch_queue_by_epss(
        [
            {"host": "srv-low.example.test", "package": "tzdata", "cves": ["CVE-2024-0002"]},
            {"host": "srv-med.example.test", "package": "curl", "cves": ["CVE-2024-0001"]},
            {"host": "srv-hi.example.test", "package": "nginx", "cves": ["CVE-2023-44487"]},
            {"host": "srv-crit.example.test", "package": "xz-utils", "cves": ["CVE-2024-3094"]},
            {"host": "srv-kev.example.test", "package": "openssl", "cves": ["CVE-2024-0002"], "in_kev": True},
        ],
        http_get=lambda url: json.dumps(fixture),
    )
    assert res["schema"] == "mmit.server.patch_epss_priority.v1"
    assert res["tier_counts"] == {"emergency": 2, "high": 1, "medium": 1, "routine": 1}
    assert [r["host"] for r in res["ranked_queue"][:3]] == [
        "srv-crit.example.test",
        "srv-kev.example.test",
        "srv-hi.example.test",
    ]
    assert res["ranked_queue"][0]["target_sla_days"] == 2
    assert res["ranked_queue"][-1]["target_sla_days"] == 30


def test_v2810_patching_bandit_zero_and_no_nosec():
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
