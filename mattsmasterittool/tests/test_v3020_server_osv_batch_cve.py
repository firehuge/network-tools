"""v3020: Live zero-key Google OSV.dev v1 batch server OS & package CVE auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import cveposture

ROOT = Path(__file__).resolve().parent.parent


def test_v3020_osv_batch_audit_flags_vulnerable_os_and_app_packages():
    fixture = {
        "results": [
            {"vulns": [{"id": f"GHSA-000{i}"} for i in range(6)]},
            {"vulns": [{"id": "CVE-2025-12345"}]},
            {},
        ]
    }
    res = cveposture.audit_server_packages_osv_batch(
        [
            {"host": "srv-a.example.test", "ecosystem": "PyPI", "name": "requests", "version": "2.31.0"},
            {"host": "srv-b.example.test", "ecosystem": "Alpine:v3.21", "name": "curl", "version": "8.10.0-r0"},
            {"host": "srv-c.example.test", "ecosystem": "PyPI", "name": "cleanpkg", "version": "9.9.9"},
        ],
        http_post=lambda url, payload: json.dumps(fixture),
    )
    assert res["schema"] == "mmit.server.osv_batch_audit.v1"
    assert res["packages_audited"] == 3
    assert res["vulnerable_packages"] == 2
    assert res["total_vulnerabilities"] == 7
    assert {f["severity"] for f in res["findings"]} == {"critical", "high"}
    assert res["score"] == 63


def test_v3020_cveposture_bandit_zero_and_no_nosec():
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
