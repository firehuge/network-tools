"""v2880: Live zero-key Microsoft MSRC CVRF v3.0 Windows Server Patch Tuesday currency auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import patching

ROOT = Path(__file__).resolve().parent.parent


def test_v2880_msrc_patch_tuesday_currency_audit():
    fixture = {
        "value": [
            {"ID": "2026-Oct", "DocumentTitle": "Oct 2026 Security Updates", "InitialReleaseDate": "2026-10-13T07:00:00Z"},
            {"ID": "2026-Dec", "DocumentTitle": "Dec 2026 Security Updates", "InitialReleaseDate": "2026-12-08T07:00:00Z"},
            {"ID": "2026-Nov", "DocumentTitle": "Nov 2026 Security Updates", "InitialReleaseDate": "2026-11-10T07:00:00Z"},
        ]
    }
    res = patching.audit_windows_server_patch_tuesday_currency(
        [
            {"host": "ws2025-ca01.example.test", "os": "Windows Server 2025", "installed_patch_cycle": "2026-Dec"},
            {"host": "ws2022-app02.example.test", "os": "Windows Server 2022", "installed_patch_cycle": "2026-Oct"},
            {"host": "ws2019-leg03.example.test", "os": "Windows Server 2019", "installed_patch_cycle": "2026-Aug"},
        ],
        max_months_behind=1,
        http_get=lambda url: json.dumps(fixture),
    )
    assert res["schema"] == "mmit.server.msrc_patch_tuesday_currency.v1"
    assert res["latest_cycle"] == "2026-Dec"
    assert res["hosts_audited"] == 3
    assert res["non_compliant_hosts"] == 2
    by_host = {f["host"]: f for f in res["findings"]}
    assert by_host["ws2022-app02.example.test"]["severity"] == "high"
    assert by_host["ws2022-app02.example.test"]["months_behind"] == 2
    assert by_host["ws2019-leg03.example.test"]["severity"] == "critical"
    assert by_host["ws2019-leg03.example.test"]["months_behind"] == 4


def test_v2880_patching_bandit_zero_and_no_nosec():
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
