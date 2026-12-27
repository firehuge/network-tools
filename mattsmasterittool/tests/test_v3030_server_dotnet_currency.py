"""v3030: Live zero-key official Microsoft .NET server runtime LTS & patch currency auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import patching

ROOT = Path(__file__).resolve().parent.parent


def test_v3030_dotnet_audit_flags_eol_sts_and_patch_lag():
    fixture = {
        "releases-index": [
            {"channel-version": "11.0", "release-type": "sts", "support-phase": "active", "latest-release": "11.0.1", "eol-date": "2028-11-14", "security": True},
            {"channel-version": "10.0", "release-type": "lts", "support-phase": "active", "latest-release": "10.0.16", "eol-date": "2028-11-14", "security": True},
            {"channel-version": "8.0", "release-type": "lts", "support-phase": "eol", "latest-release": "8.0.28", "eol-date": "2026-11-10", "security": True},
        ]
    }
    res = patching.audit_server_dotnet_runtime_currency(
        [
            {"host": "win-prod01.example.test", "dotnet_version": "10.0.16"},
            {"host": "win-lag02.example.test", "dotnet_version": "10.0.12"},
            {"host": "win-sts03.example.test", "dotnet_version": "11.0.1"},
            {"host": "win-eol04.example.test", "dotnet_version": "8.0.28"},
        ],
        require_lts=True,
        http_get=lambda url: json.dumps(fixture),
    )
    assert res["schema"] == "mmit.server.dotnet_runtime_currency.v1"
    assert res["hosts_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "outdated_dotnet_security_patch",
        "non_lts_sts_dotnet_channel",
        "eol_dotnet_runtime",
    }
    assert res["score"] == 47


def test_v3030_patching_bandit_zero_and_no_nosec():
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
