"""v3040: Live zero-key official PHP.net server runtime active-branch & security patch auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import sbom

ROOT = Path(__file__).resolve().parent.parent


def test_v3040_php_audit_flags_eol_branch_and_patch_lag():
    fixture = {
        "8": {
            "8.4": {"version": "8.4.29", "date": "2026-12-17"},
            "8.5": {"version": "8.5.14", "date": "2026-12-17"},
        }
    }
    res = sbom.audit_server_php_runtime_currency(
        [
            {"host": "web-cur01.example.test", "php_version": "8.5.14"},
            {"host": "web-lag02.example.test", "php_version": "8.4.10"},
            {"host": "web-eol03.example.test", "php_version": "7.4.33"},
        ],
        http_get=lambda url: json.dumps(fixture),
    )
    assert res["schema"] == "mmit.server.php_runtime_currency.v1"
    assert res["hosts_audited"] == 3
    types = {f["type"] for f in res["findings"]}
    assert types == {"outdated_php_security_patch", "eol_php_branch"}
    assert res["score"] == 55


def test_v3040_sbom_bandit_zero_and_no_nosec():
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
