"""v2950: Live zero-key Go & Node.js official vendor runtime LTS/security currency auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import sbom

ROOT = Path(__file__).resolve().parent.parent


def test_v2950_go_and_nodejs_runtime_currency_flags_eol_non_lts_and_patch_lag():
    go_fixture = [
        {"version": "go1.27.5", "stable": True},
        {"version": "go1.26.9", "stable": True},
    ]
    node_fixture = [
        {"version": "v26.15.1", "lts": "Lithium", "security": True, "date": "2026-12-15"},
        {"version": "v24.18.0", "lts": "Krypton", "security": False, "date": "2026-12-01"},
        {"version": "v22.22.0", "lts": "Jod", "security": False, "date": "2026-11-15"},
    ]
    res = sbom.audit_server_go_nodejs_runtime_currency(
        [
            {"host": "api01.example.test", "runtime": "go", "version": "go1.27.5"},
            {"host": "api02.example.test", "runtime": "go", "version": "go1.24.2"},
            {"host": "web01.example.test", "runtime": "nodejs", "version": "v25.4.0"},
            {"host": "web02.example.test", "runtime": "nodejs", "version": "v26.14.0"},
        ],
        go_http_get=lambda url: json.dumps(go_fixture),
        node_http_get=lambda url: json.dumps(node_fixture),
    )
    assert res["schema"] == "mmit.server.runtime_lts_currency.v1"
    assert res["runtimes_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "unsupported_go_minor_branch",
        "non_lts_nodejs_major_in_production",
        "outdated_nodejs_lts_patch",
    }
    assert res["score"] <= 45


def test_v2950_sbom_bandit_zero_and_no_nosec():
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
