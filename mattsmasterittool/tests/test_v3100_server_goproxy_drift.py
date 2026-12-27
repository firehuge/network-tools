"""v3100: Live zero-key official Go Module Proxy (@latest) server dependency drift auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import patching

ROOT = Path(__file__).resolve().parent.parent


def test_v3100_goproxy_audit_flags_severe_minor_and_patch_drift():
    fixture = {
        "Version": "v0.62.2",
        "Time": "2026-12-15T17:53:12Z",
        "Origin": {"VCS": "git", "URL": "https://go.googlesource.com/crypto"},
    }
    res = patching.audit_server_go_modules_proxy_drift(
        [
            {"host": "go-cur01.example.test", "module": "golang.org/x/crypto", "version": "v0.62.2"},
            {"host": "go-sev02.example.test", "module": "golang.org/x/crypto", "version": "v0.45.0"},
            {"host": "go-min03.example.test", "module": "golang.org/x/crypto", "version": "v0.60.0"},
            {"host": "go-pat04.example.test", "module": "golang.org/x/crypto", "version": "v0.62.0"},
        ],
        http_get=lambda url: json.dumps(fixture),
    )
    assert res["schema"] == "mmit.server.goproxy_module_drift.v1"
    assert res["dependencies_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "severe_go_module_version_drift",
        "minor_go_module_version_drift",
        "patch_go_module_version_drift",
    }
    assert res["score"] == 47


def test_v3100_patching_bandit_zero_and_no_nosec():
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
