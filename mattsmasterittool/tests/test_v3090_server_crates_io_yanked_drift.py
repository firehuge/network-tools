"""v3090: Live zero-key official Rust crates.io server dependency yanked-release & drift auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import sbom

ROOT = Path(__file__).resolve().parent.parent


def test_v3090_crates_io_audit_flags_yanked_and_drift():
    fixture = {
        "crate": {"name": "rustls", "max_stable_version": "0.23.49"},
        "versions": [
            {"num": "0.23.49", "yanked": False},
            {"num": "0.23.40", "yanked": False},
            {"num": "0.22.4", "yanked": False},
            {"num": "0.23.1", "yanked": True},
        ],
    }
    res = sbom.audit_server_rust_crates_yanked_and_drift(
        [
            {"host": "edge-cur01.example.test", "crate": "rustls", "version": "0.23.49"},
            {"host": "edge-yank02.example.test", "crate": "rustls", "version": "0.23.1"},
            {"host": "edge-min03.example.test", "crate": "rustls", "version": "0.22.4"},
            {"host": "edge-pat04.example.test", "crate": "rustls", "version": "0.23.40"},
        ],
        http_get=lambda url: json.dumps(fixture),
    )
    assert res["schema"] == "mmit.server.crates_io_yanked_drift.v1"
    assert res["dependencies_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "yanked_rust_crate_deployed",
        "major_or_minor_rust_crate_drift",
        "patch_rust_crate_drift",
    }
    assert res["score"] == 47


def test_v3090_sbom_bandit_zero_and_no_nosec():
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
