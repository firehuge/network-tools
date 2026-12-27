"""v3080: Live zero-key official npm registry server dependency deprecation & drift auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import patching

ROOT = Path(__file__).resolve().parent.parent


def test_v3080_npm_audit_flags_deprecated_and_major_minor_drift():
    fixture = {
        "name": "express",
        "dist-tags": {"latest": "5.3.0"},
        "versions": {
            "5.3.0": {},
            "5.2.0": {},
            "4.21.2": {},
            "3.21.2": {"deprecated": "express 3.x is no longer supported"},
        },
    }
    res = patching.audit_server_npm_dependencies_deprecated_and_drift(
        [
            {"host": "node-cur01.example.test", "package": "express", "version": "5.3.0"},
            {"host": "node-dep02.example.test", "package": "express", "version": "3.21.2"},
            {"host": "node-maj03.example.test", "package": "express", "version": "4.21.2"},
            {"host": "node-min04.example.test", "package": "express", "version": "5.2.0"},
        ],
        http_get=lambda url: json.dumps(fixture),
    )
    assert res["schema"] == "mmit.server.npm_deprecated_drift.v1"
    assert res["dependencies_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "deprecated_npm_release_deployed",
        "major_npm_version_drift",
        "minor_npm_version_drift",
    }
    assert res["score"] == 47


def test_v3080_patching_bandit_zero_and_no_nosec():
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
