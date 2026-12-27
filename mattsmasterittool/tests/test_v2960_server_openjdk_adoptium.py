"""v2960: Live zero-key Eclipse Adoptium OpenJDK v3 server JVM LTS currency auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import patching

ROOT = Path(__file__).resolve().parent.parent


def test_v2960_adoptium_openjdk_audit_flags_non_lts_and_legacy_lts():
    fixture = {
        "available_lts_releases": [8, 11, 17, 21, 25],
        "available_releases": [8, 11, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26],
        "most_recent_lts": 25,
        "most_recent_feature_release": 26,
        "tip_version": 29,
    }
    res = patching.audit_server_openjdk_lts_currency(
        [
            {"host": "jvm-modern01.example.test", "jdk_major": 21},
            {"host": "jvm-legacy02.example.test", "jdk_major": 11},
            {"host": "jvm-eol03.example.test", "jdk_major": 19},
        ],
        min_lts_major=17,
        http_get=lambda url: json.dumps(fixture),
    )
    assert res["schema"] == "mmit.server.openjdk_lts_currency.v1"
    assert res["hosts_audited"] == 3
    types = {f["type"] for f in res["findings"]}
    assert types == {"legacy_lts_jdk_below_floor", "eol_non_lts_jdk_major"}
    assert res["score"] == 55


def test_v2960_patching_bandit_zero_and_no_nosec():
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
