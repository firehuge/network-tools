"""v2990: Live zero-key official postgresql.org server fleet support & minor-patch currency auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import patching

ROOT = Path(__file__).resolve().parent.parent


def test_v2990_postgresql_audit_flags_eol_major_and_minor_patch_lag():
    fixture = [
        {"major": "18", "supported": True, "current": True, "latestMinor": "4", "eolDate": "2030-11-14"},
        {"major": "17", "supported": True, "current": False, "latestMinor": "9", "eolDate": "2029-11-08"},
        {"major": "13", "supported": False, "current": False, "latestMinor": "23", "eolDate": "2025-11-13"},
    ]
    res = patching.audit_postgresql_server_fleet_currency(
        [
            {"host": "pg-prod01.example.test", "pg_version": "18.4"},
            {"host": "pg-lag02.example.test", "pg_version": "17.5"},
            {"host": "pg-eol03.example.test", "pg_version": "13.23"},
        ],
        http_get=lambda url: json.dumps(fixture),
    )
    assert res["schema"] == "mmit.server.postgresql_currency.v1"
    assert res["hosts_audited"] == 3
    types = {f["type"] for f in res["findings"]}
    assert types == {"outdated_postgresql_minor_patch", "eol_postgresql_major"}
    assert res["score"] == 55


def test_v2990_patching_bandit_zero_and_no_nosec():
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
