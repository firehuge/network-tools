"""v3010: Live zero-key official MariaDB Foundation server fleet LTS currency auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import vulnscan

ROOT = Path(__file__).resolve().parent.parent


def test_v3010_mariadb_audit_flags_eol_prerelease_and_rolling():
    fixture = {
        "major_releases": [
            {"release_id": "13.3", "release_status": "Preview", "release_support_type": None, "release_eol_date": None},
            {"release_id": "13.1", "release_status": "Stable", "release_support_type": "Rolling", "release_eol_date": None},
            {"release_id": "12.3", "release_status": "Stable", "release_support_type": "Long Term Support", "release_eol_date": "2029-06-12"},
            {"release_id": "11.8", "release_status": "Stable", "release_support_type": "Long Term Support", "release_eol_date": "2028-06-04"},
        ]
    }
    res = vulnscan.audit_mariadb_server_fleet_currency(
        [
            {"host": "db-lts01.example.test", "mariadb_version": "11.8.3"},
            {"host": "db-roll02.example.test", "mariadb_version": "13.1.2"},
            {"host": "db-pre03.example.test", "mariadb_version": "13.3.0"},
            {"host": "db-eol04.example.test", "mariadb_version": "10.5.25"},
        ],
        require_lts=True,
        http_get=lambda url: json.dumps(fixture),
    )
    assert res["schema"] == "mmit.server.mariadb_currency.v1"
    assert res["hosts_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "non_lts_rolling_mariadb_series",
        "prerelease_mariadb_in_server_fleet",
        "eol_or_unsupported_mariadb_series",
    }
    assert res["score"] == 25


def test_v3010_vulnscan_bandit_zero_and_no_nosec():
    rel = "app/p4/vulnscan.py"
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
