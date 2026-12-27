"""v2970: Live zero-key PSF Python release-cycle server runtime currency auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import sbom

ROOT = Path(__file__).resolve().parent.parent


def test_v2970_psf_python_audit_flags_eol_prerelease_and_security_only():
    fixture = {
        "3.16": {"status": "prerelease", "first_release": "2027-10-01", "end_of_life": "2032-10"},
        "3.14": {"status": "bugfix", "first_release": "2025-10-07", "end_of_life": "2030-10"},
        "3.12": {"status": "security", "first_release": "2023-10-02", "end_of_life": "2028-10"},
        "3.9": {"status": "end-of-life", "first_release": "2020-10-05", "end_of_life": "2025-10"},
    }
    res = sbom.audit_server_python_runtime_currency(
        [
            {"host": "py-modern01.example.test", "python_version": "3.14.2"},
            {"host": "py-sec02.example.test", "python_version": "3.12.9"},
            {"host": "py-eol03.example.test", "python_version": "3.9.21"},
            {"host": "py-pre04.example.test", "python_version": "3.16.0a2"},
        ],
        allow_security_only=False,
        http_get=lambda url: json.dumps(fixture),
    )
    assert res["schema"] == "mmit.server.python_runtime_currency.v1"
    assert res["hosts_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "security_only_python_branch",
        "eol_python_runtime",
        "prerelease_python_in_server_fleet",
    }
    assert res["score"] == 47


def test_v2970_sbom_bandit_zero_and_no_nosec():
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
