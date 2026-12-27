"""v3060: Live zero-key Apache Software Foundation server middleware currency auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import patching

ROOT = Path(__file__).resolve().parent.parent


def test_v3060_apache_asf_audit_flags_retired_branch_and_patch_lag():
    fixture = {
        "httpd": {"HTTP-Server-2.4.72": "2026-12-09"},
        "tomcat": {"Tomcat-11.0.30": "2026-12-08", "Tomcat-10.1.63": "2026-12-09"},
    }
    res = patching.audit_apache_server_middleware_currency(
        [
            {"host": "web-cur01.example.test", "project": "httpd", "version": "2.4.72"},
            {"host": "web-lag02.example.test", "project": "httpd", "version": "2.4.60"},
            {"host": "app-eol03.example.test", "project": "tomcat", "version": "8.5.99"},
        ],
        http_get=lambda url: json.dumps(fixture),
    )
    assert res["schema"] == "mmit.server.apache_asf_currency.v1"
    assert res["hosts_audited"] == 3
    types = {f["type"] for f in res["findings"]}
    assert types == {"outdated_apache_middleware_patch", "eol_or_retired_apache_branch"}
    assert res["score"] == 40


def test_v3060_patching_bandit_zero_and_no_nosec():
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
