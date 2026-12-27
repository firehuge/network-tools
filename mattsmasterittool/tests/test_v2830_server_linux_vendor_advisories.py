"""v2830: Live zero-key Ubuntu USN & Red Hat CSAF/RHSA Linux fleet advisory correlator."""
import json
import subprocess
from pathlib import Path

from app.p4 import vulnscan

ROOT = Path(__file__).resolve().parent.parent


def test_v2830_correlate_ubuntu_usn_and_redhat_rhsa():
    usn_fixture = {
        "notices": [
            {
                "id": "USN-9926-1",
                "title": "OpenSSL vulnerability",
                "published": "2026-12-26T00:00:00Z",
                "cves_ids": ["CVE-2026-10001"],
                "release_packages": {"noble": []},
            }
        ]
    }
    rhsa_fixture = [
        {
            "RHSA": "RHSA-2026:122897",
            "severity": "critical",
            "released_on": "2026-12-26T00:00:00Z",
            "CVEs": ["CVE-2026-20002"],
            "released_packages": ["kernel-5.14.0"],
        }
    ]
    res = vulnscan.correlate_linux_fleet_vendor_advisories(
        [
            {"host": "ubuntu-web01.example.test", "distro": "ubuntu-24.04", "cves": ["CVE-2026-10001"]},
            {"host": "rocky-db01.example.test", "distro": "rocky-9", "cves": ["CVE-2026-20002"]},
            {"host": "clean-app01.example.test", "distro": "ubuntu-24.04", "cves": ["CVE-2024-00001"]},
        ],
        ubuntu_http_get=lambda url: json.dumps(usn_fixture),
        redhat_http_get=lambda url: json.dumps(rhsa_fixture),
    )
    assert res["schema"] == "mmit.server.linux_vendor_advisories.v1"
    assert res["ubuntu_usn_fetched"] == 1
    assert res["redhat_rhsa_fetched"] == 1
    assert res["matched_count"] == 2
    assert res["critical_count"] == 1
    assert res["high_count"] == 1
    by_host = {f["host"]: f for f in res["findings"]}
    assert by_host["ubuntu-web01.example.test"]["vendor_advisories"] == ["USN-9926-1"]
    assert by_host["rocky-db01.example.test"]["vendor_advisories"] == ["RHSA-2026:122897"]
    assert by_host["rocky-db01.example.test"]["severity"] == "critical"


def test_v2830_vulnscan_bandit_zero_and_no_nosec():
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
