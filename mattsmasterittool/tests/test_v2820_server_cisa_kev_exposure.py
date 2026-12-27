"""v2820: Live zero-key CISA KEV catalog sync & BOD 22-01 server CVE exposure correlator."""
import json
import subprocess
from pathlib import Path

from app.p4 import cveposture

ROOT = Path(__file__).resolve().parent.parent


def test_v2820_cisa_kev_correlation_bod2201_overdue_and_ransomware():
    fixture = {
        "catalogVersion": "2026.12.23",
        "dateReleased": "2026-12-23T18:00:00Z",
        "vulnerabilities": [
            {
                "cveID": "CVE-2021-44228",
                "vendorProject": "Apache",
                "product": "Log4j2",
                "dateAdded": "2021-12-10",
                "dueDate": "2021-12-24",
                "knownRansomwareCampaignUse": "Known",
                "requiredAction": "Apply updates per vendor instructions.",
            },
            {
                "cveID": "CVE-2026-99999",
                "vendorProject": "Linux",
                "product": "Kernel",
                "dateAdded": "2026-12-20",
                "dueDate": "2027-01-10",
                "knownRansomwareCampaignUse": "Unknown",
                "requiredAction": "Apply updates per vendor instructions.",
            },
        ],
    }
    res = cveposture.correlate_server_cves_with_cisa_kev(
        [
            {"host": "srv-app01.example.test", "cve": "CVE-2021-44228"},
            {"host": "srv-kern02.example.test", "cve": "CVE-2026-99999"},
            {"host": "srv-clean03.example.test", "cve": "CVE-2024-00001"},
        ],
        today="2026-12-27",
        http_get=lambda url: json.dumps(fixture),
    )
    assert res["schema"] == "mmit.server.cisa_kev_exposure.v1"
    assert res["catalog_count"] == 2
    assert res["matched_kev_count"] == 2
    assert res["overdue_kev_count"] == 1
    assert res["ransomware_kev_count"] == 1
    by_host = {f["host"]: f for f in res["findings"]}
    assert by_host["srv-app01.example.test"]["severity"] == "critical"
    assert by_host["srv-app01.example.test"]["bod2201_overdue"] is True
    assert by_host["srv-kern02.example.test"]["severity"] == "high"
    assert by_host["srv-kern02.example.test"]["bod2201_overdue"] is False


def test_v2820_cveposture_bandit_zero_and_no_nosec():
    rel = "app/p4/cveposture.py"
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
