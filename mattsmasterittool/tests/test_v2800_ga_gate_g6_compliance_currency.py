"""v2800: GA Gate G6 compliance rule & OSCAL crosswalk currency gate (CMMC 2.0, NIST 800-171, FedRAMP Rev 5, DoD IL4/IL5)."""
import json
import subprocess
from pathlib import Path

from app.p4 import crosswalks

ROOT = Path(__file__).resolve().parent.parent


def test_v2800_ga_gate_g6_offline_currency_and_profiles():
    fixture = {
        "tag_name": "v1.6.0",
        "published_at": "2026-10-22T22:59:02Z",
        "html_url": "https://github.com/usnistgov/oscal-content/releases/tag/v1.6.0",
    }
    res = crosswalks.audit_compliance_rule_currency(http_get=lambda url: json.dumps(fixture))
    assert res["schema"] == "mmit.compliance.ga_gate_g6_currency.v1"
    assert res["score"] == 100 and res["grade"] == "A"
    assert res["findings_count"] == 0
    assert res["cmmc_l1_count"] == 17
    assert res["cmmc_crosswalk_entries"] >= 28
    assert set(res["overlays"].keys()) == {
        "fedramp_rev5_low",
        "fedramp_rev5_moderate",
        "fedramp_rev5_high",
        "dod_il4",
        "dod_il5",
    }
    for key, info in res["overlays"].items():
        assert info["profile_ok"] is True, f"profile failed for {key}"
        assert info["sprs_isolated"] is True, f"sprs_isolated false for {key}"
        assert info["control_count"] >= 100, f"low control count for {key}"
    assert res["nist_oscal_live"]["tag_name"] == "v1.6.0"


def test_v2800_crosswalks_bandit_zero_and_no_nosec():
    rel = "app/p4/crosswalks.py"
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
