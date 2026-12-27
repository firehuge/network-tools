"""v2840: Live zero-key Cert Spotter CT-log shadow cert & unauthorized CA posture auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import cert_radar

ROOT = Path(__file__).resolve().parent.parent


def test_v2840_ct_log_audit_flags_unauthorized_ca_shadow_and_wildcard():
    fixture = [
        {
            "id": "ct-101",
            "dns_names": ["api.example.test", "*.staging.example.test", "shadow-admin.example.test"],
            "not_before": "2026-12-01T00:00:00Z",
            "not_after": "2027-03-01T00:00:00Z",
            "revoked": False,
            "issuer": {"friendly_name": "Rogue Test CA"},
        },
        {
            "id": "ct-102",
            "dns_names": ["api.example.test"],
            "not_before": "2026-12-01T00:00:00Z",
            "not_after": "2027-03-01T00:00:00Z",
            "revoked": False,
            "issuer": {"friendly_name": "Let's Encrypt R10"},
        },
    ]
    res = cert_radar.audit_server_ct_log_shadow_certs(
        "example.test",
        authorized_issuers=["Let's Encrypt"],
        known_hosts=["api.example.test"],
        http_get=lambda url: json.dumps(fixture),
    )
    assert res["schema"] == "mmit.server.ct_log_posture.v1"
    assert res["issuances_inspected"] == 2
    assert res["wildcard_count"] == 1
    assert res["shadow_host_count"] == 2
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "unauthorized_ca_issuance",
        "wildcard_certificate_sprawl",
        "shadow_uninventoried_tls_hosts",
    }
    assert res["score"] < 60


def test_v2840_cert_radar_bandit_zero_and_no_nosec():
    rel = "app/p4/cert_radar.py"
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
