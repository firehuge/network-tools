"""v3000: Live zero-key RFC 8555 ACME v2 & RFC 9773 ARI server PKI readiness auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import cert_radar

ROOT = Path(__file__).resolve().parent.parent


def test_v3000_acme_ari_audit_flags_legacy_proto_missing_ari_and_lifetime():
    fixture = {
        "newNonce": "https://acme-v02.api.letsencrypt.org/acme/new-nonce",
        "newAccount": "https://acme-v02.api.letsencrypt.org/acme/new-acct",
        "newOrder": "https://acme-v02.api.letsencrypt.org/acme/new-order",
        "renewalInfo": "https://acme-v02.api.letsencrypt.org/draft-ietf-acme-ari-03/renewalInfo",
        "meta": {"profiles": {"classic": "https://example.invalid/classic", "shortlived": "https://example.invalid/shortlived"}},
    }
    res = cert_radar.audit_server_acme_ari_pki_readiness(
        [
            {"host": "pki-modern01.example.test", "acme_protocol": "v2", "uses_ari": True, "cert_lifetime_days": 6},
            {"host": "pki-noari02.example.test", "acme_protocol": "v2", "uses_ari": False, "cert_lifetime_days": 90},
            {"host": "pki-v1old03.example.test", "acme_protocol": "v1", "uses_ari": True, "cert_lifetime_days": 45},
        ],
        max_cert_days=47,
        require_ari=True,
        http_get=lambda url: json.dumps(fixture),
    )
    assert res["schema"] == "mmit.server.acme_ari_pki_readiness.v1"
    assert res["supports_ari_rfc9773"] is True
    assert res["hosts_audited"] == 3
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "missing_rfc9773_ari_renewal_automation",
        "cert_lifetime_exceeds_shortlived_readiness_target",
        "deprecated_acme_protocol_version",
    }
    assert res["score"] == 47


def test_v3000_cert_radar_bandit_zero_and_no_nosec():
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
