"""v2910: Live zero-key Mozilla Server-Side TLS Guidelines v6.0 compliance auditor."""
import json
import subprocess
from pathlib import Path

from app.p4 import cert_radar

ROOT = Path(__file__).resolve().parent.parent


def test_v2910_mozilla_tls_guidelines_flags_legacy_proto_bad_cipher_and_weak_hsts():
    fixture = {
        "version": "6.0",
        "configurations": {
            "intermediate": {
                "tls_versions": ["TLSv1.2", "TLSv1.3"],
                "ciphers": {
                    "iana": ["TLS_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"],
                    "openssl": ["ECDHE-ECDSA-AES128-GCM-SHA256"],
                },
                "hsts_min_age": 63072000,
                "ocsp_staple": False,
            }
        },
    }
    res = cert_radar.audit_server_tls_against_mozilla_guidelines(
        [
            {
                "host": "ok-nginx01.example.test",
                "tls_versions": ["TLSv1.2", "TLSv1.3"],
                "ciphers": ["TLS_AES_128_GCM_SHA256"],
                "hsts_max_age": 63072000,
            },
            {
                "host": "legacy-app02.example.test",
                "tls_versions": ["TLSv1.0", "TLSv1.2"],
                "ciphers": ["TLS_RSA_WITH_3DES_EDE_CBC_SHA"],
                "hsts_max_age": 3600,
            },
        ],
        profile="intermediate",
        http_get=lambda url: json.dumps(fixture),
    )
    assert res["schema"] == "mmit.server.mozilla_tls_guidelines.v1"
    assert res["guidelines_version"] == "6.0"
    assert res["endpoints_audited"] == 2
    types = {f["type"] for f in res["findings"]}
    assert types == {"disallowed_tls_protocol", "non_compliant_tls_cipher", "weak_hsts_max_age"}
    assert res["score"] <= 50


def test_v2910_cert_radar_bandit_zero_and_no_nosec():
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
