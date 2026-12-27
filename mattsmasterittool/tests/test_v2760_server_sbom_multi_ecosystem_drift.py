"""v2760: Multi-ecosystem Server/IaC/Systems SBOM registry drift (Go proxy, crates.io, HashiCorp Checkpoint, Kubernetes)."""
import json
import subprocess
from pathlib import Path

import pytest

from app.p4 import sbom

ROOT = Path(__file__).resolve().parent.parent


def test_v2760_go_module_encoding_and_validation():
    assert sbom._encode_go_module_path("github.com/Azure/azure-sdk-for-go") == "github.com/!azure/azure-sdk-for-go"
    with pytest.raises(ValueError):
        sbom.fetch_registry_latest("golang", "golang.org/x/crypto", base_url="https://192.0.2.10")
    with pytest.raises(ValueError):
        sbom.fetch_registry_latest("hashicorp", "not-a-product")
    with pytest.raises(ValueError):
        sbom.fetch_registry_latest("unknown_eco", "foo")


def test_v2760_check_registry_drift_multi_ecosystem_persistence(tmp_path, monkeypatch):
    import app.db as _db
    monkeypatch.setattr(_db, "DB_PATH", str(tmp_path / "v2760.db"))
    sbom.ensure_drift_schema()

    fake_latest = {
        ("golang", "golang.org/x/crypto"): {"latest_version": "v0.62.0", "license": ""},
        ("cargo", "openssl"): {"latest_version": "0.10.83", "license": "Apache-2.0"},
        ("hashicorp", "terraform"): {"latest_version": "1.17.3", "license": "BSL-1.1"},
        ("kubernetes", "kubernetes"): {"latest_version": "v1.38.0", "license": "Apache-2.0"},
    }

    r_go = sbom.check_registry_drift("golang", "golang.org/x/crypto", "v0.60.0", fetcher=lambda e, p: fake_latest[(e, p)])
    r_cargo = sbom.check_registry_drift("cargo", "openssl", "0.10.83", fetcher=lambda e, p: fake_latest[(e, p)])
    r_hc = sbom.check_registry_drift("hashicorp", "terraform", "1.15.0", fetcher=lambda e, p: fake_latest[(e, p)])
    r_k8s = sbom.check_registry_drift("kubernetes", "kubernetes", "v1.38.0", fetcher=lambda e, p: fake_latest[(e, p)])

    assert r_go["status"] == "outdated" and r_go["latest_version"] == "v0.62.0"
    assert r_cargo["status"] == "up_to_date" and r_cargo["license"] == "Apache-2.0"
    assert r_hc["status"] == "outdated" and r_hc["provider"] == "registry/hashicorp"
    assert r_k8s["status"] == "up_to_date" and r_k8s["provider"] == "registry/kubernetes"


def test_v2760_sbom_bandit_zero_and_no_nosec():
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
