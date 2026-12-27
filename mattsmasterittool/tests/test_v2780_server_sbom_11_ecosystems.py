"""v2780: Complete 11-ecosystem Server/App/IaC/Container SBOM drift (RubyGems, NuGet, Packagist, Maven Central, Docker Hub)."""
import json
import subprocess
from pathlib import Path

import pytest

from app.p4 import sbom

ROOT = Path(__file__).resolve().parent.parent


def test_v2780_all_11_ecosystems_registered_and_guarded():
    expected = {
        "pypi", "npm", "golang", "cargo", "hashicorp", "kubernetes",
        "gem", "nuget", "composer", "maven", "docker",
    }
    assert expected <= set(sbom._DRIFT_ECOSYSTEMS)
    with pytest.raises(ValueError):
        sbom.fetch_registry_latest("composer", "missing-slash")
    with pytest.raises(ValueError):
        sbom.fetch_registry_latest("maven", "missing-colon")
    with pytest.raises(ValueError):
        sbom.fetch_registry_latest("docker", "nginx", base_url="https://192.0.2.55")


def test_v2780_check_registry_drift_new_5_ecosystems(tmp_path, monkeypatch):
    import app.db as _db
    monkeypatch.setattr(_db, "DB_PATH", str(tmp_path / "v2780.db"))
    sbom.ensure_drift_schema()

    fake = {
        ("gem", "rails"): {"latest_version": "8.1.4.1", "license": "MIT"},
        ("nuget", "Newtonsoft.Json"): {"latest_version": "13.0.4", "license": ""},
        ("composer", "symfony/http-foundation"): {"latest_version": "v8.2.2", "license": "MIT"},
        ("maven", "org.apache.logging.log4j:log4j-core"): {"latest_version": "2.24.3", "license": ""},
        ("docker", "nginx"): {"latest_version": "1.30.9", "license": ""},
    }
    r_gem = sbom.check_registry_drift("gem", "rails", "8.0.0", fetcher=lambda e, p: fake[(e, p)])
    r_nuget = sbom.check_registry_drift("nuget", "Newtonsoft.Json", "13.0.4", fetcher=lambda e, p: fake[(e, p)])
    r_comp = sbom.check_registry_drift("composer", "symfony/http-foundation", "v7.0.0", fetcher=lambda e, p: fake[(e, p)])
    r_mvn = sbom.check_registry_drift("maven", "org.apache.logging.log4j:log4j-core", "2.14.1", fetcher=lambda e, p: fake[(e, p)])
    r_dkr = sbom.check_registry_drift("docker", "nginx", "1.30.9", fetcher=lambda e, p: fake[(e, p)])

    assert r_gem["status"] == "outdated" and r_gem["license"] == "MIT"
    assert r_nuget["status"] == "up_to_date" and r_nuget["provider"] == "registry/nuget"
    assert r_comp["status"] == "outdated" and r_comp["provider"] == "registry/composer"
    assert r_mvn["status"] == "outdated" and r_mvn["provider"] == "registry/maven"
    assert r_dkr["status"] == "up_to_date" and r_dkr["provider"] == "registry/docker"


def test_v2780_sbom_bandit_zero_and_no_nosec():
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
