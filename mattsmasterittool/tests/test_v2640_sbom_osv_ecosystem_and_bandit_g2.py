"""SBOM OSV.dev ecosystem mapping & Bandit G2 static-SQL regression tests (v2640)."""
from __future__ import annotations

import pytest
from app.p4 import sbom


@pytest.mark.parametrize(
    "pm,os_hint,expected",
    [
        ("apt", "Ubuntu 26.04 LTS", "Ubuntu:26.04:LTS"),
        ("dpkg", "Ubuntu 24.04.5 LTS", "Ubuntu:24.04:LTS"),
        ("apt", "Debian 12 (bookworm)", "Debian:12"),
        ("deb", "Debian 11 bullseye", "Debian:11"),
        ("dnf", "Rocky Linux 9.4", "Rocky Linux"),
        ("dnf", "AlmaLinux 9.3", "AlmaLinux"),
        ("yum", "RHEL 9.3", "Red Hat"),
        ("apk", "Alpine 3.20", "Alpine"),
        ("pip", "", "PyPI"),
        ("npm", "", "npm"),
        ("go", "", "Go"),
        ("cargo", "", "crates.io"),
        ("maven", "", "Maven"),
        ("nuget", "", "NuGet"),
        ("gem", "", "RubyGems"),
        ("composer", "", "Packagist"),
    ],
)
def test_v2640_osv_ecosystem_mapping(pm, os_hint, expected):
    assert sbom.map_pkg_manager_to_osv_ecosystem(pm, os_hint) == expected
