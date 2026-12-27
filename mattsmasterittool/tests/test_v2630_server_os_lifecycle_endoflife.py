"""Server & hypervisor OS lifecycle endoflife.date mapping and cycle parsing tests (v2630)."""
from __future__ import annotations

import json
import pytest

from app.p4 import lifecycle as lc


@pytest.mark.parametrize(
    "vendor,os_version,expected_product,expected_cycle",
    [
        ("Rocky", "Rocky Linux 9.4", "rocky-linux", "9"),
        ("AlmaLinux", "AlmaLinux 9.3", "almalinux", "9"),
        ("Red Hat", "RHEL 9.3", "rhel", "9"),
        ("Canonical", "Ubuntu 24.04.5 LTS", "ubuntu", "24.04"),
        ("Debian", "Debian 12.6", "debian", "12"),
        ("Fedora", "Fedora 41", "fedora", "41"),
        ("Oracle", "Oracle Linux 9.4", "oracle-linux", "9"),
        ("SUSE", "SLES 15.6", "sles", "15.6"),
        ("Microsoft", "Windows Server 2025", "windows-server", "2025"),
        ("Microsoft", "Windows Server 2022 Datacenter", "windows-server", "2022"),
        ("VMware", "ESXi 8.0 U2", "esxi", "8.0"),
        ("Proxmox", "Proxmox VE 8.2", "proxmox-ve", "8"),
        # Backwards compatibility for existing firewall mappings
        ("Palo Alto", "PAN-OS 11.1.4-h1", "panos", "11.1"),
        ("Fortinet", "FortiOS 7.4.2", "fortios", "7.4"),
        ("Cisco", "IOS-XE 17.9.4a", "cisco-ios-xe", "17.9"),
    ],
)
def test_v2630_guess_eol_product_and_parse_cycle(vendor, os_version, expected_product, expected_cycle):
    product = lc._guess_eol_product(vendor, os_version)
    assert product == expected_product
    assert lc._parse_os_cycle(os_version, product=product) == expected_cycle


def test_v2630_lookup_os_endoflife_offline_server_payloads():
    fixtures = {
        "https://endoflife.date/api/rocky-linux.json": [
            {"cycle": "9", "support": "2027-05-31", "eol": "2032-05-31"}
        ],
        "https://endoflife.date/api/ubuntu.json": [
            {"cycle": "24.04", "support": "2029-05-31", "eol": "2029-05-31"}
        ],
        "https://endoflife.date/api/windows-server.json": [
            {"cycle": "2025", "support": "2029-10-09", "eol": "2034-11-14"}
        ],
        "https://endoflife.date/api/esxi.json": [
            {"cycle": "8.0", "eol": "2027-10-11"}
        ],
    }

    def fake_get(url):
        assert url in fixtures, f"Unexpected URL: {url}"
        return json.dumps(fixtures[url])

    rocky = lc.lookup_os_endoflife("Rocky", "Rocky Linux 9.4", http_get=fake_get)
    assert {r["field"]: r["date"] for r in rocky}["eol"] == "2032-05-31"

    ubuntu = lc.lookup_os_endoflife("Canonical", "Ubuntu 24.04.5 LTS", http_get=fake_get)
    assert {r["field"]: r["date"] for r in ubuntu}["eol"] == "2029-05-31"

    win = lc.lookup_os_endoflife("Microsoft", "Windows Server 2025", http_get=fake_get)
    assert {r["field"]: r["date"] for r in win}["eol"] == "2034-11-14"

    esxi = lc.lookup_os_endoflife("VMware", "ESXi 8.0 U2", http_get=fake_get)
    assert {r["field"]: r["date"] for r in esxi}["eol"] == "2027-10-11"
