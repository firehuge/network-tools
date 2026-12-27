"""Regression tests for Firewall v2860 CertAuto & Network GA Gate G2 Bandit Medium cleanup (12 -> 0)."""
from __future__ import annotations

import importlib
import pathlib
import pytest

from app.certauto.acr.adapters._ssh_chan import exec_validated_ssh

TARGETS = [
    "app/certauto/acr/adapters/_ssh_chan.py",
    "app/certauto/acr/adapters/cisco_iosxe.py",
    "app/certauto/acr/adapters/f5.py",
    "app/certauto/acr/adapters/sshcli.py",
    "app/certauto/acr/certs.py",
    "app/certauto/push.py",
    "app/p4/iosxe.py",
    "app/p4/netcfg.py",
    "app/p4/topo.py",
    "app/p4/vendor_diag.py",
]


def test_v2860_zero_nosec_and_clean_imports():
    root = pathlib.Path(__file__).resolve().parents[1]
    for rel in TARGETS:
        path = root / rel
        if not path.exists():
            # Held-back module is not shipped in the public tree.
            continue
        src = path.read_text(encoding="utf-8")
        assert "nosec" not in src.lower(), f"Forbidden nosec comment in {rel}"
        mod_name = rel[:-3].replace("/", ".")
        mod = importlib.import_module(mod_name)
        assert mod is not None


def test_exec_validated_ssh_rejects_bad_input():
    with pytest.raises(ValueError):
        exec_validated_ssh(object(), "show version\x00rm -rf /")
    with pytest.raises(ValueError):
        exec_validated_ssh(object(), "")
