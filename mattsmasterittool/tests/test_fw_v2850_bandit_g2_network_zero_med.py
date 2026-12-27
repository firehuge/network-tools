"""Regression tests for Firewall v2850 GA Gate G2 Bandit Medium cleanup (18 -> 0 across 10 files)."""
from __future__ import annotations

import importlib
import pathlib

TARGETS = [
    "app/compliance/b64_asa.py",
    "app/p4/cfgchanges.py",
    "app/p4/flows.py",
    "app/p4/fwrules.py",
    "app/p4/ipsec.py",
    "app/p4/nat_route_audit.py",
    "app/p4/netpatch.py",
    "app/p4/routing_audit.py",
    "app/p4/segmentation_matrix.py",
    "app/p4/vpn_audit.py",
]


def test_v2850_zero_nosec_and_clean_imports():
    root = pathlib.Path(__file__).resolve().parents[1]
    for rel in TARGETS:
        src = (root / rel).read_text(encoding="utf-8")
        assert "nosec" not in src.lower(), f"Forbidden nosec comment in {rel}"
        mod_name = rel[:-3].replace("/", ".")
        mod = importlib.import_module(mod_name)
        assert mod is not None
