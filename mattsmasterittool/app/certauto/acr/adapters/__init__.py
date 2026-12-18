"""Vendored ACR device adapters (MMIT copy). Only this registry differs from upstream app/adapters/__init__.py:
ACR's own-web-certificate adapter (acrself) and the untested 'inferred' theory adapters are not vendored."""
from .base import Adapter, AdapterError, Capability  # noqa: F401
from .cisco_iosxe import IosXE
from .f5 import BigIP
from .fortigate import FortiGate
from .ftd import FTD
from .iis import IIS
from .kubernetes import KubernetesSecret
from .mikrotik import RouterOS
from .panos import PanOS
from .pfsense import PfSense
from .simulated import Simulated
from .sshfiles import Apache, Nginx, SshFiles, UniFi
from .vyos import VyOS

REGISTRY = {
    c.cap.kind: c
    for c in (
        PanOS,
        FortiGate,
        BigIP,
        IosXE,
        FTD,
        PfSense,
        VyOS,
        RouterOS,
        KubernetesSecret,
        SshFiles,
        Nginx,
        Apache,
        UniFi,
        IIS,
        Simulated,
    )
}


def kinds_for_ui(*exclude: str) -> dict:
    """REGISTRY in label order (alphabetical) for About and pickers."""
    skip = set(exclude)
    return dict(sorted(((k, c) for k, c in REGISTRY.items() if k not in skip), key=lambda kv: kv[1].cap.label.casefold()))


def get(kind):
    try:
        return REGISTRY[kind]
    except KeyError:
        raise AdapterError(f"unknown device type {kind}") from None
