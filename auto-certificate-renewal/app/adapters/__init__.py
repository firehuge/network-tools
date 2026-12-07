from .base import Adapter, AdapterError, Capability  # noqa: F401
from .cisco_iosxe import IosXE
from .f5 import BigIP
from .fortigate import FortiGate
from .ftd import FTD
from .iis import IIS
from .mikrotik import RouterOS
from .panos import PanOS
from .pfsense import PfSense
from .simulated import Simulated
from .sshfiles import Apache, Nginx, SshFiles, UniFi
from .vyos import VyOS
from .acrself import AcrSelf
from .inferred import INFERRED

# Insertion order is not the UI order. About and type pickers use kinds_for_ui()
# (alphabetical by label). Adding a device type here is enough for About as long
# as the page keeps using kinds_for_ui(); update any hand-written lists in the
# same change, also alphabetically.
REGISTRY = {c.cap.kind: c for c in (PanOS, FortiGate, BigIP, IosXE, FTD, PfSense, VyOS, RouterOS, SshFiles, Nginx, Apache, UniFi, IIS, Simulated, AcrSelf, *INFERRED)}


def kinds_for_ui(*exclude: str) -> dict:
    """REGISTRY in label order for About and type pickers."""
    skip = set(exclude)
    return dict(sorted(((k, c) for k, c in REGISTRY.items() if k not in skip),
                       key=lambda kv: kv[1].cap.label.casefold()))


def get(kind):
    try:
        return REGISTRY[kind]
    except KeyError:
        raise AdapterError(f"unknown device type {kind}") from None
