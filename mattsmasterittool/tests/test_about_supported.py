"""About > Supported devices: built from connector tables, alphabetical, covers the lab vendors."""
import os, sys, tempfile
D = tempfile.mkdtemp(); os.environ.setdefault("ITOPS_DB", os.path.join(D, "t.db")); os.environ.setdefault("DATA_DIR", D)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import meta

s = meta.supported_devices()
labels = [r["label"] for r in s["devices"]]
assert labels == sorted(labels, key=str.lower), labels
assert s["agents"] == sorted(s["agents"], key=str.lower)
for want in ("Catalyst 8000v", "Catalyst Center", "F5", "FortiGate", "FTD", "Juniper Mist", "Meraki", "MikroTik", "Palo Alto", "pfSense", "SD-WAN", "VyOS"):
    assert any(want in l for l in labels), want
pan = next(r for r in s["devices"] if r["label"].startswith("Palo Alto"))
assert pan["harden"] == "Yes" and "API" in pan["backup"] and "API" in pan["rules"]
assert any("Fedora" in a for a in s["agents"]), s["agents"]
ar = s["agent_rows"]; al = [r["label"] for r in ar]
assert al == sorted(al, key=str.lower) and {"AlmaLinux / RHEL / Rocky Linux", "Debian / Ubuntu", "Fedora", "Windows Server / Desktop"} <= set(al), al
win = next(r for r in ar if r["label"].startswith("Windows")); assert "PowerShell" in win["agent"] and "Windows Update" in win["patching"] and "PowerShell" in win["fim"]
mac = next(r for r in ar if r["label"] == "macOS"); assert not mac["patching"] and not mac["fim"]   # the macOS agent has no patch or FIM support: never claimed
assert all(r["agent"] and r["metrics"] for r in ar)
# vendored ACR adapters: only claim what is in the vendored registry (Cisco ACI / APIC is not vendored)
assert not any("aci" in a.lower().split() or "apic" in a.lower() for a in s["cert_adapters"]), s["cert_adapters"]
assert s["cert_adapters"] == sorted(s["cert_adapters"], key=str.lower)
print("ALL ABOUT SUPPORTED PASS")
