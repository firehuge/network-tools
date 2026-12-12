"""About > Supported devices: built from connector tables, alphabetical, covers the lab vendors."""
import os, sys, tempfile
D = tempfile.mkdtemp(); os.environ.setdefault("ITOPS_DB", os.path.join(D, "t.db")); os.environ.setdefault("DATA_DIR", D)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import meta

s = meta.supported_devices()
labels = [r["label"] for r in s["devices"]]
assert labels == sorted(labels, key=str.lower), labels
assert s["agents"] == sorted(s["agents"], key=str.lower)
for want in ("Palo Alto", "FortiGate", "F5", "FTD", "VyOS", "MikroTik", "pfSense"):
    assert any(want in l for l in labels), want
pan = next(r for r in s["devices"] if r["label"].startswith("Palo Alto"))
assert pan["harden"] == "Yes" and "API" in pan["backup"] and "API" in pan["rules"]
assert any("Fedora" in a for a in s["agents"]), s["agents"]
print("ALL ABOUT SUPPORTED PASS")
