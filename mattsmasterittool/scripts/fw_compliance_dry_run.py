#!/usr/bin/env python3
"""Dry-run Palo Alto / FortiGate compliance against a fixture config (no device access).

Usage:
  .venv/bin/python scripts/fw_compliance_dry_run.py paloalto tests/fixtures/compliance/pan_compliant.xml
  .venv/bin/python scripts/fw_compliance_dry_run.py fortinet tests/fixtures/compliance/fgt_noncompliant.conf
  .venv/bin/python scripts/fw_compliance_dry_run.py paloalto --plans-only
"""
import os, sys
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)

def main():
    if len(sys.argv) < 2:
        print(__doc__); return 2
    vendor = sys.argv[1]
    if vendor not in ("paloalto", "fortinet"):
        print("vendor must be paloalto|fortinet"); return 2
    from app.compliance import inventory, dry_run_plan, evaluate_fixture
    from app.compliance.catalog import dry_run_plan as plans
    if len(sys.argv) >= 3 and sys.argv[2] == "--plans-only":
        import json
        print(json.dumps(plans(vendor), indent=2)); return 0
    if len(sys.argv) < 3:
        print(__doc__); return 2
    path = sys.argv[2]
    print(f"=== evaluate {vendor} {path} ===")
    for r in evaluate_fixture(vendor, path):
        print(f"{r.result:8} {r.id:8} {r.title} | {r.expected[:60]}")
        for ln in r.lines[:3]:
            print(f"         · {ln[:100]}")
    print("\n=== inventory counts ===")
    inv = [x for x in inventory() if x["vendor"] == vendor]
    print(f"config={sum(1 for x in inv if x['mode']=='config')} evidence/human={sum(1 for x in inv if x['mode']!='config')}")
    return 0

if __name__ == "__main__":
    # re-export dry_run_plan on package
    from app.compliance import catalog
    sys.modules["app.compliance"].dry_run_plan = catalog.dry_run_plan
    raise SystemExit(main())
