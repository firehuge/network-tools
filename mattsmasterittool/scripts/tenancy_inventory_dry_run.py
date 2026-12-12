#!/usr/bin/env python3
"""Read-only tenancy inventory for customer-ownership mapping (dry-run).

Usage:
  python scripts/tenancy_inventory_dry_run.py /path/to/itops.db.copy

Does not modify the database. Does not assign org_id. Prints counts and
suggested grouping keys (site, owner_group) for manual mapping approval.
"""
import sys, sqlite3, collections

def main(path):
    c = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    c.row_factory = sqlite3.Row
    print("=== Tenancy inventory (READ-ONLY) ===")
    print("db:", path)
    try:
        print("platform_admins:", [r["username"] for r in c.execute(
            "SELECT username FROM users WHERE COALESCE(platform_admin,0)=1")])
    except Exception as e:
        print("platform_admins: (column missing?)", e)
    print("marker:", c.execute(
        "SELECT v FROM settings WHERE k='tenancy_legacy_admin_promoted'").fetchone())
    print("orgs:", list(c.execute("SELECT id, name, parent_id FROM orgs ORDER BY id")))
    print("members:", list(c.execute(
        "SELECT username, org_id, role FROM org_members ORDER BY org_id, username")))
    for t in ("assets", "tickets", "changes", "grc_systems", "vault_creds", "mirs", "mir_dls",
              "scan_policies", "scan_jobs", "subnets", "cloud_accounts", "vs_creds"):
        try:
            n = c.execute(f"SELECT COUNT(*) n FROM {t}").fetchone()["n"]
            null = c.execute(f"SELECT COUNT(*) n FROM {t} WHERE org_id IS NULL").fetchone()["n"]
            print(f"{t}: total={n} null_org={null}")
        except Exception as e:
            print(f"{t}: SKIP ({e})")
    print("\n--- Suggested mapping keys for NULL-org assets (not assigned) ---")
    try:
        by_site = collections.Counter(
            r["site"] or "(blank)" for r in c.execute("SELECT site FROM assets WHERE org_id IS NULL"))
        by_og = collections.Counter(
            r["owner_group"] or "(blank)" for r in c.execute(
                "SELECT owner_group FROM assets WHERE org_id IS NULL"))
        print("by site:", dict(by_site.most_common(30)))
        print("by owner_group:", dict(by_og.most_common(30)))
    except Exception as e:
        print("asset grouping failed:", e)
    print("\n--- NULL-org subnets (shared/facility until explicitly owned) ---")
    try:
        for r in c.execute(
            "SELECT id, site, cidr, vrf FROM subnets WHERE org_id IS NULL ORDER BY id LIMIT 50"):
            print(dict(r))
    except Exception as e:
        print(e)
    print("\nNo writes performed. Approve an explicit site/owner_group→org map before any UPDATE.")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    main(sys.argv[1])
