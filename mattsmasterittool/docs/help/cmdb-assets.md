# CMDB and assets

The CMDB is the list of devices (firewalls, servers, switches, …) you manage for each customer.

## Add devices

- Manual: **Assets → New**.
- Agent: **Add Agent** wizard → one-time enroll token → run `mmit_agent.py --enroll` on the host. The asset appears in the CMDB automatically.
- Always set the **customer (org)** when you create a device as a tenant user.

Empty lists show a short card with “what to do next” links.

## Lifecycle / EOL (end of life)

Vendors publish dates when hardware or software stops being sold, updated, or supported. MMIT helps you track those dates **without inventing them**.

### Per-device lookup (`/assets/{id}/lifecycle`)

1. Open the asset → **Look up lifecycle**.
2. MMIT matches **hardware** (vendor + model) and **OS/firmware** separately from curated tables and public sources (for example endoflife.date for OS products).
3. Review the **preview** (End of Sale, End of Support, EOL, …). Each row keeps the vendor’s original term and source URL.
4. **Accept** only the fields you want. Nothing auto-writes the CMDB.
5. Optional: update the asset `eol_date` from the selected overall EOL.

Cisco EoX API is **off by default** and needs *your* credentials if you enable it — MMIT never creates vendor accounts.

### Bulk lookup

On the assets list: select devices → **Look up lifecycle for selected** → preview → **accept selected** only.

### EOL dashboard (`/assets/lifecycle/eol`)

Tenant-scoped tiles: supported, nearing end of sale/support, past end of life, unknown. CSV export available. Empty state links back into lookup.

## Common failures

| Symptom | Fix |
|---------|-----|
| Preview empty | Vendor/model not in curated table yet, or OS string not recognized — check spelling; do not invent dates |
| Tenant cannot see another customer’s device | Expected isolation |
| PA-440 / lab preview | Preview-only until you explicitly accept |

## Related

- [Getting started](getting-started.md)
- [Compliance and STIG](compliance.md)
- [FEATURES](../FEATURES.md)
