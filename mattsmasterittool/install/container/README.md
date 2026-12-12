
## Legal notice (freeware / AS IS) — DRAFT

MMIT is freeware, provided AS IS with no warranty. Use at your own risk. The notice in
`install/LEGAL_NOTICE.txt` covers Matt (the developer), contributors, and third-party
tools/services used to build, host, or distribute MMIT (including GitHub and AI assistants
such as Grok). **Draft — pending attorney review.**

Before the container starts you must accept:

```bash
export MMIT_ACCEPT_LICENSE=yes
docker compose up -d
```

Without `MMIT_ACCEPT_LICENSE=yes` (and without a prior `/data/license_accepted.txt` for the
same notice version), the entrypoint exits cleanly and does not start the app. Acceptance
time and notice version are recorded in `/data/license_accepted.txt`.




**Finance tenant unlock (PR #12).** `/finance` is tenant-usable: contracts and budgets carry org_id; aggregates use scoped cloud costs and assets; unassigned circuits (no asset) are omitted from tenant Network totals. `/sam` redirects to `/licenses`.

**Customer setup (PR #13):** `/setup/customer` and `/setup/assign` are global-admin only. Legacy NULL-org rows stay unassigned until an admin dry-runs and confirms; nothing is auto-mapped on install.

**POA&M tracker:** `/poam` is tenant-scoped. Bundled DoW template at `app/p4/data/poam_template.xlsx`. No sample POA&M rows are created on install.

**STIG review carry-forward (PR #15):** Additive schema (`fw_controls.check_digest`, `stig_reviews`) created on first use — no manual migrate. Reviews carry forward across STIG revisions when Rule Version and check-content digest match (STIG Manager-style Python reimplementation). CKL/CKLB import also writes modern checklist/reviews; tenants must pre-create assets (no auto-create of foreign hosts).
**FortiGate retrieve (PR #16):** API 403 surfaces access-profile / Trusted Hosts guidance only (MMIT never changes the firewall). Analyzer resolves VIP/SSL-VPN/geography address objects; version falls back when config header is blank.
**POA&M reopen + closed-drift retention (PR #17):** Completed POA&M items can be reopened with history. Config retention protects closed-drift-referenced versions by default (`cfg_targets.protect_closed_drift`, default 1); additive column on migrate.
**Vendor lifecycle (PR #18):** Additive tables `asset_lifecycle` / `lifecycle_previews` / `lifecycle_flags` / `lifecycle_settings`. Curated hardware JSON at `app/p4/data/lifecycle_hw.json`. Cisco EoX off by default; never mint credentials. Lookups preview before accept.

**Guided UX polish (PR #19):** Template-only empty-state recovery cards on main list pages; no schema change.


Lifecycle: curated multi-vendor EOL tables ship under `app/p4/data/lifecycle_hw.json`; use asset **Look up lifecycle** or bulk select on CMDB. Preview/accept only — never auto-overwrite. Cisco EoX stays off until you add your own API credentials.

**Nightly vulnerability scan opt-in (PR #53):** The builtin daily vuln policy is seeded disabled (`next_run` empty). Existing installs run a one-time settings-flagged migration that disables that policy only when it is still `builtin=1`, `who=system`, and schedule daily. Weekly discovery (Sunday 02:00) and weekly compliance+certs (Saturday 03:00) are unchanged. Enable the nightly scan from **Scans** if you want it. Applies to both `install/server` and `install/container` paths.

## Quick single-container install (Docker or Podman, any port)

```bash
bash install/container/install-container.sh --accept-license --port 18080      # http://127.0.0.1:18080/
bash install/container/install-container.sh --uninstall --purge-data           # remove container, image and volume
```

Runs as the non-root user `mmit` (uid 999) inside the container; data lives in the `<name>-data` volume at `/data`; `MMIT_PORT` sets the in-container port; the image has a HEALTHCHECK (Podman keeps it because the script builds with `--format docker`).
