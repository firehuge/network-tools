# MMIT backup, restore, and diagnostics

These tools protect **the MMIT appliance itself** (database, keys, config) — not customer device config backups (those live under Config backups).

Global administrator only for host backup, restore, and diagnostics.

## Full backup (Settings → Backup)

1. Open **Settings → Backup** (`/settings/backup`).
2. Review schedule / retention if you use automated snapshots.
3. **Download full backup** — encrypted archive for off-box storage.
4. Store it somewhere safe (USB, secure file share). MMIT does not email backups.

## Restore from file

1. Same page → restore from file.
2. MMIT shows a **preview summary** of what would change.
3. Confirm only if the preview is the backup you intend.
4. Before apply, MMIT takes an automatic **pre-restore backup** so you can roll back.

Automated tests always restore into a temp directory — they never overwrite the live TEST database.

## Diagnostics and support file (`/diagnostics`)

When something looks wrong:

1. Open **Diagnostics** (global admin).
2. Read the health checks — each failure includes a plain-English fix hint.
3. **Download support zip** — redacted bundle with `summary.html` for Matt / support. Secrets are stripped; still treat the zip as sensitive.

Use this *before* changing credentials or opening firewall holes.

## About and Legal

- `/about` — version, git commit, build date, schema, install id, uptime, attributions.
- `/legal` — Apache-2.0 warranty disclaimer. Installers require `ACCEPT` or `MMIT_ACCEPT_LICENSE=yes`.

## Common failures

| Symptom | Fix |
|---------|-----|
| 403 on Backup / Diagnostics | Not a global admin |
| Restore preview scary | Stop; keep the current pre-restore backup; re-check the file |
| Support zip large | Expected if logs/DB snippets included; still redacted |

## Related

- [Getting started](getting-started.md)
- [Config backups](config-backups.md) (device configs — different feature)
- [FEATURES](../FEATURES.md)
