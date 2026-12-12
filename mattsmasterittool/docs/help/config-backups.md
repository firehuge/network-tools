# Config backups

> Skeleton page. Seeded from FEATURES keywords: Config storage, S3 / Azure / Oracle stubs, Edit connection.

## What this covers

- On a device's Config-backup page (`/netcfg/{asset}`), writers see the connection's method, host:port, credential reference (vault name/kind + SSH username, or "device credential") and an Auth status (*Configured* / *Not configured* with the fix). **Edit connection** switches API ↔ SSH (or manual), picks a saved credential from the device's own organization (blank = keep current; "clear" is an explicit checkbox), and edits port/interval/paused — versions, baseline and schedule are preserved; then **Pull now** retries. The required login/key is checked before saving and before each pull (statu…

## Operator notes (fill in later)

- Prerequisites
- Happy path
- Common failures
- Tenant vs platform-admin differences

## Related

- [Help index](README.md)
- [FEATURES](../FEATURES.md)
- [STATE_OF_BUILD](../STATE_OF_BUILD.md)
