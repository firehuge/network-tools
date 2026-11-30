# Design

ACR is one Python service (FastAPI + SQLite) with a CLI, a web UI and a JSON API.

```
issuers (acme, adcs, localca)  ──>  Service  ──>  device adapters (panos, f5, iosxe, ftd, pfsense, vyos,
        DNS-01 (Route 53)           │  policy/scheduling        mikrotik, iis, nginx, apache, ssh-files, ...)
                                    │  vault (AES-256-GCM)
                                    │  audit (hash chain)
                                    └─ SQLite: issuers, certificates, cert_versions, devices, targets (bindings),
                                       runs, audit, windows, policies, cert_groups, group_members, device_inventory
```

- **Certificate**: a set of names, a key type and an issuer. **Version**: one issued certificate, with its key
  encrypted in the vault. **Binding (target)**: a certificate on one device, service and object.
- **Renewal**: the scheduler (hourly) calls `run_once`. For each certificate it resolves the effective policy
  (binding > cert > group > device > global, see SCHEDULING.md), issues when due, then deploys to each
  binding while its maintenance windows are open.
- **Deploy**: preflight → install (skipped if already present) → read-back → bind → commit → TLS verify →
  management check. On any failure ACR rebinds the previous certificate and the run is marked failed.
- **Safety**: safe mode (`ACR_DRY_RUN_ONLY=true`) is the default. Only `acr-` objects are ever deleted. SSH host
  keys and the WinRM listener can be pinned.
- **Crypto**: see FIPS-NIST.md and KEY-STORAGE.md.
- **Docs**: ADAPTERS.md (generated), SCHEDULING.md, ADCS.md, SETUP-LETSENCRYPT.md, TESTING-STATUS.md.
