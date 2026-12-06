# Using Auto-Certificate-Renewal

Everything below works from the web UI too: Certificates, Devices, Bindings, Schedules, Approvals. The CLI reads
secrets (device credentials, keys) as JSON on stdin, never from arguments.

## 1. Add a CA (start with Let's Encrypt staging)

```sh
acr add-issuer le-staging acme --settings '{"directory":"letsencrypt-staging","email":"pki-team@example.com","dns":"route53"}'
acr check-issuer le-staging
```
For AD CS, see [docs/ADCS.md](docs/ADCS.md). For other CAs, see [docs/CA-PROVIDERS.md](docs/CA-PROVIDERS.md).

## 2. Add a certificate and issue it

```sh
acr add-cert fw1-gui le-staging fw1.example.com --key ec256
acr issue fw1-gui
```

## 3. Add a device and check it (read-only)

```sh
acr add-device fw1 panos 10.1.0.3
echo '{"api_key": "..."}' | acr set-creds fw1
acr preflight fw1 && acr inventory fw1
```
Account permissions for each device type: [docs/REQUIREMENTS.md §4](docs/REQUIREMENTS.md#4-device-accounts-and-permissions).

## 4. Bind the certificate to the device, dry run first

```sh
acr add-target fw1-gui fw1 --binding '{"type":"ssl-tls-profile","name":"acr-gui","create":true}'
acr deploy <target-id>            # dry run: shows every step, changes nothing
acr deploy <target-id> --live     # only after safe mode is off (ACR_DRY_RUN_ONLY=false)
acr rollback <target-id> --yes    # put the previous certificate back
```

## 5. Let it run

The scheduler renews inside the CA's suggested window (ARI) and deploys during your maintenance windows
([docs/SCHEDULING.md](docs/SCHEDULING.md)). Useful commands:

| Command | What it does |
|---|---|
| `acr list` / `acr schedule` | Certificates, bindings and what renews when |
| `acr run-once` | One scheduler pass now |
| `acr audit-verify` | Check the hash-chained audit log |
| `acr backup` / `acr restore` | Encrypted backups ([docs/HA.md](docs/HA.md)) |
| `acr scan`, `acr ct-check`, `acr revocation-check` | Discovery, CT monitoring, revocation ([docs/DISCOVERY-CT-REVOCATION.md](docs/DISCOVERY-CT-REVOCATION.md)) |
| `acr export` / `acr export-all` | One certificate, or every stored key as one encrypted archive ([below](#6-export-keys)) |
| `acr update --check-only` | Is there a newer signed release? ([docs/UPDATING.md](docs/UPDATING.md)) |

## 6. Export keys

Single certificate: `acr export fw1-gui --format pkcs12 --out fw1.pfx` (password on stdin; admin only; audited).

Every stored key, one archive:

```sh
# Password (12+ characters) protects the archive and every PFX
acr export-all --out acr-keys.acrex          # password on stdin
acr export-decrypt --in acr-keys.acrex --out ./keys

# Or encrypt to an admin X25519 public key (same format as backups; no shared password)
acr backup-keygen --private-out admin-export.pem        # keep this key offline
# (prints acr-backup-x25519:...)
acr export-all --out acr-keys.acrex --recipient admin-export.pub
acr export-decrypt --in acr-keys.acrex --out ./keys --key admin-export.pem
```

The GUI **Export all keys** button on the Certificates page does the same. `key_export=deny` and FIPS-strict rules
apply as they do for a single certificate. Certificates whose key was generated on the device are skipped and listed
in `manifest.json`.

