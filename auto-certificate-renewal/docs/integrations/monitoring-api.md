# Monitoring API (read-only, optional)

For tools that should *pull* certificate data from ACR (SolarWinds, ScienceLogic, Prometheus, ServiceNow). **Off by default.**
Turn it on in **Settings > Integrations > Monitoring API** (or `acr monitor api on`). It cannot change anything, and it never returns private keys, credentials, tokens or other secrets.

## Tokens

* Admin-created, **scoped** (`read:certs`, `read:metrics`), shown **once**, stored only as a hash, revocable, **always expiring** (default 90 days, max 730), with last-used time and source IP.
* Optional per-token source IP/CIDR list. Rate limited (default 60 requests/minute per token; repeated bad tokens from one address are throttled).
* Every authenticated use is audited (`monitor.access`), every denial too (throttled so a flood of bad requests cannot flood the log).
  Polling `/metrics` every 15 s would add 5,760 audit rows a day, so by default `/metrics` scrapes are audited once per hour per token and address (`monitor_audit_scrapes=hourly`, approved default 2026-12-06). Set `monitor_audit_scrapes=every` to audit every scrape. Other monitoring API calls are always audited.
* `ACR_METRICS_TOKEN` and the legacy API token keep working on `/metrics` as before, but are refused by `/api/v1/monitor/*`.

```bash
acr monitor api on
acr monitor token create solarwinds --scope read:certs --scope read:metrics --days 90 --allow-ip 10.0.0.0/24     # token printed once
acr monitor token list            # prefix only, never the secret
acr monitor token revoke solarwinds
acr monitor allowlist 10.0.0.0/24 # optional: scrape /metrics from these networks without a token
```

## Endpoints (`Authorization: Bearer <token>`)

| Endpoint | Scope | Returns |
|---|---|---|
| `GET /api/v1/monitor/summary` | certs or metrics | counts by status, expiry bucket, revocation result, FIPS; soonest expiry |
| `GET /api/v1/monitor/certs` | certs | paginated list (`page`, `per_page` up to 500) with filters `within`, `status`, `q`, `customer`, `device_type`, `manufacturer`, `issuer`, `fips`, `key_type`, `device`, `revocation` |
| `GET /api/v1/monitor/health` | metrics | scheduler alive/last run, failed renewals and deploys, revocation check state; `?strict=1` answers 503 when not healthy |
| `GET /api/v1/monitor/cmdb` | certs | flat records with stable IDs (`acr-cert-<id>`), ServiceNow `cmdb_ci_certificate`-style names; `?format=csv` for a CSV import (formula-injection safe) |
| `GET /metrics` or `/api/v1/monitor/metrics` | metrics | Prometheus text; OpenMetrics with `Accept: application/openmetrics-text` or `?format=openmetrics` |

Each certificate record has: name, common name, SANs, issuer, key type/size, serial, SHA-256 fingerprint, not before/after, `days_remaining`, `status`
(`expired`, `critical` <= 7 d, `warning` <= 30 d, `ok`, `pending`), customer, device(s), device type, manufacturer, FIPS, last issue/deploy/verify result, and the revocation result.

```bash
T=acrm_xxxxxxxx_yyyyyyyy
curl -s -H "Authorization: Bearer $T" https://acr.example.org:8443/api/v1/monitor/summary
curl -s -H "Authorization: Bearer $T" "https://acr.example.org:8443/api/v1/monitor/certs?within=30&per_page=100"
curl -s -H "Authorization: Bearer $T" "https://acr.example.org:8443/api/v1/monitor/certs?revocation=revoked"
curl -s -H "Authorization: Bearer $T" "https://acr.example.org:8443/api/v1/monitor/cmdb?format=csv" -o acr-cmdb.csv
curl -s -H "Authorization: Bearer $T" https://acr.example.org:8443/metrics
```

## Prometheus metrics

`acr_cert_days_remaining{cert,cn,issuer,customer,device_type,manufacturer,status,fips}`, `acr_certs_by_status{status}`,
`acr_cert_revoked{cert,cn,issuer,customer,method,status}`, `acr_cert_revocation_status{status}`, `acr_revocation_last_check_timestamp_seconds`,
`acr_renewal_failures_total`, `acr_deploy_failures_total`, `acr_cert_last_deploy_ok{...}`, `acr_scheduler_alive`, plus the pre-existing `acr_certificate_expiry_timestamp_seconds` family.

## Suggested alert thresholds

| Condition | Severity |
|---|---|
| `days_remaining <= 30` | warning (ACR renews at two thirds of the lifetime; a cert still this close usually means a renewal or deploy is failing) |
| `days_remaining <= 14` | major |
| `days_remaining <= 7` | critical |
| `acr_cert_revoked == 1` | critical |
| `acr_scheduler_alive == 0` for 10 minutes | critical |
| `increase(acr_renewal_failures_total[1h]) > 0` | warning |
