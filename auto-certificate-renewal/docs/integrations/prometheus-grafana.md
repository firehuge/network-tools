# Prometheus and Grafana

> **Simulated** with respect to a real Prometheus/Grafana (none was installed for this work). The `/metrics` output is live-tested with curl and checked by tests
> in both the Prometheus text format (0.0.4) and OpenMetrics 1.0; the alert file in [`deploy/prometheus/acr-integrations-alerts.yml`](../../deploy/prometheus/acr-integrations-alerts.yml) was only checked for YAML syntax.

## Scrape

`/metrics` needs a `read:metrics` token, or a source address in the allowlist (Settings > Integrations > Monitoring API > */metrics allowed from*, or `acr monitor allowlist 10.0.0.0/24`).
The existing `ACR_METRICS_TOKEN` and the API token keep working on `/metrics` exactly as before; the monitoring API only adds scoped, revocable, expiring tokens and the allowlist.

```yaml
# prometheus.yml
scrape_configs:
  - job_name: acr
    scheme: https
    scrape_interval: 5m            # certificates change slowly; revocation results change only when a check runs
    metrics_path: /metrics
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/acr.token     # chmod 600; the token with scope read:metrics
    tls_config:
      ca_file: /etc/prometheus/acr-ca.pem
    static_configs:
      - targets: ["acr.example.org:8443"]
```

OpenMetrics is returned when Prometheus asks for it (`Accept: application/openmetrics-text`). A scrape every 5 minutes with `monitor_audit_scrapes=hourly` keeps the audit log quiet.

## Metrics

| Metric | Meaning |
|---|---|
| `acr_cert_days_remaining{cert,cn,issuer,customer,device_type,manufacturer,status,fips}` | days to expiry (negative = expired) |
| `acr_certs_by_status{status}` | counts: ok, warning, critical, expired, pending |
| `acr_cert_revoked{cert,cn,issuer,customer,method,status}` | 1 when revoked (only certificates that have been checked) |
| `acr_cert_revocation_status{status}` | counts: good, revoked, unknown, error, not checked |
| `acr_revocation_last_check_timestamp_seconds` | last central revocation check |
| `acr_renewal_failures_total`, `acr_deploy_failures_total` | failed runs (counters) |
| `acr_cert_last_deploy_ok{...}` | last deploy succeeded and the service presents the new cert |
| `acr_scheduler_alive` | 1 when the scheduler is running |

## Alerts and Grafana

Use [`deploy/prometheus/acr-integrations-alerts.yml`](../../deploy/prometheus/acr-integrations-alerts.yml): 30/14/7 days, revoked, stale revocation check, scheduler down, renewal failures. Useful Grafana panels (PromQL):

* Table: `sort(acr_cert_days_remaining)` (instant, columns cert/cn/customer/days).
* Stat: `min(acr_cert_days_remaining)`; `sum(acr_cert_revoked)` (red when above 0).
* Bar gauge by status: `acr_certs_by_status`.
