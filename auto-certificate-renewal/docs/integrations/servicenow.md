# ServiceNow (CMDB)

> **Simulated / unverified.** Written from ServiceNow's public documentation of the CMDB `cmdb_ci_certificate` class (Certificate) and of scheduled REST/Import Set loading and IntegrationHub.
> We have no ServiceNow instance. The ACR endpoint and its CSV/JSON output are live-tested with curl. Field mapping and Transform Maps need checking on your release and your CMDB identification rules.

ACR's `GET /api/v1/monitor/cmdb` returns one flat record per managed certificate with a **stable ID** (`correlation_id` = `acr-cert-<id>`, which does not change at renewal) and field names that follow the
`cmdb_ci_certificate` style: `name`, `subject_common_name`, `subject_dn`, `issuer_common_name`, `issuer_dn`, `serial_number`, `fingerprint` (SHA-256), `thumb_print` (SHA-1),
`valid_from`, `valid_to`, `key_size`, `key_type`, `signature_algorithm`, `status`, `days_remaining`, `subject_alternative_names`, `installed_on`, `customer`, `manufacturer`, `device_type`,
`fips_device`, `last_deploy_status`, `last_verify_result`, `revocation_status`, `revoked_on`, `revocation_reason`, `discovery_source`, `last_updated`.
Dates use ServiceNow's glide format (`YYYY-MM-DD HH:MM:SS`, UTC).

```bash
curl -s -H "Authorization: Bearer $T" "https://acr.example.org:8443/api/v1/monitor/cmdb"                 # JSON
curl -s -H "Authorization: Bearer $T" "https://acr.example.org:8443/api/v1/monitor/cmdb?format=csv"      # CSV, formula-injection safe
```

## Option A: scheduled import with an Import Set

1. Create a **REST Message** (System Web Services > Outbound > REST Message) to `https://acr.example.org:8443/api/v1/monitor/cmdb` with an *HTTP header* `Authorization: Bearer <token>` (store the token in a Connection & Credential alias, not in the script).
2. Create a **Data Source** (type *Custom (Load by Script)*, or *REST* where available) that calls it and writes the rows to an import set table, plus a **Scheduled Data Import** (daily is plenty).
3. **Transform Map** the import set to `cmdb_ci_certificate`. Coalesce on `fingerprint` (the `cmdb_ci_certificate` unique key in current releases) or on `correlation_id` mapped to a custom/`correlation_id` field; ACR keeps the same `correlation_id` across renewals while the fingerprint changes, so
   prefer `correlation_id` if you want one CI that follows the certificate, and `fingerprint` if you want one CI per issued certificate.
4. Prefer the **CMDB Integration Studio / IRE** (Identification and Reconciliation Engine) over a plain transform map so duplicates are reconciled by your CMDB rules.

## Option B: IntegrationHub / Flow Designer

A flow with a *REST* step (or a generic spoke) calling the endpoint, a *For Each* over `items`, and a *Create or Update Record* action on `cmdb_ci_certificate`, run on a schedule trigger. Use `status`, `days_remaining` or `revocation_status` to open an incident
or a task (for example `revocation_status == revoked`, or `days_remaining <= 30`).

## Which fields to map

| ACR field | ServiceNow field (verify on your release) |
|---|---|
| `name`, `subject_common_name` | `name`, `common_name` / `subject_common_name` |
| `issuer_common_name`, `issuer_dn` | `issuer_common_name`, `issuer` |
| `serial_number`, `fingerprint`, `thumb_print` | `serial_number`, `fingerprint`, `thumb_print` |
| `valid_from`, `valid_to` | `valid_from`, `valid_to` |
| `key_size`, `key_type`, `signature_algorithm` | `key_size`, `key_type`, `signature_algorithm` |
| `status`, `days_remaining`, `revocation_status`, `last_deploy_status` | custom fields or `u_` columns (not in the base class) |
| `installed_on` | a CI relationship to the device CI (resolve by name or IP) |

Suggested alert thresholds in ServiceNow Event Management or flows: 30 days (task), 14 days (incident P3), 7 days or revoked (incident P1).
