# SolarWinds (SAM API Poller)

> **Simulated / unverified.** Written from SolarWinds' public documentation of the SAM *API Poller*. We have no SolarWinds instance, so the steps and field
> names below were **not** run against SolarWinds. The ACR side (URLs, JSON, token) *is* live-tested with curl. Treat the SolarWinds screens as a starting point.

SolarWinds SAM's **API Poller** polls a REST/JSON URL, extracts values with JSON paths and turns them into monitored statistics with thresholds.
It supports bearer-token credentials, so a read-only ACR token fits.

1. In ACR: Settings > Integrations > Monitoring API: turn it on and create a token with scope `read:certs` (add `read:metrics` for health). Add the poller's IP as the token's allowed source.
2. In SolarWinds: add a credential of type *Bearer token* (SAM > Settings > Credentials Library, or in the API Poller wizard) with the ACR token.
3. Create an **API Poller** template (SAM > Manage Templates > Create New Template > API Poller). Suggested pollers (poll interval 15-60 minutes; certificates move slowly):

| Name | URL | Method | JSON path | Use |
|---|---|---|---|---|
| ACR soonest expiry (days) | `https://acr.example.org:8443/api/v1/monitor/summary` | GET | `$.soonest.days_remaining`  | numeric; warning <= 30, critical <= 7 |
| ACR certificates expiring | same | GET | `$.by_expiry_bucket['0-7']` | numeric; critical > 0 |
| ACR revoked certificates | same | GET | `$.by_revocation.revoked` | numeric; critical > 0 |
| ACR health | `.../api/v1/monitor/health` | GET | `$.ok` | boolean/text; critical when false |

For **per-certificate** monitoring, use a multi-value poller on `.../api/v1/monitor/certs?per_page=500` and the array `$.items[*]`, with `name` as the label and
`days_remaining` / `revocation_status` / `status` as the values. Thresholds: warning at 30 days, major at 14, critical at 7 or when `revocation_status` is `revoked`.

Test the URL first from the SolarWinds server:

```bash
curl -s -H "Authorization: Bearer $T" https://acr.example.org:8443/api/v1/monitor/summary
```

Limits to know: the poller reads only; ACR rate-limits to 60 requests/minute per token; use a TLS certificate on ACR that the SolarWinds server trusts (or import the CA).
