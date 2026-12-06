# ScienceLogic SL1 (REST dynamic application)

> **Simulated / unverified.** Written from ScienceLogic's public documentation of the *REST Performance Monitoring* / REST Toolkit PowerPack (credentials and
> Snippet Dynamic Applications). We have no SL1 system, so none of this was run on SL1. The ACR endpoints are live-tested with curl.

SL1 can call a REST API with a *Basic*, *Bearer*, API-key or OAuth2 credential and parse the JSON in a **Snippet Dynamic Application** (the REST Toolkit PowerPack provides the helpers).

1. In ACR create a token with scopes `read:certs` and `read:metrics` (Settings > Integrations > Monitoring API). Limit it to the SL1 collector's IP.
2. In SL1 create a credential of type *Bearer/Token* (or a generic *SOAP/XML Host* credential used by the toolkit, depending on your PowerPack version) holding `Authorization: Bearer <token>` and the ACR host name as the device (or use a *dummy* device for ACR).
3. Create a Snippet Dynamic Application with a collection object per value (suggested objects below), poll every 15-60 minutes, and align it to the ACR device.
4. Build events/thresholds on the collected values.

| Object | URL | Parse | Event |
|---|---|---|---|
| soonest_days | `/api/v1/monitor/summary` | `soonest.days_remaining` | minor <= 30, major <= 14, critical <= 7 |
| revoked_count | `/api/v1/monitor/summary` | `by_revocation.revoked` | critical > 0 |
| per certificate (component) | `/api/v1/monitor/certs?per_page=500` | `items[*].days_remaining`, `.revocation_status`, key `name` | same thresholds |
| health | `/api/v1/monitor/health` | `ok` (also `scheduler.alive`) | critical when false |

Minimal snippet idea (pseudo-code; check the toolkit's helper names in your PowerPack version):

```python
resp = session.get("https://acr.example.org:8443/api/v1/monitor/certs", params={"per_page": 500}, headers={"Authorization": "Bearer " + token}, verify=ca_path)
for c in resp.json()["items"]:
    result_handler[c["stable_id"]] = [(0, c["days_remaining"]), (1, c["revocation_status"] or "not checked")]
```

If the toolkit version cannot send a bearer header, use a small proxy or the Prometheus route (ScienceLogic can also scrape Prometheus exporters through its Prometheus PowerPack; see [prometheus-grafana.md](prometheus-grafana.md)).
