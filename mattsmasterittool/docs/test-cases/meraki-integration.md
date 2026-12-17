# Cisco Meraki integration (beta): test case and testing matrix

Read-only Meraki Dashboard API v1 integration (Admin > Connections > Device sources, `/integrations/device-sources`; the old `/integrations/meraki` 303-redirects there): inventory into the asset
inventory, device status alerting, wireless health, firmware / end-of-life info, license overview and a webhook receiver.
Everything below ran in an isolated temporary data folder with synthetic data; no customer data and no keys are in the repo.

## Live target

The intended live target is the **Cisco DevNet Meraki sandbox** (hosted by Cisco, nothing to run in the lab). On 2026-12-15 the
static read-only "always-on" API key that Cisco used to publish in its Meraki docs was **rejected (HTTP 401)**: DevNet has moved its
always-on labs to per-reservation credentials. The live run therefore needs a sandbox reservation (Cisco ID sign-in) to get a
key; `tests/live_meraki.py` is ready for it and reads the key from an env file outside the repo.

## Testing matrix

| Feature | How it was tested | Result |
|---|---|---|
| About > Supported devices lists Cisco Meraki | `tests/test_meraki.py` (row present, list alphabetical) | Pass (unit) |
| Client: base URL allow-list (Canada, China, Global, India, US federal), Link pagination, HTTP 429 Retry-After, 5xx retry, GET only | `tests/test_meraki.py` against `tests/meraki_mock.py` | Pass (mock) |
| Connection: API key encrypted at rest, region, org picker, RBAC (tenant admin / global admin), CSRF, audit, tenancy | `tests/e2e_meraki.py` (isolated server) | Pass (mock) |
| Device status: offline -> urgent DEVICE_DOWN once per outage, recovery, baseline summary, daily digest for alerting / dormant | `tests/test_meraki.py` | Pass (mock) |
| Firmware and end of life: device firmware, network upgrade info, Meraki EOX flags | `tests/test_meraki.py`, `tests/e2e_meraki.py` | Pass (mock) |
| Inventory sync: organizations, networks, devices -> assets (source tag `meraki`, hand-typed values kept), license overview | `tests/test_meraki.py`, `tests/e2e_meraki.py` | Pass (mock) |
| Live read-only run, Cisco DevNet Meraki sandbox | `tests/live_meraki.py` | Not run: public always-on key retired (HTTP 401); needs a DevNet reservation |
| Webhook receiver: shared secret (constant time), validation, de-dup, rate limit, size limit, org check, mapping | All 72 of Cisco's documented sample alert payloads (`tests/fixtures/meraki/webhook_samples.json`) plus `tests/test_meraki.py` and an HTTP run in `tests/e2e_meraki.py` | Pass (sample payloads) |
| Wireless: SSID list (no PSK / RADIUS secret stored) and 24 h connection stats | `tests/test_meraki.py`, `tests/e2e_meraki.py` | Pass (mock) |

## Vendor limitations

- **Webhooks cannot be registered against a read-only sandbox.** Registering an HTTP server and alert recipients is a write in the
  Meraki dashboard, and Meraki only delivers to a public HTTPS URL with a trusted certificate, so the receiver is tested with Cisco's
  documented sample payloads, not a live delivery.
- **License overview** exists only for co-term organizations; per-device and subscription organizations get a clear "not available
  for this licensing model" note instead of an error.
- **End of life:** the API exposes end-of-sale / end-of-support / near-end-of-support flags per device, not dates.
- **Rate limit:** about 10 calls per second per organization. MMIT waits for Retry-After on HTTP 429 and reads wireless and firmware
  details for at most 50 networks per organization per inventory run.

## How to run

```
.venv/bin/python tests/test_meraki.py                       # unit (mock + sample payloads)
bash tests/run_all.sh e2e_meraki                            # E2E on an isolated temporary server
MERAKI_ENV_FILE=/path/outside/repo/meraki.env .venv/bin/python tests/live_meraki.py   # opt-in live, read-only
```
