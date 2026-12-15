# Integrations: email reports, monitoring API, central revocation checking

Everything here is **optional and off by default**. Nothing changes for an installation that never opens
**Settings > Integrations** (`/settings/integrations`, admins only).

| Feature | What it does | Docs |
|---|---|---|
| SMTP + email reports | Send certificate reports (HTML + text body, CSV and Excel attachments) on demand or daily/weekly | [smtp-reports.md](smtp-reports.md) |
| Monitoring API | Read-only, token-protected JSON, CMDB export and Prometheus/OpenMetrics for SolarWinds, ScienceLogic, Prometheus/Grafana, ServiceNow | [monitoring-api.md](monitoring-api.md) |
| Central revocation checking | ACR itself asks the CA (OCSP, then CRL) whether each certificate is revoked, so it works when the device cannot reach the CA | [revocation.md](revocation.md) |

Tool guides (all built from the vendors' public documentation; none of the four products is available in our lab):
[SolarWinds](solarwinds.md), [ScienceLogic](sciencelogic.md), [Prometheus and Grafana](prometheus-grafana.md), [ServiceNow](servicenow.md).

## What was tested, and how

| Area | Status | Evidence |
|---|---|---|
| SMTP settings, test email, on-demand report, CSV + xlsx attachments | **Live-tested** against a throwaway local SMTP sink (aiosmtpd on 127.0.0.1, no real mailbox) with the real CLI; STARTTLS / implicit TLS / auth / failure paths are **simulated** with an in-process aiosmtpd server in `tests/test_integ_mail.py` | 2026-12-06 |
| Scheduled reports | Simulated (the scheduler slot logic is unit-tested with a fake clock; no schedule was left running) | `tests/test_integ_mail.py` |
| Monitoring API and `/metrics` | **Live-tested** with curl against a throwaway ACR instance holding synthetic certificates | 2026-12-06 |
| Prometheus scraping, Grafana | **Simulated**: the exposition format is checked by tests; no Prometheus server was run | `tests/test_integ_monitor.py` |
| SolarWinds SAM, ScienceLogic, ServiceNow | **Simulated / unverified**: written from public vendor docs, no instance available. Field names and steps may need adjusting on a real system | the four guides |
| OCSP | **Live**: DigiCert-issued (`www.digicert.com`) and Sectigo-issued (`sectigo.com`) site certificates, read-only queries. Locally generated OCSP responses (good, revoked, unknown, wrong signer, delegated responder, nonce, stale) in unit tests | `tests/test_revcheck.py` |
| CRL | **Live**: Let's Encrypt production (`revoked.badssl.com`, a certificate that really is revoked: reported *revoked, key compromise*), Google Trust Services (good), DigiCert CRL (good), a **Let's Encrypt staging** certificate issued for this test through ACR (good, via `stg-ye1.c.lencr.org`) | 2026-12-06 |
| AD CS (adcs-lab, 192.0.2.190) | **Live for CRL + delta CRL, with one caveat**: the certificate served by the lab PA-440 and the CA certificate, base CRL and delta CRL published at `pki.ad.example.com` were fetched from a lab Windows workstation (the box has no route to that lab management network) and run through ACR's own check code: good, both CRL signatures verified. The *revoked* path on AD CS was not exercised live (nothing was revoked on the lab CA); it is covered by unit tests with a generated delta CRL. AD CS does not publish an OCSP responder in the lab, so OCSP against AD CS is untested | `docs/integrations/revocation.md` |

## Merge status (2026-12-06)

`acr-integrations` at `04eeed1` is **merged into `gui-redesign`** (clean merge, no conflicts). Wired in on that branch:

* **Integrations** is a Settings section (`web_settings.add_section("integrations", ...)`), so the section bar on every Settings page
  links to `/settings/integrations`, and `integrations.html` shows the same bar. The old link on the Users page stays as a shortcut.
* `cert.html` keeps `{% include "_revocation_badge.html" %}`; `web.py` keeps the `/metrics`, `monitor_api.register`, `web_integrations.register`
  and `integ_sched.tick` hooks; `vault.all_secret_columns` covers the SMTP password.
* Both `reportfiles.py` (email attachments) and the redesign's `exporter.py` (list downloads) stay for now. They use the same
  formula-injection guard and openpyxl; folding `reportfiles` into `exporter` is a later clean-up, not needed for correctness.
* Full suite on the merged branch: all tests pass (see TESTING-STATUS).

If `acr-integrations` gets more commits, merge it into `gui-redesign` again (`git merge acr-integrations`); new Settings pages only
need one `add_section()` call.

## Merge notes for the GUI redesign (`gui-redesign`)

This branch (`acr-integrations`) was cut from `main` and deliberately keeps the GUI footprint tiny so it merges with the redesign:

* All logic lives in new modules (`mailer`, `certreport`, `certdata`, `reportfiles`, `apitokens`, `monitor_api`, `monitor_metrics`,
  `revcheck`, `integ_db`, `integ_sched`, `web_integrations`, `cli_integrations`). New tables are created by `integ_db.ensure()`
  (additive, `CREATE TABLE IF NOT EXISTS`), so there is no change to `db.py` migrations.
* The page is its own route, `GET /settings/integrations`, rendering `integrations.html`, which just wraps the partial
  `_integrations_sections.html` (four cards: SMTP, reports, revocation, monitoring API).

What the redesign merge needs to wire in:

1. **Settings page**: either keep the route as is and add a nav entry, or put `{% include "_integrations_sections.html" %}` into the redesign's
   `settings.html` (the partial needs the context built by `web_integrations.ctx()`; keep the route and just link to it if that is simpler).
   This branch links from `users.html` (the Users page); move that link to the redesign's Settings navigation.
2. **Certificate page**: `cert.html` includes `{% include "_revocation_badge.html" %}` after the `</dl>`. Re-add the one line to the redesign's certificate page.
3. **Customer / device type / manufacturer**: `certdata.py` uses the redesign's `inventory.py` when it exists (soft import) and falls back to
   adapter-kind maps otherwise, so after the merge customer, device type and manufacturer filters and report columns pick up real inventory values automatically.
   Check `certdata._inventory()` once against the final inventory API.
4. **Exports**: `reportfiles.py` has the same shape as the redesign's `exporter.py` (same formula-injection guard, openpyxl). It can be swapped for it.
5. **Files both branches edit** (expect trivial conflicts): `requirements.txt` (the same `openpyxl>=3.1` line), `app/web.py` (three small hooks:
   `/metrics` also accepts monitoring tokens, `monitor_api.register` + `web_integrations.register` after `web_export.register`, `integ_sched.tick(svc)` in the scheduler loop),
   `app/vault.py` (`all_secret_columns` so `keystore-rewrap` and `keystore-status` cover the SMTP password), `app/cli.py`, `templates/users.html`, `templates/cert.html`.
6. **Tests**: new test files are `tests/test_revcheck.py`, `test_integ_mail.py`, `test_integ_monitor.py`, `test_integ_gui_cli.py` and the helper `integ_pki.py`.
   `aiosmtpd` is a dev-only dependency.
