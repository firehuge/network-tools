# SMTP and email reports

**Settings > Integrations > Email (SMTP)** (admins only) or the CLI.

* Connection security: **STARTTLS** (default, port 587), **implicit TLS** (port 465) or **none** (internal relay only; the page shows a warning
  and ACR refuses to send a username or password without TLS).
* The password is write-only: encrypted at rest with the vault key (same as device credentials), never shown by the page, the API, the CLI or the logs.
  `acr keystore-rewrap` / `keystore-status` include it.
* Certificate checks use the system trust store; set a private CA file path if your relay uses an internal CA. Turning verification off is possible but recorded in the audit log.
* Every change, test and send is audited (`smtp.config`, `smtp.test.sent`, `smtp.test.failed`, `report.sent`, `report.failed`, `report.schedule.*`). The audit entry never contains the password.
* A failure (relay down, bad password, refused recipient) is logged and audited, the page shows the last status line, and nothing crashes the scheduler.

```bash
printf '%s' "$SMTP_PASSWORD" | acr smtp set --host smtp.example.org --port 587 --security starttls \
    --username acr@example.org --password-stdin --from acr@example.org --to ops@example.org,secops@example.org
acr smtp status            # no secrets in the output
acr smtp test --to you@example.org
```

## Reports

A report lists certificates that match your filters: expiring within N days, status, customer, device type, manufacturer, issuer, key type, FIPS devices,
revocation result, free-text search. The body is HTML with a plain-text alternative; CSV and Excel (.xlsx) are attached. Cells that start with `= + - @` (or tab/CR) are neutralised, so a
hostile certificate name cannot become a spreadsheet formula.

```bash
acr report send --within 30 --to ops@example.org
acr report schedule add "Weekly 30 days" --frequency weekly --weekday 0 --hour-utc 7 --within 30     # created OFF
acr report schedule enable 1
acr report schedule list
```

Schedules run from the existing scheduler loop (UTC hour; daily or weekly), are **off by default**, send at most one report per slot, retry up to three times after a failure and then
wait for the next slot. A schedule that was off while its time passed does not send a "catch-up" report when you turn it on.
