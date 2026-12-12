# Enterprise governance pack (0.23.0)

**Proves:** the governance features merged in 0.23.0 work on a live TEST server with real lab data. These are the
BOD 26-02 edge-device report, the CIS checklist extras, OSCAL 1.2.3 / current rule names, per-user time zones, the
signed audit evidence package, scoped read-API tokens, TBM cost showback and the property register. Each one opens
for the right roles and cleans up after itself. Run 2026-12-11 on `lab-mmit-test` with an engineer, an ISSO and an
admin lab user.

## Results

| Area | What was checked live | Result |
|---|---|---|
| BOD 26-02 edge devices | Edge report page + CISA inventory CSV as an engineer | Page and CSV load; deadlines shown |
| CIS extras | Manual-check view across devices and per device; evidence hash list (JSON) | All load for the engineer |
| OSCAL 1.2.3 / rule names | GRC page as ISSO (no RMF system on the TEST server, so the export check ran in the test suite only) | Page loads; `e2e_grc` validates exports against NIST 1.2.3 schemas when the full catalog is loaded |
| Time zone per user | Engineer sets America/New_York, footer follows; resets to the site default | Footer "Times shown in America/New_York" → "America/Chicago" |
| Audit evidence package | ISSO builds a package for the organization, downloads it, uploads it to the checker | 119 files; download SHA-256 matches; **"Package is complete and unchanged", signature valid**; test package removed |
| Read API scopes | Temporary client with `changes:read` only: token, then three reads | changes 200; finance and audit **403 insufficient_scope**; no token 401; client and tokens removed |
| TBM showback | Cost showback page as an engineer | Loads (Network/Server/ISSO can view, as the page allows) |
| Property register | Register page + CSV as an engineer | Both load |
| Wave 1–3 screens | Grouped findings, guided change form, dashboard, About, time settings | All 200 with the time-zone label |

Also checked after the upgrade:

* No tracebacks in the service log.
* All three built-in scan schedules are still off.
* All five agents (two Ubuntu, Fedora, two Windows Server 2025) kept checking in.

## Merge findings (fixed in 0.23.0)

* **Menu showed a link the role couldn't use:** the TBM page allowed Network/Server/ISSO but the menu hid it from them;
  the menu now matches the page.
* **Portal users got a footer link they couldn't open:** customers now get the time-zone setting link, since the
  setting is their own.
* **Circular import:** the read-API scopes were defined after the app imports, which broke a direct import path; they
  are now defined first.

## Cleanup

Test evidence packages deleted (file and record), temporary API client and tokens deleted, time zone reset, lab users
removed.
